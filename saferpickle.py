# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Pickle hook to detect malicious content in pickle files."""

import concurrent.futures
import contextlib
import dataclasses
import functools
import importlib
import io
import mmap
import pickle
import pickletools
import sys
import threading
from typing import (
    Any,
    BinaryIO,
    Callable,
    Dict,
    IO,
    Iterator,
    Mapping,
    Optional,
    Sequence,
    Set,
)

from absl import logging
from lib import archives
from lib import config
from lib import constants
from lib import exceptions
from lib import opcode_scanner
from lib import picklemagic_parser
from lib import safe_unpickler
from lib import symbol_classifier
from lib import utils

IllegalArgumentCombinationError = exceptions.IllegalArgumentCombinationError
StrictCheckError = exceptions.StrictCheckError
UnsafePickleDetectedError = exceptions.UnsafePickleDetectedError
MaxRecursionDepthExceededError = exceptions.MaxRecursionDepthExceededError
SaferUnpickler = safe_unpickler.SaferUnpickler
get_class_instantiations = safe_unpickler.get_class_instantiations


# Global flag for debug mode
DEBUG_MODE = False


DEFAULT_FAIL_FAST = True


@dataclasses.dataclass
class ScanResults:
  """Results from a pickle security scan."""

  safe_results: Set[str] = dataclasses.field(default_factory=set)
  unsafe_results: Set[str] = dataclasses.field(default_factory=set)
  suspicious_results: Set[str] = dataclasses.field(default_factory=set)
  unknown_results: Set[str] = dataclasses.field(default_factory=set)
  has_scannable_payload: bool = False


def _resolve_pickle_length(
    pickle_bytes: Any,
    pickle_length: Optional[int],
) -> int:
  """Returns the remaining byte length of a buffer or seekable stream."""
  if pickle_length is not None:
    return pickle_length

  if isinstance(pickle_bytes, mmap.mmap):
    return max(0, len(pickle_bytes) - pickle_bytes.tell())

  if isinstance(pickle_bytes, (bytes, bytearray, memoryview)):
    return len(pickle_bytes)

  if isinstance(pickle_bytes, io.BytesIO):
    return max(0, len(pickle_bytes.getbuffer()) - pickle_bytes.tell())

  if not archives.is_seekable_stream(pickle_bytes):
    return 0

  cur_pos = archives.get_stream_pos(pickle_bytes)
  if cur_pos is None:
    return 0

  try:
    end_pos = pickle_bytes.seek(0, io.SEEK_END)
  except (OSError, AttributeError, io.UnsupportedOperation):
    return 0
  finally:
    archives.safe_seek(pickle_bytes, cur_pos)

  return max(0, end_pos - cur_pos)


def _extract_genops_buffer(
    pickle_bytes: bytes | IO[bytes],
) -> tuple[bytes | mmap.mmap, int]:
  """Extracts an in-memory buffer and start offset while preserving stream pos."""
  if isinstance(pickle_bytes, mmap.mmap):
    return pickle_bytes, pickle_bytes.tell()
  if isinstance(pickle_bytes, bytes):
    return pickle_bytes, 0
  if isinstance(pickle_bytes, (bytearray, memoryview)):
    return bytes(pickle_bytes), 0
  if isinstance(pickle_bytes, io.BytesIO):
    return pickle_bytes.getvalue(), pickle_bytes.tell()

  start_position = archives.get_stream_pos(pickle_bytes)
  try:
    return pickle_bytes.read(-1), 0
  finally:
    archives.safe_seek(pickle_bytes, start_position)


def _custom_genops(
    pickle_bytes: bytes | BinaryIO,
) -> Iterator[tuple[Optional[pickletools.OpcodeInfo], Any | None]]:
  """Yields `(opcode, argument)` pairs for string-declaring pickle opcodes."""
  data_buffer, start_offset = _extract_genops_buffer(pickle_bytes)
  yield from opcode_scanner.custom_genops_from_bytes(
      data_buffer, start=start_offset
  )


def _should_collect_operand(
    opcode: Optional[pickletools.OpcodeInfo], operand_str: str
) -> bool:
  """Checks whether a disassembled opcode operand should be collected."""
  if opcode is not None and opcode.name in constants.IMPORT_OPCODES:
    return True
  return picklemagic_parser.is_potentially_dangerous_literal(operand_str)


def _scan_byte_slice(
    data: bytes | mmap.mmap,
    start: int,
    end: int,
    seed_stack: Sequence[Optional[str]] = (),
    fail_fast: bool = False,
    abort_event: Optional[threading.Event] = None,
    seed_memo: Optional[Mapping[int, Optional[str]]] = None,
) -> Set[str]:
  """Scans an opcode-aligned byte slice and collects string-declaring operands."""
  discovered_operands = set()
  for chunk_index, (opcode, operand) in enumerate(
      opcode_scanner.custom_genops_from_bytes(
          data,
          start=start,
          end=end,
          seed_stack=seed_stack,
          seed_memo=seed_memo,
      )
  ):
    if (
        abort_event is not None
        and (chunk_index & 0xFF == 0)
        and abort_event.is_set()
    ):
      break

    if operand is not None:
      operand_string = str(operand)
      if not _should_collect_operand(opcode, operand_string):
        continue
      discovered_operands.add(operand_string)
      if fail_fast and symbol_classifier.is_unsafe_for_fail_fast(
          operand_string
      ):
        if abort_event is not None:
          abort_event.set()
        break

  return discovered_operands


def _scan_buffer_parallel(
    pickle_bytes: bytes | mmap.mmap,
    *,
    start_offset: int = 0,
    pickle_length: Optional[int] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
) -> Set[str]:
  """Scans an in-memory buffer, partitioning across threads when large."""
  available_length = max(0, len(pickle_bytes) - start_offset)
  effective_length = (
      min(pickle_length, available_length)
      if pickle_length is not None
      else available_length
  )
  end_limit = start_offset + effective_length
  num_workers = utils.get_optimal_workers(effective_length)

  if (
      start_offset > 0
      or effective_length < constants.MIN_SIZE_FOR_CHUNKING
      or num_workers <= 1
  ):
    return _scan_byte_slice(
        pickle_bytes, start_offset, end_limit, fail_fast=bool(fail_fast)
    )

  target_chunk_size = max(
      constants.MIN_SIZE_FOR_CHUNKING, effective_length // num_workers
  )
  chunk_ranges = opcode_scanner.partition_pickle_chunks(
      pickle_bytes,
      target_chunk_size,
      end=end_limit,
      include_memo=True,
  )

  all_operands = set()
  abort_event = threading.Event() if fail_fast else None

  with concurrent.futures.ThreadPoolExecutor(
      max_workers=len(chunk_ranges)
  ) as executor:
    futures = [
        executor.submit(
            _scan_byte_slice,
            pickle_bytes,
            chunk_start,
            chunk_end,
            seed_stack,
            bool(fail_fast),
            abort_event,
            seed_memo,
        )
        for chunk_start, chunk_end, seed_stack, seed_memo in chunk_ranges
    ]
    for future in concurrent.futures.as_completed(futures):
      chunk_results = future.result()
      all_operands.update(chunk_results)
      if abort_event is not None and any(
          symbol_classifier.is_unsafe_for_fail_fast(item)
          for item in chunk_results
      ):
        abort_event.set()
        for running_future in futures:
          running_future.cancel()
        break

  return all_operands


def generate_ops_from_file(
    pickle_file_path: str,
    pickle_length: Optional[int] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    data_buffer: Optional[bytes | mmap.mmap] = None,
) -> Set[str]:
  """Returns opcodes that declare strings from a path or in-memory buffer.

  Args:
    pickle_file_path: The filesystem path to the pickle file.
    pickle_length: Optional length of the pickle data in bytes.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    data_buffer: Optional in-memory bytes or mmap buffer for zero-copy scanning.

  Returns:
    The operands associated with opcodes declaring strings.
  """
  if data_buffer is not None:
    pickle_bytes = data_buffer
  else:
    with open(pickle_file_path, "rb") as file_handle:
      pickle_bytes = (
          file_handle.read(pickle_length)
          if pickle_length is not None
          else file_handle.read()
      )

  return _scan_buffer_parallel(
      pickle_bytes,
      pickle_length=pickle_length,
      fail_fast=fail_fast,
  )


def generate_ops(
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
) -> Set[str]:
  """Returns string-declaring opcodes from a pickle buffer or stream.

  Args:
    pickle_bytes: The pickle bytecode or stream to yield opcode information for.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.

  Returns:
    The operands associated with the opcodes that declare strings.
  """
  data_buffer, start_offset = _extract_genops_buffer(pickle_bytes)
  return _scan_byte_slice(
      data_buffer, start_offset, len(data_buffer), fail_fast=bool(fail_fast)
  )


def _resolve_and_classify_symbols(
    raw_symbols: Set[str],
    *,
    fallback_unsafe: Set[str] | None = None,
    fallback_suspicious: Set[str] | None = None,
    fallback_safe: Set[str] | None = None,
) -> ScanResults:
  """Resolves module-member pairs and classifies symbols with config overrides."""
  allow_list = config.get_allow_list()
  deny_list = config.get_deny_list()

  # Only pass qualified or recognized symbols into module-member resolution
  # so plain unknown strings are not probed with `importlib.util.find_spec`.
  resolvable_symbols: Set[str] = set()
  unresolvable_symbols: Set[str] = set()
  for symbol in raw_symbols:
    is_in_fallback = (
        (fallback_unsafe is not None and symbol in fallback_unsafe)
        or (fallback_suspicious is not None and symbol in fallback_suspicious)
        or (fallback_safe is not None and symbol in fallback_safe)
    )
    if (
        is_in_fallback
        or "." in symbol
        or symbol_classifier.classify_symbol(symbol)
        != utils.Classification.UNKNOWN
    ):
      resolvable_symbols.add(symbol)
    else:
      unresolvable_symbols.add(symbol)

  resolved_symbols = symbol_classifier.resolve_library_modules_from_results(
      resolvable_symbols
  )
  resolved_symbols.update(unresolvable_symbols)

  classified_buckets: dict[utils.Classification, Set[str]] = {
      utils.Classification.SAFE: set(),
      utils.Classification.UNSAFE: set(),
      utils.Classification.SUSPICIOUS: set(),
      utils.Classification.UNKNOWN: set(),
  }

  for symbol in resolved_symbols:
    verdict, is_allowlisted = symbol_classifier.classify_symbol_with_config(
        symbol, allow_list, deny_list
    )
    if (
        not is_allowlisted
        and symbol == "builtins"
        and verdict != utils.Classification.UNSAFE
    ):
      verdict = utils.Classification.UNKNOWN
    elif verdict == utils.Classification.UNKNOWN:
      if fallback_unsafe is not None and symbol in fallback_unsafe:
        verdict = utils.Classification.UNSAFE
      elif fallback_suspicious is not None and symbol in fallback_suspicious:
        verdict = utils.Classification.SUSPICIOUS
      elif fallback_safe is not None and symbol in fallback_safe:
        verdict = utils.Classification.SAFE
    classified_buckets[verdict].add(symbol)

  return ScanResults(
      safe_results=classified_buckets[utils.Classification.SAFE],
      unsafe_results=classified_buckets[utils.Classification.UNSAFE],
      suspicious_results=classified_buckets[utils.Classification.SUSPICIOUS],
      unknown_results=classified_buckets[utils.Classification.UNKNOWN],
  )


def _categorize_picklemagic_output(
    picklemagic_output: io.StringIO,
) -> ScanResults:
  """Parses `picklemagic` warnings and classifies resolved symbols."""
  safe, unsafe, suspicious, unknown = picklemagic_parser.categorize_picklemagic(
      picklemagic_output
  )
  all_symbols = safe.union(unsafe, suspicious, unknown)
  return _resolve_and_classify_symbols(
      all_symbols,
      fallback_unsafe=unsafe,
      fallback_suspicious=suspicious,
      fallback_safe=safe,
  )


def _strict_security_scan_stream(pickle_bytes: bytes | IO[bytes]) -> bool:
  """Runs a strict genops and picklemagic security check on a single stream."""
  original_pos = archives.get_stream_pos(pickle_bytes)
  deny_list = config.get_deny_list()
  allow_list = config.get_allow_list()

  try:
    for opcode, operand in _custom_genops(pickle_bytes):  # pyrefly: ignore[bad-argument-type]
      if operand is None:
        continue
      stmt = str(operand)
      if opcode is not None and opcode.name in constants.IMPORT_OPCODES:
        verdict, _ = symbol_classifier.classify_symbol_with_config(
            stmt, allow_list, deny_list
        )
        if verdict != utils.Classification.SAFE:
          return True
      elif picklemagic_parser.is_potentially_dangerous_literal(stmt):
        return True

    archives.safe_seek(pickle_bytes, original_pos)

    instantiations_output, was_unsafe_build_blocked, has_scan_error = (
        get_class_instantiations(pickle_bytes)
    )
    if was_unsafe_build_blocked or has_scan_error:
      return True

    pm_results = _categorize_picklemagic_output(instantiations_output)
    if (
        pm_results.unsafe_results
        or pm_results.suspicious_results
        or pm_results.unknown_results
    ):
      return True
  finally:
    archives.safe_seek(pickle_bytes, original_pos)

  return False


def strict_security_scan(pickle_bytes: bytes | BinaryIO) -> bool:
  """Strict security scan for malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode or stream to scan.

  Returns:
    True if the pickle file is dangerous, False otherwise.
  """

  def _strict_leaf(
      leaf_data: bytes | IO[bytes],
      unused_force_scan: bool,
      unused_check_magic: bool,
  ) -> bool:
    return _strict_security_scan_stream(leaf_data)

  def _strict_error(unused_error_tag: str) -> bool:
    return True

  return archives.scan_payload_tree(
      pickle_bytes,
      _strict_leaf,
      _strict_error,
      advance_to_pickle=True,
  )


def _merge_scan_results(target: ScanResults, source: ScanResults) -> None:
  """Merges findings from `source` into `target` in place."""
  target.safe_results.update(source.safe_results)
  target.unsafe_results.update(source.unsafe_results)
  target.suspicious_results.update(source.suspicious_results)
  target.unknown_results.update(source.unknown_results)
  target.has_scannable_payload = (
      target.has_scannable_payload or source.has_scannable_payload
  )


def _scan_bytes_generic(
    data: bytes | IO[bytes],
    scan_func: Callable[[bytes | IO[bytes]], ScanResults],
    *,
    check_magic_bytes: bool = True,
) -> ScanResults:
  """Scans `data` via `archives.scan_payload_tree` and merges `ScanResults`."""
  combined = ScanResults()

  def _handle_leaf(
      leaf_data: bytes | IO[bytes],
      unused_force_scan: bool,
      unused_check_magic: bool,
  ) -> bool:
    _merge_scan_results(combined, scan_func(leaf_data))
    return False

  def _handle_error(error_tag: str) -> bool:
    combined.has_scannable_payload = True
    combined.unsafe_results.add(error_tag)
    return True

  archives.scan_payload_tree(
      data,
      _handle_leaf,
      _handle_error,
      check_magic_bytes=check_magic_bytes,
  )
  return combined


def _picklemagic_scan_internal(
    pickle_bytes: bytes | IO[bytes],
) -> ScanResults:
  """Runs Tier 1 `picklemagic` sandbox scanning on a single pickle payload."""
  picklemagic_output, was_unsafe_build_blocked, has_scan_error = (
      get_class_instantiations(pickle_bytes)  # pyrefly: ignore[bad-argument-type]
  )
  results = _categorize_picklemagic_output(picklemagic_output)
  results.has_scannable_payload = True
  if was_unsafe_build_blocked:
    results.suspicious_results.add("unsafe_state_assignment")
  if has_scan_error:
    results.suspicious_results.add("sandbox_unpickling_error")

  return results


def picklemagic_scan(
    pickle_bytes: bytes | IO[bytes],
    *,
    check_magic_bytes: bool = True,
) -> ScanResults:
  """Picklemagic scan for malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode to scan.
    check_magic_bytes: Whether to enable magic-byte fast rejection in archives.

  Returns:
    A ScanResults object.
  """
  return _scan_bytes_generic(
      pickle_bytes,
      _picklemagic_scan_internal,
      check_magic_bytes=check_magic_bytes,
  )


def _genops_scan_internal(
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> ScanResults:
  """Runs Tier 2 opcode disassembly (`genops`) on a single pickle payload."""
  resolved_pickle_length = _resolve_pickle_length(pickle_bytes, pickle_length)
  if resolved_pickle_length >= constants.MIN_SIZE_FOR_CHUNKING:
    raw_buffer, start_offset = _extract_genops_buffer(pickle_bytes)
    genops_output = _scan_buffer_parallel(
        raw_buffer,
        start_offset=start_offset,
        pickle_length=resolved_pickle_length,
        fail_fast=fail_fast,
    )
  else:
    genops_output = generate_ops(pickle_bytes, fail_fast=fail_fast)

  results = _resolve_and_classify_symbols(genops_output)
  results.has_scannable_payload = True
  return results


def genops_scan(
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
    *,
    check_magic_bytes: bool = True,
) -> ScanResults:
  """Genops scan for malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode to scan.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    pickle_length: Optional length of the pickle data in bytes.
    check_magic_bytes: Whether to enable magic-byte fast rejection in archives.

  Returns:
    A ScanResults object.
  """
  normalized = archives.ensure_seekable_stream(pickle_bytes)
  if (
      archives.detect_archive_type(normalized) is not None
      or archives.peek_bytes(normalized, 6) == b"\x93NUMPY"
  ):
    scan_slice = functools.partial(_genops_scan_internal, fail_fast=fail_fast)
    return _scan_bytes_generic(
        normalized,
        scan_slice,
        check_magic_bytes=check_magic_bytes,
    )

  return _genops_scan_internal(
      normalized,
      fail_fast=fail_fast,
      pickle_length=pickle_length,
  )


def _run_scan_approach(
    scan_approach: Callable[..., ScanResults],
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> ScanResults:
  """Executes a single scan tier and logs debug output if enabled."""
  if scan_approach in (genops_scan, _genops_scan_internal):
    results = scan_approach(
        pickle_bytes,
        fail_fast=fail_fast,
        pickle_length=pickle_length,
    )
  else:
    results = scan_approach(pickle_bytes)

  if DEBUG_MODE:
    logging.info("Scan approach: %s", scan_approach.__name__)
    logging.info("  Safe results: %s", results.safe_results)
    logging.info("  Unsafe results: %s", results.unsafe_results)
    logging.info("  Suspicious results: %s", results.suspicious_results)
    logging.info("  Unknown results: %s\n", results.unknown_results)

  return results


def _score_scan_results(results: ScanResults) -> Dict[str, int]:
  """Converts `ScanResults` into a raw count dictionary."""
  return {
      "unsafe": len(results.unsafe_results),
      "suspicious": len(results.suspicious_results),
      "unknown": len(results.unknown_results),
  }


def _scan_both_tiers(
    stream: bytes | IO[bytes],
    *,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> ScanResults:
  """Runs Tier 1 and Tier 2 scans on a single payload and merges results."""
  original_stream_pos = archives.get_stream_pos(stream)
  combined = ScanResults()

  try:
    for scan_approach in (_picklemagic_scan_internal, _genops_scan_internal):
      tier_results = _run_scan_approach(
          scan_approach,
          stream,
          fail_fast=fail_fast,
          pickle_length=pickle_length,
      )
      archives.safe_seek(stream, original_stream_pos)
      _merge_scan_results(combined, tier_results)
      if fail_fast and combined.unsafe_results:
        break

    return combined
  finally:
    archives.safe_seek(stream, original_stream_pos)


def apply_approach(
    scan_approach: Callable[..., ScanResults],
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> Dict[str, int]:
  """Applies the given scan approach to the data.

  Args:
    scan_approach: The scan approach to apply to the data.
    pickle_bytes: The data to scan.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    pickle_length: Optional length of the pickle data.

  Returns:
    A dictionary of the resulting scores.
  """
  results = _run_scan_approach(
      scan_approach,
      pickle_bytes,
      fail_fast=fail_fast,
      pickle_length=pickle_length,
  )
  return _score_scan_results(results)


def security_scan_results(
    pickle_bytes: bytes | IO[bytes],
) -> Optional[ScanResults]:
  """Runs combined picklemagic and genops scans and returns merged results.

  Args:
    pickle_bytes: Raw bytes or binary stream to analyze.

  Returns:
    Merged `ScanResults` if `pickle_bytes` contains at least one scannable
    pickle payload, or None if the input is not a supported pickle file.
  """
  pickle_bytes = archives.ensure_seekable_stream(pickle_bytes)
  if archives.detect_archive_type(
      pickle_bytes
  ) is None and not archives.is_pickle_file(pickle_bytes):
    return None

  scan_leaf = functools.partial(_scan_both_tiers, fail_fast=False)
  results = _scan_bytes_generic(pickle_bytes, scan_leaf)
  return results if results.has_scannable_payload else None


def _merge_scores(total: Dict[str, int], new: Dict[str, int]) -> None:
  """Adds `unsafe`, `suspicious`, and `unknown` counts from `new` into `total`."""
  total["unsafe"] += new.get("unsafe", 0)
  total["suspicious"] += new.get("suspicious", 0)
  total["unknown"] += new.get("unknown", 0)


def security_scan(
    pickle_bytes: bytes | IO[bytes],
    force_scan: bool = False,
    recursion_depth: int = 0,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    check_magic_bytes: bool = True,
) -> Dict[str, int]:
  """Security scan to detect malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode or stream to scan.
    force_scan: If True, force scan even if the file is not a pickle file.
    recursion_depth: Current recursion depth for nested archives.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    check_magic_bytes: Whether to perform magic byte checks.

  Returns:
    A dictionary containing the scores for unsafe, suspicious, and unknown
    results.
  """
  all_scores = {"unsafe": 0, "suspicious": 0, "unknown": 0}

  def _score_leaf(
      leaf_data: bytes | IO[bytes],
      leaf_force_scan: bool,
      leaf_check_magic: bool,
  ) -> bool:
    scores = _security_scan_internal(
        leaf_data,
        force_scan=leaf_force_scan,
        fail_fast=fail_fast,
        check_magic_bytes=leaf_check_magic,
    )
    _merge_scores(all_scores, scores)
    return False

  def _score_error(unused_error_tag: str) -> bool:
    all_scores["unsafe"] = constants.HIGH_SEVERITY_ZIPSLIP
    all_scores["suspicious"] = 0
    all_scores["unknown"] = 0
    return True

  archives.scan_payload_tree(
      pickle_bytes,
      _score_leaf,
      _score_error,
      force_scan=force_scan,
      check_magic_bytes=check_magic_bytes,
      recursion_depth=recursion_depth,
  )
  return all_scores


def _security_scan_internal(
    pickle_bytes: bytes | IO[bytes],
    force_scan: bool = False,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    check_magic_bytes: bool = True,
) -> Dict[str, int]:
  """Runs Tier 1 and Tier 2 security scans on a single pickle payload."""
  normalized = archives.ensure_seekable_stream(pickle_bytes)
  if isinstance(normalized, bytes):
    stream: Any = io.BytesIO(normalized)
    pickle_length = len(normalized)
  else:
    stream = normalized
    pickle_length = _resolve_pickle_length(stream, None)

  try:
    is_pickle = archives.is_pickle_file(
        stream, check_magic_bytes=check_magic_bytes
    )
  except (OSError, AttributeError, io.UnsupportedOperation, ValueError):
    is_pickle = False

  if not is_pickle and not force_scan:
    return {"unsafe": 0, "suspicious": 0, "unknown": 0}

  if not is_pickle or archives.peek_bytes(stream, 6) == b"\x93NUMPY":
    current_pos = archives.get_stream_pos(stream)
    start_offset = archives.find_pickle_start_offset(stream)
    if start_offset > 0 and current_pos is not None:
      archives.safe_seek(stream, current_pos + start_offset)
      pickle_length = max(0, pickle_length - start_offset)

  combined = _scan_both_tiers(
      stream, fail_fast=fail_fast, pickle_length=pickle_length
  )
  return _score_scan_results(combined)


_ORIG_METHODS_BEFORE_HOOKING: dict[str, dict[str, Any]] = {}
_HOOKING_LOCK = threading.Lock()
_HOOKABLE_MODS: tuple[str, ...] = (
    "_pickle",
    "joblib",
    "cloudpickle",
    "torch",
    "pickle",
    "dill",
)


def _report_or_raise(
    exc_type: type[Exception],
    message: str,
    report_only: bool,
    log_info: bool = False,
) -> None:
  """Logs `message` in report-only mode or raises `exc_type(message)`."""
  if report_only:
    logging_function = logging.info if log_info else logging.error
    logging_function(message)
    return
  raise exc_type(message)


def _scan_or_report(
    scan_fn: Callable[..., Any],
    fallback: Any,
    report_only: bool,
    log_info: bool,
    *args: Any,
    **kwargs: Any,
) -> Any:
  """Runs `scan_fn`; report-only mode logs scanner errors and returns `fallback`."""
  try:
    return scan_fn(*args, **kwargs)
  except Exception as exc:  # pylint: disable=broad-exception-caught
    # Report-only mode must never block a load, even when the scanner fails.
    if not report_only:
      raise
    logging_function = logging.info if log_info else logging.error
    logging_function("Security scan failed: %s", exc)
    return fallback


def _advance_non_archive_source(source: bytes | IO[bytes]) -> bytes | IO[bytes]:
  """Advances past any non-pickle prefix bytes on non-archive inputs."""
  if archives.detect_archive_type(source) is not None:
    return source

  if isinstance(source, bytes):
    start_offset = archives.find_pickle_start_offset(source)
    return source[start_offset:] if start_offset > 0 else source

  current_pos = archives.get_stream_pos(source)
  if current_pos is None:
    return source
  try:
    start_offset = archives.find_pickle_start_offset(source)
    if start_offset > 0:
      archives.safe_seek(source, current_pos + start_offset)
    else:
      archives.safe_seek(source, current_pos)
  except (OSError, AttributeError, io.UnsupportedOperation):
    pass
  return source


def _scan_and_load(
    pickle_file_or_bytes: io.IOBase | bytes,
    allow_unsafe: bool,
    strict_check: bool,
    report_only: bool,
    force_scan: bool,
    hooked_mod_name: str,
    is_load: bool,
    log_info: bool,
    check_magic_bytes: bool = True,
    *args: Any,
    **kwargs: Any,
):
  """Internal helper to scan and load pickle data."""
  if is_load:
    if not isinstance(pickle_file_or_bytes, io.IOBase):
      raise TypeError("pickle_file_or_bytes must be IOBase when is_load=True")
    normalized = archives.ensure_seekable_stream(pickle_file_or_bytes)
    scan_source = _advance_non_archive_source(normalized)
  else:
    if not isinstance(pickle_file_or_bytes, bytes):
      raise TypeError("pickle_file_or_bytes must be bytes when is_load=False")
    scan_source = _advance_non_archive_source(pickle_file_or_bytes)

  loader_mod = utils.get_copied_module(hooked_mod_name or "_pickle")
  load_func = (
      loader_mod.load  # pyrefly: ignore[missing-attribute]
      if is_load
      else loader_mod.loads  # pyrefly: ignore[missing-attribute]
  )

  if strict_check and allow_unsafe:
    _report_or_raise(
        IllegalArgumentCombinationError,
        "Strict scanning and allow_unsafe cannot be used together.",
        report_only,
        log_info,
    )

  if allow_unsafe and not strict_check:
    if report_only:
      logging.info("Loading pickle file with allow_unsafe set to True.")
  elif strict_check and not allow_unsafe:
    if _scan_or_report(
        strict_security_scan, False, report_only, log_info, scan_source
    ):
      _report_or_raise(
          StrictCheckError,
          "Pickle file failed strict security check.",
          report_only,
          log_info,
      )
  else:
    scan_scores = _scan_or_report(
        security_scan,
        {"unsafe": 0, "suspicious": 0, "unknown": 0},
        report_only,
        log_info,
        scan_source,
        force_scan=force_scan,
        check_magic_bytes=check_magic_bytes,
    )
    if scan_scores["unsafe"] > 0:
      _report_or_raise(
          UnsafePickleDetectedError,
          constants.ERROR_STRING.substitute(
              classification=utils.Classification.UNSAFE.value
          ),
          report_only,
          log_info,
      )
    elif scan_scores["suspicious"] > 0:
      _report_or_raise(
          UnsafePickleDetectedError,
          constants.ERROR_STRING.substitute(
              classification=utils.Classification.SUSPICIOUS.value
          ),
          report_only,
          log_info,
      )
    elif report_only:
      logging.info("Loading safe pickle file")
      if scan_scores["unknown"] > 0:
        logging.warning(
            "SaferPickle: File contains %d unknown items that were ignored.",
            scan_scores["unknown"],
        )

  try:
    return load_func(scan_source, *args, **kwargs)
  except (
      AttributeError,
      pickle.UnpicklingError,
      EOFError,
      ImportError,
  ) as exc:
    logging.debug(
        "Safe pickle failed to load due to environmental constraints: %s",
        exc,
        exc_info=True,
    )
    raise


def hook_pickle(
    force_report_only: bool = False,
    log_info: bool = False,
    config_path: Optional[str] = None,
) -> None:
  """Hooks pickle-like libraries to run SaferPickle before deserializing."""
  config.set_config_path(config_path)

  def _make_hook(hooked_mod_name: str, *, is_load: bool) -> Callable[..., Any]:
    def _hooked_loader(
        pickle_input: Any,
        allow_unsafe: bool = False,
        strict_check: bool = False,
        report_only: bool = False,
        force_scan: bool = False,
        check_magic_bytes: bool = True,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
      return _scan_and_load(
          pickle_input,
          allow_unsafe,
          strict_check,
          True if force_report_only else report_only,
          force_scan,
          hooked_mod_name,
          is_load,
          log_info,
          check_magic_bytes,
          *args,
          **kwargs,
      )

    return _hooked_loader

  for hookable_mod in _HOOKABLE_MODS:
    try:
      module = importlib.import_module(hookable_mod)
    except ImportError:
      logging.debug("Failed to import %s", hookable_mod)
      continue

    with _HOOKING_LOCK:
      # Copy before patching so the saved module keeps unhooked loaders.
      _ = utils.get_copied_module(hookable_mod)
      if hookable_mod not in _ORIG_METHODS_BEFORE_HOOKING:
        _ORIG_METHODS_BEFORE_HOOKING[hookable_mod] = {}

      load_hook = _make_hook(hookable_mod, is_load=True)
      loads_hook = _make_hook(hookable_mod, is_load=False)
      methods_to_patch = {
          "load": load_hook,
          "_load": load_hook,
          "loads": loads_hook,
          "_loads": loads_hook,
      }
      for method_name, custom_func in methods_to_patch.items():
        if hasattr(module, method_name):
          if method_name not in _ORIG_METHODS_BEFORE_HOOKING[hookable_mod]:
            _ORIG_METHODS_BEFORE_HOOKING[hookable_mod][method_name] = getattr(
                module, method_name
            )
          setattr(module, method_name, custom_func)


@contextlib.contextmanager
def hook_pickle_libs(
    report_only: bool = True,
    log_info: bool = False,
    config_path: Optional[str] = None,
) -> Iterator[None]:
  """Context manager that hooks pickle on entry and unhooks on exit.

  Args:
      report_only: If True, hooks will only log errors instead of raising them.
      log_info: If True, use logging.info instead of logging.error for
        reporting.
      config_path: Optional path to a JSON config file for the allow-list.
  """
  hook_pickle(
      force_report_only=report_only, log_info=log_info, config_path=config_path
  )
  try:
    yield
  finally:
    unhook_pickle()


def unhook_pickle() -> None:
  """Unhooks the pickle-like libraries."""
  with _HOOKING_LOCK:
    for module_name, methods in _ORIG_METHODS_BEFORE_HOOKING.items():
      try:
        module = importlib.import_module(module_name)
        for method_name, original_method in methods.items():
          if hasattr(module, method_name):
            setattr(module, method_name, original_method)
      except ImportError:
        logging.debug("Failed to import %s for unhooking", module_name)
        continue
    # Empty stored methods to avoid re-unhooking on a second unhook call
    _ORIG_METHODS_BEFORE_HOOKING.clear()


def load(
    pickle_file: Any,
    allow_unsafe: bool = False,
    strict_check: bool = False,
    report_only: bool = False,
    force_scan: bool = False,
    log_info: bool = False,
    check_magic_bytes: bool = True,
    *args: Any,
    **kwargs: Any,
) -> Any:
  """Custom load function to security scan before loading pickle files.

  This function can be used as a replacement for pickle.load or torch.load,
  providing security scan features.

  Args:
    pickle_file: The pickle file to load.
    allow_unsafe: If True, allow unsafe pickle files to be loaded.
    strict_check: If True, perform a strict security check on the pickle file.
    report_only: If True, only report errors and do not raise them.
    force_scan: If True, force scan even if the file is not a pickle file.
    log_info: If True, use logging.info instead of logging.error for reporting.
    check_magic_bytes: Whether to perform magic byte checks to fast path reject
      files.
    *args: Additional arguments to pass to torch.load.
    **kwargs: Additional keyword arguments to pass to torch.load.

  Returns:
    The unpickled object.

  Raises:
    UnsafePickleDetectedError: If the pickle file is unsafe.
  """
  return _scan_and_load(
      pickle_file,
      allow_unsafe,
      strict_check,
      report_only,
      force_scan,
      "torch",
      True,
      log_info,
      check_magic_bytes,
      *args,
      **kwargs,
  )


class Unpickler(pickle.Unpickler):
  """Custom unpickler class to security scan before unpickling."""

  def __init__(
      self,
      file: Any,
      allow_unsafe: bool = False,
      strict_check: bool = False,
      report_only: bool = False,
      force_scan: bool = False,
      log_info: bool = False,
      check_magic_bytes: bool = True,
      *args: Any,
      **kwargs: Any,
  ):
    super().__init__(file, *args, **kwargs)
    self.file = file
    self.args = args
    self.kwargs = kwargs
    self._allow_unsafe = allow_unsafe
    self._strict_check = strict_check
    self._report_only = report_only
    self._force_scan = force_scan
    self._log_info = log_info
    self._check_magic_bytes = check_magic_bytes

  def load(self) -> Any:
    """Security scan before loading pickle files."""
    return _scan_and_load(
        self.file,
        self._allow_unsafe,
        self._strict_check,
        self._report_only,
        self._force_scan,
        "pickle",
        True,
        self._log_info,
        self._check_magic_bytes,
        *self.args,
        **self.kwargs,
    )


if __name__ == "__main__":
  if "google.colab" in sys.modules:
    hook_pickle()
