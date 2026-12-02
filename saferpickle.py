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
import os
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
_HOOK_STATE: dict[str, Optional[tuple[bool, bool]]] = {"config": None}
_HOOKING_LOCK = threading.Lock()
_UNPICKLE_BYPASS_STATE = threading.local()
_HOOKABLE_MODS: tuple[str, ...] = (
    "_pickle",
    "pickle",
    "dill",
    "dill._dill",
    "dill.session",
    "joblib",
    "joblib.numpy_pickle",
    "cloudpickle",
    "torch",
    "torch.serialization",
)
_BASE_LOADER_SPECS: tuple[tuple[str, bool, str], ...] = (
    ("load", True, ""),
    ("loads", False, ""),
    ("load_module", True, "load_module"),
    ("load_session", True, "load_session"),
    ("load_module_asdict", True, "load_module_asdict"),
)
_DILL_SESSION_FUNCS: frozenset[str] = frozenset({
    "load_session",
    "load_module",
    "load_module_asdict",
})
_FIRST_ARG_KWARG_NAMES: tuple[str, ...] = (
    "filename",
    "f",
    "file",
    "str",
    "data",
)


@contextlib.contextmanager
def _bypass_unpickle_hooks() -> Iterator[None]:
  """Temporarily bypasses nested SaferPickle hooks on the current thread."""
  previous_bypass = getattr(_UNPICKLE_BYPASS_STATE, "active", False)
  _UNPICKLE_BYPASS_STATE.active = True
  try:
    yield
  finally:
    _UNPICKLE_BYPASS_STATE.active = previous_bypass


def _report_or_raise(
    exc_type: type[Exception],
    message: str,
    report_only: bool,
    log_info: bool = False,
) -> None:
  """Logs `message` in report-only mode or raises `exc_type(message)`."""
  if report_only:
    logging_function = logging.info if log_info else logging.error
    logging_function("%s", message)
    return
  raise exc_type(message)


def _enforce_scan_policy(
    scan_source: Any,
    allow_unsafe: bool,
    strict_check: bool,
    report_only: bool,
    force_scan: bool,
    log_info: bool,
    check_magic_bytes: bool = True,
) -> None:
  """Executes the configured SaferPickle scan policy on `scan_source`.

  Args:
    scan_source: Pickle byte buffer or seekable binary stream to scan.
    allow_unsafe: Whether to bypass security scanning and allow unsafe payloads.
    strict_check: Whether to enforce strict allow-only security scanning.
    report_only: Whether to log violations instead of raising exceptions.
    force_scan: Whether to scan inputs even if they fail magic-byte detection.
    log_info: Whether to log `report_only` findings at `INFO` instead of
      `ERROR`.
    check_magic_bytes: Whether to enable magic-byte fast rejection.

  Raises:
    IllegalArgumentCombinationError: If both `strict_check` and
      `allow_unsafe` are True and `report_only` is False.
    StrictCheckError: If `strict_check` is True, the scan fails, and
      `report_only` is False.
    UnsafePickleDetectedError: If `security_scan` detects unsafe or suspicious
      symbols and `report_only` is False.
  """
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
    return

  try:
    if strict_check and not allow_unsafe:
      if strict_security_scan(scan_source):
        _report_or_raise(
            StrictCheckError,
            "Pickle file failed strict security check.",
            report_only,
            log_info,
        )
      return

    # Bytes headed to an unpickler are always scanned; the pickle-detection
    # heuristic only triages archive members and offline scans.
    is_bare_payload = (
        bool(archives.peek_bytes(scan_source, 1))
        and archives.detect_archive_type(scan_source) is None
    )
    scan_scores = security_scan(
        scan_source,
        force_scan=force_scan or is_bare_payload,
        check_magic_bytes=check_magic_bytes,
    )
    for key, cls in (
        ("unsafe", utils.Classification.UNSAFE),
        ("suspicious", utils.Classification.SUSPICIOUS),
    ):
      if scan_scores[key] > 0:
        _report_or_raise(
            UnsafePickleDetectedError,
            constants.ERROR_STRING.substitute(classification=cls.value),
            report_only,
            log_info,
        )
        return
  except Exception as exc:  # pylint: disable=broad-exception-caught
    # Report-only mode must never block a load, even when the scanner fails.
    if not report_only:
      raise
    _report_or_raise(
        UnsafePickleDetectedError,
        f"Security scan failed: {exc}",
        report_only,
        log_info,
    )
    return

  if report_only:
    logging.info("Loading safe pickle file")
    if scan_scores["unknown"] > 0:
      logging.warning(
          "SaferPickle: File contains %d unknown items that were ignored.",
          scan_scores["unknown"],
      )


def _prepare_stream_for_scan_and_load(pickle_file: Any) -> Any:
  """Normalizes `pickle_file` to a seekable stream at the pickle start."""
  pickle_file = archives.ensure_seekable_stream(pickle_file)
  current_pos = archives.get_stream_pos(pickle_file)
  if (
      current_pos is not None
      and archives.detect_archive_type(pickle_file) is None
  ):
    start_offset = archives.find_pickle_start_offset(pickle_file)
    if start_offset > 0:
      archives.safe_seek(pickle_file, current_pos + start_offset)
  return pickle_file


def _scan_and_load(
    pickle_file_or_bytes: Any,
    allow_unsafe: bool,
    strict_check: bool,
    report_only: bool,
    force_scan: bool,
    hooked_mod_name: str,
    is_load: bool,
    log_info: bool,
    check_magic_bytes: bool = True,
    *args: Any,
    hooked_func_name: str = "",
    input_kwarg_name: Optional[str] = None,
    has_explicit_input: bool = True,
    **kwargs: Any,
):
  """Scans pickle data under the configured policy before deserializing it.

  Args:
    pickle_file_or_bytes: File path, binary stream, or byte buffer to load.
    allow_unsafe: Whether to allow unsafe payloads without scanning.
    strict_check: Whether to enforce strict allow-only scanning.
    report_only: Whether to log violations instead of raising exceptions.
    force_scan: Whether to scan inputs that do not match pickle headers.
    hooked_mod_name: Name of the underlying module providing the loader.
    is_load: True when called from a stream/path `load` entrypoint.
    log_info: Whether `report_only` findings log at `INFO` rather than `ERROR`.
    check_magic_bytes: Whether to enable magic-byte fast rejection.
    *args: Additional positional arguments forwarded to `load_func`.
    hooked_func_name: Explicit attribute name on `loader_mod`, if non-default.
    input_kwarg_name: Keyword name if the first argument was passed by keyword.
    has_explicit_input: False when an optional-arg loader was called without an
      explicit filename.
    **kwargs: Additional keyword arguments forwarded to `load_func`.

  Returns:
    The deserialized Python object returned by `load_func`.
  """
  loader_mod = utils.get_copied_module(hooked_mod_name or "_pickle")
  resolved_func_name = hooked_func_name or ("load" if is_load else "loads")
  load_func = getattr(loader_mod, resolved_func_name)

  bypass_active = getattr(_UNPICKLE_BYPASS_STATE, "active", False)
  allow_without_scan = allow_unsafe and not strict_check
  is_torch_safetensors = (
      is_load
      and hooked_mod_name in ("torch", "torch.serialization")
      and isinstance(pickle_file_or_bytes, (str, os.PathLike))
      and str(os.fspath(pickle_file_or_bytes)).endswith(".safetensors")
  )
  skip_scan = bypass_active or allow_without_scan or is_torch_safetensors

  loaded_input: Any = pickle_file_or_bytes
  if not skip_scan:
    with contextlib.ExitStack() as scan_stack:
      if is_load:
        scan_path: Optional[str] = None
        if isinstance(pickle_file_or_bytes, (str, os.PathLike)):
          scan_path = os.fspath(pickle_file_or_bytes)
        elif (
            pickle_file_or_bytes is None
            and hooked_func_name in _DILL_SESSION_FUNCS
        ):
          dill_session_mod = importlib.import_module("dill.session")
          scan_path = os.path.join(
              os.fspath(dill_session_mod.TEMPDIR), "session.pkl"
          )

        if scan_path is not None:
          file_handle = scan_stack.enter_context(gfile.Open(scan_path, "rb"))
          scan_source = _prepare_stream_for_scan_and_load(file_handle)
        elif hasattr(pickle_file_or_bytes, "read"):
          loaded_input = _prepare_stream_for_scan_and_load(pickle_file_or_bytes)
          scan_source = loaded_input
        else:
          raise TypeError(
              "pickle_file_or_bytes must be IOBase when is_load=True"
          )
      else:
        if isinstance(pickle_file_or_bytes, (bytearray, memoryview)):
          data_bytes = bytes(pickle_file_or_bytes)
        elif isinstance(pickle_file_or_bytes, bytes):
          data_bytes = pickle_file_or_bytes
        else:
          raise TypeError(
              "pickle_file_or_bytes must be bytes when is_load=False"
          )

        if archives.detect_archive_type(data_bytes) is None:
          start_offset = archives.find_pickle_start_offset(data_bytes)
          if start_offset > 0:
            data_bytes = data_bytes[start_offset:]
        loaded_input = data_bytes
        scan_source = data_bytes

      _enforce_scan_policy(
          scan_source,
          allow_unsafe=allow_unsafe,
          strict_check=strict_check,
          report_only=report_only,
          force_scan=force_scan,
          log_info=log_info,
          check_magic_bytes=check_magic_bytes,
      )
  elif not bypass_active and allow_without_scan and report_only:
    logging.info("Loading pickle file with allow_unsafe set to True.")

  if input_kwarg_name is not None:
    call_args = args
    call_kwargs = {**kwargs, input_kwarg_name: loaded_input}
  elif has_explicit_input:
    call_args = (loaded_input, *args)
    call_kwargs = kwargs
  else:
    call_args = args
    call_kwargs = kwargs

  with _bypass_unpickle_hooks():
    try:
      return load_func(*call_args, **call_kwargs)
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


def _make_hooked_unpickler_class(
    original_unpickler_cls: type[Any],
    *,
    force_report_only: bool = False,
    default_log_info: bool = False,
) -> type[Any]:
  """Creates a hooked `Unpickler` subclass wrapping `original_unpickler_cls`.

  Args:
    original_unpickler_cls: The original `Unpickler` class from `pickle`,
      `_pickle`, `dill`, or `cloudpickle`.
    force_report_only: Whether to force `report_only=True` on all instances of
      the returned class.
    default_log_info: Default value for the `log_info` flag on instances of the
      returned class.

  Returns:
    A `_HookedUnpickler` subclass that scans streams prior to unpickling.
  """

  class _HookedUnpickler(original_unpickler_cls):
    """Hooked Unpickler subclass enforcing security scans before load()."""

    def __init__(
        self,
        file: Any,
        *args: Any,
        allow_unsafe: bool = False,
        strict_check: bool = False,
        report_only: bool = False,
        force_scan: bool = False,
        log_info: bool = default_log_info,
        check_magic_bytes: bool = True,
        **kwargs: Any,
    ):
      should_prepare_stream = (
          hasattr(file, "read")
          and not getattr(_UNPICKLE_BYPASS_STATE, "active", False)
          and not (allow_unsafe and not strict_check)
      )
      if should_prepare_stream:
        prepared_file = _prepare_stream_for_scan_and_load(file)
      else:
        prepared_file = file

      # Call original_unpickler_cls directly (not super()): pre-existing
      # subclasses like joblib.NumpyUnpickler invoke Unpickler.__init__(self,
      # ...) after hooking without inheriting from _HookedUnpickler.
      original_unpickler_cls.__init__(self, prepared_file, *args, **kwargs)
      self.file = prepared_file
      self._sp_file = prepared_file
      self._sp_allow_unsafe = allow_unsafe
      self._sp_strict_check = strict_check
      self._sp_report_only = True if force_report_only else report_only
      self._sp_force_scan = force_scan
      self._sp_log_info = log_info
      self._sp_check_magic_bytes = check_magic_bytes

    def load(self) -> Any:
      """Enforces the SaferPickle scan policy on the stream before unpickling."""
      if getattr(_UNPICKLE_BYPASS_STATE, "active", False):
        return original_unpickler_cls.load(self)

      current_pos = archives.get_stream_pos(self._sp_file)
      try:
        _enforce_scan_policy(
            self._sp_file,
            allow_unsafe=self._sp_allow_unsafe,
            strict_check=self._sp_strict_check,
            report_only=self._sp_report_only,
            force_scan=self._sp_force_scan,
            log_info=self._sp_log_info,
            check_magic_bytes=self._sp_check_magic_bytes,
        )
      finally:
        archives.safe_seek(self._sp_file, current_pos)

      with _bypass_unpickle_hooks():
        return original_unpickler_cls.load(self)  # pylint: disable=g-unsafe-pickle-load

  return _HookedUnpickler


def hook_pickle(
    force_report_only: bool = False,
    log_info: bool = False,
    config_path: Optional[str] = None,
) -> None:
  """Hooks pickle-like libraries to run SaferPickle before deserializing."""
  config.set_config_path(config_path)

  def _hooked_loader(
      *args: Any,
      allow_unsafe: bool = False,
      strict_check: bool = False,
      report_only: bool = False,
      force_scan: bool = False,
      hooked_mod_name: str = "",
      check_magic_bytes: bool = True,
      _is_load: bool = True,
      _hooked_func_name: str = "",
      **kwargs: Any,
  ) -> Any:
    input_kwarg_name: Optional[str] = None
    has_explicit_input = True
    if args:
      pickle_input = args[0]
      forwarded_args = args[1:]
    else:
      forwarded_args = ()
      pickle_input = None
      for candidate_key in _FIRST_ARG_KWARG_NAMES:
        if candidate_key in kwargs:
          input_kwarg_name = candidate_key
          pickle_input = kwargs.pop(candidate_key)
          break

      if input_kwarg_name is None:
        if _hooked_func_name in _DILL_SESSION_FUNCS:
          has_explicit_input = False
        else:
          loader_mod = utils.get_copied_module(hooked_mod_name or "_pickle")
          resolved_name = _hooked_func_name or ("load" if _is_load else "loads")
          return getattr(loader_mod, resolved_name)(**kwargs)

    return _scan_and_load(
        pickle_input,
        allow_unsafe,
        strict_check,
        True if force_report_only else report_only,
        force_scan,
        hooked_mod_name,
        _is_load,
        log_info,
        check_magic_bytes,
        *forwarded_args,
        hooked_func_name=_hooked_func_name,
        input_kwarg_name=input_kwarg_name,
        has_explicit_input=has_explicit_input,
        **kwargs,
    )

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

      loader_specs = list(_BASE_LOADER_SPECS)
      if hookable_mod not in ("torch", "torch.serialization"):
        loader_specs.extend([("_load", True, ""), ("_loads", False, "")])

      methods_to_patch: dict[str, Any] = {
          attr_name: functools.partial(
              _hooked_loader,
              hooked_mod_name=hookable_mod,
              _is_load=is_load,
              _hooked_func_name=func_name,
          )
          for attr_name, is_load, func_name in loader_specs
      }

      for unpickler_attr in ("Unpickler", "_Unpickler"):
        if hasattr(module, unpickler_attr):
          original_attr = _ORIG_METHODS_BEFORE_HOOKING[hookable_mod].get(
              unpickler_attr, getattr(module, unpickler_attr)
          )
          if isinstance(original_attr, type):
            methods_to_patch[unpickler_attr] = _make_hooked_unpickler_class(
                original_attr,
                force_report_only=force_report_only,
                default_log_info=log_info,
            )

      for method_name, custom_func in methods_to_patch.items():
        if hasattr(module, method_name):
          if method_name not in _ORIG_METHODS_BEFORE_HOOKING[hookable_mod]:
            _ORIG_METHODS_BEFORE_HOOKING[hookable_mod][method_name] = getattr(
                module, method_name
            )
          setattr(module, method_name, custom_func)

  with _HOOKING_LOCK:
    _HOOK_STATE["config"] = (force_report_only, log_info)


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
  previous_config_path = config.get_config_path()
  with _HOOKING_LOCK:
    previous_hook_config = _HOOK_STATE["config"]

  effective_config_path = (
      config_path if config_path is not None else previous_config_path
  )
  hook_pickle(
      force_report_only=report_only,
      log_info=log_info,
      config_path=effective_config_path,
  )
  try:
    yield
  finally:
    if previous_hook_config is None:
      unhook_pickle()
      config.set_config_path(previous_config_path)
    else:
      prev_report_only, prev_log_info = previous_hook_config
      hook_pickle(
          force_report_only=prev_report_only,
          log_info=prev_log_info,
          config_path=previous_config_path,
      )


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
    _HOOK_STATE["config"] = None


def load(
    pickle_file: Any,
    *args: Any,
    allow_unsafe: bool = False,
    strict_check: bool = False,
    report_only: bool = False,
    force_scan: bool = False,
    log_info: bool = False,
    check_magic_bytes: bool = True,
    **kwargs: Any,
) -> Any:
  """Custom load function to security scan before loading pickle files.

  This function can be used as a replacement for pickle.load or torch.load,
  providing security scan features.

  Args:
    pickle_file: The pickle file to load.
    *args: Additional arguments to pass to torch.load.
    allow_unsafe: If True, allow unsafe pickle files to be loaded.
    strict_check: If True, perform a strict security check on the pickle file.
    report_only: If True, only report errors and do not raise them.
    force_scan: If True, force scan even if the file is not a pickle file.
    log_info: If True, use logging.info instead of logging.error for reporting.
    check_magic_bytes: Whether to perform magic byte checks to fast path reject
      files.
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


def loads(
    pickle_bytes: bytes,
    *args: Any,
    allow_unsafe: bool = False,
    strict_check: bool = False,
    report_only: bool = False,
    force_scan: bool = False,
    log_info: bool = False,
    check_magic_bytes: bool = True,
    **kwargs: Any,
) -> Any:
  """Scans a pickle byte buffer for security risks before deserializing it.

  Validates `pickle_bytes` using the configured SaferPickle scan policy and,
  if permitted, deserializes the payload using an unhooked copy of
  `_pickle.loads`.

  Args:
    pickle_bytes: Raw pickle bytecode to scan and deserialize.
    *args: Additional positional arguments forwarded to `_pickle.loads`.
    allow_unsafe: Whether to bypass security scanning and allow unsafe payloads.
    strict_check: Whether to enforce strict allow-only security scanning.
    report_only: Whether to log violations instead of raising exceptions.
    force_scan: Whether to force scanning even if magic-byte detection fails.
    log_info: Whether to log `report_only` findings at `INFO` instead of
      `ERROR`.
    check_magic_bytes: Whether to enable magic-byte fast rejection.
    **kwargs: Additional keyword arguments forwarded to `_pickle.loads`.

  Returns:
    The deserialized Python object produced from `pickle_bytes`.
  """
  return _scan_and_load(
      pickle_bytes,
      allow_unsafe,
      strict_check,
      report_only,
      force_scan,
      "_pickle",
      False,
      log_info,
      check_magic_bytes,
      *args,
      **kwargs,
  )


Unpickler = _make_hooked_unpickler_class(pickle.Unpickler)


if __name__ == "__main__":
  if "google.colab" in sys.modules:
    hook_pickle()
