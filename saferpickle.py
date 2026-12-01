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
import itertools
import logging as std_logging
import mmap
import pickle
import pickletools
import struct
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
    Tuple,
)

from absl import logging
from third_party.corrupy import picklemagic
from lib import config
from lib import constants
from lib import exceptions
from lib import utils

IllegalArgumentCombinationError = exceptions.IllegalArgumentCombinationError
StrictCheckError = exceptions.StrictCheckError
UnsafePickleDetectedError = exceptions.UnsafePickleDetectedError
MaxRecursionDepthExceededError = exceptions.MaxRecursionDepthExceededError


# Global flag for debug mode
DEBUG_MODE = False


IS_COLAB_ENABLED = "google.colab" in sys.modules


DEFAULT_FAIL_FAST = True


@dataclasses.dataclass
class ScanResults:
  """Results from a pickle security scan."""

  safe_results: Set[str] = dataclasses.field(default_factory=set)
  unsafe_results: Set[str] = dataclasses.field(default_factory=set)
  suspicious_results: Set[str] = dataclasses.field(default_factory=set)
  unknown_results: Set[str] = dataclasses.field(default_factory=set)
  is_denylisted: bool = False


def _resolve_pickle_length(
    pickle_bytes: Any,
    pickle_length: Optional[int],
) -> int:
  """Returns the remaining byte length of a buffer or seekable stream.

  Args:
    pickle_bytes: Byte buffer or binary stream to measure.
    pickle_length: Explicit byte length override, if already known.

  Returns:
    Non-negative remaining byte count, or 0 for non-seekable streams.
  """
  if pickle_length is not None:
    return pickle_length

  if isinstance(pickle_bytes, (bytes, bytearray, memoryview, mmap.mmap)):
    return len(pickle_bytes)

  if isinstance(pickle_bytes, io.BytesIO):
    return max(0, len(pickle_bytes.getbuffer()) - pickle_bytes.tell())

  seekable_fn = getattr(pickle_bytes, "seekable", None)
  if callable(seekable_fn):
    try:
      if not seekable_fn():
        return 0
    except (OSError, AttributeError, io.UnsupportedOperation):
      return 0

  cur_pos = utils.get_stream_pos(pickle_bytes)
  if cur_pos is None:
    return 0

  try:
    end_pos = pickle_bytes.seek(0, io.SEEK_END)
    pickle_bytes.seek(cur_pos)
  except (OSError, AttributeError, io.UnsupportedOperation):
    try:
      pickle_bytes.seek(cur_pos)
    except (OSError, AttributeError, io.UnsupportedOperation):
      pass
    return 0

  return max(0, end_pos - cur_pos)


def _should_collect_operand(
    opcode: Optional[pickletools.OpcodeInfo], operand_str: str
) -> bool:
  """Returns whether a disassembled operand should be collected for classification.

  Args:
    opcode: Instruction descriptor, or None.
    operand_str: String form of the operand.

  Returns:
    True if `opcode` is an import opcode or `operand_str` looks dangerous.
  """
  if opcode is not None and opcode.name in constants.IMPORT_OPCODES:
    return True
  return utils.is_potentially_dangerous_literal(operand_str)


def _custom_genops(
    pickle_bytes: bytes | BinaryIO,
) -> Iterator[tuple[Optional[pickletools.OpcodeInfo], Any | None]]:
  """Generates string-declaring opcodes and their arguments from pickle data.

  Args:
    pickle_bytes: The pickle data to generate opcodes from.

  Yields:
    A tuple of (opcode, opcode_argument) for each string-declaring opcode.
  """
  match pickle_bytes:
    case bytes() | mmap.mmap():
      yield from utils.custom_genops_from_bytes(pickle_bytes)
      return

    case bytearray() | memoryview():
      yield from utils.custom_genops_from_bytes(bytes(pickle_bytes))
      return

    case io.BytesIO():
      yield from utils.custom_genops_from_bytes(
          pickle_bytes.getvalue(), start=pickle_bytes.tell()
      )
      return

  start_position = utils.get_stream_pos(pickle_bytes)
  try:
    data_bytes = pickle_bytes.read(-1)
  finally:
    utils.safe_seek(pickle_bytes, start_position)
  yield from utils.custom_genops_from_bytes(data_bytes)


def _scan_byte_slice(
    data: bytes | mmap.mmap,
    start: int,
    end: int,
    seed_stack: Sequence[Optional[str]] = (),
    fail_fast: bool = False,
    abort_event: Optional[threading.Event] = None,
    seed_memo: Optional[Mapping[int, Optional[str]]] = None,
) -> Set[str]:
  """Worker function to scan a byte slice of pickle bytecode.

  Scans an opcode-aligned byte slice concurrently in a worker thread and
  extracts all string-declaring operands.

  Args:
    data: The raw pickle byte buffer or mmapped file slice.
    start: Byte offset where the chunk starts.
    end: Byte offset where the chunk ends.
    seed_stack: Initial string operands to populate the stack context.
    fail_fast: Whether to abort scanning immediately upon detecting an unsafe or
      suspicious operand.
    abort_event: Optional threading event used to signal other workers to stop.
    seed_memo: Initial memo table mapping memo keys to string operands.

  Returns:
    A set of string operands discovered within the byte slice.
  """
  discovered_operands = set()
  for chunk_index, (opcode, operand) in enumerate(
      utils.custom_genops_from_bytes(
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
      if fail_fast and utils.is_unsafe_for_fail_fast(operand_string):
        if abort_event is not None:
          abort_event.set()
        break
  return discovered_operands


def generate_ops_from_file(
    pickle_file_path: str,
    pickle_length: Optional[int] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    data_buffer: Optional[bytes | mmap.mmap] = None,
) -> Set[str]:
  """Returns opcodes that declare strings from a path or in-memory buffer.

  Reads pickle bytecode and partitions large payloads for parallel
  scanning using threads.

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

  effective_length = (
      min(pickle_length, len(pickle_bytes))
      if pickle_length is not None
      else len(pickle_bytes)
  )
  num_workers = utils.get_optimal_workers(effective_length)

  if (
      effective_length < constants.MIN_SIZE_FOR_CHUNKING
      or num_workers <= 1
      or not utils.is_sys_executable_patched()
  ):
    return _scan_byte_slice(
        pickle_bytes, 0, effective_length, fail_fast=bool(fail_fast)
    )

  target_chunk_size = max(
      constants.MIN_SIZE_FOR_CHUNKING, effective_length // num_workers
  )
  chunk_ranges = utils.partition_pickle_chunks(
      pickle_bytes,
      target_chunk_size,
      end=effective_length,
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
            start_offset,
            end_offset,
            seed_stack,
            bool(fail_fast),
            abort_event,
            seed_memo,
        )
        for start_offset, end_offset, seed_stack, seed_memo in chunk_ranges
    ]
    for future in concurrent.futures.as_completed(futures):
      chunk_results = future.result()
      all_operands.update(chunk_results)
      if fail_fast and any(
          utils.is_unsafe_for_fail_fast(item) for item in chunk_results
      ):
        if abort_event:
          abort_event.set()
        for running_future in futures:
          running_future.cancel()
        break

  return all_operands


def generate_ops(
    pickle_bytes: bytes | IO[bytes],
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
) -> Set[str]:
  """Returns string-declaring opcodes.

  Args:
    pickle_bytes: The pickle bytecode or stream to yield opcode information for.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.

  Returns:
    genops_output: The operands associated with the opcodes that declare
    strings.
  """
  filtered_operands = set()
  original_pos = (
      None
      if isinstance(pickle_bytes, (bytes, bytearray, memoryview, mmap.mmap))
      else utils.get_stream_pos(pickle_bytes)
  )

  try:
    try:
      for opcode, operand in _custom_genops(pickle_bytes):  # pyrefly: ignore[bad-argument-type]
        if operand is None:
          continue
        operand_str = str(operand)
        if not _should_collect_operand(opcode, operand_str):
          continue
        filtered_operands.add(operand_str)
        if fail_fast and utils.is_unsafe_for_fail_fast(operand_str):
          break
    except StopIteration:
      pass
    return filtered_operands
  finally:
    if original_pos is not None:
      try:
        pickle_bytes.seek(original_pos)  # pyrefly: ignore[missing-attribute]
      except (OSError, AttributeError, io.UnsupportedOperation):
        pass


class _SkippedBytes(bytes):
  """`bytes` subclass marking a skipped `BINBYTES` stream span."""

  span: tuple[int, int] = (0, 0)


class _SkippedByteArray(bytearray):
  """`bytearray` subclass marking a skipped `BYTEARRAY8` span."""

  span: tuple[int, int] = (0, 0)


class _SaferFakeWarning(picklemagic.FakeWarning):
  """FakeWarning subclass supporting dict/list population opcodes in sandbox."""

  __module__ = "corrupy.picklemagic"

  def __new__(cls, *args: Any, **kwargs: Any) -> Any:
    """Allocates a sandboxed `FakeWarning` instance and records `kwargs`."""
    instance = super().__new__(cls, *args, **kwargs)
    if kwargs:
      instance._new_kwargs = kwargs
    return instance

  def __setitem__(self, key: Any, value: Any) -> None:
    """Records item assignment on the fake instance during `SETITEM`."""
    self.__dict__[str(key)] = value

  def append(self, value: Any) -> None:
    """Records an appended element on the fake instance during `APPEND`."""
    self.__dict__.setdefault("_list_items", []).append(value)

  def extend(self, values: Any) -> None:
    """Records extended elements on the fake instance during `APPENDS`."""
    self.__dict__.setdefault("_list_items", []).extend(values)


class SaferUnpickler(picklemagic.SafeUnpickler):
  """Subclass of SafeUnpickler to optimize state checking during BUILD.

  Overrides and refines object state verification to prevent bypasses from
  injecting malicious state or invoking dangerous reduction callbacks on
  untrusted classes.
  """

  def __init__(self, file: Any, *args: Any, **kwargs: Any) -> None:
    """Initializes `SaferUnpickler` with CRLF normalization and fast byte loaders.

    Args:
      file: Binary file-like stream containing pickle bytecode.
      *args: Additional positional arguments forwarded to `SafeUnpickler`.
      **kwargs: Additional keyword arguments forwarded to `SafeUnpickler`.
    """
    super().__init__(file, *args, **kwargs)
    self._raw_stream = file
    self._scanned_span_cache: dict[
        tuple[int, int], tuple[utils.Classification, str] | None
    ] = {}

    original_file_readline = self._file_readline

    def _normalized_readline() -> bytes:
      """Reads a line from the stream and normalizes trailing CRLF to LF."""
      line = original_file_readline()
      return line[:-2] + b"\n" if line.endswith(b"\r\n") else line

    self._file_readline = _normalized_readline

    self.dispatch = self.dispatch.copy()
    self.dispatch[pickle.BINBYTES[0]] = self._load_binbytes_fast
    self.dispatch[pickle.BINSTRING[0]] = self._load_binstring_fast
    self.dispatch[pickle.BINBYTES8[0]] = self._load_binbytes8_fast
    self.dispatch[pickle.BYTEARRAY8[0]] = self._load_bytearray8_fast
    self.dispatch[pickle.READONLY_BUFFER[0]] = self._load_readonly_buffer_fast

  def find_class(self, module: Any, name: Any) -> Any:
    """Resolves a pickle global reference into a sandbox `FakeClass` object.

    Args:
      module: Module name token (as `str` or `bytes`) from
        `GLOBAL`/`STACK_GLOBAL`.
      name: Attribute name token (as `str` or `bytes`) from
        `GLOBAL`/`STACK_GLOBAL`.

    Returns:
      A `picklemagic` fake class representing `module.name` in the sandbox.
    """
    module, name = (
        (
            raw_token.decode("utf-8", "replace")
            if isinstance(raw_token, bytes)
            else str(raw_token)
        ).rstrip("\r\n")
        for raw_token in (module, name)
    )

    pm_logger = std_logging.getLogger("corrupy.picklemagic")
    cls = self.class_factory(name, module)
    if module == "__main__":
      pm_logger.warning("Unsafe module/class invoked: %s.%s", module, name)
      return cls

    full_name = f"{module}.{name}" if module and name else (module or name)
    if utils.matches_symbol_prefix_list(full_name, config.get_deny_list()):
      pm_logger.warning("Unsafe module/class invoked: %s", full_name)
      return cls

    if not utils.is_self_protected_symbol(
        full_name
    ) and utils.matches_symbol_prefix_list(full_name, config.get_allow_list()):
      pm_logger.warning("Safe module/class imported: %s", full_name)
      setattr(cls, "_is_safe_symbol", True)
      return cls

    cls_verdict = utils.classify_symbol(full_name)
    if cls_verdict == utils.Classification.UNSAFE:
      pm_logger.warning("Unsafe module/class invoked: %s", full_name)
      return cls
    if cls_verdict in (
        utils.Classification.UNKNOWN,
        utils.Classification.SUSPICIOUS,
    ):
      pm_logger.warning("Unknown module/class imported: %s", full_name)
      return cls

    pm_logger.warning("Safe module/class imported: %s", full_name)
    if full_name != "functools.partial":
      setattr(cls, "_is_safe_symbol", True)
    return cls

  def get_extension(self, code: int) -> None:
    """Resolves a `copyreg` extension code and pushes its fake class onto stack.

    Args:
      code: Integer extension code from `EXT1`, `EXT2`, or `EXT4`.
    """
    resolved = utils.resolve_extension_code(code)
    if "." in resolved and not resolved.startswith("unregistered_extension."):
      mod, name = resolved.rsplit(".", 1)
      self.append(self.find_class(mod, name))
      return
    std_logging.getLogger("corrupy.picklemagic").warning(
        "Unknown module/class imported: %s", resolved
    )
    self.append(self.class_factory(resolved, "copyreg"))

  def persistent_load(self, pid: Any) -> Any:
    """Inspects a `PERSID`/`BINPERSID` identifier and returns a fake object.

    Args:
      pid: Persistent identifier popped from the unpickler stack or read from
        the stream.

    Returns:
      A sandboxed `FakeClass` instance representing the persistent object.
    """
    if self._state_contains_fake_class(pid):
      self.has_blocked_unsafe_build_instr = True
    pm_logger = std_logging.getLogger("corrupy.picklemagic")

    def _log_pid(raw_value: Any, *, check_benign_storage: bool = False) -> None:
      pid_str = (
          raw_value.decode("utf-8", errors="ignore")
          if isinstance(raw_value, bytes)
          else str(raw_value)
      )
      clean_str = pid_str.replace("\r", "\\r").replace("\n", "\\n")
      if utils.is_potentially_dangerous_literal(pid_str):
        pm_logger.warning("Unsafe module/class invoked: %s", clean_str)
      elif not (check_benign_storage and utils.is_benign_storage_arg(pid_str)):
        pm_logger.warning(
            "Unknown module/class imported: persistent_id.%s", clean_str
        )

    if (
        isinstance(pid, tuple)
        and len(pid) >= 2
        and pid[0] in ("storage", b"storage")
    ):
      for element in pid[1:]:
        if isinstance(element, (str, bytes)):
          _log_pid(element, check_benign_storage=True)
      return self.class_factory("Storage", "torch")()

    _log_pid(pid)
    return self.class_factory("PersistentObject", "persistent_id")()

  def _state_has_dangerous_keys(self, state: Any) -> bool:
    """Checks whether a `BUILD` state payload overwrites dangerous attributes.

    Args:
      state: The state argument popped or inspected during the `BUILD` opcode.

    Returns:
      True if `state` attempts to set a dangerous or non-metadata dunder
      attribute, or False otherwise.
    """
    dicts_to_check = []
    visited_dict_ids = set()

    def _enqueue_dict(candidate_dict: dict[Any, Any]) -> None:
      """Appends `candidate_dict` once while tracking visited `id()` values.

      Args:
        candidate_dict: State dictionary to queue for dangerous-key inspection.
      """
      dict_id = id(candidate_dict)
      if dict_id in visited_dict_ids:
        return
      visited_dict_ids.add(dict_id)
      dicts_to_check.append(candidate_dict)

    if isinstance(state, dict):
      _enqueue_dict(state)
    elif isinstance(state, tuple) and len(state) == 2:
      if isinstance(state[0], dict):
        _enqueue_dict(state[0])
      if isinstance(state[1], dict):
        _enqueue_dict(state[1])

    for state_dict in dicts_to_check:
      for key, val in state_dict.items():
        key_str = (
            key.decode("utf-8", errors="ignore")
            if isinstance(key, bytes)
            else (key if isinstance(key, str) else None)
        )
        if key_str == "__dict__" and isinstance(val, dict):
          _enqueue_dict(val)
          continue
        if key_str in constants.DANGEROUS_BUILD_STATE_KEYS:
          return True
        if key_str in constants.CALLABLE_BUILD_STATE_KEYS and (
            isinstance(val, (picklemagic.FakeClass, picklemagic.FakeClassType))
            or callable(val)
        ):
          return True
    return False

  def load_build(self, *unused_args: Any) -> None:
    """Validates and applies the `BUILD` opcode within the unpickler sandbox.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    if not self.stack:
      return

    state = self.stack[-1]
    inst = self.stack[-2] if len(self.stack) >= 2 else None

    is_blocked = False
    try:
      if self._state_has_dangerous_keys(state):
        is_blocked = True
      else:
        if inst is not None:
          self._inspect_callable_byte_args(inst, state)

        is_type_target = isinstance(inst, picklemagic.FakeClassType) or (
            isinstance(inst, type) and issubclass(inst, picklemagic.FakeClass)
        )
        if is_type_target or self._state_contains_fake_class(
            state, only_suspicious=True
        ):
          is_blocked = True
        elif type(inst).__dict__.get("_is_safe_symbol", False):
          self.stack.pop()
          return
        elif not isinstance(inst, picklemagic.FakeClass) and (
            self._state_contains_fake_class(state)
        ):
          is_blocked = True
    except Exception:  # pylint: disable=broad-exception-caught
      is_blocked = True

    if is_blocked:
      self.has_blocked_unsafe_build_instr = True
      self.stack.pop()
      return

    if (
        isinstance(inst, dict)
        and not isinstance(inst, picklemagic.FakeClass)
        and getattr(inst, "__setstate__", None) is None
        and getattr(inst, "__dict__", None) is None
    ):
      self.stack.pop()
      if state is None:
        return
      is_two_tuple = isinstance(state, tuple) and len(state) == 2
      dict_state = state[0] if is_two_tuple else state
      slots_state = state[1] if is_two_tuple else None
      if isinstance(dict_state, dict):
        inst.update(dict_state)
      if isinstance(slots_state, dict):
        for slot_key, slot_val in slots_state.items():
          try:
            setattr(inst, slot_key, slot_val)
          except Exception:  # pylint: disable=broad-exception-caught
            pass
      return

    super().load_build(*unused_args)

  @staticmethod
  def _is_cacheable_safe_arg(arg: Any) -> bool:
    """Checks whether a `REDUCE` argument is side-effect-free and cacheable.

    Args:
      arg: Single positional argument from a `REDUCE` argument tuple.

    Returns:
      True if `arg` is safe to reuse across cached `REDUCE` invocations.
    """
    if isinstance(arg, (int, float, bytes, bytearray, bool, type(None))):
      return True
    arg_type = type(arg)
    if arg_type.__dict__.get("_is_safe_symbol", False):
      instance_dict = getattr(arg, "__dict__", None)
      if isinstance(instance_dict, dict):
        for attribute_key, attribute_value in instance_dict.items():
          if not attribute_key.startswith("_") and isinstance(
              type(attribute_value), picklemagic.FakeClassType
          ):
            return False
      return True
    if arg_type is picklemagic.FakeClassType and arg.__dict__.get(
        "_is_safe_symbol", False
    ):
      return True
    if isinstance(arg, tuple) and len(arg) <= 8:
      return all(
          isinstance(
              tuple_item, (int, float, bytes, bytearray, bool, type(None))
          )
          for tuple_item in arg
      )
    return False

  def load_reduce(self, *unused_args: Any) -> None:
    """Executes `REDUCE` in the sandbox, flagging suspicious args and caching safe calls.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    stack = self.stack
    args = stack.pop()
    func = stack[-1]

    is_safe_func = isinstance(func, type) and func.__dict__.get(
        "_is_safe_symbol", False
    )
    try:
      if self._state_contains_fake_class(args, only_suspicious=True):
        self.has_blocked_unsafe_build_instr = True
      self._inspect_callable_byte_args(func, args)
    except Exception:  # pylint: disable=broad-exception-caught
      self.has_blocked_unsafe_build_instr = True

    can_cache = (
        is_safe_func
        and not self.has_blocked_unsafe_build_instr
        and isinstance(args, tuple)
        and all(self._is_cacheable_safe_arg(arg_item) for arg_item in args)
    )
    if can_cache:
      cached_inst = func.__dict__.get("_cached_safe_instance")
      if cached_inst is not None:
        stack[-1] = cached_inst
        return

    try:
      stack[-1] = func(*args)
      if can_cache:
        setattr(func, "_cached_safe_instance", stack[-1])
    except Exception as e:  # pylint: disable=broad-exception-caught
      std_logging.getLogger("corrupy.picklemagic").warning(
          "Failed to reduce %s with %s: %s", func, args, e
      )
      stack[-1] = self.class_factory("failed_reduce", "picklemagic")()

  @staticmethod
  def _seek_ahead(stream: Any, length: int) -> Optional[int]:
    """Advances seekable `stream` by `length` bytes and returns start offset."""
    if not (hasattr(stream, "seek") and hasattr(stream, "tell")):
      return None
    cur_pos = stream.tell()
    stream.seek(0, io.SEEK_END)
    end_pos = stream.tell()
    if cur_pos + length > end_pos:
      stream.seek(end_pos)
      raise EOFError("Truncated binary payload in pickle stream")
    stream.seek(cur_pos + length)
    return cur_pos

  def _skip_or_read_bytes(
      self, length: int, as_bytearray: bool = False
  ) -> None:
    """Reads small byte payloads or skips large ones.

    Args:
      length: Number of bytes in the opcode payload.
      as_bytearray: Whether to push a `bytearray` instead of `bytes`.

    Raises:
      pickle.UnpicklingError: If `length` is negative.
      EOFError: If the stream is truncated before `length` bytes.
    """
    if length < 0:
      raise pickle.UnpicklingError("BINBYTES/BYTEARRAY count < 0")
    unframer = getattr(self, "_unframer", None)
    if (
        length > constants.BINBYTES_SKIP_THRESHOLD
        and getattr(unframer, "current_frame", None) is None
    ):
      start_pos = self._seek_ahead(self._raw_stream, length)
      if start_pos is not None:
        placeholder = _SkippedByteArray() if as_bytearray else _SkippedBytes()
        placeholder.span = (start_pos, length)
        self.append(placeholder)
        return

    data = self.read(length)
    if len(data) != length:
      raise EOFError("Truncated binary payload in pickle stream")
    self.append(bytearray(data) if as_bytearray else data)

  def _load_binstring_fast(self, *unused_args: Any) -> None:
    """Loads a 4-byte signed-length `BINSTRING` payload, skipping large tails.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.

    Raises:
      pickle.UnpicklingError: If the unpacked 4-byte signed length is negative.
      EOFError: If the stream ends before `length` bytes are available.
    """
    (length,) = struct.unpack("<i", self.read(4))
    if length < 0:
      raise pickle.UnpicklingError("BINSTRING count < 0")
    threshold = constants.BINBYTES_SKIP_THRESHOLD
    if length > threshold:
      prefix = self.read(threshold)
      if len(prefix) != threshold:
        raise EOFError("Truncated binary payload in pickle stream")
      tail = length - threshold
      unframer = getattr(self, "_unframer", None)
      current_frame = getattr(unframer, "current_frame", None)
      target_stream = (
          current_frame if current_frame is not None else self._raw_stream
      )
      if tail <= threshold or self._seek_ahead(target_stream, tail) is None:
        if len(self.read(tail)) != tail:
          raise EOFError("Truncated binary payload in pickle stream")
      self.append(self._decode_string(prefix))
      return
    data = self.read(length)
    if len(data) != length:
      raise EOFError("Truncated binary payload in pickle stream")
    self.append(self._decode_string(data))

  def _load_binbytes_fast(self, *unused_args: Any) -> None:
    """Dispatches `BINBYTES` using a 4-byte unsigned little-endian length.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    self._skip_or_read_bytes(struct.unpack("<I", self.read(4))[0])

  def _load_binbytes8_fast(self, *unused_args: Any) -> None:
    """Dispatches `BINBYTES8` using an 8-byte unsigned little-endian length.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    self._skip_or_read_bytes(struct.unpack("<Q", self.read(8))[0])

  def _load_bytearray8_fast(self, *unused_args: Any) -> None:
    """Dispatches `BYTEARRAY8` using an 8-byte unsigned little-endian length.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    self._skip_or_read_bytes(
        struct.unpack("<Q", self.read(8))[0], as_bytearray=True
    )

  def _load_readonly_buffer_fast(self, *unused_args: Any) -> None:
    """Preserves skipped-span tracking across Protocol 5 `READONLY_BUFFER`."""
    buf = self.stack[-1]
    if isinstance(buf, _SkippedByteArray):
      readonly_placeholder = _SkippedBytes()
      readonly_placeholder.span = buf.span
      self.stack[-1] = readonly_placeholder
      return

    super().load_readonly_buffer()

  @staticmethod
  def _collect_byte_payloads(
      value: Any,
  ) -> tuple[list[tuple[int, int]], list[bytes | bytearray], bool]:
    """Collects skipped stream spans and inline byte buffers inside `value`."""
    spans: dict[tuple[int, int], None] = {}
    inline_buffers: list[bytes | bytearray] = []
    visited: set[int] = set()
    depth_exceeded = False
    work: list[tuple[Any, int]] = [(value, 0)]

    while work:
      item, depth = work.pop()
      if isinstance(item, memoryview):
        if not isinstance(item.obj, (_SkippedBytes, _SkippedByteArray)):
          if item.nbytes >= 5:
            inline_buffers.append(item.tobytes())
          continue
        item = item.obj

      if isinstance(item, (_SkippedBytes, _SkippedByteArray)):
        spans[item.span] = None
        continue

      if isinstance(item, (bytes, bytearray)):
        if len(item) >= 5:
          inline_buffers.append(item)
        continue

      is_container = isinstance(item, (tuple, list, set, frozenset, dict))
      is_fake_instance = isinstance(item, picklemagic.FakeClass)
      if not is_container and not is_fake_instance:
        continue

      if depth >= 64:
        depth_exceeded = True
        continue

      obj_id = id(item)
      if obj_id in visited:
        continue
      visited.add(obj_id)

      if isinstance(item, dict):
        children = (*item.keys(), *item.values())
      elif is_fake_instance:
        instance_dict = getattr(item, "__dict__", None)
        children = (
            (*instance_dict.keys(), *instance_dict.values())
            if isinstance(instance_dict, dict)
            else ()
        )
      else:
        children = item

      for child in children:
        work.append((child, depth + 1))

    return list(spans), inline_buffers, depth_exceeded

  @staticmethod
  def _should_scan_callable_byte_args(func: Any) -> bool:
    """Checks if `func` warrants byte-argument inline payload scanning."""
    if SaferUnpickler._is_builtin_str_callable(func):
      return True

    target = func.__class__ if isinstance(func, picklemagic.FakeClass) else func
    module_name = getattr(target, "__module__", "") or ""
    attr_name = getattr(target, "__name__", "") or ""
    if not attr_name:
      return False

    symbol = f"{module_name}.{attr_name}" if module_name else attr_name
    classification = utils.classify_symbol(symbol)
    return classification in (
        utils.Classification.UNSAFE,
        utils.Classification.SUSPICIOUS,
    )

  @staticmethod
  def _is_builtin_str_callable(func: Any) -> bool:
    """Checks if `func` is `builtins.str` or its sandbox `FakeClassType`."""
    if func is str:
      return True
    if not isinstance(func, picklemagic.FakeClassType):
      return False

    func_name = getattr(func, "__name__", "")
    func_module = getattr(func, "__module__", "")
    is_builtin_module = func_module in ("builtins", "__builtin__", "")
    return func_name == "str" and is_builtin_module

  @staticmethod
  def _is_str_bytes_decode(func: Any, args: Any, kwargs: Any = None) -> bool:
    """Checks if `func(args, kwargs)` decodes raw bytes into a Python `str`."""
    if not SaferUnpickler._is_builtin_str_callable(func):
      return False

    has_positional_encoding = isinstance(args, (tuple, list)) and len(args) >= 2
    has_keyword_encoding = isinstance(kwargs, dict) and (
        "encoding" in kwargs or "errors" in kwargs
    )
    return has_positional_encoding or has_keyword_encoding

  def _scan_skipped_span(
      self, span: tuple[int, int]
  ) -> tuple[utils.Classification, str] | None:
    """Scans a skipped stream span once and caches the verdict."""
    if span not in self._scanned_span_cache:
      self._scanned_span_cache[span] = utils.scan_stream_range_for_unsafe_bytes(
          self._raw_stream, span[0], span[1]
      )
    return self._scanned_span_cache[span]

  def _inspect_callable_byte_args(
      self, func: Any, args: Any, kwargs: Any = None
  ) -> None:
    """Scans byte arguments passed to `REDUCE`/`NEWOBJ*`/`OBJ`/`INST`/`BUILD`."""
    is_str_bytes_decode = self._is_str_bytes_decode(func, args, kwargs)

    if self._should_scan_callable_byte_args(func):
      logger = std_logging.getLogger("corrupy.picklemagic")
      targets = (args, kwargs) if kwargs is not None else args
      spans, inline_buffers, depth_exceeded = self._collect_byte_payloads(
          targets
      )
      if depth_exceeded:
        self.has_blocked_unsafe_build_instr = True

      candidates = itertools.chain(
          map(self._scan_skipped_span, spans),
          map(utils.find_unsafe_inline_bytes_pattern, inline_buffers),
      )
      for match in candidates:
        if match is None:
          continue
        match_cls, pattern = match
        logger.warning(
            "%s inline payload detected: %s",
            match_cls.value.capitalize(),
            pattern,
        )
        self.has_blocked_unsafe_build_instr = True
        if match_cls == utils.Classification.UNSAFE:
          break

    if is_str_bytes_decode:
      self.has_blocked_unsafe_build_instr = True

  def _instantiate(self, klass: Any, args: Any) -> None:
    """Inspects byte payloads before sandbox `OBJ`/`INST` instantiation."""
    self._inspect_callable_byte_args(klass, args)
    super()._instantiate(klass, args)

  def _instantiate_newobj(
      self, cls: Any, args: Any, kwargs: Any = None
  ) -> None:
    """Inspects byte payloads before sandbox `NEWOBJ`/`NEWOBJ_EX`."""
    self._inspect_callable_byte_args(cls, args, kwargs)
    super()._instantiate_newobj(cls, args, kwargs)

  def _state_contains_fake_class(  # pyrefly: ignore[bad-override]
      self,
      object_to_inspect: Any,
      visited_object_ids: Optional[Set[int]] = None,
      only_suspicious: bool = False,
      inspection_depth: int = 0,
  ) -> bool:
    """Recursively inspects an object graph for `FakeClass` instances or types.

    Args:
      object_to_inspect: Object or state container to inspect.
      visited_object_ids: Set of already-visited `id(obj)` integers.
      only_suspicious: If True, ignores `FakeClass` objects marked safe.
      inspection_depth: Current recursion depth in the inspected object graph.

    Returns:
      True if a matching `FakeClass` instance or type is found.
    """
    if inspection_depth > 64:
      return True

    # Primitive immutable types cannot harbor custom objects.
    if isinstance(
        object_to_inspect,
        (
            int,
            float,
            str,
            bytes,
            bool,
            type(None),
            complex,
            memoryview,
            bytearray,
            range,
        ),
    ):
      return False

    # Skip heavy numerical array buffers from standard scientific libraries.
    object_type = type(object_to_inspect)
    if object_type.__module__ in (
        "numpy",
        "torch",
    ) and object_type.__name__ in (
        "ndarray",
        "Tensor",
    ):
      return False

    if visited_object_ids is None:
      visited_object_ids = set()

    current_object_id = id(object_to_inspect)
    if current_object_id in visited_object_ids:
      return False
    visited_object_ids.add(current_object_id)

    if isinstance(
        object_to_inspect, (picklemagic.FakeClass, picklemagic.FakeClassType)
    ) or (
        isinstance(object_to_inspect, type)
        and issubclass(object_to_inspect, picklemagic.FakeClass)
    ):
      if isinstance(object_to_inspect, picklemagic.FakeClass):
        module_name = object_to_inspect.__class__.__module__
        attribute_name = object_to_inspect.__class__.__name__
      else:
        module_name = getattr(object_to_inspect, "__module__", "")
        attribute_name = getattr(object_to_inspect, "__name__", "")

      full_symbol_name = (
          f"{module_name}.{attribute_name}"
          if module_name and attribute_name
          else (module_name or attribute_name)
      )
      allow_list = config.get_allow_list()
      deny_list = config.get_deny_list()
      if utils.matches_symbol_prefix_list(full_symbol_name, deny_list):
        return True
      if utils.is_self_protected_symbol(full_symbol_name):
        return True
      if utils.matches_symbol_prefix_list(full_symbol_name, allow_list):
        return False
      if not full_symbol_name or module_name == "picklemagic":
        return True

      cls_verdict = utils.classify_symbol(full_symbol_name)
      if cls_verdict == utils.Classification.SAFE:
        return False
      if only_suspicious:
        return cls_verdict in (
            utils.Classification.UNSAFE,
            utils.Classification.SUSPICIOUS,
        )
      return True

    if isinstance(object_to_inspect, (list, tuple, set, frozenset)):
      return any(
          self._state_contains_fake_class(
              element, visited_object_ids, only_suspicious, inspection_depth + 1
          )
          for element in object_to_inspect
      )

    if isinstance(object_to_inspect, dict):
      return any(
          self._state_contains_fake_class(
              dict_key,
              visited_object_ids,
              only_suspicious,
              inspection_depth + 1,
          )
          or self._state_contains_fake_class(
              dict_value,
              visited_object_ids,
              only_suspicious,
              inspection_depth + 1,
          )
          for dict_key, dict_value in object_to_inspect.items()
      )

    try:
      instance_attributes = getattr(object_to_inspect, "__dict__", None)
    except Exception:  # pylint: disable=broad-exception-caught
      return True
    if isinstance(instance_attributes, dict):
      if self._state_contains_fake_class(
          instance_attributes,
          visited_object_ids,
          only_suspicious,
          inspection_depth + 1,
      ):
        return True

    slot_names = getattr(type(object_to_inspect), "__slots__", None)
    if isinstance(slot_names, str):
      slot_names = (slot_names,)
    if isinstance(slot_names, (list, tuple, set, frozenset)):
      for slot_name in slot_names:
        if not isinstance(slot_name, str):
          continue
        try:
          slot_value = getattr(object_to_inspect, slot_name)
        except AttributeError:
          continue
        except Exception:  # pylint: disable=broad-exception-caught
          return True
        if self._state_contains_fake_class(
            slot_value,
            visited_object_ids,
            only_suspicious=only_suspicious,
            inspection_depth=inspection_depth + 1,
        ):
          return True

    return False


class _PicklemagicLogCapture:
  """Thread-safe refcounted capture for the `corrupy.picklemagic` logger.

  `logging.getLogger("corrupy.picklemagic")` is a process-wide singleton, so
  concurrent scans must refcount temporary `level`/`propagate` overrides under
  a lock to avoid dropping sandbox warnings or leaking them to stderr.
  """

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._active_scans = 0
    self._orig_level: Optional[int] = None
    self._orig_propagate: Optional[bool] = None

  @contextlib.contextmanager
  def capture(self, output: io.StringIO) -> Iterator[None]:
    """Captures current-thread `corrupy.picklemagic` warnings into `output`.

    Args:
      output: String buffer receiving formatted warning messages.
    """
    target_thread_id = threading.get_ident()

    def _matches_target_thread(record: std_logging.LogRecord) -> bool:
      return record.thread == target_thread_id

    handler = std_logging.StreamHandler(output)
    handler.setFormatter(std_logging.Formatter("%(message)s"))
    handler.addFilter(_matches_target_thread)
    logger = std_logging.getLogger("corrupy.picklemagic")

    with self._lock:
      if self._active_scans == 0:
        self._orig_level = logger.level
        self._orig_propagate = logger.propagate
        logger.setLevel(std_logging.WARNING)
        logger.propagate = False
      self._active_scans += 1
      logger.addHandler(handler)

    try:
      yield
    finally:
      with self._lock:
        logger.removeHandler(handler)
        self._active_scans -= 1
        if self._active_scans == 0:
          if self._orig_level is not None:
            logger.setLevel(self._orig_level)
          if self._orig_propagate is not None:
            logger.propagate = self._orig_propagate


# Shared refcounted guard required because `logging.getLogger(...)` returns a
# process-wide singleton shared across concurrent scans.
_PICKLEMAGIC_LOG_CAPTURE = _PicklemagicLogCapture()


def get_class_instantiations(
    pickle_bytes: bytes | IO[bytes],
) -> tuple[io.StringIO, bool, bool]:
  """Runs the `picklemagic` sandbox unpickler and captures its warning output.

  Args:
    pickle_bytes: Pickle bytecode or binary stream to disassemble.

  Returns:
    Tuple of `(picklemagic_output, was_unsafe_build_blocked, has_scan_error)`.
  """
  picklemagic_output = io.StringIO()
  unpickler = None
  has_scan_error = False

  if isinstance(pickle_bytes, bytes):
    original_pos = None
    pickle_stream = io.BytesIO(pickle_bytes)
  else:
    original_pos = utils.get_stream_pos(pickle_bytes)
    pickle_stream = pickle_bytes

  try:
    with _PICKLEMAGIC_LOG_CAPTURE.capture(picklemagic_output):
      try:
        factory = picklemagic.FakeClassFactory([], _SaferFakeWarning)
        unpickler = SaferUnpickler(
            pickle_stream,
            class_factory=factory,
            safe_modules=(),
            unsafe_modules=constants.UNSAFE_STRINGS,
        )
        factory.default.unpickler = unpickler
        unpickler.load()
      except Exception as e:  # pylint: disable=broad-exception-caught
        logging.warning("Sandbox unpickling failed: %s", e)
        has_scan_error = True
  finally:
    utils.safe_seek(pickle_bytes, original_pos)

  was_unsafe_build_blocked = (
      getattr(unpickler, "has_blocked_unsafe_build_instr", False)
      if unpickler is not None
      else False
  )
  return picklemagic_output, was_unsafe_build_blocked, has_scan_error


def categorize_strings(
    filtered_output: Set[str] | io.StringIO,
    use_picklemagic: bool = False,
) -> ScanResults:
  """Categorizes extracted operands or `picklemagic` logs into `ScanResults`.

  Args:
    filtered_output: Set of `genops` operands or `StringIO` `picklemagic` logs.
    use_picklemagic: Whether `filtered_output` contains `picklemagic` log text.

  Returns:
    A `ScanResults` instance with resolved and categorized symbol sets.
  """
  if use_picklemagic and isinstance(filtered_output, io.StringIO):
    safe, unsafe, suspicious, unknown = utils.categorize_picklemagic(
        filtered_output
    )
  else:
    safe, unsafe, suspicious, unknown = _categorize_genops(filtered_output)  # pyrefly: ignore[bad-argument-type]
  return _reclassify_with_resolution(safe, unsafe, suspicious, unknown)


def _categorize_genops(
    filtered_output: Set[str],
) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
  """Classifies a set of `genops` string operands by safety category.

  Args:
    filtered_output: Set of raw string operands extracted from pickle opcodes.

  Returns:
    A 4-tuple of `(safe_results, unsafe_results, suspicious_results,
    unknown_results)` string sets.
  """
  results: dict[utils.Classification, Set[str]] = {
      cls: set() for cls in utils.Classification
  }
  for line in filtered_output:
    results[utils.classify_symbol(line)].add(line)

  return (
      results[utils.Classification.SAFE],
      results[utils.Classification.UNSAFE],
      results[utils.Classification.SUSPICIOUS],
      results[utils.Classification.UNKNOWN],
  )


def _reclassify_with_resolution(
    safe_results: Set[str],
    unsafe_results: Set[str],
    suspicious_results: Set[str],
    unknown_results: Set[str],
) -> ScanResults:
  """Resolves module-member pairs and re-classifies results against config lists.

  Args:
    safe_results: Initially classified safe symbols.
    unsafe_results: Initially classified unsafe symbols.
    suspicious_results: Initially classified suspicious symbols.
    unknown_results: Initially classified unknown symbols.

  Returns:
    A `ScanResults` instance after module resolution and allow/deny list checks.
  """
  allow_list = config.get_allow_list()
  deny_list = config.get_deny_list()

  # Only resolve qualified symbols (e.g. 'pkg.mod') to avoid plain words.
  candidate_results = safe_results.union(unsafe_results, suspicious_results)
  resolvable_unknowns = {
      unknown_symbol
      for unknown_symbol in unknown_results
      if "." in unknown_symbol
      or utils.classify_symbol(unknown_symbol) != utils.Classification.UNKNOWN
  }
  all_candidates = candidate_results.union(resolvable_unknowns)

  resolved_results = utils.resolve_library_modules_from_results(all_candidates)
  resolved_results.update(unknown_results - resolvable_unknowns)

  # Re-categorize the resolved results
  new_safe_results = set()
  new_unsafe_results = set()
  new_suspicious_results = set()
  new_unknown_results = set()
  is_denylisted = False

  for result in resolved_results:
    if utils.matches_symbol_prefix_list(result, deny_list):
      new_unsafe_results.add(result)
      is_denylisted = True
      continue

    if not utils.is_self_protected_symbol(
        result
    ) and utils.matches_symbol_prefix_list(result, allow_list):
      new_safe_results.add(result)
      continue

    if result == "builtins":
      new_unknown_results.add(result)
      continue

    # Classify the resolved result
    classification = utils.classify_symbol(result)

    if classification == utils.Classification.SAFE:
      new_safe_results.add(result)
    elif classification == utils.Classification.UNSAFE:
      new_unsafe_results.add(result)
    elif classification == utils.Classification.SUSPICIOUS:
      new_suspicious_results.add(result)
    elif classification == utils.Classification.UNKNOWN:
      # Fallback: Check against original categories if
      if result in unsafe_results:
        new_unsafe_results.add(result)
      elif result in suspicious_results:
        new_suspicious_results.add(result)
      elif result in safe_results:
        new_safe_results.add(result)
      else:
        new_unknown_results.add(result)

  return ScanResults(
      safe_results=new_safe_results,
      unsafe_results=new_unsafe_results,
      suspicious_results=new_suspicious_results,
      unknown_results=new_unknown_results,
      is_denylisted=is_denylisted,
  )


def _strict_security_scan_stream(pickle_bytes: bytes | IO[bytes]) -> bool:
  """Runs a strict genops and picklemagic security check on a single stream.

  Args:
    pickle_bytes: Unwrapped pickle byte buffer or binary stream to scan.

  Returns:
    True if any non-safe symbol, dangerous literal, or sandbox error is
    detected, or False if the stream passes strict verification.
  """
  original_pos = utils.get_stream_pos(pickle_bytes)
  deny_list = config.get_deny_list()
  allow_list = config.get_allow_list()

  try:
    for opcode, operand in _custom_genops(pickle_bytes):  # pyrefly: ignore[bad-argument-type]
      if operand is None:
        continue
      stmt = str(operand)
      if opcode is not None and opcode.name in constants.IMPORT_OPCODES:
        if utils.matches_symbol_prefix_list(stmt, deny_list):
          return True
        is_allowed = not utils.is_self_protected_symbol(
            stmt
        ) and utils.matches_symbol_prefix_list(stmt, allow_list)
        if (
            not is_allowed
            and utils.classify_symbol(stmt) != utils.Classification.SAFE
        ):
          return True
      elif utils.is_potentially_dangerous_literal(stmt):
        return True

    utils.safe_seek(pickle_bytes, original_pos)

    instantiations_output, was_unsafe_build_blocked, has_scan_error = (
        get_class_instantiations(pickle_bytes)
    )

    if was_unsafe_build_blocked or has_scan_error:
      return True

    pm_results = categorize_strings(instantiations_output, use_picklemagic=True)
    if (
        pm_results.is_denylisted
        or pm_results.unsafe_results
        or pm_results.suspicious_results
        or pm_results.unknown_results
    ):
      return True
  finally:
    utils.safe_seek(pickle_bytes, original_pos)

  return False


def is_unsafe(
    unused_number_of_safe_results: int,
    number_of_unsafe_results: int,
    number_of_suspicious_results: int,
) -> bool:
  """Conditional check for safeness.

  Args:
    unused_number_of_safe_results: Number of safe results from the security
      scan.
    number_of_unsafe_results: Number of unsafe results from the security scan.
    number_of_suspicious_results: Number of suspicious results from the security
      scan.

  Returns:
    True if the pickle file is dangerous, False otherwise.
  """
  return number_of_unsafe_results > 0 or number_of_suspicious_results > 0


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

  return utils.scan_payload_tree(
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
  target.is_denylisted = target.is_denylisted or source.is_denylisted


def _scan_bytes_generic(
    data: bytes | IO[bytes],
    scan_func: Callable[[bytes | IO[bytes]], ScanResults],
    *,
    check_magic_bytes: bool = True,
) -> ScanResults:
  """Scans `data` via `utils.scan_payload_tree` and merges `ScanResults`.

  Args:
    data: Raw bytes or binary stream to scan.
    scan_func: Single-payload scan callable returning `ScanResults`.
    check_magic_bytes: Whether to enable magic-byte fast rejection.

  Returns:
    The combined `ScanResults` produced by scanning `data`.

  Raises:
    MaxRecursionDepthExceededError: If archive nesting exceeds the limit.
  """
  combined = ScanResults()

  def _handle_leaf(
      leaf_data: bytes | IO[bytes],
      unused_force_scan: bool,
      unused_check_magic: bool,
  ) -> bool:
    _merge_scan_results(combined, scan_func(leaf_data))
    return False

  def _handle_error(error_tag: str) -> bool:
    combined.unsafe_results.add(error_tag)
    return True

  utils.scan_payload_tree(
      data,
      _handle_leaf,
      _handle_error,
      check_magic_bytes=check_magic_bytes,
  )
  return combined


def _picklemagic_scan_internal(
    pickle_bytes: bytes | IO[bytes],
) -> ScanResults:
  """Picklemagic scan for malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode to scan.

  Returns:
    A ScanResults object.
  """
  picklemagic_output, was_unsafe_build_blocked, has_scan_error = (
      get_class_instantiations(pickle_bytes)  # pyrefly: ignore[bad-argument-type]
  )
  results = categorize_strings(picklemagic_output, use_picklemagic=True)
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
    pickle_file_path: Optional[str] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> ScanResults:
  """Runs the internal opcode-disassembly (`genops`) scan on a single payload.

  Args:
    pickle_bytes: Pickle byte buffer or binary stream to scan.
    pickle_file_path: Optional filesystem path for direct file/mmap chunking.
    fail_fast: Whether to stop scanning immediately upon finding an unsafe or
      suspicious operand.
    pickle_length: Optional byte length of the pickle payload.

  Returns:
    A `ScanResults` object containing categorized safe, unsafe, suspicious,
    and unknown symbols.
  """
  if pickle_file_path:
    genops_output = generate_ops_from_file(
        pickle_file_path,
        pickle_length=pickle_length,
        fail_fast=fail_fast,
    )
    return categorize_strings(genops_output)

  resolved_pickle_length = _resolve_pickle_length(pickle_bytes, pickle_length)
  if resolved_pickle_length >= constants.MIN_SIZE_FOR_CHUNKING:
    if isinstance(pickle_bytes, (bytes, mmap.mmap)):
      data_buffer = pickle_bytes
    elif isinstance(pickle_bytes, (bytearray, memoryview)):
      data_buffer = bytes(pickle_bytes)
    elif isinstance(pickle_bytes, io.BytesIO):
      cur_pos = pickle_bytes.tell()
      data_buffer = pickle_bytes.getvalue()[cur_pos:]
    else:
      cur_pos = utils.get_stream_pos(pickle_bytes)
      try:
        data_buffer = pickle_bytes.read()
      finally:
        utils.safe_seek(pickle_bytes, cur_pos)

    genops_output = generate_ops_from_file(
        "",
        pickle_length=resolved_pickle_length,
        fail_fast=fail_fast,
        data_buffer=data_buffer,
    )
  else:
    genops_output = generate_ops(pickle_bytes, fail_fast=fail_fast)

  results = categorize_strings(genops_output)
  return results


def genops_scan(
    pickle_bytes: bytes | IO[bytes],
    pickle_file_path: Optional[str] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
    *,
    check_magic_bytes: bool = True,
) -> ScanResults:
  """Genops scan for malicious content in pickle files.

  Args:
    pickle_bytes: Pickle bytecode to scan.
    pickle_file_path: Optional path to the pickle file for streaming scan.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    pickle_length: Optional length of the pickle data in bytes.
    check_magic_bytes: Whether to enable magic-byte fast rejection in archives.

  Returns:
    A ScanResults object.
  """
  if (
      utils.detect_archive_type(pickle_bytes) is not None
      or utils.peek_bytes(pickle_bytes, 6) == b"\x93NUMPY"
  ):
    scan_slice = functools.partial(_genops_scan_internal, fail_fast=fail_fast)
    return _scan_bytes_generic(
        pickle_bytes,
        scan_slice,
        check_magic_bytes=check_magic_bytes,
    )
  return _genops_scan_internal(
      pickle_bytes,
      pickle_file_path=pickle_file_path,
      fail_fast=fail_fast,
      pickle_length=pickle_length,
  )


def score_results(
    safe_results: Set[str],
    unsafe_results: Set[str],
    suspicious_results: Set[str],
    unknown_results: Set[str],
) -> Tuple[int, int, int, int]:
  """Count the results from the security scan.

  Args:
    safe_results: Set of safe strings.
    unsafe_results: Set of unsafe strings.
    suspicious_results: Set of suspicious strings.
    unknown_results: Set of unknown strings.

  Returns:
    A tuple of safe, unsafe, suspicious, and unknown counts.
  """
  result_scores = (
      len(safe_results),
      len(unsafe_results),
      len(suspicious_results),
      len(unknown_results),
  )
  return result_scores


def _run_scan_approach(
    scan_approach: Callable[..., ScanResults],
    pickle_bytes: bytes | IO[bytes],
    pickle_file_path: Optional[str] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> ScanResults:
  """Executes a single scan tier and logs debug output if enabled."""
  if scan_approach in (genops_scan, _genops_scan_internal):
    results = scan_approach(
        pickle_bytes,
        pickle_file_path=pickle_file_path,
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
  (
      number_of_safe_results,
      number_of_unsafe_results,
      number_of_suspicious_results,
      number_of_unknown_results,
  ) = score_results(
      results.safe_results,
      results.unsafe_results,
      results.suspicious_results,
      results.unknown_results,
  )
  scores = {
      "unsafe": number_of_unsafe_results,
      "suspicious": number_of_suspicious_results,
      "unknown": number_of_unknown_results,
  }
  if results.is_denylisted or is_unsafe(
      number_of_safe_results,
      number_of_unsafe_results,
      number_of_suspicious_results,
  ):
    return scores

  scores["unsafe"] = 0
  scores["suspicious"] = 0
  return scores


def apply_approach(
    scan_approach: Callable[..., ScanResults],
    pickle_bytes: bytes | IO[bytes],
    pickle_file_path: Optional[str] = None,
    fail_fast: Optional[bool] = DEFAULT_FAIL_FAST,
    pickle_length: Optional[int] = None,
) -> Dict[str, int]:
  """Applies the given scan approach to the data.

  Args:
    scan_approach: The scan approach to apply to the data.
    pickle_bytes: The data to scan.
    pickle_file_path: Optional path to the pickle file for streaming scan.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    pickle_length: Optional length of the pickle data.

  Returns:
    A dictionary of the resulting scores.
  """
  results = _run_scan_approach(
      scan_approach,
      pickle_bytes,
      pickle_file_path=pickle_file_path,
      fail_fast=fail_fast,
      pickle_length=pickle_length,
  )
  return _score_scan_results(results)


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

  utils.scan_payload_tree(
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
  """Security scan to detect malicious content in a single pickle payload.

  Args:
    pickle_bytes: Pickle bytecode or stream to scan.
    force_scan: If True, force scan even if the file is not a pickle file.
    fail_fast: Whether to fail fast on first unsafe or suspicious match.
    check_magic_bytes: Whether to perform magic byte checks.

  Returns:
    A dictionary containing the scores for unsafe, suspicious, and unknown
    finds.
  """
  normalized = utils.ensure_seekable_stream(pickle_bytes)
  if isinstance(normalized, (bytes, mmap.mmap)):
    raw_bytes = bytes(normalized)
    stream: IO[bytes] = io.BytesIO(raw_bytes)
    pickle_length = len(raw_bytes)
  else:
    stream = normalized
    current_pos = stream.tell()
    stream.seek(0, io.SEEK_END)
    pickle_length = stream.tell()
    stream.seek(current_pos)

  try:
    is_pickle = utils.is_pickle_file(
        stream, check_magic_bytes=check_magic_bytes
    )
  except (OSError, AttributeError, io.UnsupportedOperation, ValueError):
    is_pickle = False

  if not is_pickle and not force_scan:
    return {"unsafe": 0, "suspicious": 0, "unknown": 0}

  if not is_pickle or utils.peek_bytes(stream, 6) == b"\x93NUMPY":
    try:
      current_pos = stream.tell()
      start_offset = utils.find_pickle_start_offset(stream)
      if start_offset > 0:
        stream.seek(current_pos + start_offset)
        pickle_length -= current_pos + start_offset
      else:
        stream.seek(current_pos)
    except (OSError, AttributeError, io.UnsupportedOperation):
      pass

  original_stream_pos = utils.get_stream_pos(stream)

  try:
    combined = ScanResults()
    for scan_approach in (_picklemagic_scan_internal, _genops_scan_internal):
      tier_results = _run_scan_approach(
          scan_approach,
          stream,
          fail_fast=fail_fast,
          pickle_length=pickle_length,
      )
      utils.safe_seek(stream, original_stream_pos)

      combined.safe_results.update(tier_results.safe_results)
      combined.unsafe_results.update(tier_results.unsafe_results)
      combined.suspicious_results.update(tier_results.suspicious_results)
      combined.unknown_results.update(tier_results.unknown_results)
      combined.is_denylisted = (
          combined.is_denylisted or tier_results.is_denylisted
      )
      if fail_fast and combined.unsafe_results:
        break

    return _score_scan_results(combined)
  finally:
    utils.safe_seek(stream, original_stream_pos)


_ORIG_METHODS_BEFORE_HOOKING = {}
_HOOKING_LOCK = threading.Lock()


def _report_or_raise(
    classification: utils.Classification, report_only: bool, log_info=False
):
  """Reports or raises an error based on classification and report_only flag."""

  if report_only:
    logging_function = logging.info if log_info else logging.error
    logging_function(
        constants.ERROR_STRING.substitute(classification=classification.value)
    )
    return
  raise UnsafePickleDetectedError(
      constants.ERROR_STRING.substitute(classification=classification.value)
  )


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

    pickle_file = pickle_file_or_bytes

    # Dynamically handle non-seekable streams
    try:
      is_seekable = pickle_file.seekable()
    except (AttributeError, ValueError):
      is_seekable = False

    if not is_seekable:
      # Fallback: read non-seekable stream into a seekable BytesIO
      # We only read it fully when seek is not supported
      data_bytes = pickle_file.read()
      pickle_file = io.BytesIO(data_bytes)

    try:
      current_pos = pickle_file.tell()
      if utils.detect_archive_type(pickle_file) is None:
        start_offset = utils.find_pickle_start_offset(pickle_file)
      else:
        start_offset = 0

      if start_offset > 0:
        pickle_file.seek(current_pos + start_offset)
      else:
        pickle_file.seek(current_pos)
    except (OSError, AttributeError, io.UnsupportedOperation):
      pass

    scan_source = pickle_file
  else:
    if not isinstance(pickle_file_or_bytes, bytes):
      raise TypeError("pickle_file_or_bytes must be bytes when is_load=False")
    data_bytes = pickle_file_or_bytes
    if utils.detect_archive_type(data_bytes) is None:
      start_offset = utils.find_pickle_start_offset(data_bytes)
    else:
      start_offset = 0

    if start_offset > 0:
      data_bytes = data_bytes[start_offset:]
    scan_source = data_bytes
    pickle_file = None

  loader_mod = utils.get_copied_module(hooked_mod_name or "_pickle")

  if is_load:
    load_func = loader_mod.load  # pyrefly: ignore[missing-attribute]
    load_args = (pickle_file,)
  else:
    load_func = loader_mod.loads  # pyrefly: ignore[missing-attribute]
    load_args = (data_bytes,)  # pyrefly: ignore[unbound-name]

  if strict_check and allow_unsafe:
    error_string_illegal_combination = (
        "Strict scanning and allow_unsafe cannot be used together."
    )
    if report_only:
      logging.error(error_string_illegal_combination)
      return
    raise IllegalArgumentCombinationError(error_string_illegal_combination)
  elif allow_unsafe:
    if report_only:
      logging.info("Loading pickle file with allow_unsafe set to True.")
  elif strict_check:
    if _scan_or_report(
        strict_security_scan, False, report_only, log_info, scan_source
    ):
      error_string_strict_check = "Pickle file failed strict security check."
      if report_only:
        logging.error(error_string_strict_check)
        return
      raise StrictCheckError(error_string_strict_check)
  else:
    # Default scanning routines
    scan_scores = _scan_or_report(
        security_scan,
        {"unsafe": 0, "suspicious": 0, "unknown": 0},
        report_only,
        log_info,
        scan_source,
        force_scan=force_scan,
        check_magic_bytes=check_magic_bytes,
    )
    number_of_unsafe_results = scan_scores["unsafe"]
    number_of_suspicious_results = scan_scores["suspicious"]
    number_of_unknown_results = scan_scores["unknown"]

    if number_of_unsafe_results > 0:
      _report_or_raise(utils.Classification.UNSAFE, report_only, log_info)
    elif number_of_suspicious_results > 0:
      _report_or_raise(utils.Classification.SUSPICIOUS, report_only, log_info)
    elif report_only:
      logging.info("Loading safe pickle file")
      if number_of_unknown_results > 0:
        logging.warning(
            "SaferPickle: File contains %d unknown items that were ignored.",
            number_of_unknown_results,
        )

  # Load the pickle if report_only is True and no exceptions were raised earlier
  try:
    return load_func(*load_args, *args, **kwargs)
  except (
      AttributeError,
      pickle.UnpicklingError,
      ModuleNotFoundError,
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
  """This implements the hooking of pickle-like libraries."""
  config.set_config_path(config_path)

  def custom_loads(
      pickle_bytes: bytes,
      allow_unsafe: bool = False,
      strict_check: bool = False,
      report_only: bool = False,
      force_scan: bool = False,
      hooked_mod_name: str = "",
      check_magic_bytes: bool = True,
      *args: Any,
      **kwargs: Any,
  ) -> Any:
    """Custom loads function for pickle to security scan before loading pickle files.

    Args:
      pickle_bytes: The pickle file bytes to load.
      allow_unsafe: If True, allow unsafe pickle files to be loaded.
      strict_check: If True, perform a strict security check on the pickle file.
      report_only: If True, only report errors and do not raise them.
      force_scan: If True, force scan even if the file is not a pickle file.
      hooked_mod_name: The name of the hooked module that called this function.
      check_magic_bytes: Whether to perform magic byte checks to fast path
        reject files.
      *args: Additional arguments to pass to pickle.loads.
      **kwargs: Additional keyword arguments to pass to pickle.loads.

    Returns:
      None if we are in report_only mode and the pickle file is unsafe.
      Result of loader_mod.loads if pickle file is safe.

    Raises:
      IllegalArgumentCombinationError: If both allow_unsafe and strict_check are
      set to True.
      StrictCheckError: If the pickle file fails the strict security check.
      UnsafePickleDetectedError: If the pickle file is unsafe.

    Logs:
      If report_only is True, logs the above raised exceptions and unknown
      results.
      Logs if an absent class is encountered. We return even if benign.
    """
    if force_report_only:
      report_only = True
    return _scan_and_load(
        pickle_bytes,
        allow_unsafe,
        strict_check,
        report_only,
        force_scan,
        hooked_mod_name,
        False,
        log_info,
        check_magic_bytes,
        *args,
        **kwargs,
    )

  def custom_load(
      pickle_file: Any,
      allow_unsafe: bool = False,
      strict_check: bool = False,
      report_only: bool = False,
      force_scan: bool = False,
      hooked_mod_name: str = "",
      check_magic_bytes: bool = True,
      *args: Any,
      **kwargs: Any,
  ) -> Any:
    """Custom load function for pickle to security scan before loading pickle files.

    Args:
      pickle_file: The pickle file to load.
      allow_unsafe: If True, allow unsafe pickle files to be loaded.
      strict_check: If True, perform a strict security check on the pickle file.
      report_only: If True, only report errors and do not raise them.
      force_scan: If True, force scan even if the file is not a pickle file.
      hooked_mod_name: The name of the hooked module that called this function.
      check_magic_bytes: Whether to perform magic byte checks to fast path
        reject files.
      *args: Additional arguments to pass to pickle.load.
      **kwargs: Additional keyword arguments to pass to pickle.load.

    Returns:
      None if we are in report_only mode and the pickle file is unsafe.
      result of loader_mod.load if pickle file is safe.

    Raises:
      IllegalArgumentCombinationError: If both allow_unsafe and strict_check are
      set to True.
      StrictCheckError: If the pickle file fails the strict security check.
      UnsafePickleDetectedError: If the pickle file is unsafe.

    Logs:
      If report_only is True, logs the above raised exceptions and unknown
      results.
      Logs if an absent class is encountered. We return even if benign.
    """
    if force_report_only:
      report_only = True
    return _scan_and_load(
        pickle_file,
        allow_unsafe,
        strict_check,
        report_only,
        force_scan,
        hooked_mod_name,
        True,
        log_info,
        check_magic_bytes,
        *args,
        **kwargs,
    )

  # The main hooking routine
  hookable_mods: Set[str] = set([
      "_pickle",
      "joblib",
      "cloudpickle",
      "torch",
      "pickle",
      "dill",
  ])

  for hookable_mod in hookable_mods:
    if sys.modules.get(hookable_mod):
      module = sys.modules[hookable_mod]
    else:
      logging.debug("%s DOES NOT exist in sys.modules", hookable_mod)
      logging.debug("Importing %s now", hookable_mod)
      try:
        # Imports are necessary for hooking to work
        module = importlib.import_module(hookable_mod)
      except (ImportError, ModuleNotFoundError):
        logging.debug("Failed to import %s", hookable_mod)
        continue

    # Force copy before patching to ensure we copy the unhooked version
    _ = utils.get_copied_module(hookable_mod)

    with _HOOKING_LOCK:
      if hookable_mod not in _ORIG_METHODS_BEFORE_HOOKING:
        _ORIG_METHODS_BEFORE_HOOKING[hookable_mod] = {}

      methods_to_patch = {
          "load": functools.partial(custom_load, hooked_mod_name=hookable_mod),
          "_load": functools.partial(custom_load, hooked_mod_name=hookable_mod),
          "loads": functools.partial(
              custom_loads, hooked_mod_name=hookable_mod
          ),
          "_loads": functools.partial(
              custom_loads, hooked_mod_name=hookable_mod
          ),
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
      except (ImportError, ModuleNotFoundError):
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
    The unpickled object or None if the pickle file is unsafe and report_only is
    True.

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
  if IS_COLAB_ENABLED:
    hook_pickle()
