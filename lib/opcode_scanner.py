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

"""Fast opcode-stride scanner and parallel chunk partitioner."""

import codecs
import mmap
import pickletools
import types
from typing import Any, Iterator, Mapping, Optional, Sequence

from lib import archives
from lib import constants
from lib import exceptions
from lib import picklemagic_parser
from lib import utils


def _build_opcode_strides() -> tuple[int, ...]:
  """Builds a 256-entry byte stride table for fixed-size pickle opcodes."""
  strides = [-1] * 256
  for opcode in pickletools.opcodes:
    code = ord(opcode.code)
    if code in constants.VARIABLE_HANDLED_FIXED_OPCODES:
      continue
    if opcode.arg is None:
      strides[code] = 1
    elif opcode.arg.n > 0:
      strides[code] = 1 + opcode.arg.n
  return tuple(strides)


OPCODE_STRIDES = _build_opcode_strides()


def decode_string_operand(
    data: bytes | mmap.mmap,
    start: int,
    length: int,
    encoding: str = "utf-8",
    *,
    min_length: int = 2,
) -> str | None:
  """Decodes a byte slice into a string operand safely.

  Decodes string operands extracted from pickle byte streams while ignoring
  decode errors and filtering out short strings.

  Args:
    data: The raw pickle byte buffer or memory-mapped file.
    start: The starting byte offset of the string payload.
    length: The byte length of the string payload.
    encoding: The character encoding to apply (defaults to utf-8).
    min_length: Minimum decoded character length to retain (defaults to 2).

  Returns:
    The decoded string operand if length >= min_length, otherwise None.
  """
  try:
    decoded_string = data[start : start + length].decode(
        encoding, errors="ignore"
    )
    return decoded_string if len(decoded_string) >= min_length else None
  except (UnicodeDecodeError, ValueError):
    return None


def _read_length_span(
    data: bytes | mmap.mmap,
    pos: int,
    total_length: int,
    header_size: int,
) -> tuple[int, int]:
  """Returns `(payload_length, next_offset)` for a length-prefixed opcode."""
  payload_start = pos + header_size
  if payload_start > total_length:
    raise exceptions.UnsafePickleDetectedError(
        f"Parser error during security scan: truncated argument at offset {pos}"
    )
  payload_length = (
      data[pos + 1]
      if header_size == 2
      else int.from_bytes(data[pos + 1 : payload_start], "little")
  )
  next_offset = payload_start + payload_length
  if next_offset > total_length:
    raise exceptions.UnsafePickleDetectedError(
        f"Parser error during security scan: truncated argument at offset {pos}"
    )
  return payload_length, next_offset


def _read_newline(
    data: bytes | mmap.mmap,
    start: int,
    limit_offset: int,
    error_offset: int,
) -> int:
  """Returns the index of the next newline in `[start, limit_offset)`."""
  newline_offset = data.find(b"\n", start, limit_offset)
  if newline_offset == -1:
    raise exceptions.UnsafePickleDetectedError(
        "Parser error during security scan: truncated newline at offset"
        f" {error_offset}"
    )
  return newline_offset


MAX_ABSTRACT_STACK_SIZE = 65536


def _push_abstract_stack(
    value_stack: list[Optional[str]],
    mark_stack: list[int],
    item: Optional[str],
) -> None:
  """Pushes `item` onto `value_stack`, dropping the oldest half if full."""
  if len(value_stack) >= MAX_ABSTRACT_STACK_SIZE:
    drop_count = MAX_ABSTRACT_STACK_SIZE // 2
    del value_stack[:drop_count]
    mark_stack[:] = [max(0, idx - drop_count) for idx in mark_stack]
  value_stack.append(item)


def _pop_to_mark(
    value_stack: list[Optional[str]],
    mark_stack: list[int],
) -> list[Optional[str]]:
  """Pops and returns items down to the top `MARK`, or clears `value_stack`."""
  if mark_stack:
    mark_position = mark_stack.pop()
    popped_items = value_stack[mark_position:]
    del value_stack[mark_position:]
    return popped_items
  popped_items = list(value_stack)
  value_stack.clear()
  return popped_items


def _format_persistent_id(
    pid_string: Optional[str],
    opcode_name: str,
) -> str:
  """Formats a `PERSID` or `BINPERSID` operand for downstream classification."""
  if not pid_string:
    return f"persistent_id.{opcode_name}"
  if picklemagic_parser.is_potentially_dangerous_literal(pid_string):
    return pid_string
  return f"persistent_id.{pid_string}"


def _collapse_tuple_items(
    tuple_items: Sequence[Optional[str]],
) -> Optional[str]:
  """Collapses popped tuple elements into a summary token for `BINPERSID`."""
  if not tuple_items or tuple_items[0] != "storage":
    return None
  for tuple_element in tuple_items[1:]:
    if (
        tuple_element is not None
        and not picklemagic_parser.is_benign_storage_arg(tuple_element)
    ):
      return tuple_element
  return "__pytorch_storage__"


def _advance_past_stop_opcode(
    data: bytes | mmap.mmap,
    pos: int,
    end: int,
) -> Optional[int]:
  """Advances past a `STOP` opcode and checks for a concatenated pickle stream."""
  while pos < end and data[pos] in (0x00, 0x0A, 0x0D, 0x20):
    pos += 1
  if pos < end and archives.is_pickle_file(
      bytes(data[pos : min(end, pos + 1024)])
  ):
    return pos
  return None


def _resolve_ext_opcode(
    data: bytes | mmap.mmap,
    current_offset: int,
    opcode_byte: int,
) -> str:
  """Resolves the registered symbol for an `EXT1`, `EXT2`, or `EXT4` opcode."""
  stride = OPCODE_STRIDES[opcode_byte]
  ext_code = int.from_bytes(
      data[current_offset + 1 : current_offset + stride],
      "little",
      signed=(opcode_byte == 0x84),
  )
  return utils.resolve_extension_code(ext_code)


def _decode_protocol0_text_opcode(
    data: bytes | mmap.mmap,
    current_offset: int,
    newline_offset: int,
    opcode_byte: int,
) -> Optional[str]:
  r"""Decodes a Protocol 0 `STRING` (`0x53`) or `UNICODE` (`0x56`) operand."""
  span_length = newline_offset - current_offset - 1
  is_binary_protocol0_string = (
      opcode_byte == 0x53
      and span_length > 256
      and b"\\x00" in data[
          current_offset + 1 : min(newline_offset, current_offset + 65)
      ]
  )
  if is_binary_protocol0_string:
    return None

  decode_length = min(span_length, 4096)
  raw_slice = bytes(
      data[current_offset + 1 : current_offset + 1 + decode_length]
  )
  if opcode_byte == 0x56:
    cleaned_slice = raw_slice.rstrip(b"\r")
    return decode_string_operand(
        cleaned_slice,
        0,
        len(cleaned_slice),
        "raw-unicode-escape",
        min_length=1,
    )

  if raw_slice.endswith(b"\r"):
    raw_slice = raw_slice[:-1]
  if (
      len(raw_slice) >= 2
      and raw_slice[0] == raw_slice[-1]
      and raw_slice[0] in (0x27, 0x22)
  ):
    raw_slice = raw_slice[1:-1]
  if b"\\" in raw_slice:
    try:
      raw_slice = codecs.escape_decode(raw_slice)[0]  # pyrefly: ignore[bad-assignment]
    except (ValueError, UnicodeDecodeError):
      pass
  try:
    decoded_string = raw_slice.decode("utf-8")
  except UnicodeDecodeError:
    decoded_string = raw_slice.decode("latin1", errors="ignore")
  return decoded_string or None


def _parse_protocol0_memo_index(
    data: bytes | mmap.mmap,
    current_offset: int,
    newline_offset: int,
) -> Optional[int]:
  r"""Parses a newline-terminated integer memo key for `PUT` or `GET`."""
  try:
    return int(
        archives.clean_protocol0_line(
            data[current_offset + 1 : newline_offset]
        ),
        0,
    )
  except ValueError:
    return None


def _read_memo_key(
    data: bytes | mmap.mmap,
    current_offset: int,
    opcode_byte: int,
) -> int:
  """Reads a 1-byte or 4-byte little-endian memo index operand."""
  if opcode_byte in (0x71, 0x68):
    return data[current_offset + 1]
  return int.from_bytes(data[current_offset + 1 : current_offset + 5], "little")


def _apply_fixed_opcode_stack_effect(
    opcode_byte: int,
    data: bytes | mmap.mmap,
    current_offset: int,
    value_stack: list[Optional[str]],
    mark_stack: list[int],
    memo_table: dict[int, Optional[str]],
) -> None:
  """Updates abstract stack and memo state for a fixed-stride pickle opcode."""
  match opcode_byte:
    case 0x28:  # MARK
      if len(mark_stack) >= MAX_ABSTRACT_STACK_SIZE:
        del mark_stack[: MAX_ABSTRACT_STACK_SIZE // 2]
      mark_stack.append(len(value_stack))

    case 0x30:  # POP
      if mark_stack and len(value_stack) <= mark_stack[-1]:
        mark_stack.pop()
      elif value_stack:
        value_stack.pop()

    case 0x61 | 0x62:  # APPEND, BUILD
      if value_stack:
        value_stack.pop()

    case 0x73:  # SETITEM
      del value_stack[-2:]

    case 0x31 | 0x65 | 0x75 | 0x90:  # POP_MARK, APPENDS, SETITEMS, ADDITEMS
      _pop_to_mark(value_stack, mark_stack)

    case 0x74:  # TUPLE
      popped_items = _pop_to_mark(value_stack, mark_stack)
      _push_abstract_stack(
          value_stack, mark_stack, _collapse_tuple_items(popped_items)
      )

    case 0x64 | 0x6C | 0x6F | 0x91:  # DICT, LIST, OBJ, FROZENSET
      _pop_to_mark(value_stack, mark_stack)
      _push_abstract_stack(value_stack, mark_stack, None)

    case 0x32:  # DUP
      frame_floor = mark_stack[-1] if mark_stack else 0
      if len(value_stack) > frame_floor:
        _push_abstract_stack(value_stack, mark_stack, value_stack[-1])

    case 0x94:  # MEMOIZE
      memo_table[len(memo_table)] = value_stack[-1] if value_stack else None

    case 0x71 | 0x72:  # BINPUT, LONG_BINPUT
      memo_key = _read_memo_key(data, current_offset, opcode_byte)
      memo_table[memo_key] = value_stack[-1] if value_stack else None

    case 0x68 | 0x6A:  # BINGET, LONG_BINGET
      memo_key = _read_memo_key(data, current_offset, opcode_byte)
      _push_abstract_stack(value_stack, mark_stack, memo_table.get(memo_key))

    case 0x82 | 0x83 | 0x84:  # EXT1, EXT2, EXT4
      _push_abstract_stack(
          value_stack,
          mark_stack,
          _resolve_ext_opcode(data, current_offset, opcode_byte),
      )

    case 0x85 | 0x86 | 0x87:  # TUPLE1, TUPLE2, TUPLE3
      tuple_arity = opcode_byte - 0x84
      popped_items = value_stack[-tuple_arity:]
      del value_stack[-tuple_arity:]
      _push_abstract_stack(
          value_stack, mark_stack, _collapse_tuple_items(popped_items)
      )

    case (
        0x98 | 0x52 | 0x81 | 0x92
    ):  # READONLY_BUFFER, REDUCE, NEWOBJ, NEWOBJ_EX
      pop_count = (
          1 if opcode_byte == 0x98 else (3 if opcode_byte == 0x92 else 2)
      )
      del value_stack[-pop_count:]
      _push_abstract_stack(value_stack, mark_stack, None)

    case (
        0x29  # EMPTY_TUPLE
        | 0x4E  # NONE
        | 0x5D  # EMPTY_LIST
        | 0x7D  # EMPTY_DICT
        | 0x88  # NEWTRUE
        | 0x89  # NEWFALSE
        | 0x8F  # EMPTY_SET
        | 0x4B  # BININT1
        | 0x4D  # BININT2
        | 0x4A  # BININT
        | 0x47  # BINFLOAT
        | 0x97  # NEXT_BUFFER
    ):
      _push_abstract_stack(value_stack, mark_stack, None)


_OPCODE_LENGTH_HEADER_SIZES: Mapping[int, int] = types.MappingProxyType({
    0x8C: 2,
    0x55: 2,
    0x43: 2,
    0x8A: 2,
    0x58: 5,
    0x54: 5,
    0x42: 5,
    0x8B: 5,
    0x8D: 9,
    0x8E: 9,
    0x96: 9,
})


def _step_variable_opcode(
    opcode_byte: int,
    data: bytes | mmap.mmap,
    current_offset: int,
    limit_offset: int,
    value_stack: list[Optional[str]],
    mark_stack: list[int],
    memo_table: dict[int, Optional[str]],
    *,
    strict: bool,
) -> tuple[
    Optional[int], Optional[tuple[Optional[pickletools.OpcodeInfo], Any]]
]:
  """Advances one variable-stride pickle opcode and updates abstract state."""
  try:
    match opcode_byte:
      case 0x8C | 0x55 | 0x58 | 0x54 | 0x8D:
        header_size = _OPCODE_LENGTH_HEADER_SIZES[opcode_byte]
        payload_length, next_offset = _read_length_span(
            data, current_offset, limit_offset, header_size
        )
        encoding = "latin1" if opcode_byte in (0x55, 0x54) else "utf-8"
        string_value = decode_string_operand(
            data,
            next_offset - payload_length,
            min(payload_length, 4096),
            encoding,
            min_length=1,
        )
        _push_abstract_stack(value_stack, mark_stack, string_value)
        emitted = None
        if strict and string_value is not None and len(string_value) >= 2:
          emitted = (constants.OPCODES_INFO_INT.get(opcode_byte), string_value)
        return next_offset, emitted

      case 0x43 | 0x8A | 0x42 | 0x8B | 0x8E | 0x96:
        header_size = _OPCODE_LENGTH_HEADER_SIZES[opcode_byte]
        _, next_offset = _read_length_span(
            data, current_offset, limit_offset, header_size
        )
        _push_abstract_stack(value_stack, mark_stack, None)
        return next_offset, None

      case 0x56 | 0x53:
        newline_offset = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        string_value = _decode_protocol0_text_opcode(
            data, current_offset, newline_offset, opcode_byte
        )
        _push_abstract_stack(value_stack, mark_stack, string_value)
        emitted = None
        if strict and string_value is not None and len(string_value) >= 2:
          emitted = (constants.OPCODES_INFO_INT.get(opcode_byte), string_value)
        return newline_offset + 1, emitted

      case 0x63 | 0x69:
        module_newline = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        name_newline = _read_newline(
            data, module_newline + 1, limit_offset, current_offset
        )
        if opcode_byte == 0x69:
          _pop_to_mark(value_stack, mark_stack)
        if not strict:
          _push_abstract_stack(value_stack, mark_stack, None)
          return name_newline + 1, None

        module_name = archives.clean_protocol0_line(
            data[current_offset + 1 : module_newline]
        ).decode("utf-8", errors="ignore")
        attribute_name = archives.clean_protocol0_line(
            data[module_newline + 1 : name_newline]
        ).decode("utf-8", errors="ignore")
        qualified_name = f"{module_name}.{attribute_name}"
        _push_abstract_stack(
            value_stack,
            mark_stack,
            qualified_name if opcode_byte == 0x63 else None,
        )
        return (
            name_newline + 1,
            (constants.OPCODES_INFO_INT.get(opcode_byte), qualified_name),
        )

      case 0x93:
        attribute_member = value_stack.pop() if value_stack else None
        module_member = value_stack.pop() if value_stack else None
        if isinstance(module_member, str) and isinstance(attribute_member, str):
          qualified_name = f"{module_member}.{attribute_member}"
          _push_abstract_stack(
              value_stack, mark_stack, qualified_name if strict else None
          )
          emitted_val = qualified_name
        else:
          _push_abstract_stack(value_stack, mark_stack, None)
          emitted_val = "STACK_GLOBAL"
        emitted = (
            (constants.OPCODES_INFO_INT.get(opcode_byte), emitted_val)
            if strict
            else None
        )
        return current_offset + 1, emitted

      case 0x70:
        newline_offset = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        memo_key = _parse_protocol0_memo_index(
            data, current_offset, newline_offset
        )
        if memo_key is not None:
          memo_table[memo_key] = value_stack[-1] if value_stack else None
        return newline_offset + 1, None

      case 0x67:
        newline_offset = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        memo_key = _parse_protocol0_memo_index(
            data, current_offset, newline_offset
        )
        _push_abstract_stack(
            value_stack,
            mark_stack,
            memo_table.get(memo_key) if memo_key is not None else None,
        )
        return newline_offset + 1, None

      case 0x50:
        newline_offset = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        _push_abstract_stack(value_stack, mark_stack, None)
        if not strict:
          return newline_offset + 1, None

        pid_string = archives.clean_protocol0_line(
            data[current_offset + 1 : newline_offset]
        ).decode("utf-8", errors="ignore")
        emitted_pid = _format_persistent_id(pid_string, "PERSID")
        return (
            newline_offset + 1,
            (constants.OPCODES_INFO_INT.get(opcode_byte), emitted_pid),
        )

      case 0x51:
        pid_string = value_stack.pop() if value_stack else None
        _push_abstract_stack(value_stack, mark_stack, None)
        if not strict or pid_string == "__pytorch_storage__":
          return current_offset + 1, None

        emitted_pid = _format_persistent_id(pid_string, "BINPERSID")
        return (
            current_offset + 1,
            (constants.OPCODES_INFO_INT.get(opcode_byte), emitted_pid),
        )

      case 0x49 | 0x46 | 0x4C:
        newline_offset = _read_newline(
            data, current_offset + 1, limit_offset, current_offset
        )
        _push_abstract_stack(value_stack, mark_stack, None)
        return newline_offset + 1, None

      case _:
        _apply_fixed_opcode_stack_effect(
            opcode_byte,
            data,
            current_offset,
            value_stack,
            mark_stack,
            memo_table,
        )
        return current_offset + 1, None
  except exceptions.UnsafePickleDetectedError:
    if strict:
      raise
    return None, None


def _step_opcode(
    data: bytes | mmap.mmap,
    current_offset: int,
    limit_offset: int,
    value_stack: list[Optional[str]],
    mark_stack: list[int],
    memo_table: dict[int, Optional[str]],
    *,
    strict: bool,
) -> tuple[
    Optional[int], Optional[tuple[Optional[pickletools.OpcodeInfo], Any]]
]:
  """Advances one pickle opcode (fixed or variable stride) and updates state."""
  opcode_byte = data[current_offset]
  stride = OPCODE_STRIDES[opcode_byte]
  if stride > 0:
    if current_offset + stride > limit_offset:
      if strict:
        raise exceptions.UnsafePickleDetectedError(
            "Parser error during security scan: truncated argument at offset"
            f" {current_offset}"
        )
      return None, None

    if opcode_byte == 0x2E:
      value_stack.clear()
      mark_stack.clear()
      memo_table.clear()
      next_pos = _advance_past_stop_opcode(
          data, current_offset + 1, limit_offset
      )
      return next_pos, None

    if strict and opcode_byte in (0x82, 0x83, 0x84):
      resolved_ext = _resolve_ext_opcode(data, current_offset, opcode_byte)
      _push_abstract_stack(value_stack, mark_stack, resolved_ext)
      emitted = (constants.OPCODES_INFO_INT.get(opcode_byte), resolved_ext)
      return current_offset + stride, emitted

    _apply_fixed_opcode_stack_effect(
        opcode_byte,
        data,
        current_offset,
        value_stack,
        mark_stack,
        memo_table,
    )
    return current_offset + stride, None

  return _step_variable_opcode(
      opcode_byte,
      data,
      current_offset,
      limit_offset,
      value_stack,
      mark_stack,
      memo_table,
      strict=strict,
  )


def partition_pickle_chunks(
    data: bytes | mmap.mmap,
    target_chunk_size: int,
    end: int | None = None,
    *,
    include_memo: bool = False,
) -> list[Any]:
  """Partitions pickle bytes into opcode-aligned chunk slices with seed state.

  Args:
    data: The raw pickle byte buffer or memory-mapped file.
    target_chunk_size: Desired byte size for each worker partition chunk.
    end: Optional upper byte bound limiting the scan range.
    include_memo: Whether to include a memo_table snapshot in each chunk tuple.

  Returns:
    A list of 3-tuples (chunk_start, chunk_end, seed_stack) or 4-tuples
    (chunk_start, chunk_end, seed_stack, seed_memo) when include_memo is True.
  """
  effective_length = len(data) if end is None else min(end, len(data))
  chunk_starts = [0]
  seed_stacks: list[list[Optional[str]]] = [[]]
  seed_memos: list[dict[int, Optional[str]]] = [{}]
  value_stack: list[Optional[str]] = []
  mark_stack: list[int] = []
  memo_table: dict[int, Optional[str]] = {}
  current_offset = 0

  while current_offset < effective_length:
    next_offset, _ = _step_opcode(
        data,
        current_offset,
        effective_length,
        value_stack,
        mark_stack,
        memo_table,
        strict=False,
    )
    if next_offset is None:
      break
    current_offset = next_offset

    if (
        current_offset - chunk_starts[-1] >= target_chunk_size
        and current_offset < effective_length
    ):
      chunk_starts.append(current_offset)
      if include_memo:
        seed_stacks.append(list(value_stack[-64:]))
        seed_memos.append(dict(memo_table))
      else:
        non_null: list[Optional[str]] = [
            item for item in value_stack if item is not None
        ]
        seed_stacks.append(non_null[-16:])

  chunk_partitions = []
  for chunk_index, chunk_start in enumerate(chunk_starts):
    chunk_end = (
        chunk_starts[chunk_index + 1]
        if chunk_index + 1 < len(chunk_starts)
        else effective_length
    )
    partition = (chunk_start, chunk_end, seed_stacks[chunk_index])
    chunk_partitions.append(
        (*partition, seed_memos[chunk_index]) if include_memo else partition
    )

  return chunk_partitions


def custom_genops_from_bytes(
    data: bytes | mmap.mmap,
    start: int = 0,
    end: int | None = None,
    seed_stack: Sequence[Optional[str]] = (),
    seed_memo: Optional[Mapping[int, Optional[str]]] = None,
) -> Iterator[tuple[Optional[pickletools.OpcodeInfo], Any | None]]:
  """Generates string-declaring opcodes and arguments from raw pickle bytes.

  Args:
    data: The raw pickle byte buffer or memory-mapped file.
    start: Byte offset to start parsing from.
    end: Optional byte offset upper limit for parsing.
    seed_stack: Initial string operands to populate the stack context.
    seed_memo: Initial memo table mapping memo keys to string operands.

  Yields:
    A tuple of (opcode_info, operand_value) for each string-declaring opcode.

  Raises:
    exceptions.UnsafePickleDetectedError: If a length-prefixed opcode is
      truncated.
  """
  total_length = len(data)
  limit_offset = total_length if end is None else min(end, total_length)
  current_offset = start
  memo_table: dict[int, Optional[str]] = dict(seed_memo) if seed_memo else {}
  value_stack: list[Optional[str]] = list(seed_stack) if seed_stack else []
  mark_stack: list[int] = []

  while current_offset < limit_offset:
    next_offset, emitted = _step_opcode(
        data,
        current_offset,
        limit_offset,
        value_stack,
        mark_stack,
        memo_table,
        strict=True,
    )
    if emitted is not None:
      yield emitted
    if next_offset is None:
      break
    current_offset = next_offset
