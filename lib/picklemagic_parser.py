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

"""Picklemagic log parser and inline dangerous payload matchers."""

import io
import re
from typing import Any, Callable, Set, Tuple

from lib import archives
from lib import config
from lib import constants
from lib import symbol_classifier
from lib import utils

PICKLEMAGIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "FakeWarning.__new__",
        re.compile(
            r"FakeWarning\.__new__ called on <class '(?P<class_name>.*?)'> with"
            r" args=(?P<args>.*), kwargs=(?P<kwargs>.*)"
        ),
    ),
    (
        "FakeWarning.__setstate__",
        re.compile(
            r"FakeWarning\.__setstate__ called on <class '(?P<class_name>.*?)'>"
            r" with unexpected state=(?P<state>.*)"
        ),
    ),
    (
        "FakeClass.__getattr__",
        re.compile(
            r"FakeClass\.__getattr__ called on <class '(?P<class_name>.*?)'>"
            r" with name=(?P<attr_name>.*)"
        ),
    ),
    (
        "FakeClass method",
        re.compile(
            r"FakeClass method (?P<method_name>.*?) called on <class"
            r" '(?P<class_name>.*?)'> with args=(?P<args>.*),"
            r" kwargs=(?P<kwargs>.*)"
        ),
    ),
    (
        "FakeClass.__call__",
        re.compile(
            r"FakeClass\.__call__ called on <class '(?P<class_name>.*?)'> with"
            r" args=(?P<args>.*), kwargs=(?P<kwargs>.*)"
        ),
    ),
    (
        "FakeModule.__getattr__",
        re.compile(
            r"FakeModule\.__getattr__ called on (?P<module_name>.*?) with"
            r" name=(?P<attr_name>.*)"
        ),
    ),
    (
        "Failed to ",
        re.compile(
            r"Failed to (?:reduce|set state|newobj|newobj_ex|instantiate)"
            r" <class '(?P<class_name>.*?)'> with (?P<args>.*?):"
        ),
    ),
)


_WHITESPACE_NORMALIZE_RE = re.compile(r"[ \t]+")


_BYTES_WHITESPACE_NORMALIZE_RE = re.compile(rb"\s+")


_BINARY_BYTES_HEX_RE = re.compile(
    r"bytearray\(b(?:'[^']*\\x[^']*'|\"[^\"]*\\x[^\"]*\")\)"
    r"|b(?:'[^']*\\x[^']*'|\"[^\"]*\\x[^\"]*\")"
    r"|\\x[0-9a-fA-F]{2}"
)


_HEX_TOKEN_PREFIX_RE = re.compile(r"^x[0-9a-fA-F]{2}")


_COMBINED_ARGS_TOKEN_RE = re.compile(
    r"'([^']*)'|\"([^\"]*)\"|([a-zA-Z_][a-zA-Z0-9_.]*(?:\(.*?\))?)"
)


_CLASS_REF_LOG_RE = re.compile(r"<class '([^']+)'>")


_OBJECT_REF_LOG_RE = re.compile(r"<([a-zA-Z_][a-zA-Z0-9_.]*) object at 0x")


def is_potentially_dangerous_literal(operand: str) -> bool:
  """Checks whether a string operand matches dangerous literal or dunder rules.

  Args:
    operand: Decoded string literal from a pickle string or persistent ID
      opcode.

  Returns:
    True if `operand` matches a deny-listed or dangerous literal pattern, or
    False otherwise.
  """
  if not operand:
    return False

  deny_list = config.get_deny_list()
  if deny_list and utils.matches_symbol_prefix_list(operand, deny_list):
    return True

  operand_normalized = _WHITESPACE_NORMALIZE_RE.sub(" ", operand.lower())
  if any(
      pattern in operand_normalized
      for pattern in constants.UNSAFE_INLINE_PATTERNS
  ):
    return True

  if operand in (
      "CodeType",
      "_builtin_type",
      "_make_function",
      "__builtin__",
  ) or (
      operand != "__main__"
      and utils.is_dunder_or_introspection_attr(operand)
      and operand not in constants.SAFE_METADATA_ATTRIBUTES
  ):
    return True

  if "." not in operand or " " in operand:
    return False
  operand_parts = operand.split(".")
  if not all(part.isidentifier() for part in operand_parts):
    return False

  has_dangerous_dunder_or_attr = any(
      utils.is_dunder_or_introspection_attr(part) for part in operand_parts
  )
  is_safe_terminal_metadata = operand_parts[
      -1
  ] in constants.SAFE_METADATA_ATTRIBUTES and not any(
      utils.is_dunder_or_introspection_attr(part) for part in operand_parts[:-1]
  )
  if has_dangerous_dunder_or_attr and not is_safe_terminal_metadata:
    return True

  has_exec_mod = any(
      part in constants.DANGEROUS_EXEC_MODULES for part in operand_parts[:-1]
  )
  return has_exec_mod and operand_parts[-1] in constants.DANGEROUS_CODE_NAMES


def is_benign_storage_arg(argument_value: str) -> bool:
  """Checks whether a string token in a PyTorch `storage` tuple is benign.

  Args:
    argument_value: String element from a PyTorch `('storage', ...)` tuple.

  Returns:
    True if `argument_value` is a safe storage parameter.
  """
  if is_potentially_dangerous_literal(argument_value):
    return False

  if (
      argument_value.isdigit()
      or argument_value in (
          "cpu",
          "cuda",
          "mps",
          "meta",
          "xpu",
          "hpu",
          "xla",
          "disk",
      )
      or argument_value.startswith(("cuda:", "xpu:", "hpu:", "mps:", "xla:"))
  ):
    return True

  return (
      symbol_classifier.classify_symbol(argument_value)
      == utils.Classification.SAFE
  )


def _strip_binary_bytes_repr(text: str) -> str:
  """Replaces hex-escaped byte literals in `picklemagic` logs with spaces."""
  return _BINARY_BYTES_HEX_RE.sub(" ", text) if "\\x" in text else text


def _parse_and_process_pattern(
    line: str,
    pattern: re.Pattern[str],
    register_item: Callable[..., None],
) -> bool:
  """Parses a `picklemagic` log line against `pattern` and registers symbols."""
  match = pattern.search(line)
  if not match:
    return False

  groups = match.groupdict()
  class_name = groups.get("class_name")
  method_name = groups.get("method_name")
  attr_name = groups.get("attr_name")
  module_name = groups.get("module_name")
  args = groups.get("args", "")
  kwargs = groups.get("kwargs", "")
  state = groups.get("state", "")

  if class_name:
    normalized_class = utils.normalize_corrupy_symbol(class_name)
    is_internal = normalized_class in constants.INTERNAL_FAKE_WARNING_CLASSES
    register_item(normalized_class)
    if method_name:
      register_item(
          method_name if is_internal else f"{normalized_class}.{method_name}"
      )

  if attr_name:
    register_item(attr_name)

  if module_name:
    register_item(module_name)

  combined_args = (args or state) + " " + kwargs
  if combined_args.strip():
    combined_args = _strip_binary_bytes_repr(combined_args)
    if "<" in combined_args:
      for class_reference in _CLASS_REF_LOG_RE.findall(combined_args):
        register_item(class_reference, allow_unknown=False)
      for object_reference in _OBJECT_REF_LOG_RE.findall(combined_args):
        register_item(object_reference, allow_unknown=False)

    is_risky_target = bool(class_name) and symbol_classifier.classify_symbol(
        class_name
    ) in (
        utils.Classification.UNSAFE,
        utils.Classification.SUSPICIOUS,
    )
    for regex_group in _COMBINED_ARGS_TOKEN_RE.findall(combined_args):
      for candidate_token in regex_group:
        candidate_token = candidate_token.strip(".")
        if candidate_token and not _HEX_TOKEN_PREFIX_RE.match(candidate_token):
          if is_risky_target or is_potentially_dangerous_literal(
              candidate_token
          ):
            register_item(candidate_token, allow_unknown=False)

  return True


def find_unsafe_inline_bytes_pattern(
    data: bytes | bytearray,
) -> tuple[utils.Classification, str] | None:
  """Returns the highest-severity inline code or dunder pattern in `data`.

  Args:
    data: Raw byte slice to inspect.

  Returns:
    A `(utils.Classification, matched_pattern)` tuple, or None if clean.
  """
  if len(data) < 5:
    return None

  normalized_data = _BYTES_WHITESPACE_NORMALIZE_RE.sub(
      b" ", bytes(data).lower()
  )

  for classification, patterns in (
      (utils.Classification.UNSAFE, constants.UNSAFE_INLINE_BYTE_PATTERNS),
      (
          utils.Classification.SUSPICIOUS,
          constants.SUSPICIOUS_INLINE_BYTE_PATTERNS,
      ),
  ):
    for pattern in patterns:
      if pattern in normalized_data:
        return classification, pattern.decode("ascii")

  return None


def scan_stream_range_for_unsafe_bytes(
    stream: Any, start: int, length: int
) -> tuple[utils.Classification, str] | None:
  """Scans `[start, start + length)` in `stream` in bounded chunks.

  Args:
    stream: Seekable binary stream containing the skipped byte payload.
    start: Starting byte offset of the payload in `stream`.
    length: Byte length of the payload to scan.

  Returns:
    A `(utils.Classification, matched_pattern)` tuple for the highest-severity
    pattern found across the range, or None if clean or unreadable.
  """
  original_pos = archives.get_stream_pos(stream)
  if original_pos is None:
    return utils.Classification.SUSPICIOUS, "unreadable_skipped_bytes"

  suspicious_match: tuple[utils.Classification, str] | None = None
  try:
    stream.seek(start)
    remaining = length
    overlap_tail = b""

    while remaining > 0:
      chunk = stream.read(min(remaining, constants.BINBYTES_SCAN_CHUNK_SIZE))
      if not chunk:
        break
      remaining -= len(chunk)

      window = overlap_tail + chunk
      match = find_unsafe_inline_bytes_pattern(window)
      if match is not None:
        if match[0] == utils.Classification.UNSAFE:
          return match
        if suspicious_match is None:
          suspicious_match = match

      overlap_tail = window[-constants.BINBYTES_SCAN_OVERLAP :]
  except (OSError, AttributeError, io.UnsupportedOperation):
    return utils.Classification.SUSPICIOUS, "unreadable_skipped_bytes"
  finally:
    archives.safe_seek(stream, original_pos)

  return suspicious_match


def _is_valid_dotted_log_symbol(symbol: str) -> bool:
  """Checks whether a symbol extracted from a log prefix is a valid dotted path."""
  if not symbol or not symbol.isascii():
    return False
  return symbol.replace(".", "").replace("_", "").isalnum()


def categorize_picklemagic(
    filtered_output: io.StringIO,
) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
  """Parses and categorizes `corrupy.picklemagic` warning log output.

  Args:
    filtered_output: Buffer containing warning lines captured from
      `picklemagic`.

  Returns:
    A 4-tuple of `(safe_results, unsafe_results, suspicious_results,
    unknown_results)` string sets.
  """
  results: dict[utils.Classification, Set[str]] = {
      utils.Classification.SAFE: set(),
      utils.Classification.UNSAFE: set(),
      utils.Classification.SUSPICIOUS: set(),
      utils.Classification.UNKNOWN: set(),
  }

  def register_item(
      item: str,
      *,
      allow_unknown: bool = True,
  ) -> None:
    classification = symbol_classifier.classify_symbol(item) if item else None
    if classification is not None and (
        allow_unknown or classification != utils.Classification.UNKNOWN
    ):
      results[classification].add(item)

  lines = filtered_output.getvalue().split("\n")
  for line in lines:
    if not line:
      continue

    clean_line = line.removeprefix("WARNING:picklemagic:")
    if clean_line.startswith("Safe module/class imported:"):
      full_name = clean_line.removeprefix("Safe module/class imported:").strip()
      if _is_valid_dotted_log_symbol(full_name):
        results[utils.Classification.SAFE].add(full_name)
        continue

    if clean_line.startswith("Unsafe module/class invoked:"):
      full_name = clean_line.removeprefix(
          "Unsafe module/class invoked:"
      ).strip()
      if _is_valid_dotted_log_symbol(full_name):
        cls = symbol_classifier.classify_symbol(full_name)
        if cls in (utils.Classification.SAFE, utils.Classification.SUSPICIOUS):
          results[cls].add(full_name)
        else:
          results[utils.Classification.UNSAFE].add(full_name)
          if "." in full_name:
            results[utils.Classification.UNSAFE].add(full_name.split(".", 1)[0])
        continue

    if clean_line.startswith((
        "Unsafe inline payload detected:",
        "Suspicious inline payload detected:",
    )):
      cls = (
          utils.Classification.UNSAFE
          if clean_line.startswith("Unsafe")
          else utils.Classification.SUSPICIOUS
      )
      if matched_pattern := clean_line.partition(":")[2].strip():
        results[cls].add(matched_pattern)
      continue

    if clean_line.startswith("Unknown module/class imported:"):
      full_name = clean_line.removeprefix(
          "Unknown module/class imported:"
      ).strip()
      if _is_valid_dotted_log_symbol(full_name):
        register_item(full_name)
        continue

    for keyword, pattern in PICKLEMAGIC_PATTERNS:
      if keyword in line and _parse_and_process_pattern(
          line,
          pattern,
          register_item,
      ):
        break

  categorized_results = (
      results[utils.Classification.SAFE],
      results[utils.Classification.UNSAFE],
      results[utils.Classification.SUSPICIOUS],
      results[utils.Classification.UNKNOWN],
  )
  return categorized_results
