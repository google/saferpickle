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

"""Sandboxed unpickler subclass and thread-safe picklemagic log capture."""

import contextlib
import io
import itertools
import logging as std_logging
import pickle
import struct
import threading
from typing import Any, IO, Iterator, Optional, Set

from absl import logging
from third_party.corrupy import picklemagic
from lib import archives
from lib import config
from lib import constants
from lib import picklemagic_parser
from lib import symbol_classifier
from lib import utils


def _decode_bytes_or_str(value: Any) -> str | None:
  """Decodes `bytes` as UTF-8 or returns `value` if already a `str`."""
  if isinstance(value, bytes):
    return value.decode("utf-8", errors="ignore")
  if isinstance(value, str):
    return value
  return None


def _format_symbol_name(module: str, name: str) -> str:
  """Joins non-empty `module` and `name` tokens into a qualified symbol."""
  if module and name:
    return f"{module}.{name}"
  return module or name


def _is_fake_class_type(obj: Any) -> bool:
  """Checks whether `obj` is a `picklemagic.FakeClassType` or `FakeClass` subclass."""
  return isinstance(obj, picklemagic.FakeClassType) or (
      isinstance(obj, type) and issubclass(obj, picklemagic.FakeClass)
  )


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

  add = append

  def update(self, values: Any) -> None:
    """Records updated dictionary or iterable entries on the fake instance."""
    if isinstance(values, dict):
      for key, val in values.items():
        self.__dict__[str(key)] = val
    else:
      self.__dict__.setdefault("_list_items", []).extend(values)


class SaferUnpickler(picklemagic.SafeUnpickler):
  """Subclass of SafeUnpickler to optimize state checking during BUILD."""

  def __init__(self, file: Any, *args: Any, **kwargs: Any) -> None:
    """Initializes `SaferUnpickler` with CRLF normalization and fast byte loaders.

    Args:
      file: Binary file-like stream containing pickle bytecode.
      *args: Additional positional arguments forwarded to `SafeUnpickler`.
      **kwargs: Additional keyword arguments forwarded to `SafeUnpickler`.
    """
    kwargs.setdefault("encoding", "latin1")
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

    full_name = _format_symbol_name(module, name)
    cls_verdict, _ = symbol_classifier.classify_symbol_with_config(
        full_name, config.get_allow_list(), config.get_deny_list()
    )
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
      decoded = _decode_bytes_or_str(raw_value)
      pid_str = decoded if decoded is not None else str(raw_value)
      clean_str = pid_str.replace("\r", "\\r").replace("\n", "\\n")
      if picklemagic_parser.is_potentially_dangerous_literal(pid_str):
        pm_logger.warning("Unsafe module/class invoked: %s", clean_str)
      elif not (
          check_benign_storage
          and picklemagic_parser.is_benign_storage_arg(pid_str)
      ):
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
      storage_cls = self.class_factory("Storage", "torch")
      setattr(storage_cls, "_is_safe_symbol", True)
      return storage_cls()

    _log_pid(pid)
    return self.class_factory("PersistentObject", "persistent_id")()

  def _state_has_dangerous_keys(self, state: Any) -> bool:
    """Checks whether a `BUILD` state payload overwrites dangerous attributes."""
    dicts_to_check = []
    visited_ids = set()

    def _mark_visited(obj: Any) -> bool:
      """Marks `obj` visited by `id()`, returning False if already seen."""
      obj_id = id(obj)
      if obj_id in visited_ids:
        return False
      visited_ids.add(obj_id)
      return True

    def _extract_key_value_pairs(sequence_candidate: Any) -> None:
      """Recursively extracts `(key, value)` pairs from nested sequences."""
      if isinstance(sequence_candidate, (dict, picklemagic.FakeClass)):
        _add_candidate_dict(sequence_candidate)
        return
      if not isinstance(
          sequence_candidate, (list, tuple, set, frozenset)
      ) or not _mark_visited(sequence_candidate):
        return

      if (
          isinstance(sequence_candidate, (list, tuple))
          and len(sequence_candidate) == 2
          and isinstance(sequence_candidate[0], (str, bytes))
      ):
        dicts_to_check.append({sequence_candidate[0]: sequence_candidate[1]})
        return
      for element in sequence_candidate:
        _extract_key_value_pairs(element)

    def _add_candidate_dict(candidate: Any) -> None:
      """Extracts attribute dicts from `candidate` into `dicts_to_check`."""
      if isinstance(candidate, dict):
        if _mark_visited(candidate):
          dicts_to_check.append(candidate)
        return
      if not isinstance(candidate, picklemagic.FakeClass) or not _mark_visited(
          candidate
      ):
        return

      candidate_dict = getattr(candidate, "__dict__", None)
      if not isinstance(candidate_dict, dict):
        return

      filtered_attributes = {
          attribute_key: attribute_value
          for attribute_key, attribute_value in candidate_dict.items()
          if attribute_key not in constants.FAKE_CLASS_INTERNAL_ATTRIBUTES
      }
      dicts_to_check.append(filtered_attributes)

      for keyword_attr_name in ("_new_kwargs", "_kwargs"):
        keyword_dict = candidate_dict.get(keyword_attr_name)
        if isinstance(keyword_dict, dict):
          _add_candidate_dict(keyword_dict)

      for positional_attr_name in ("_new_args", "_args"):
        positional_args = candidate_dict.get(positional_attr_name)
        if isinstance(positional_args, (list, tuple)):
          for positional_arg in positional_args:
            _extract_key_value_pairs(positional_arg)

      list_items = candidate_dict.get("_list_items")
      if isinstance(list_items, (list, tuple)):
        _extract_key_value_pairs(list_items)

    if isinstance(state, tuple):
      for tuple_item in state:
        _add_candidate_dict(tuple_item)
    else:
      _add_candidate_dict(state)

    for state_dict in dicts_to_check:
      for key, val in state_dict.items():
        key_str = _decode_bytes_or_str(key)
        if key_str == "__dict__":
          if not isinstance(val, (dict, picklemagic.FakeClass)):
            return True
          _add_candidate_dict(val)
          continue
        if key_str in constants.DANGEROUS_BUILD_STATE_KEYS or (
            isinstance(key_str, str)
            and utils.is_dunder_or_introspection_attr(key_str)
            and key_str not in constants.SAFE_METADATA_ATTRIBUTES
        ):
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
      if self._is_functools_partial_instance(inst):
        if not self._is_valid_partial_setstate(
            state, visited_object_ids={id(inst)}
        ):
          is_blocked = True
        else:
          self.stack.pop()
          inst.__dict__["_setstate_args"] = state
          return
      elif self._state_has_dangerous_keys(state):
        is_blocked = True
      else:
        if inst is not None:
          self._inspect_callable_byte_args(inst, state)

        if _is_fake_class_type(inst) or self._state_contains_fake_class(
            state, only_suspicious=True
        ):
          is_blocked = True
        elif type(inst).__dict__.get(
            "_is_safe_symbol", False
        ) and not self._state_contains_fake_class(state):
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

    if isinstance(state, picklemagic.FakeClass) and isinstance(
        inst, picklemagic.FakeClass
    ):
      self.stack.pop()
      for attr_key, attr_val in state.__dict__.items():
        if attr_key not in constants.FAKE_CLASS_INTERNAL_ATTRIBUTES:
          inst.__dict__[attr_key] = attr_val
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

  @staticmethod
  def _is_sandbox_callable(target: Any) -> bool:
    """Checks whether `target` is a sandboxed `FakeClass` callable or type."""
    return isinstance(target, picklemagic.FakeClass) or _is_fake_class_type(
        target
    )

  @staticmethod
  def _is_functools_partial_type(candidate: Any) -> bool:
    """Checks whether `candidate` is the sandbox `functools.partial` class."""
    candidate_type = type(candidate)
    if candidate_type is not picklemagic.FakeClassType:
      return False
    return (
        getattr(candidate, "__module__", "") == "functools"
        and getattr(candidate, "__name__", "") == "partial"
    )

  @staticmethod
  def _is_functools_partial_instance(candidate: Any) -> bool:
    """Checks whether `candidate` is a sandbox `functools.partial` instance."""
    candidate_type = type(candidate)
    if candidate_type is picklemagic.FakeClassType:
      return False
    if not isinstance(candidate, picklemagic.FakeClass):
      return False
    return (
        candidate.__class__.__module__ == "functools"
        and candidate.__class__.__name__ == "partial"
    )

  @staticmethod
  def _has_dangerous_partial_kwds(kwds: Any) -> bool:
    """Checks whether a `functools.partial` keyword dict has invalid keys."""
    if not isinstance(kwds, dict):
      return True

    for kw_key in kwds:
      kw_key_str = _decode_bytes_or_str(kw_key)
      if kw_key_str is None:
        return True
      if utils.is_dunder_or_introspection_attr(kw_key_str):
        return True

    return False

  def _is_safe_partial_target(
      self,
      target: Any,
      visited_object_ids: set[int] | None = None,
      *,
      only_suspicious: bool = False,
      inspection_depth: int = 0,
      allow_list: Optional[frozenset[str]] = None,
      deny_list: Optional[frozenset[str]] = None,
  ) -> bool:
    """Checks whether `target` is an explicitly safe `functools.partial` target.

    Args:
      target: Wrapped callable argument at index 0 of `functools.partial`.
      visited_object_ids: Set of already-visited `id(obj)` integers.
      only_suspicious: Passed through when inspecting bound argument values.
      inspection_depth: Current recursion depth within the object graph.
      allow_list: Optional cached allow-list symbol prefixes.
      deny_list: Optional cached deny-list symbol prefixes.

    Returns:
      True if `target` is safe to wrap in `functools.partial`.
    """
    if inspection_depth > 64:
      return False

    if visited_object_ids is None:
      visited_object_ids = set()

    target_type = type(target)
    if target_type is picklemagic.FakeClassType and target.__dict__.get(
        "_is_safe_symbol", False
    ):
      return not self._state_contains_fake_class(
          target,
          visited_object_ids,
          only_suspicious,
          inspection_depth + 1,
          allow_list,
          deny_list,
      )

    if self._is_functools_partial_instance(target):
      target_id = id(target)
      if target_id in visited_object_ids:
        return False

      next_visited = set(visited_object_ids)
      next_visited.add(target_id)
      return not self._partial_instance_has_unsafe_state(
          target,
          next_visited,
          only_suspicious=only_suspicious,
          inspection_depth=inspection_depth + 1,
          allow_list=allow_list,
          deny_list=deny_list,
      )

    return False

  def _is_valid_partial_setstate(
      self,
      state: Any,
      visited_object_ids: set[int] | None = None,
      *,
      only_suspicious: bool = True,
      inspection_depth: int = 0,
      allow_list: Optional[frozenset[str]] = None,
      deny_list: Optional[frozenset[str]] = None,
  ) -> bool:
    """Validates a `BUILD` state tuple for `functools.partial.__setstate__`.

    Args:
      state: State payload passed to `BUILD` or stored in `_setstate_args`.
      visited_object_ids: Set of already-visited `id(obj)` integers.
      only_suspicious: Passed through when inspecting bound argument values.
      inspection_depth: Current recursion depth within the object graph.
      allow_list: Optional cached allow-list symbol prefixes.
      deny_list: Optional cached deny-list symbol prefixes.

    Returns:
      True if `state` is a valid and safe `functools.partial` state tuple.
    """
    if not isinstance(state, tuple) or len(state) != 4:
      return False

    if visited_object_ids is None:
      visited_object_ids = set()

    state_func, state_args, state_kwds, state_namespace = state
    if not isinstance(state_args, tuple):
      return False
    if state_kwds is not None and self._has_dangerous_partial_kwds(state_kwds):
      return False
    if state_namespace is not None:
      if not isinstance(state_namespace, dict):
        return False
      if self._state_has_dangerous_keys(state_namespace):
        return False

    if not self._is_safe_partial_target(
        state_func,
        visited_object_ids,
        only_suspicious=only_suspicious,
        inspection_depth=inspection_depth + 1,
        allow_list=allow_list,
        deny_list=deny_list,
    ):
      return False

    for state_component in (state_args, state_kwds, state_namespace):
      if state_component is not None and self._state_contains_fake_class(
          state_component,
          visited_object_ids,
          only_suspicious,
          inspection_depth + 1,
          allow_list,
          deny_list,
      ):
        return False

    return True

  def _has_invalid_partial_construction_args(
      self,
      args: Any,
      kwargs: Any = None,
      *,
      visited_object_ids: set[int] | None = None,
      only_suspicious: bool = True,
      inspection_depth: int = 0,
      allow_list: Optional[frozenset[str]] = None,
      deny_list: Optional[frozenset[str]] = None,
  ) -> bool:
    """Checks whether construction arguments for `functools.partial` are unsafe."""
    if not isinstance(args, tuple) or not args:
      return True

    if not self._is_safe_partial_target(
        args[0],
        visited_object_ids,
        only_suspicious=only_suspicious,
        inspection_depth=inspection_depth,
        allow_list=allow_list,
        deny_list=deny_list,
    ):
      return True

    if len(args) > 1 and self._state_contains_fake_class(
        args[1:],
        visited_object_ids,
        only_suspicious,
        inspection_depth,
        allow_list,
        deny_list,
    ):
      return True

    if kwargs is not None:
      if self._has_dangerous_partial_kwds(kwargs):
        return True
      if self._state_contains_fake_class(
          kwargs,
          visited_object_ids,
          only_suspicious,
          inspection_depth,
          allow_list,
          deny_list,
      ):
        return True

    return False

  def _partial_instance_has_unsafe_state(
      self,
      partial_inst: Any,
      visited_object_ids: set[int],
      *,
      only_suspicious: bool,
      inspection_depth: int,
      allow_list: Optional[frozenset[str]] = None,
      deny_list: Optional[frozenset[str]] = None,
  ) -> bool:
    """Checks whether a sandbox `functools.partial` instance holds unsafe state."""
    effective_deny_list = (
        deny_list if deny_list is not None else config.get_deny_list()
    )
    if utils.matches_symbol_prefix_list(
        "functools.partial", effective_deny_list
    ):
      return True

    inst_dict = getattr(partial_inst, "__dict__", None)
    if not isinstance(inst_dict, dict):
      return True

    next_depth = inspection_depth + 1
    has_verified_target = False
    if "_new_args" in inst_dict:
      if self._has_invalid_partial_construction_args(
          inst_dict["_new_args"],
          visited_object_ids=visited_object_ids,
          only_suspicious=only_suspicious,
          inspection_depth=next_depth,
          allow_list=allow_list,
          deny_list=effective_deny_list,
      ):
        return True
      has_verified_target = True

    if "_setstate_args" in inst_dict:
      if not self._is_valid_partial_setstate(
          inst_dict["_setstate_args"],
          visited_object_ids,
          only_suspicious=only_suspicious,
          inspection_depth=next_depth,
          allow_list=allow_list,
          deny_list=effective_deny_list,
      ):
        return True
      has_verified_target = True

    if not has_verified_target:
      return True

    values_to_scan = []
    for kw_attr_name in ("_new_kwargs", "_kwargs"):
      kw_dict = inst_dict.get(kw_attr_name)
      if kw_dict is not None:
        if self._has_dangerous_partial_kwds(kw_dict):
          return True
        values_to_scan.append(kw_dict)

    for seq_attr_name in ("_args", "_list_items"):
      seq_value = inst_dict.get(seq_attr_name)
      if seq_value:
        values_to_scan.append(seq_value)

    user_state = {
        attr_key: attr_val
        for attr_key, attr_val in inst_dict.items()
        if attr_key not in constants.FAKE_CLASS_INTERNAL_ATTRIBUTES
    }
    if user_state:
      if self._state_has_dangerous_keys(user_state):
        return True
      values_to_scan.append(user_state)

    for value in values_to_scan:
      if self._state_contains_fake_class(
          value,
          visited_object_ids,
          only_suspicious,
          next_depth,
          allow_list,
          effective_deny_list,
      ):
        return True

    return False

  @classmethod
  def _is_reconstructor_partial_call(cls, func: Any, args: Any) -> bool:
    """Checks if `func(args)` invokes `copyreg._reconstructor` on `partial`."""
    func_type = type(func)
    if func_type is not picklemagic.FakeClassType:
      return False
    if getattr(func, "__module__", "") not in ("copyreg", "copy_reg"):
      return False
    if getattr(func, "__name__", "") != "_reconstructor":
      return False
    if not isinstance(args, (tuple, list)) or len(args) < 2:
      return False
    return cls._is_functools_partial_type(args[1])

  def load_reduce(self, *unused_args: Any) -> None:
    """Executes `REDUCE` in the sandbox, flagging suspicious args and caching safe calls.

    Args:
      *unused_args: Unused dispatch arguments passed by the unpickler loop.
    """
    stack = self.stack
    args = stack.pop()
    func = stack[-1]

    if not self._is_sandbox_callable(
        func
    ) or self._is_functools_partial_instance(func):
      self.has_blocked_unsafe_build_instr = True
      stack[-1] = self.class_factory("failed_reduce", "picklemagic")()
      return

    if self._is_functools_partial_type(
        func
    ) and self._has_invalid_partial_construction_args(args):
      self.has_blocked_unsafe_build_instr = True

    if self._is_reconstructor_partial_call(func, args):
      self.has_blocked_unsafe_build_instr = True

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

  def _is_blocked_instantiation(
      self, target: Any, args: Any, kwargs: Any = None
  ) -> bool:
    """Checks whether an `INST`/`OBJ`/`NEWOBJ` call violates sandbox rules."""
    if not self._is_sandbox_callable(target):
      return True
    if self._is_functools_partial_instance(target):
      return True

    args_tuple = tuple(args) if isinstance(args, list) else args
    if self._is_reconstructor_partial_call(target, args_tuple):
      return True
    if self._is_functools_partial_type(
        target
    ) and self._has_invalid_partial_construction_args(args_tuple, kwargs):
      return True
    if self._state_contains_fake_class(args, only_suspicious=True):
      return True
    if kwargs is not None and self._state_contains_fake_class(
        kwargs, only_suspicious=True
    ):
      return True
    return False

  def _instantiate(self, klass: Any, args: Any) -> None:
    """Instantiates `klass` for `INST`/`OBJ` opcodes after sandbox validation."""
    self._inspect_callable_byte_args(klass, args)
    if self._is_blocked_instantiation(klass, args):
      self.has_blocked_unsafe_build_instr = True
      self.stack.append(
          self.class_factory("failed_instantiate", "picklemagic")()
      )
      return
    super()._instantiate(klass, args)

  def _instantiate_newobj(
      self, cls: Any, args: Any, kwargs: Any = None
  ) -> None:
    """Handles `NEWOBJ` and `NEWOBJ_EX` opcodes after sandbox validation."""
    self._inspect_callable_byte_args(cls, args, kwargs)
    if self._is_blocked_instantiation(cls, args, kwargs):
      self.has_blocked_unsafe_build_instr = True
      self.stack.append(self.class_factory("failed_newobj", "picklemagic")())
      return
    super()._instantiate_newobj(cls, args, kwargs)

  def _read_exact(self, length: int) -> bytes:
    """Reads `length` bytes from stream or raises `EOFError` if truncated."""
    data = self.read(length)
    if len(data) != length:
      raise EOFError("Truncated binary payload in pickle stream")
    return data

  @staticmethod
  def _seek_ahead(stream: Any, length: int) -> Optional[int]:
    """Advances seekable `stream` by `length` bytes and returns start offset."""
    if not archives.is_seekable_stream(stream):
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
    """Reads small byte payloads or skips large ones on seekable streams."""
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

    data = self._read_exact(length)
    self.append(bytearray(data) if as_bytearray else data)

  def _load_binstring_fast(self, *unused_args: Any) -> None:
    """Loads a 4-byte signed-length `BINSTRING` payload, skipping large tails."""
    (length,) = struct.unpack("<i", self._read_exact(4))
    if length < 0:
      raise pickle.UnpicklingError("BINSTRING count < 0")
    threshold = constants.BINBYTES_SKIP_THRESHOLD
    if length > threshold:
      prefix = self._read_exact(threshold)
      tail = length - threshold
      unframer = getattr(self, "_unframer", None)
      current_frame = getattr(unframer, "current_frame", None)
      target_stream = (
          current_frame if current_frame is not None else self._raw_stream
      )
      if tail <= threshold or self._seek_ahead(target_stream, tail) is None:
        self._read_exact(tail)
      self.append(self._decode_string(prefix))
      return

    data = self._read_exact(length)
    self.append(self._decode_string(data))

  def _load_binbytes_fast(self, *unused_args: Any) -> None:
    """Dispatches `BINBYTES` using a 4-byte unsigned little-endian length."""
    self._skip_or_read_bytes(struct.unpack("<I", self._read_exact(4))[0])

  def _load_binbytes8_fast(self, *unused_args: Any) -> None:
    """Dispatches `BINBYTES8` using an 8-byte unsigned little-endian length."""
    self._skip_or_read_bytes(struct.unpack("<Q", self._read_exact(8))[0])

  def _load_bytearray8_fast(self, *unused_args: Any) -> None:
    """Dispatches `BYTEARRAY8` using an 8-byte unsigned little-endian length."""
    self._skip_or_read_bytes(
        struct.unpack("<Q", self._read_exact(8))[0], as_bytearray=True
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

    symbol = _format_symbol_name(module_name, attr_name)
    classification = symbol_classifier.classify_symbol(symbol)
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
      self._scanned_span_cache[span] = (
          picklemagic_parser.scan_stream_range_for_unsafe_bytes(
              self._raw_stream, span[0], span[1]
          )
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
          map(
              picklemagic_parser.find_unsafe_inline_bytes_pattern,
              inline_buffers,
          ),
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

  def _state_contains_fake_class(  # pyrefly: ignore[bad-override]
      self,
      object_to_inspect: Any,
      visited_object_ids: Optional[Set[int]] = None,
      only_suspicious: bool = False,
      inspection_depth: int = 0,
      allow_list: Optional[frozenset[str]] = None,
      deny_list: Optional[frozenset[str]] = None,
  ) -> bool:
    """Recursively inspects an object graph for `FakeClass` instances or types."""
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
    if allow_list is None:
      allow_list = config.get_allow_list()
    if deny_list is None:
      deny_list = config.get_deny_list()

    current_object_id = id(object_to_inspect)
    if current_object_id in visited_object_ids:
      return False
    visited_object_ids.add(current_object_id)

    if object_type.__dict__.get("_is_safe_symbol", False):
      inst_dict = getattr(object_to_inspect, "__dict__", None)
      if isinstance(inst_dict, dict):
        return self._state_contains_fake_class(
            inst_dict,
            visited_object_ids,
            only_suspicious,
            inspection_depth + 1,
            allow_list,
            deny_list,
        )
      return False

    if (
        object_type is picklemagic.FakeClassType
        and object_to_inspect.__dict__.get("_is_safe_symbol", False)
    ):
      for attribute_key, attribute_value in object_to_inspect.__dict__.items():
        if attribute_key.startswith("_"):
          continue
        if self._state_contains_fake_class(
            attribute_value,
            visited_object_ids,
            only_suspicious,
            inspection_depth + 1,
            allow_list,
            deny_list,
        ):
          return True
      return False

    if self._is_sandbox_callable(object_to_inspect):
      if self._is_functools_partial_instance(object_to_inspect):
        return self._partial_instance_has_unsafe_state(
            object_to_inspect,
            visited_object_ids,
            only_suspicious=only_suspicious,
            inspection_depth=inspection_depth,
            allow_list=allow_list,
            deny_list=deny_list,
        )

      is_fake_instance = isinstance(object_to_inspect, picklemagic.FakeClass)
      if is_fake_instance:
        module_name = object_to_inspect.__class__.__module__
        attribute_name = object_to_inspect.__class__.__name__
      else:
        module_name = getattr(object_to_inspect, "__module__", "")
        attribute_name = getattr(object_to_inspect, "__name__", "")

      full_symbol_name = _format_symbol_name(module_name, attribute_name)
      if not full_symbol_name or module_name == "picklemagic":
        return True
      if utils.is_self_protected_symbol(full_symbol_name):
        return True

      cls_verdict, is_allowlisted = (
          symbol_classifier.classify_symbol_with_config(
              full_symbol_name, allow_list, deny_list
          )
      )
      if cls_verdict in (
          utils.Classification.UNSAFE,
          utils.Classification.SUSPICIOUS,
      ):
        return True
      if cls_verdict == utils.Classification.SAFE:
        if not is_fake_instance:
          return False
        if not is_allowlisted and not only_suspicious:
          return True
      elif not only_suspicious:
        return True

    if isinstance(object_to_inspect, (list, tuple, set, frozenset)):
      return any(
          self._state_contains_fake_class(
              element,
              visited_object_ids,
              only_suspicious,
              inspection_depth + 1,
              allow_list,
              deny_list,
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
              allow_list,
              deny_list,
          )
          or self._state_contains_fake_class(
              dict_value,
              visited_object_ids,
              only_suspicious,
              inspection_depth + 1,
              allow_list,
              deny_list,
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
          allow_list,
          deny_list,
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
            allow_list=allow_list,
            deny_list=deny_list,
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
  was_unsafe_build_blocked = False
  has_scan_error = False

  original_pos = archives.get_stream_pos(pickle_bytes)
  normalized_input = archives.ensure_seekable_stream(pickle_bytes)
  if isinstance(normalized_input, (bytes, bytearray, memoryview)):
    pickle_stream: Any = io.BytesIO(normalized_input)
  else:
    pickle_stream = normalized_input

  try:
    with _PICKLEMAGIC_LOG_CAPTURE.capture(picklemagic_output):
      try:
        while True:
          frame_start = archives.get_stream_pos(pickle_stream)
          bound_warning_cls = type(
              "_BoundSaferFakeWarning",
              (_SaferFakeWarning,),
              {"unpickler": None, "__module__": "corrupy.picklemagic"},
          )
          factory = picklemagic.FakeClassFactory([], bound_warning_cls)
          unpickler = SaferUnpickler(
              pickle_stream,
              class_factory=factory,
          )
          setattr(bound_warning_cls, "unpickler", unpickler)
          try:
            unpickler.load()
          finally:
            if getattr(unpickler, "has_blocked_unsafe_build_instr", False):
              was_unsafe_build_blocked = True

          after_pos = archives.get_stream_pos(pickle_stream)
          unframer = getattr(unpickler, "_unframer", None)
          current_frame = getattr(unframer, "current_frame", None)
          if isinstance(current_frame, io.BytesIO) and after_pos is not None:
            frame_pos = current_frame.tell()
            current_frame.seek(0, io.SEEK_END)
            unread_in_frame = current_frame.tell() - frame_pos
            if unread_in_frame > 0:
              after_pos = max(frame_start or 0, after_pos - unread_in_frame)
              archives.safe_seek(pickle_stream, after_pos)

          if (
              frame_start is None
              or after_pos is None
              or after_pos <= frame_start
          ):
            break

          peeked = archives.peek_bytes(pickle_stream, 1024)
          stripped = peeked.lstrip(b"\x00\n\r ")
          if not stripped or stripped.startswith(b"000"):
            break

          next_pos = after_pos + (len(peeked) - len(stripped))
          archives.safe_seek(pickle_stream, next_pos)
          if not archives.is_pickle_file(pickle_stream, check_magic_bytes=True):
            break
      except Exception as e:  # pylint: disable=broad-exception-caught
        logging.warning("Sandbox unpickling failed: %s", e)
        has_scan_error = True
  finally:
    archives.safe_seek(pickle_bytes, original_pos)

  return picklemagic_output, was_unsafe_build_blocked, has_scan_error
