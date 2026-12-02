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

"""Live `sys.modules` MRO and bytecode inspection for approved roots."""

import collections
import dataclasses
import functools
import inspect
import sys
import types
from typing import Any, Mapping, Sequence

from lib import constants
from lib import utils


def resolve_dotted_path_in_sys_modules(dotted_path: str) -> Any | None:
  """Resolves a dotted module or attribute path from `sys.modules`."""
  if (loaded_module := sys.modules.get(dotted_path)) is not None:
    return loaded_module

  path_parts = dotted_path.split(".")
  current_obj: Any = sys.modules.get(path_parts[0])
  for attribute_name in path_parts[1:]:
    if current_obj is None:
      return None
    current_obj = getattr(current_obj, attribute_name, None)

  return current_obj


@functools.lru_cache(maxsize=32)
def _resolve_approved_base_classes(
    loaded_specs: tuple[str, ...],
) -> tuple[type[Any], ...]:
  """Resolves approved base classes for the given loaded module specs."""
  bases = (dict, list, tuple, set, frozenset, int, float, str, bytes, bool)
  resolved = tuple(
      cls
      for spec in loaded_specs
      if isinstance(cls := resolve_dotted_path_in_sys_modules(spec), type)
  )
  return bases + resolved


def get_all_active_approved_base_classes() -> tuple[type[Any], ...]:
  """Resolves active approved base classes currently loaded in `sys.modules`.

  Combines safe Python builtin primitive and container types with any class
  specifications in `constants.ALL_BASE_CLASS_SPECS` whose owning modules are
  currently loaded in `sys.modules`, without importing new modules.

  Returns:
    A tuple of resolved `type` objects representing approved base classes.
  """
  loaded_specs = tuple(
      spec
      for spec in constants.ALL_BASE_CLASS_SPECS
      if spec.rsplit(".", 1)[0] in sys.modules
  )
  return _resolve_approved_base_classes(loaded_specs)


def _is_compiled_callable(obj: Any) -> bool:
  """Checks whether `obj` is a built-in C or Cython callable/descriptor."""
  if isinstance(obj, constants.COMPILED_CALLABLE_TYPES):
    return True
  obj_type = type(obj)
  if obj_type.__name__.startswith("cython_function_or_method"):
    return True
  type_root = (getattr(obj_type, "__module__", "") or "").split(".")[0]
  is_non_heap_c_type = not bool(
      getattr(obj_type, "__flags__", constants.PY_TPFLAGS_HEAPTYPE)
      & constants.PY_TPFLAGS_HEAPTYPE
  )
  return (
      is_non_heap_c_type
      and type_root in constants.APPROVED_ROOT_PACKAGES
      and type_root not in constants.RESTRICTED_APPROVED_ROOTS
  )


def _collect_referenced_code_names(
    code_object: types.CodeType,
) -> frozenset[str]:
  """Collects `co_names` across `code_object` and nested `CodeType` constants."""
  referenced_names: set[str] = set()
  code_stack = [code_object]
  while code_stack:
    cur_code = code_stack.pop()
    referenced_names.update(cur_code.co_names)
    for const in cur_code.co_consts:
      if isinstance(const, types.CodeType):
        code_stack.append(const)

  return frozenset(referenced_names)


def _seed_bytecode_worklist(
    unwrapped: types.FunctionType,
    referenced_names: frozenset[str],
    owner_ancestors: Sequence[type[Any]],
) -> collections.deque[tuple[Any, str, Sequence[type[Any]]]]:
  """Seeds the bytecode inspection worklist from globals, closures, and MRO."""
  worklist: collections.deque[tuple[Any, str, Sequence[type[Any]]]] = (
      collections.deque()
  )
  fn_globals = getattr(unwrapped, "__globals__", None)
  for name in referenced_names:
    if isinstance(fn_globals, Mapping) and name in fn_globals:
      worklist.append((fn_globals[name], "", owner_ancestors))
    for anc in owner_ancestors:
      member = anc.__dict__.get(name)
      if member is None:
        continue
      anc_mod = getattr(anc, "__module__", "") or ""
      if isinstance(member, property):
        for accessor in (member.fget, member.fset, member.fdel):
          if accessor is not None:
            worklist.append((accessor, anc_mod, owner_ancestors))
      else:
        worklist.append((member, anc_mod, owner_ancestors))

  for cell in getattr(unwrapped, "__closure__", None) or ():
    try:
      worklist.append((cell.cell_contents, "", owner_ancestors))
    except ValueError:
      continue

  defaults = tuple(getattr(unwrapped, "__defaults__", None) or ()) + tuple(
      (getattr(unwrapped, "__kwdefaults__", None) or {}).values()
  )
  for default_val in defaults:
    worklist.append((default_val, "", owner_ancestors))

  return worklist


def _is_dangerous_referenced_module(
    module_obj: types.ModuleType,
    referenced_names: frozenset[str],
    *,
    is_restricted: bool,
) -> bool:
  """Checks whether a referenced `ModuleType` exposes dangerous attributes."""
  mod_name = getattr(module_obj, "__name__", "") or ""
  mod_root = mod_name.split(".")[0]
  return (
      mod_root in constants.UNSAFE_ROOT_PACKAGES
      or utils.is_unsafe_class_path(mod_name)
      or mod_name in constants.SUSPICIOUS_STRINGS
      or (
          is_restricted
          and mod_root not in constants.SAFE_RESTRICTED_STDLIB_ROOTS
      )
      or any(
          utils.is_unsafe_class_path(f"{mod_name}.{attr}")
          or f"{mod_name}.{attr}" in constants.SUSPICIOUS_STRINGS
          for attr in referenced_names
      )
  )


def _inspect_referenced_class(
    target_cls: type[Any],
    target_mod: str,
    target_ancs: Sequence[type[Any]],
    referenced_names: frozenset[str],
    approved_bases: tuple[type[Any], ...],
    seen_ids: set[Any],
    worklist: collections.deque[tuple[Any, str, Sequence[type[Any]]]],
) -> bool:
  """Checks a referenced helper `type` MRO and enqueues relevant class members."""
  target_root = target_mod.split(".")[0] if target_mod else ""
  if (
      (target_root in ("builtins", "__builtin__") and target_cls is not type)
      or issubclass(target_cls, BaseException)
      or target_cls in approved_bases
      or target_cls in target_ancs
      or target_mod == "collections.abc"
  ):
    return False
  if target_root not in constants.APPROVED_ROOT_PACKAGES:
    return True

  cls_ancs = tuple(
      anc
      for anc in target_cls.__mro__
      if anc is not object and anc not in approved_bases
  )
  for cls_anc in cls_ancs:
    cls_mod = getattr(cls_anc, "__module__", "") or target_mod
    if ("anc", id(cls_anc)) not in seen_ids:
      seen_ids.add(("anc", id(cls_anc)))
      cls_qual = getattr(cls_anc, "__qualname__", cls_anc.__name__)
      if utils.is_unsafe_class_path(f"{cls_mod}.{cls_qual}"):
        return True
    for member_name, member in cls_anc.__dict__.items():
      is_relevant = (
          member_name in referenced_names
          or member_name in constants.UNPICKLE_LIFECYCLE_HOOKS
          or member_name == "__call__"
      )
      member_key = ("mem", id(cls_anc), member_name)
      if is_relevant and member_key not in seen_ids:
        seen_ids.add(member_key)
        if isinstance(member, property):
          for accessor in (member.fget, member.fset, member.fdel):
            if accessor is not None:
              worklist.append((accessor, cls_mod, cls_ancs))
        else:
          worklist.append((member, cls_mod, cls_ancs))

  return False


def _unwrap_callable(func: Any) -> Any:
  """Unwraps `staticmethod`/`classmethod` descriptors and function wrappers."""
  if isinstance(func, (staticmethod, classmethod)):
    func = func.__func__
  try:
    return inspect.unwrap(func)
  except (TypeError, ValueError):
    return func


def _callable_has_dangerous_bytecode(
    func: Any,
    *,
    owner_ancestors: Sequence[type[Any]] = (),
    is_restricted: bool = False,
    require_setattr: bool = False,
    depth: int = 0,
    visited_ids: set[Any] | None = None,
) -> bool:
  """Checks a Python function's bytecode, globals, closures, and helpers."""
  unwrapped = _unwrap_callable(func)

  code_object = getattr(unwrapped, "__code__", None)
  if not isinstance(unwrapped, types.FunctionType) or not isinstance(
      code_object, types.CodeType
  ):
    return True

  referenced_names = _collect_referenced_code_names(code_object)
  if referenced_names & constants.DANGEROUS_CODE_NAMES:
    return True
  if require_setattr and not ({"object", "__setattr__"} <= referenced_names):
    return True

  approved_bases = get_all_active_approved_base_classes()
  seen_ids = visited_ids if visited_ids is not None else {id(unwrapped)}
  worklist = _seed_bytecode_worklist(
      unwrapped, referenced_names, owner_ancestors
  )

  while worklist:
    target, fallback_mod, target_ancs = worklist.popleft()
    target_unwrapped = _unwrap_callable(target)

    if isinstance(target_unwrapped, types.ModuleType):
      if _is_dangerous_referenced_module(
          target_unwrapped, referenced_names, is_restricted=is_restricted
      ):
        return True
      continue

    if not (callable(target_unwrapped) or isinstance(target_unwrapped, type)):
      continue

    raw_mod = getattr(target_unwrapped, "__module__", "") or ""
    t_mod = (
        fallback_mod
        if fallback_mod and raw_mod in ("", "__main__")
        else raw_mod
    )
    t_name = getattr(target_unwrapped, "__name__", "") or ""
    t_qual = getattr(target_unwrapped, "__qualname__", t_name) or t_name
    t_root = t_mod.split(".")[0] if t_mod else ""
    if (
        utils.is_unsafe_class_path(f"{t_mod}.{t_qual}")
        or t_name in constants.DANGEROUS_CODE_NAMES
        or t_qual.split(".")[-1] in constants.DANGEROUS_CODE_NAMES
    ):
      return True

    if isinstance(target_unwrapped, type):
      if _inspect_referenced_class(
          target_unwrapped,
          t_mod,
          target_ancs,
          referenced_names,
          approved_bases,
          seen_ids,
          worklist,
      ):
        return True
      continue

    if t_root in ("builtins", "__builtin__"):
      continue
    if _is_compiled_callable(target_unwrapped) and not is_restricted:
      if not t_root or (
          t_root in constants.APPROVED_ROOT_PACKAGES
          and t_root not in constants.RESTRICTED_APPROVED_ROOTS
      ):
        continue
    if (
        t_root not in constants.APPROVED_ROOT_PACKAGES
        and t_root not in sys.stdlib_module_names
    ):
      return True
    if is_restricted and t_root not in constants.APPROVED_ROOT_PACKAGES:
      return True
    if (t_mod, t_name) == ("dataclasses", "fields") or (
        t_mod in ("numpy._core.fromnumeric", "numpy.core.fromnumeric")
    ):
      continue

    if isinstance(target_unwrapped, types.FunctionType):
      if id(target_unwrapped) in seen_ids:
        continue
      if depth >= constants.MAX_HELPER_CALL_DEPTH:
        return True
      seen_ids.add(id(target_unwrapped))
      if _callable_has_dangerous_bytecode(
          target_unwrapped,
          owner_ancestors=target_ancs,
          is_restricted=is_restricted,
          depth=depth + 1,
          visited_ids=seen_ids,
      ):
        return True
    elif (
        is_restricted
        or t_root in constants.RESTRICTED_APPROVED_ROOTS
        or not _is_compiled_callable(target_unwrapped)
    ):
      return True

  return False


def classify_approved_root_function(
    target_callable: Any,
    symbol_name: str,
    module_path: str,
    root_package: str,
) -> utils.Classification:
  """Classifies a live non-type callable under an approved root package."""
  if root_package in constants.RESTRICTED_APPROVED_ROOTS:
    if (
        root_package == "dataclasses" and symbol_name == "dataclass"
    ) or symbol_name in constants.SAFE_DUNDER_RECONSTRUCTORS:
      return utils.Classification.SAFE
    return utils.Classification.UNKNOWN

  callable_module = getattr(target_callable, "__module__", "") or module_path
  is_numpy_fromnumeric = bool(
      {module_path, callable_module}
      & {"numpy._core.fromnumeric", "numpy.core.fromnumeric"}
  )
  if not (utils.is_reconstructor_name(symbol_name) or is_numpy_fromnumeric):
    return utils.Classification.UNKNOWN

  unwrapped = _unwrap_callable(target_callable)
  u_mod = (
      getattr(unwrapped, "__module__", "")
      or getattr(getattr(unwrapped, "__objclass__", None), "__module__", "")
      or ""
  )
  if not u_mod:
    t_root = (getattr(type(unwrapped), "__module__", "") or "").split(".")[0]
    if (
        t_root in constants.APPROVED_ROOT_PACKAGES
        and t_root not in constants.RESTRICTED_APPROVED_ROOTS
    ):
      u_mod = t_root
  u_name = getattr(unwrapped, "__name__", "") or ""
  u_qual = getattr(unwrapped, "__qualname__", u_name) or u_name
  u_root = u_mod.split(".")[0] if u_mod else ""
  u_full = f"{u_mod}.{u_qual}" if u_mod and u_qual else u_mod
  sym_full = f"{module_path}.{symbol_name}"

  if (
      utils.is_unsafe_class_path(u_full)
      or utils.is_unsafe_class_path(sym_full)
      or u_name in constants.UNSAFE_STRINGS
  ):
    return utils.Classification.UNSAFE
  if (
      u_name in constants.DANGEROUS_CODE_NAMES
      or u_qual.split(".")[-1] in constants.DANGEROUS_CODE_NAMES
      or u_name in constants.SUSPICIOUS_STRINGS
      or u_full in constants.SUSPICIOUS_STRINGS
      or sym_full in constants.SUSPICIOUS_STRINGS
      or u_root in constants.RESTRICTED_APPROVED_ROOTS
  ):
    return utils.Classification.SUSPICIOUS

  if isinstance(unwrapped, types.FunctionType):
    if u_root not in constants.APPROVED_ROOT_PACKAGES:
      return utils.Classification.UNKNOWN
    return (
        utils.Classification.SUSPICIOUS
        if _callable_has_dangerous_bytecode(unwrapped)
        else utils.Classification.SAFE
    )

  if (
      u_root in constants.APPROVED_ROOT_PACKAGES
      and u_root not in constants.RESTRICTED_APPROVED_ROOTS
      and _is_compiled_callable(unwrapped)
  ):
    return utils.Classification.SAFE

  return utils.Classification.UNKNOWN


def classify_loaded_class_mro(
    target_class: type[Any],
    symbol_name: str,
    root_package: str,
    extra_hooks: frozenset[str] = frozenset(),
) -> utils.Classification:
  """Classifies a live class object by inspecting its module, MRO, and hooks."""
  try:
    approved_bases = get_all_active_approved_base_classes()
    class_module = getattr(target_class, "__module__", "") or ""
    class_root = class_module.split(".")[0] if class_module else ""
    if class_root in constants.UNSAFE_ROOT_PACKAGES:
      return utils.Classification.UNSAFE
    if class_root != root_package and (
        class_root not in constants.APPROVED_ROOT_PACKAGES
        or (
            root_package not in constants.RESTRICTED_APPROVED_ROOTS
            and class_root in constants.RESTRICTED_APPROVED_ROOTS
            and target_class not in approved_bases
        )
    ):
      return utils.Classification.SUSPICIOUS

    non_approved_ancestors: list[type[Any]] = []
    for ancestor in target_class.__mro__:
      if ancestor is object:
        continue

      ancestor_mod = getattr(ancestor, "__module__", "") or ""
      ancestor_qual = getattr(
          ancestor, "__qualname__", getattr(ancestor, "__name__", "")
      )
      if utils.is_unsafe_class_path(f"{ancestor_mod}.{ancestor_qual}"):
        return utils.Classification.UNSAFE

      if ancestor not in approved_bases:
        non_approved_ancestors.append(ancestor)

    if target_class in approved_bases and not extra_hooks:
      return utils.Classification.SAFE

    is_restricted_root = root_package in constants.RESTRICTED_APPROVED_ROOTS
    is_dataclass_type = dataclasses.is_dataclass(target_class)
    saw_unknown = is_restricted_root and symbol_name.startswith("_")
    disallowed_hooks, anc_hooks, unknown_only = utils.class_hook_policy(
        is_restricted=is_restricted_root,
        is_dataclass=is_dataclass_type,
        extra_hooks=extra_hooks,
    )
    for ancestor in non_approved_ancestors:
      if disallowed_hooks.intersection(ancestor.__dict__):
        return utils.Classification.SUSPICIOUS

      is_c_ext_ancestor = not bool(
          getattr(ancestor, "__flags__", constants.PY_TPFLAGS_HEAPTYPE)
          & constants.PY_TPFLAGS_HEAPTYPE
      ) or ("__pyx_vtable__" in ancestor.__dict__)

      for hook_name in anc_hooks:
        if hook_name not in ancestor.__dict__:
          continue
        fail_cls = (
            utils.Classification.UNKNOWN
            if hook_name in unknown_only
            else utils.Classification.SUSPICIOUS
        )
        unwrapped_hook = _unwrap_callable(ancestor.__dict__[hook_name])
        if (
            is_restricted_root
            and hook_name == "__setstate__"
            and getattr(unwrapped_hook, "__module__", "") == "dataclasses"
        ):
          continue
        if isinstance(unwrapped_hook, types.FunctionType):
          if _callable_has_dangerous_bytecode(
              unwrapped_hook,
              owner_ancestors=non_approved_ancestors,
              is_restricted=is_restricted_root,
              require_setattr=(
                  is_restricted_root
                  and is_dataclass_type
                  and hook_name == "__setstate__"
              ),
          ):
            if fail_cls != utils.Classification.UNKNOWN:
              return fail_cls
            saw_unknown = True
        elif (
            is_restricted_root
            or not is_c_ext_ancestor
            or not _is_compiled_callable(unwrapped_hook)
        ):
          if fail_cls != utils.Classification.UNKNOWN:
            return fail_cls
          saw_unknown = True

    if saw_unknown:
      return utils.Classification.UNKNOWN

    if is_restricted_root and not is_dataclass_type:
      return (
          utils.Classification.SAFE
          if issubclass(target_class, approved_bases)
          else utils.Classification.UNKNOWN
      )

    return utils.Classification.SAFE
  except (TypeError, AttributeError, ValueError, RuntimeError):
    return utils.Classification.UNKNOWN
