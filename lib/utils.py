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

"""Shared utility helpers and symbol predicates for safer_pickle."""

import copyreg
import enum
import importlib
import importlib.util
import math
import sys
import threading
import types
from typing import Dict, Iterable

from absl import logging
from lib import constants


@enum.unique
class Classification(enum.Enum):
  """Classification of a class name."""

  SAFE = "SAFE"
  UNSAFE = "UNSAFE"
  SUSPICIOUS = "SUSPICIOUS"
  UNKNOWN = "UNKNOWN"


def copy_module(original_name: str, new_name: str) -> types.ModuleType | None:
  """Copies a module and creates a new module with the same attributes.

  Args:
    original_name: The name of the module to copy.
    new_name: The name of the new module.

  Returns:
    new_module: The new module, or None if original_name cannot be imported.
  """
  try:
    original_module = importlib.import_module(original_name)
  except ImportError:
    logging.debug("Failed to import module %s", original_name)
    return None
  except IOError:
    if original_name in sys.modules:
      logging.debug(
          "I/O error during import of %s, but module is in sys.modules",
          original_name,
      )
      original_module = sys.modules[original_name]
    else:
      logging.debug(
          "Failed to import module %s due to I/O error and module not in"
          " sys.modules",
          original_name,
      )
      return None

  new_module = types.ModuleType(new_name)
  new_module.__dict__.update(original_module.__dict__)
  new_module.__name__ = new_name
  if hasattr(original_module, "__file__"):
    new_module.__file__ = f"{new_name}.py"

  return new_module


_COPIED_MODS_CACHE: Dict[str, types.ModuleType] = {}
_COPIED_MODS_LOCK = threading.RLock()


def get_copied_module(name: str) -> types.ModuleType:
  """Get or create a copy of the module, caching it to avoid re-copying."""
  with _COPIED_MODS_LOCK:
    if name in _COPIED_MODS_CACHE:
      return _COPIED_MODS_CACHE[name]

    if name in ("pickle", "_pickle"):
      # We always copy _pickle for both pickle and _pickle
      if "_pickle" in _COPIED_MODS_CACHE:
        mod_copied = _COPIED_MODS_CACHE["_pickle"]
      else:
        mod_copied = copy_module("_pickle", "pickle_copy")
        if mod_copied is None:
          logging.error("Failed to copy critical module _pickle")
          sys.exit(1)
        _COPIED_MODS_CACHE["_pickle"] = mod_copied
        _COPIED_MODS_CACHE["pickle"] = mod_copied
    else:
      # Try to copy the module
      mod_copied = copy_module(name, f"{name}_copy")
      if mod_copied is None:
        # Fallback to pickle copy. Optional libraries such as torch are often
        # not linked into the binary, so only warn if the module is installed.
        try:
          spec = importlib.util.find_spec(name)
        except (ImportError, ValueError):
          spec = None
        log_fn = logging.debug if spec is None else logging.warning
        log_fn(
            "%s could not be imported/copied, falling back to pickle_copy", name
        )
        mod_copied = get_copied_module("_pickle")

      _COPIED_MODS_CACHE[name] = mod_copied

    return mod_copied


def get_optimal_workers(file_size: int) -> int:
  """Calculates the optimal number of workers based on the file size using tiers.

  Args:
    file_size: The size of the file in bytes.

  Returns:
    The optimal number of workers to use.
  """
  if file_size is None:
    return 1
  for threshold, workers in constants.WORKER_TIERS:
    if file_size < threshold:
      return min(constants.MAX_NUM_CHUNKS or 1, workers)

  # If file size is larger than or equal to the largest threshold,
  # use logarithmic scaling.
  largest_threshold, largest_workers = constants.WORKER_TIERS[-1]
  # Ensure largest_workers is capped at MAX_NUM_CHUNKS before scaling up.
  largest_workers = min(largest_workers, constants.MAX_NUM_CHUNKS or 1)
  scaled_workers = largest_workers + int(
      math.log2(file_size / largest_threshold)
  )

  # Cap at around half the number of available CPU cores.
  return min(constants.MAX_NUM_CHUNKS or 1, scaled_workers)


def matches_symbol_prefix_list(
    symbol: str,
    prefixes: Iterable[str],
    *,
    match_suffix: bool = False,
) -> bool:
  """Checks whether a dotted symbol matches or is a child of any prefix.

  Matches exact entries, `<entry>.` submodule prefixes, and optional
  `.<symbol>` suffixes in `prefixes`.

  Args:
    symbol: The dotted module, class, or attribute name to check.
    prefixes: A collection of exact symbol names or package prefixes.
    match_suffix: Whether to also match when an entry in `prefixes` ends with
      `.<symbol>`.

  Returns:
    True if `symbol` matches an entry in `prefixes`, or False otherwise.
  """
  if not symbol:
    return False

  for item in prefixes:
    if (
        symbol == item
        or symbol.startswith(f"{item}.")
        or (match_suffix and item.endswith(f".{symbol}"))
    ):
      return True

  return False


def normalize_corrupy_symbol(symbol: str) -> str:
  """Normalizes open-source `third_party.corrupy` symbol paths to `corrupy`."""
  if symbol == "third_party.corrupy" or symbol.startswith(
      ("third_party.corrupy.", "third_party.corrupy ")
  ):
    return symbol.removeprefix("third_party.")

  return symbol


def is_self_protected_symbol(symbol: str) -> bool:
  """Checks whether a symbol targets internal scanner or sandbox protections.

  Prevents project-level allow-list entries from overriding self-protection
  invariants on `safer_pickle`, `corrupy`, `picklemagic`, or
  `config.set_config_path`, while excluding synthetic sandbox marker symbols.

  Args:
    symbol: The dotted module, class, function, or opcode string operand to
      check.

  Returns:
    True if `symbol` matches a non-overridable self-protection prefix, or False
    otherwise.
  """
  normalized_symbol = normalize_corrupy_symbol(symbol.strip())
  if (
      not normalized_symbol
      or normalized_symbol in constants.INTERNAL_SANDBOX_SAFE_SYMBOLS
  ):
    return False

  segments = normalized_symbol.replace(" ", ".").split(".")
  if any(
      segment in constants.SELF_PROTECTED_MODULES
      or segment == "set_config_path"
      for segment in segments
  ):
    return True

  return matches_symbol_prefix_list(
      normalized_symbol, constants.SELF_PROTECTED_PREFIXES, match_suffix=True
  )


def is_dunder_or_introspection_attr(attribute_name: str) -> bool:
  """Checks if `attribute_name` is a non-reconstructor dunder or frame attr.

  Allows standard pickle reconstructor dunders in
  `constants.SAFE_DUNDER_RECONSTRUCTORS` (`__newobj__`, `__newobj_ex__`),
  while flagging all other `__*__` dunder names and frame/function/generator
  introspection attributes (`func_*`, `f_*`, `gi_*`, `cr_*`, `ag_*`, `co_*`).

  Args:
    attribute_name: Single identifier segment or attribute name to check.

  Returns:
    True if `attribute_name` is a non-reconstructor dunder or introspection
    attribute, or False otherwise.
  """
  if attribute_name in constants.SAFE_DUNDER_RECONSTRUCTORS:
    return False

  is_dunder = (
      len(attribute_name) > 4
      and attribute_name.startswith("__")
      and attribute_name.endswith("__")
  )
  is_introspection = (
      attribute_name.startswith(constants.INTROSPECTION_ATTRIBUTE_PREFIXES)
      or attribute_name in constants.INTROSPECTION_ATTRIBUTES
  )
  return is_dunder or is_introspection


def is_reconstructor_name(symbol_name: str) -> bool:
  """Checks whether `symbol_name` matches an approved reconstructor identifier."""
  symbol_lower = symbol_name.lower()
  return symbol_name in constants.APPROVED_RECONSTRUCTOR_FUNCTIONS or any(
      marker in symbol_lower for marker in constants.RECONSTRUCTOR_NAME_MARKERS
  )


def is_unsafe_class_path(full_name: str) -> bool:
  """Checks whether a class path belongs to an unsafe root or unsafe symbol."""
  if not full_name:
    return False

  root = full_name.split(".")[0]
  # Exclude builtins from root-level rejection so benign MRO ancestors (e.g.
  # builtins.dict) are evaluated per-symbol against UNSAFE_STRINGS below.
  if root in constants.UNSAFE_ROOT_PACKAGES and root not in (
      "builtins",
      "__builtin__",
  ):
    return True
  return matches_symbol_prefix_list(full_name, constants.UNSAFE_STRINGS)


def class_hook_policy(
    *,
    is_restricted: bool,
    is_dataclass: bool,
    extra_hooks: frozenset[str],
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
  """Returns `(disallowed_hooks, hooks_to_check, unknown_only)` for a class."""
  disallowed_hooks: frozenset[str] = frozenset()
  if is_restricted:
    disallowed_hooks = (
        constants.RESTRICTED_DATACLASS_DISALLOWED_HOOKS
        if is_dataclass
        else constants.DANGEROUS_CLASS_LIFECYCLE_HOOKS
    )

  hooks_to_check = constants.UNPICKLE_LIFECYCLE_HOOKS | extra_hooks
  non_restricted_unknown = (
      frozenset() if is_restricted else constants.NON_RESTRICTED_UNKNOWN_HOOKS
  )
  unknown_only = (
      frozenset({"__init__"}) | non_restricted_unknown
  ) - extra_hooks
  return disallowed_hooks, hooks_to_check, unknown_only


def resolve_extension_code(code: int) -> str:
  """Resolves a `copyreg` extension code to its registered `'module.name'`."""
  inverted_registry = getattr(copyreg, "_inverted_registry", {})
  key = inverted_registry.get(code)
  if isinstance(key, tuple) and len(key) == 2:
    return f"{key[0]}.{key[1]}"
  return f"unregistered_extension.code_{code}"
