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

"""Symbol safety classification combining static, AST, and runtime rules."""

import ast
import functools
import importlib
import importlib.util
import re
import sys
import types
from typing import Set

from lib import ast_inspector
from lib import config
from lib import constants
from lib import runtime_inspector
from lib import utils

_COMPAT_PICKLE = importlib.import_module("_compat_pickle")
_WHITESPACE_NORMALIZE_RE = re.compile(r"[ \t]+")


@functools.cache
def get_module_members(module_name: str) -> Set[str] | None:
  """Tries to get module members by parsing the source file without execution of __init__.py.

  Args:
    module_name: The name of the module to get members from.

  Returns:
    A set of module members, or None for the following cases:
    1. if the module could not be parsed.
    2. If an ImportError is raised.
    3. If AST parsing fails, and SyntaxError or ValueError is raised.
    4. If spec is not present and its origin does not exist.
  """

  # Use dir() on already-loaded modules instead of inspect.getmembers() so
  # PEP 562 module __getattr__ hooks do not execute lazy submodules on scan.
  if (imported_module := sys.modules.get(module_name)) is not None:
    members = set(dir(imported_module))
    return members

  try:
    spec = importlib.util.find_spec(module_name)
  except (ImportError, AttributeError, ValueError):
    return None
  if spec is None:
    return None
  if (origin := spec.origin) is None or origin in ("built-in", "frozen"):
    return None

  try:
    with open(origin, "r") as f:
      tree = ast.parse(f.read(), filename=origin)
  except (
      IOError,
      OSError,
      ValueError,
      SyntaxError,
      RecursionError,
  ):
    return None

  members = {
      node.name
      for node in ast.walk(tree)
      if isinstance(node, (ast.FunctionDef, ast.ClassDef))
  }
  return members


def is_unsafe_for_fail_fast(symbol: str) -> bool:
  """Checks whether a symbol is classified as `UNSAFE` for `fail_fast` scanning.

  Returns True only for non-allow-listed `utils.Classification.UNSAFE` symbols
  so `SUSPICIOUS` operands do not halt `fail_fast` scanning early.

  Args:
    symbol: The module, class, function, or opcode string operand to evaluate.

  Returns:
    True if the symbol is not allow-listed and is classified as `UNSAFE`, or
    False otherwise.
  """
  if not utils.is_self_protected_symbol(
      symbol
  ) and utils.matches_symbol_prefix_list(
      symbol, config.get_allow_list(), match_suffix=True
  ):
    return False

  classification = classify_symbol(symbol)
  return classification == utils.Classification.UNSAFE


def resolve_library_modules_from_results(
    set_of_results: Set[str],
) -> Set[str]:
  """Processes a set of strings to combine Python libraries and their members.

  For example, given {"os", "system", "pickle.loads"}, this function will
  return {"os.system", "pickle.loads"}.

  Args:
    set_of_results: A set of strings, some of which may be Python library names
      and others may be their members.

  Returns:
    final_results: A set of strings with libraries and their corresponding
    members joined by a dot, along with any other strings from the original set.
  """
  # Items with a dot are assumed to be fully qualified already.
  # In case we run into cases such as os.path and join, this is a non-issue
  # since this is moreso for better readability than precise library-to-member
  # connections (ideal final result being os.path.join).
  # Without explicit runtime introspection, the above case is not
  # possible to resolve without risks of accidentally importing a
  # module we don't want to.
  final_results = {s for s in set_of_results if "." in s}
  candidates = set_of_results - final_results

  # Identify which of the remaining candidates are actual importable modules.
  importable_modules = {}
  for candidate_name in candidates:
    if candidate_name == "__main__" or utils.is_self_protected_symbol(
        candidate_name
    ):
      continue

    module_members = get_module_members(candidate_name)
    if module_members is not None:
      importable_modules[candidate_name] = module_members

  resolved_candidates = set()
  # Combine modules with any members found in the candidates list.
  for module_name, members in importable_modules.items():
    found_member_in_candidates = False
    for member_name in candidates:
      if member_name in members:
        final_results.add(f"{module_name}.{member_name}")
        resolved_candidates.add(module_name)
        resolved_candidates.add(member_name)
        found_member_in_candidates = True

    # If an importable module was not combined with any member, and it hasn't
    # been used as a member itself, add it as a standalone item.
    if (
        not found_member_in_candidates
        and module_name not in resolved_candidates
    ):
      final_results.add(module_name)
      resolved_candidates.add(module_name)

  # Add any remaining items that were not resolved as modules or members.
  final_results.update(candidates - resolved_candidates)

  # Filter out bare member names already covered by a qualified symbol.
  modules_to_remove = set()
  for result in final_results:
    if "." not in result:
      continue
    _, base_module = result.split(".", 1)
    result_classification = classify_symbol(result)
    if (
        "." not in base_module
        and base_module in final_results
        and base_module not in constants.UNSAFE_STRINGS
        and base_module not in constants.SUSPICIOUS_STRINGS
        and base_module not in constants.DANGEROUS_PACKAGE_MEMBERS
        and not utils.is_dunder_or_introspection_attr(base_module)
        and (
            classify_symbol(base_module) == result_classification
            or result_classification == utils.Classification.UNSAFE
        )
    ):
      modules_to_remove.add(base_module)

  final_results.difference_update(modules_to_remove)

  # Remove less specific versions of qualified modules (e.g., os when os.system
  # is present, or requests.api when requests.api.post is present), keeping
  # bare `builtins` / `__builtin__` intact so callers still see their signal.
  underspecific_qualified_modules_to_remove = set()
  for qualified_result in final_results:
    result_classification = classify_symbol(qualified_result)
    attribute_parts = qualified_result.split(".")
    for prefix_length in range(1, len(attribute_parts)):
      parent_symbol = ".".join(attribute_parts[:prefix_length])
      if (
          parent_symbol in ("builtins", "__builtin__")
          or parent_symbol not in final_results
      ):
        continue
      parent_classification = classify_symbol(parent_symbol)
      if (
          parent_classification == result_classification
          or result_classification == utils.Classification.UNSAFE
      ):
        underspecific_qualified_modules_to_remove.add(parent_symbol)

  final_results.difference_update(underspecific_qualified_modules_to_remove)

  return final_results


def classify_approved_root_symbol(
    symbol: str,
    *,
    _depth: int = 0,
    _extra_hooks: frozenset[str] = frozenset(),
) -> utils.Classification | None:
  """Classifies a dotted symbol under an approved root package.

  Inspects a dotted symbol without executing arbitrary module imports by
  checking (1) loaded modules and objects in `sys.modules` (verifying class
  MROs or reconstructor bytecode), (2) static `.py` source files on disk via
  `ast.parse`, (3) compiled C/Cython extension modules on disk, and (4)
  structural naming rules for uninstalled approved roots.

  Args:
    symbol: Fully qualified dotted symbol string (e.g., `'torch.nn.Linear'`).
    _depth: Internal recursion depth for AST base and re-export resolution.
    _extra_hooks: Internal method names required safe on helper classes.

  Returns:
    The `utils.Classification` (`SAFE`, `UNSAFE`, `SUSPICIOUS`, or `UNKNOWN`) if
    the symbol belongs to an unsafe or approved root package, or None if the
    symbol is unqualified, malformed, or belongs to an unlisted root package.
  """
  if not symbol or "." not in symbol:
    return None
  if _depth > constants.MAX_AST_BASE_DEPTH:
    return utils.Classification.UNKNOWN

  symbol_parts = symbol.split(".")
  if not all(part.isidentifier() for part in symbol_parts):
    return None

  root_package = symbol_parts[0]
  if root_package in constants.UNSAFE_ROOT_PACKAGES:
    return utils.Classification.UNSAFE
  if root_package not in constants.APPROVED_ROOT_PACKAGES:
    return None

  if any(
      utils.is_dunder_or_introspection_attr(seg) for seg in symbol_parts[1:]
  ):
    return utils.Classification.SUSPICIOUS

  module_path = ".".join(symbol_parts[:-1])
  symbol_name = symbol_parts[-1]

  if symbol in constants.ALL_BASE_CLASS_SPECS and not _extra_hooks:
    return utils.Classification.SAFE

  target_module = runtime_inspector.resolve_dotted_path_in_sys_modules(
      module_path
  )
  if target_module is not None:
    target_object = getattr(target_module, symbol_name, None)
    if target_object is None:
      return utils.Classification.UNKNOWN

    if isinstance(target_object, types.ModuleType):
      module_name = getattr(target_object, "__name__", "") or ""
      module_root = module_name.split(".")[0]
      if (
          module_root in constants.UNSAFE_ROOT_PACKAGES
          or utils.is_unsafe_class_path(module_name)
      ):
        return utils.Classification.UNSAFE
      if module_root != root_package and (
          module_root not in constants.APPROVED_ROOT_PACKAGES
          or module_root in constants.RESTRICTED_APPROVED_ROOTS
      ):
        return utils.Classification.SUSPICIOUS
      return utils.Classification.SAFE

    if not isinstance(target_object, type):
      return runtime_inspector.classify_approved_root_function(
          target_object, symbol_name, module_path, root_package
      )

    return runtime_inspector.classify_loaded_class_mro(
        target_object, symbol_name, root_package, _extra_hooks
    )

  if (
      source_file := ast_inspector.find_module_source_file(module_path)
  ) is not None:
    return (
        ast_inspector.inspect_class_via_ast(
            source_file,
            symbol_name,
            root_package,
            module_path,
            _depth,
            _extra_hooks,
            classify_symbol_fn=classify_symbol,
            classify_approved_root_fn=classify_approved_root_symbol,
        )
        or utils.Classification.UNKNOWN
    )

  if ast_inspector.find_module_source_file(symbol) is not None or (
      root_package not in constants.RESTRICTED_APPROVED_ROOTS
      and ast_inspector.find_module_source_file(symbol, compiled=True)
      is not None
  ):
    return utils.Classification.SAFE

  is_pascal_class = symbol_name[:1].isupper() or (
      symbol_name.startswith("_") and symbol_name[1:2].isupper()
  )
  if (
      root_package not in constants.RESTRICTED_APPROVED_ROOTS
      and (is_pascal_class or utils.is_reconstructor_name(symbol_name))
      and (
          ast_inspector.find_module_source_file(module_path, compiled=True)
          is not None
          or not ast_inspector.is_installed_root_package(root_package)
      )
  ):
    return utils.Classification.SAFE

  return utils.Classification.UNKNOWN


@functools.lru_cache(maxsize=16384)
def classify_symbol(symbol: str) -> utils.Classification:
  """Classifies a symbol's safety against configured static and dynamic rules.

  Normalizes two-token global strings, checks builtin types, dangerous
  package members, inline code patterns, unsafe/suspicious root packages and
  prefixes, safe metadata attributes on verified-safe prefixes, and
  dynamic/AST package hierarchy rules for approved root packages.

  Args:
    symbol: The symbol or operand string to classify.

  Returns:
    The `utils.Classification` (`SAFE`, `UNSAFE`, `SUSPICIOUS`, or `UNKNOWN`)
    for the given symbol.
  """
  if not symbol:
    return utils.Classification.UNKNOWN

  symbol_clean = utils.normalize_corrupy_symbol(symbol.strip())
  tokens = symbol_clean.split()
  if len(tokens) == 2:
    joined = f"{tokens[0]}.{tokens[1]}"
    root_mod = tokens[0].split(".")[0]
    if all(part.isidentifier() for part in joined.split(".")) and (
        root_mod in constants.APPROVED_ROOT_PACKAGES
        or root_mod in constants.UNSAFE_ROOT_PACKAGES
        or root_mod in constants.ALL_STRINGS
        or ast_inspector.is_installed_root_package(root_mod)
    ):
      symbol_clean = joined

  raw_parts = (
      symbol_clean.split(".")
      if ("." in symbol_clean and " " not in symbol_clean)
      else []
  )
  parts = (
      raw_parts
      if all(identifier_part.isidentifier() for identifier_part in raw_parts)
      else []
  )
  if parts:
    if (
        parts[0] in ("builtins", "__builtin__")
        and len(parts) == 2
        and parts[1] in constants.SAFE_BUILTIN_TYPES
    ):
      return utils.Classification.SAFE

    if any(part in constants.DANGEROUS_PACKAGE_MEMBERS for part in parts[1:]):
      return utils.Classification.UNSAFE

  if symbol_clean in constants.UNSAFE_STRINGS:
    return utils.Classification.UNSAFE

  symbol_normalized = _WHITESPACE_NORMALIZE_RE.sub(" ", symbol_clean.lower())
  if any(pat in symbol_normalized for pat in constants.UNSAFE_INLINE_PATTERNS):
    return utils.Classification.UNSAFE

  if symbol_clean in constants.SUSPICIOUS_STRINGS:
    return utils.Classification.SUSPICIOUS

  if symbol_clean in constants.INTERNAL_SANDBOX_SAFE_SYMBOLS:
    return utils.Classification.SAFE

  if utils.is_self_protected_symbol(symbol_clean):
    return utils.Classification.UNSAFE

  if symbol_clean in constants.SAFE_STRINGS:
    return utils.Classification.SAFE

  if parts and (
      parts[0] in constants.UNSAFE_ROOT_PACKAGES
      or any(part in constants.DANGEROUS_EXEC_MODULES for part in parts[1:])
      or utils.matches_symbol_prefix_list(
          symbol_clean, constants.UNSAFE_STRINGS
      )
  ):
    return utils.Classification.UNSAFE

  if (
      len(parts) >= 2
      and (mapped := _COMPAT_PICKLE.NAME_MAPPING.get((parts[0], parts[1])))
      is not None
  ):
    mapped_symbol = ".".join((*mapped, *parts[2:]))
    if mapped_symbol != symbol_clean:
      return classify_symbol(mapped_symbol)

  if len(parts) >= 2 and parts[0] in _COMPAT_PICKLE.IMPORT_MAPPING:
    mapped_symbol = ".".join(
        (_COMPAT_PICKLE.IMPORT_MAPPING[parts[0]], *parts[1:])
    )
    if mapped_symbol != symbol_clean:
      return classify_symbol(mapped_symbol)

  if parts and (
      utils.matches_symbol_prefix_list(
          symbol_clean, constants.SUSPICIOUS_STRINGS
      )
      or parts[-1] in constants.SUSPICIOUS_STRINGS
  ):
    return utils.Classification.SUSPICIOUS

  if parts:
    prefix_symbol = ".".join(parts[:-1])
    has_intermediate_dunder = any(
        utils.is_dunder_or_introspection_attr(part) for part in parts[1:-1]
    )
    if (
        not has_intermediate_dunder
        and parts[-1] in constants.SAFE_METADATA_ATTRIBUTES
        and (
            prefix_symbol in constants.APPROVED_ROOT_PACKAGES
            or classify_symbol(prefix_symbol) == utils.Classification.SAFE
        )
    ):
      return utils.Classification.SAFE

    if any(utils.is_dunder_or_introspection_attr(part) for part in parts[1:]):
      return utils.Classification.SUSPICIOUS
  elif (
      symbol_clean != "__main__"
      and utils.is_dunder_or_introspection_attr(symbol_clean)
      and symbol_clean not in constants.SAFE_METADATA_ATTRIBUTES
  ):
    return utils.Classification.SUSPICIOUS

  if parts and parts[0] in constants.APPROVED_ROOT_PACKAGES:
    if parts[-1] in constants.SAFE_DUNDER_RECONSTRUCTORS:
      return utils.Classification.SAFE

    return (
        classify_approved_root_symbol(symbol_clean)
        or utils.Classification.UNKNOWN
    )

  return utils.Classification.UNKNOWN


def classify_symbol_with_config(
    symbol: str,
    allow_list: frozenset[str],
    deny_list: frozenset[str],
) -> tuple[utils.Classification, bool]:
  """Classifies `symbol` with deny/allow config overrides.

  Args:
    symbol: Qualified or bare symbol string to classify.
    allow_list: Configured allow-list prefix set.
    deny_list: Configured deny-list prefix set.

  Returns:
    A `(classification, is_allowlisted)` tuple.
  """
  if utils.matches_symbol_prefix_list(symbol, deny_list):
    return utils.Classification.UNSAFE, False
  if not utils.is_self_protected_symbol(
      symbol
  ) and utils.matches_symbol_prefix_list(symbol, allow_list):
    return utils.Classification.SAFE, True
  return classify_symbol(symbol), False
