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

"""Static `.py` disk AST inspection for unimported approved packages."""

import ast
import functools
import importlib.util
import os
import sys
import types
from typing import Callable, Iterable, Mapping, Sequence

from lib import constants
from lib import runtime_inspector
from lib import utils


@functools.lru_cache(maxsize=256)
def find_root_package_spec_info(
    root_package: str,
) -> tuple[bool, tuple[str, ...], str | None]:
  """Resolves and caches `find_spec` metadata for an unimported root package."""
  if not root_package or not root_package.isidentifier():
    return False, (), None

  try:
    spec = importlib.util.find_spec(root_package)
  except (ImportError, AttributeError, ValueError):
    return False, (), None

  if spec is None:
    return False, (), None

  search_locations = tuple(spec.submodule_search_locations or ())
  origin_file = (
      spec.origin
      if isinstance(spec.origin, str) and os.path.isfile(spec.origin)
      else None
  )
  return True, search_locations, origin_file


def is_installed_root_package(root_package: str) -> bool:
  """Checks whether a root package is loaded in `sys.modules` or installed."""
  if not root_package or not root_package.isidentifier():
    return False
  if root_package in sys.modules:
    return True

  is_installed, _, _ = find_root_package_spec_info(root_package)
  return is_installed


def find_module_source_file(
    mod_path: str, *, compiled: bool = False
) -> str | None:
  """Locates a module's `.py` or extension file on disk without importing it.

  Args:
    mod_path: Dotted module path (e.g., `'torch.nn.modules.linear'`).
    compiled: Whether to search for a compiled extension instead of `.py`.

  Returns:
    The filesystem path to the module file if found on disk, or None otherwise.
  """
  parts = mod_path.split(".")
  if not mod_path or not all(part.isidentifier() for part in parts):
    return None

  suffixes = constants.EXTENSION_SUFFIXES if compiled else (".py",)
  base_dirs: tuple[str, ...] | None = None
  rel_parts: list[str] = []

  for idx in range(len(parts), 0, -1):
    loaded_mod = sys.modules.get(".".join(parts[:idx]))
    if (
        idx == len(parts)
        and isinstance(mod_file := getattr(loaded_mod, "__file__", None), str)
        and mod_file.endswith(suffixes)
        and os.path.isfile(mod_file)
    ):
      return mod_file

    if mod_paths := getattr(loaded_mod, "__path__", None):
      base_dirs = tuple(mod_paths)
      rel_parts = parts[idx:]
      break

  if base_dirs is None:
    is_installed, base_dirs, origin_file = find_root_package_spec_info(parts[0])
    if not is_installed:
      return None
    if len(parts) == 1 and origin_file and origin_file.endswith(suffixes):
      return origin_file
    rel_parts = parts[1:]

  for base_dir in base_dirs:
    candidate = os.path.join(base_dir, *rel_parts) if rel_parts else base_dir
    if compiled:
      exts = constants.EXTENSION_SUFFIXES if rel_parts else ()
      candidates = tuple(f"{candidate}{ext}" for ext in exts)
    elif rel_parts:
      candidates = (f"{candidate}.py", os.path.join(candidate, "__init__.py"))
    else:
      candidates = (os.path.join(candidate, "__init__.py"),)

    for path in candidates:
      if os.path.isfile(path):
        return path

  return None


def _ast_expr_to_dotted_name(
    expr: ast.AST, import_map: Mapping[str, str]
) -> str:
  """Resolves an AST expression node into a fully qualified dotted string.

  Reconstructs dotted names from `ast.Name`, `ast.Attribute`, `ast.Call`, and
  `ast.Subscript` nodes and expands leading aliases using `import_map`.

  Args:
    expr: The AST expression node representing a base class or decorator.
    import_map: Mapping from local alias names to imported dotted module paths.

  Returns:
    The resolved dotted name string, or an empty string if `expr` cannot be
    represented as a dotted name.
  """
  if isinstance(expr, ast.Name):
    return import_map.get(expr.id, expr.id)

  if isinstance(expr, ast.Attribute):
    parent = _ast_expr_to_dotted_name(expr.value, import_map)
    return f"{parent}.{expr.attr}" if parent else expr.attr

  if isinstance(expr, (ast.Call, ast.Subscript)):
    target = expr.func if isinstance(expr, ast.Call) else expr.value
    return _ast_expr_to_dotted_name(target, import_map)

  return ""


def _collect_ast_imports(
    nodes: Iterable[ast.AST],
    pkg_parts: Sequence[str],
) -> tuple[dict[str, str], list[str], bool]:
  """Resolves `Import` and `ImportFrom` bindings across AST `nodes`."""
  imports: dict[str, str] = {}
  imported_names: list[str] = []
  had_invalid_rel = False

  for node in nodes:
    if isinstance(node, ast.Import):
      for alias in node.names:
        if alias.asname:
          imports[alias.asname] = alias.name
        else:
          top_name = alias.name.split(".")[0]
          imports[top_name] = top_name
        imported_names.append(alias.name)
    elif isinstance(node, ast.ImportFrom):
      if node.level > 0:
        if pkg_parts and (node.level - 1) <= len(pkg_parts):
          anchor = list(pkg_parts[: len(pkg_parts) - (node.level - 1)])
          resolved_mod = ".".join(
              anchor + ([node.module] if node.module else [])
          )
        else:
          had_invalid_rel = True
          resolved_mod = ""
      else:
        resolved_mod = node.module or ""

      if node.module:
        imported_names.append(node.module)
      for alias in node.names:
        imported_names.append(alias.name)
        if resolved_mod:
          imports[alias.asname or alias.name] = f"{resolved_mod}.{alias.name}"

  return imports, imported_names, had_invalid_rel


def _has_unapproved_ast_externals(
    ext_syms: Iterable[str],
    call_attrs: frozenset[str],
    *,
    is_restricted: bool,
    depth: int,
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification:
  """Verifies imported external symbols referenced within an AST hook."""
  verified_non_modules: set[str] = set()
  failed = False

  for ext_sym in sorted(set(ext_syms), key=len):
    if not ext_sym:
      continue
    ext_parts = ext_sym.split(".")
    ext_root = ext_parts[0]
    if (
        utils.is_unsafe_class_path(ext_sym)
        or ext_sym in constants.SUSPICIOUS_STRINGS
        or ext_root in constants.UNSAFE_ROOT_PACKAGES
        or (
            ext_root not in constants.APPROVED_ROOT_PACKAGES
            and ext_root not in sys.stdlib_module_names
        )
        or (
            is_restricted
            and ext_sym not in constants.APPROVED_AST_BASE_NAMES
            and ext_sym not in constants.NEUTRAL_AST_BASE_NAMES
            and ext_root not in constants.SAFE_RESTRICTED_STDLIB_ROOTS
        )
    ):
      failed = True
      continue
    if (
        "." not in ext_sym
        or (
            ext_root in sys.stdlib_module_names
            and ext_root not in constants.RESTRICTED_APPROVED_ROOTS
        )
        or ext_sym in constants.APPROVED_AST_BASE_NAMES
        or ext_sym in constants.NEUTRAL_AST_BASE_NAMES
        or ext_sym.startswith(
            ("abc.", "collections.abc.", "dataclasses.", "typing.")
        )
        or ext_parts[-1] in constants.SAFE_METADATA_ATTRIBUTES
        or ext_parts[-1] == "__version__"
        or ".".join(ext_parts[:-1]) in verified_non_modules
        or isinstance(
            runtime_inspector.resolve_dotted_path_in_sys_modules(ext_sym),
            types.ModuleType,
        )
        or find_module_source_file(ext_sym) is not None
        or find_module_source_file(ext_sym, compiled=True) is not None
    ):
      continue
    if is_restricted or depth >= constants.MAX_AST_BASE_DEPTH:
      failed = True
      continue

    verdict = classify_approved_root_fn(
        ext_sym, _depth=depth + 1, _extra_hooks=call_attrs
    )
    if verdict == utils.Classification.UNSAFE:
      return utils.Classification.UNSAFE
    if verdict != utils.Classification.SAFE:
      failed = True
      continue
    verified_non_modules.add(ext_sym)

  return (
      utils.Classification.SUSPICIOUS if failed else utils.Classification.SAFE
  )


def _ast_hook_status(
    func_node: ast.AST,
    file_ctx: tuple[str, str, str, tuple[str, ...]],
    import_map: Mapping[str, str],
    top_funcs: Mapping[str, ast.AST],
    top_classes: Mapping[str, ast.ClassDef],
    class_methods: Mapping[str, ast.AST] | None = None,
    *,
    owner_name: str = "",
    is_restricted: bool = False,
    require_setattr: bool = False,
    depth: int = 0,
    visited: frozenset[str] = frozenset(),
    classify_symbol_fn: Callable[[str], utils.Classification],
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification:
  """Checks an AST hook and its local helpers for dangerous references."""
  file_path, root_pkg, module_path, pkg_parts = file_ctx
  walk_nodes = tuple(ast.walk(func_node))
  fn_imports, candidates, failed = _collect_ast_imports(walk_nodes, pkg_parts)
  local_imports = {**import_map, **fn_imports}

  first_arg = ""
  if class_methods is not None and isinstance(
      func_node, (ast.FunctionDef, ast.AsyncFunctionDef)
  ):
    is_static = any(
        _ast_expr_to_dotted_name(dec, local_imports).endswith("staticmethod")
        for dec in func_node.decorator_list
    )
    pos_args = func_node.args.posonlyargs + func_node.args.args
    if not is_static:
      if pos_args:
        first_arg = pos_args[0].arg
      else:
        failed = True

  assigned_self_attrs = {
      node.attr
      for node in walk_nodes
      if first_arg
      and isinstance(node, ast.Attribute)
      and isinstance(node.ctx, ast.Store)
      and isinstance(node.value, ast.Name)
      and node.value.id == first_arg
  }
  call_func_ids = {
      id(node.func) for node in walk_nodes if isinstance(node, ast.Call)
  }
  load_attrs = {
      node.attr
      for node in walk_nodes
      if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Store)
  }
  call_attrs = frozenset(load_attrs | {"__call__"})

  names_seen: set[str] = set()
  attrs_seen: set[str] = set()
  helpers: list[tuple[str, str]] = []
  ext_syms: set[str] = set()

  for child in walk_nodes:
    if isinstance(child, ast.Call) and isinstance(child.func, ast.Subscript):
      failed = True
    if isinstance(child, ast.Name):
      names_seen.add(child.id)
      resolved = local_imports.get(child.id, "")
      candidates.extend((child.id, resolved))
      if resolved:
        ext_syms.add(resolved)
      if child.id not in fn_imports:
        if child.id in top_funcs:
          helpers.append(("mod", child.id))
        elif child.id in top_classes and child.id != owner_name:
          if is_restricted or depth >= constants.MAX_AST_BASE_DEPTH:
            failed = True
          else:
            cls_verdict = inspect_class_via_ast(
                file_path,
                child.id,
                root_pkg,
                module_path,
                depth + 1,
                call_attrs,
                classify_symbol_fn=classify_symbol_fn,
                classify_approved_root_fn=classify_approved_root_fn,
            )
            if cls_verdict == utils.Classification.UNSAFE:
              return utils.Classification.UNSAFE
            if cls_verdict != utils.Classification.SAFE:
              failed = True
    elif isinstance(child, ast.Attribute):
      attrs_seen.add(child.attr)
      dotted = _ast_expr_to_dotted_name(child, local_imports)
      candidates.extend((child.attr, dotted))
      if (
          utils.is_unsafe_class_path(dotted)
          or dotted in constants.SUSPICIOUS_STRINGS
      ):
        failed = True
      root_expr: ast.AST = child
      while isinstance(root_expr, ast.Attribute):
        root_expr = root_expr.value
      if isinstance(root_expr, ast.Name) and root_expr.id in local_imports:
        ext_syms.add(dotted)

      is_super = (
          isinstance(child.value, ast.Call)
          and _ast_expr_to_dotted_name(child.value.func, local_imports)
          == "super"
      )
      is_self = (
          bool(first_arg)
          and isinstance(child.value, ast.Name)
          and child.value.id == first_arg
      )
      is_owner = (
          bool(owner_name)
          and isinstance(child.value, ast.Name)
          and child.value.id == owner_name
          and child.value.id not in fn_imports
      )
      if is_super and not isinstance(child.ctx, ast.Store):
        if child.attr not in constants.UNPICKLE_LIFECYCLE_HOOKS:
          failed = True
      elif (
          (is_self or is_owner)
          and class_methods
          and child.attr in class_methods
      ):
        helpers.append(("cls", child.attr))
      elif is_self and not isinstance(child.ctx, ast.Store):
        if (
            not is_restricted
            and id(child) not in call_func_ids
            and not utils.is_dunder_or_introspection_attr(child.attr)
        ):
          continue
        allowed_self = (
            constants.UNPICKLE_LIFECYCLE_HOOKS
            | assigned_self_attrs
            | {"__class__", "__dict__"}
        )
        if child.attr not in allowed_self:
          failed = True

  if require_setattr and not (
      "object" in names_seen and "__setattr__" in attrs_seen
  ):
    failed = True
  if any(
      cand and (set(cand.split(".")) & constants.DANGEROUS_CODE_NAMES)
      for cand in candidates
  ):
    failed = True

  ext_verdict = _has_unapproved_ast_externals(
      ext_syms,
      call_attrs,
      is_restricted=is_restricted,
      depth=depth,
      classify_approved_root_fn=classify_approved_root_fn,
  )
  if ext_verdict == utils.Classification.UNSAFE:
    return utils.Classification.UNSAFE
  if ext_verdict != utils.Classification.SAFE:
    failed = True

  for kind, helper_name in helpers:
    tag = f"{kind}:{helper_name}"
    if tag in visited:
      continue
    if len(visited) >= constants.MAX_HELPER_CALL_DEPTH:
      failed = True
      continue
    if kind == "mod":
      helper_node = top_funcs[helper_name]
    else:
      assert class_methods is not None
      helper_node = class_methods[helper_name]
    helper_verdict = _ast_hook_status(
        helper_node,
        file_ctx,
        import_map,
        top_funcs,
        top_classes,
        class_methods,
        owner_name=owner_name,
        is_restricted=is_restricted,
        depth=depth,
        visited=visited | {tag},
        classify_symbol_fn=classify_symbol_fn,
        classify_approved_root_fn=classify_approved_root_fn,
    )
    if helper_verdict == utils.Classification.UNSAFE:
      return utils.Classification.UNSAFE
    if helper_verdict != utils.Classification.SAFE:
      failed = True

  return (
      utils.Classification.SUSPICIOUS if failed else utils.Classification.SAFE
  )


def _classify_ast_reexport(
    reexported: str,
    depth: int,
    extra_hooks: frozenset[str] = frozenset(),
    *,
    classify_symbol_fn: Callable[[str], utils.Classification],
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification:
  """Classifies an imported symbol re-exported at top level of an AST module."""
  reexport_root = reexported.split(".")[0]
  if reexport_root in constants.UNSAFE_ROOT_PACKAGES:
    return utils.Classification.UNSAFE
  if reexport_root not in constants.APPROVED_ROOT_PACKAGES:
    return classify_symbol_fn(reexported)

  re_segs = reexported.split(".")[1:]
  if utils.is_unsafe_class_path(reexported) or any(
      seg in constants.DANGEROUS_PACKAGE_MEMBERS
      or seg in constants.DANGEROUS_EXEC_MODULES
      for seg in re_segs
  ):
    return utils.Classification.UNSAFE
  if utils.matches_symbol_prefix_list(reexported, constants.SUSPICIOUS_STRINGS):
    return utils.Classification.SUSPICIOUS

  return (
      classify_approved_root_fn(
          reexported, _depth=depth + 1, _extra_hooks=extra_hooks
      )
      or utils.Classification.UNKNOWN
  )


def _resolve_ast_bases(
    resolved_bases: Sequence[str],
    file_ctx: tuple[str, str, str, tuple[str, ...]],
    top_classes: Mapping[str, ast.ClassDef],
    *,
    is_restricted: bool,
    is_dataclass: bool,
    saw_unknown: bool,
    depth: int,
    extra_hooks: frozenset[str] = frozenset(),
    classify_symbol_fn: Callable[[str], utils.Classification],
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification:
  """Resolves AST base-class classifications into a final class verdict."""
  file_path, root_pkg, module_path, _ = file_ctx
  base_verdicts: list[utils.Classification] = []

  for base_name in resolved_bases:
    if (
        base_name in constants.APPROVED_AST_BASE_NAMES
        or base_name in constants.NEUTRAL_AST_BASE_NAMES
    ):
      base_verdicts.append(utils.Classification.SAFE)
    elif depth >= constants.MAX_AST_BASE_DEPTH:
      base_verdicts.append(utils.Classification.UNKNOWN)
    elif "." not in base_name:
      same_file_verdict = None
      if base_name in top_classes:
        same_file_verdict = inspect_class_via_ast(
            file_path,
            base_name,
            root_pkg,
            module_path,
            depth + 1,
            extra_hooks,
            classify_symbol_fn=classify_symbol_fn,
            classify_approved_root_fn=classify_approved_root_fn,
        )
      base_verdicts.append(same_file_verdict or utils.Classification.UNKNOWN)
    else:
      base_verdicts.append(
          classify_approved_root_fn(
              base_name, _depth=depth + 1, _extra_hooks=extra_hooks
          )
          or utils.Classification.UNKNOWN
      )

  if utils.Classification.UNSAFE in base_verdicts:
    return utils.Classification.UNSAFE
  if utils.Classification.SUSPICIOUS in base_verdicts:
    return utils.Classification.SUSPICIOUS
  if saw_unknown:
    return utils.Classification.UNKNOWN

  if is_restricted and not is_dataclass:
    active_bases = runtime_inspector.get_all_active_approved_base_classes()
    if not any(
        base_name in constants.APPROVED_AST_BASE_NAMES
        or (
            isinstance(
                live_base := runtime_inspector.resolve_dotted_path_in_sys_modules(
                    base_name
                ),
                type,
            )
            and issubclass(live_base, active_bases)
        )
        for base_name in resolved_bases
    ):
      return utils.Classification.UNKNOWN

  if all(verdict == utils.Classification.SAFE for verdict in base_verdicts):
    return utils.Classification.SAFE
  return utils.Classification.UNKNOWN


def _inspect_ast_class_node(
    node: ast.ClassDef,
    symbol_name: str,
    file_ctx: tuple[str, str, str, tuple[str, ...]],
    import_map: Mapping[str, str],
    top_funcs: Mapping[str, ast.AST],
    top_classes: Mapping[str, ast.ClassDef],
    depth: int,
    extra_hooks: frozenset[str] = frozenset(),
    *,
    classify_symbol_fn: Callable[[str], utils.Classification],
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification:
  """Classifies an `ast.ClassDef` node by checking its bases and hooks."""
  is_restricted = file_ctx[1] in constants.RESTRICTED_APPROVED_ROOTS
  method_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
  class_methods: dict[str, ast.AST] = {}
  assigned_names: set[str] = set()
  stmt_stack = list(node.body)

  while stmt_stack:
    item = stmt_stack.pop()
    if isinstance(item, ast.ClassDef):
      continue
    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
      method_nodes.append(item)
      class_methods[item.name] = item
      continue
    targets = (
        item.targets
        if isinstance(item, ast.Assign)
        else ([item.target] if isinstance(item, ast.AnnAssign) else [])
    )
    for target in targets:
      if isinstance(target, ast.Name):
        assigned_names.add(target.id)
    for child in ast.iter_child_nodes(item):
      if isinstance(child, ast.stmt):
        stmt_stack.append(child)

  member_names = set(class_methods) | assigned_names
  resolved_bases = [
      _ast_expr_to_dotted_name(base_expr, import_map)
      for base_expr in node.bases
  ]
  for kw in node.keywords:
    if kw.arg == "metaclass":
      meta_name = _ast_expr_to_dotted_name(kw.value, import_map)
      if meta_name not in ("ABCMeta", "abc.ABCMeta", "type", "builtins.type"):
        resolved_bases.append(meta_name)

  for base_name in resolved_bases:
    if utils.is_unsafe_class_path(base_name) or any(
        seg in constants.DANGEROUS_PACKAGE_MEMBERS
        or seg in constants.DANGEROUS_EXEC_MODULES
        for seg in base_name.split(".")[1:]
    ):
      return utils.Classification.UNSAFE

  saw_unknown = any(not base_name for base_name in resolved_bases)
  resolved_bases = [base for base in resolved_bases if base]
  is_dataclass = any(
      _ast_expr_to_dotted_name(dec, import_map).endswith("dataclass")
      for dec in node.decorator_list
  )

  disallowed_hooks, hooks_to_check, unknown_only = utils.class_hook_policy(
      is_restricted=is_restricted,
      is_dataclass=is_dataclass,
      extra_hooks=extra_hooks,
  )
  if is_restricted:
    if symbol_name.startswith("_"):
      saw_unknown = True
    if disallowed_hooks & member_names:
      return utils.Classification.SUSPICIOUS

  ordered_hooks = sorted(hooks_to_check, key=unknown_only.__contains__)
  for hook_name in ordered_hooks:
    fail_cls = (
        utils.Classification.UNKNOWN
        if hook_name in unknown_only
        else utils.Classification.SUSPICIOUS
    )
    if hook_name in assigned_names:
      if fail_cls != utils.Classification.UNKNOWN:
        return fail_cls
      saw_unknown = True
      continue

    need_setattr = (
        is_restricted and is_dataclass and hook_name == "__setstate__"
    )
    for method_node in method_nodes:
      if method_node.name != hook_name:
        continue
      hook_verdict = _ast_hook_status(
          method_node,
          file_ctx,
          import_map,
          top_funcs,
          top_classes,
          class_methods,
          owner_name=symbol_name,
          is_restricted=is_restricted,
          require_setattr=need_setattr,
          depth=depth,
          classify_symbol_fn=classify_symbol_fn,
          classify_approved_root_fn=classify_approved_root_fn,
      )
      if hook_verdict == utils.Classification.UNSAFE:
        return utils.Classification.UNSAFE
      if hook_verdict != utils.Classification.SAFE:
        if fail_cls != utils.Classification.UNKNOWN:
          return fail_cls
        saw_unknown = True

  return _resolve_ast_bases(
      resolved_bases,
      file_ctx,
      top_classes,
      is_restricted=is_restricted,
      is_dataclass=is_dataclass,
      saw_unknown=saw_unknown,
      depth=depth,
      extra_hooks=extra_hooks,
      classify_symbol_fn=classify_symbol_fn,
      classify_approved_root_fn=classify_approved_root_fn,
  )


@functools.lru_cache(maxsize=512)
def inspect_class_via_ast(
    file_path: str,
    symbol_name: str,
    root_pkg: str,
    module_path: str = "",
    depth: int = 0,
    extra_hooks: frozenset[str] = frozenset(),
    *,
    classify_symbol_fn: Callable[[str], utils.Classification],
    classify_approved_root_fn: Callable[..., utils.Classification | None],
) -> utils.Classification | None:
  """Classifies a class or reconstructor by statically parsing its `.py` file."""
  try:
    with open(
        file_path, "r", encoding="utf-8", errors="ignore"
    ) as source_file:
      tree = ast.parse(source_file.read(), filename=file_path)
  except (IOError, OSError, SyntaxError, ValueError, TypeError):
    return None

  mod_parts = tuple(module_path.split(".")) if module_path else ()
  pkg_parts = (
      mod_parts
      if os.path.basename(file_path) == "__init__.py"
      else mod_parts[:-1]
  )
  import_map, _, _ = _collect_ast_imports(tree.body, pkg_parts)
  top_classes = {
      stmt.name: stmt for stmt in tree.body if isinstance(stmt, ast.ClassDef)
  }
  top_funcs = {
      stmt.name: stmt
      for stmt in tree.body
      if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
  }
  file_ctx = (file_path, root_pkg, module_path, pkg_parts)

  if symbol_name in top_funcs:
    is_restricted = root_pkg in constants.RESTRICTED_APPROVED_ROOTS
    if is_restricted or not utils.is_reconstructor_name(symbol_name):
      return utils.Classification.UNKNOWN
    fn_verdict = _ast_hook_status(
        top_funcs[symbol_name],
        file_ctx,
        import_map,
        top_funcs,
        top_classes,
        depth=depth,
        classify_symbol_fn=classify_symbol_fn,
        classify_approved_root_fn=classify_approved_root_fn,
    )
    if fn_verdict == utils.Classification.SUSPICIOUS:
      return utils.Classification.UNKNOWN
    return fn_verdict

  if symbol_name not in top_classes:
    if symbol_name not in import_map:
      return None
    return _classify_ast_reexport(
        import_map[symbol_name],
        depth,
        extra_hooks,
        classify_symbol_fn=classify_symbol_fn,
        classify_approved_root_fn=classify_approved_root_fn,
    )

  return _inspect_ast_class_node(
      top_classes[symbol_name],
      symbol_name,
      file_ctx,
      import_map,
      top_funcs,
      top_classes,
      depth,
      extra_hooks,
      classify_symbol_fn=classify_symbol_fn,
      classify_approved_root_fn=classify_approved_root_fn,
  )
