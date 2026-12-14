#!/usr/bin/env python3
"""Static unbound-global check for the plugin's runtime scripts.

Catches the deleted-helper defect class: a name referenced from a
function/class/module scope that resolves to *global* scope but is bound
neither at module level nor in ``builtins`` — the call raises ``NameError``
the first time it executes. Example that shipped (spec #76): ``_split_row``
called in ``finalize_report.py`` after the helper was removed; tests and the
validator passed because no layer inspected module-scope bindings.

The analysis is fully static and stdlib-only: ``symtable`` decides which
scope every identifier resolves to (function locals, enclosing-function
free variables, and comprehension internals are already correct there);
``ast`` decides what actually *binds* a module-scope name, because symtable
is too generous at the top level — bare ``x: T`` annotations, ``del``
targets, comprehension loop variables, and walrus targets all show up with
flags that do not match runtime binding semantics. Nothing in the scanned
source is imported or executed.

Public API
----------
``find_unbound_globals(source, filename) -> list[UnboundGlobal]``
    ``source`` must already parse (``ast.parse``); raises ``SyntaxError``
    when ``symtable`` rejects scope structure that ``ast`` accepts (e.g.
    ``import *`` inside a function).
"""

from __future__ import annotations

import ast
import builtins
import symtable
from dataclasses import dataclass, field
from pathlib import Path

# The interpreter injects these into every module's globals before its code
# runs (PEP 8 conventions aside, they are never bound by an `import`).
_INTERPRETER_GLOBALS = frozenset({
    "__name__", "__doc__", "__package__", "__loader__", "__spec__",
    "__file__", "__cached__", "__builtins__", "__annotations__",
    "__class__",
})

_SCOPE_BOUNDARIES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


@dataclass
class UnboundGlobal:
    """One name that resolves to global scope without a module binding."""

    name: str
    scopes: list[str] = field(default_factory=list)
    first_line: int | None = None


def _walk_tables(table):
    """Yield a symbol table and every nested block table, depth-first."""
    yield table
    for child in table.get_children():
        yield from _walk_tables(child)


def _module_scope_names(tree):
    """Names bound (and deleted) in module scope, per the AST.

    Function/class bodies are scope boundaries — their statements do not
    bind module globals unless they say ``global`` (handled separately via
    symtable). Comprehension loop targets bind the comprehension's own
    scope, but walrus targets inside them bind the containing scope
    (PEP 572), which is the module here.
    """
    bound, deleted = set(), set()
    # `z: T` (AnnAssign without a value) records the name in
    # `__annotations__` only — no runtime binding is created.
    bare_ann_targets = {
        id(n)
        for node in ast.walk(tree)
        if isinstance(node, ast.AnnAssign) and node.value is None
        for n in ast.walk(node.target)
    }

    def visit(node, in_comp):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _SCOPE_BOUNDARIES):
                bound.add(child.name)  # `def`/`class` bind the name itself
                continue
            if isinstance(child, ast.Lambda):
                continue  # nested scope; its walrus targets bind the lambda
            if isinstance(child, ast.NamedExpr):
                if isinstance(child.target, ast.Name):
                    bound.add(child.target.id)
                visit(child.value, in_comp)
                continue
            if isinstance(child, _COMPREHENSIONS):
                visit(child, True)
                continue
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    if alias.name == "*":
                        continue  # wildcard imports handled separately
                    bound.add((alias.asname or alias.name).split(".")[0])
                continue
            if isinstance(child, ast.Name):
                if id(child) not in bare_ann_targets and not in_comp:
                    if isinstance(child.ctx, ast.Store):
                        bound.add(child.id)
                    elif isinstance(child.ctx, ast.Del):
                        deleted.add(child.id)
                continue
            if isinstance(child, ast.ExceptHandler) and child.name:
                bound.add(child.name)
            elif isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                bound.add(child.name)
            elif isinstance(child, ast.MatchMapping) and child.rest:
                bound.add(child.rest)
            visit(child, in_comp)

    visit(tree, False)
    return bound, deleted


def _global_declared_bindings(module_table):
    """Names bound at module level by `global X` writes inside functions."""
    bound = set()
    for table in _walk_tables(module_table):
        if table.get_type() == "module":
            continue
        for ident in table.get_identifiers():
            sym = table.lookup(ident)
            if sym.is_declared_global() and (sym.is_assigned() or sym.is_imported()):
                bound.add(ident)
    return bound


def _star_exported_names(path):
    """Public names a module-level `from <sibling> import *` would bind."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError):
        return set()
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        targets = node.targets if isinstance(node, ast.Assign) else ([target] if target else [])
        for t in targets:
            if not (isinstance(t, ast.Name) and t.id == "__all__"):
                continue
            try:
                literal = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                literal = None
            if isinstance(literal, (list, tuple)):
                return {n for n in literal if isinstance(n, str)}
    bound, _ = _module_scope_names(tree)
    return {n for n in bound if not n.startswith("_")}


def _star_import_bindings(tree, local_dir):
    bound = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom) or node.level or not node.module:
            continue
        if not any(a.name == "*" for a in node.names):
            continue
        target = local_dir / (node.module.replace(".", "/") + ".py")
        if target.is_file():
            bound |= _star_exported_names(target)
        # A wildcard import from a non-sibling (stdlib) module cannot be
        # resolved without executing it; such names stay unverifiable.
    return bound


def _comprehension_local_names(tree):
    """Names whose every read sits inside a comprehension that binds them.

    symtable flattens comprehension scopes into the enclosing block, so a
    module-level ``{f(x) for x in y}`` reports ``x`` as global+referenced in
    the module table even though ``x`` is comprehension-local at runtime.
    A name is suppressed only when *every* load of it is inside a comp that
    binds it — a function that reads the same name outside the comp still
    resolves to global scope and stays flag-worthy.
    """
    comps = []  # ({bound names}, {id() of every node inside the comp})
    for node in ast.walk(tree):
        if isinstance(node, _COMPREHENSIONS):
            targets = {
                n.id
                for gen in node.generators
                for n in ast.walk(gen.target)
                if isinstance(n, ast.Name)
            }
            comps.append((targets, {id(n) for n in ast.walk(node)}))
    if not comps:
        return set()
    loads = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads.setdefault(node.id, []).append(node)
    return {
        name
        for name, occs in loads.items()
        if all(
            any(id(occ) in node_ids and name in targets for targets, node_ids in comps)
            for occ in occs
        )
    }


def _is_type_checking_test(test):
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _type_checking_only_names(tree):
    """Names whose every reference sits inside an `if TYPE_CHECKING:` body.

    `TYPE_CHECKING` is False at runtime, so those references never execute;
    flagging them would be a false positive (the import guarding them is
    itself dead code at runtime).
    """
    tc_bodies = [
        stmt
        for node in ast.walk(tree)
        if isinstance(node, ast.If) and _is_type_checking_test(node.test)
        for stmt in node.body
    ]
    if not tc_bodies:
        return set()
    tc_nodes = {id(n) for stmt in tc_bodies for n in ast.walk(stmt)}
    dead, live = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            (dead if id(node) in tc_nodes else live).add(node.id)
    return dead - live


def _first_load_lines(tree):
    lines = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            lines[node.id] = min(lines.get(node.id, node.lineno), node.lineno)
    return lines


def _describe_scope(table) -> str:
    kind = table.get_type()
    if kind == "module":
        return "module top level"
    return f"{kind} '{table.get_name()}' (defined near line {table.get_lineno()})"


def find_unbound_globals(source: str, filename: str = "<script>") -> list[UnboundGlobal]:
    """Return names that resolve to global scope but are never bound.

    ``filename`` is used for error messages and to resolve sibling
    ``from x import *`` statements against other scripts in its directory.
    """
    tree = ast.parse(source, filename=filename)
    module_table = symtable.symtable(source, filename, "exec")

    bound, deleted = _module_scope_names(tree)
    bound |= _global_declared_bindings(module_table)
    bound |= _star_import_bindings(tree, Path(filename).resolve().parent)
    bound -= deleted

    allowed = set(dir(builtins)) | _INTERPRETER_GLOBALS
    dead_refs = _type_checking_only_names(tree) | _comprehension_local_names(tree)
    first_line = _first_load_lines(tree)

    hits: dict[str, UnboundGlobal] = {}
    for table in _walk_tables(module_table):
        for ident in table.get_identifiers():
            sym = table.lookup(ident)
            # is_global() + is_referenced() == a real read that resolves to
            # module scope. Assigned/imported/parameter/free/nonlocal names
            # and pure `global X` writes never reach this filter.
            if not sym.is_global() or not sym.is_referenced():
                continue
            if ident in bound or ident in allowed or ident in dead_refs:
                continue
            hit = hits.setdefault(
                ident, UnboundGlobal(name=ident, first_line=first_line.get(ident))
            )
            hit.scopes.append(_describe_scope(table))
    return sorted(hits.values(), key=lambda h: h.name)
