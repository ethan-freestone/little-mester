#!/usr/bin/env python3
"""Keep workspace diagnostic producers and journal parsing on one contract."""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT = pathlib.Path("lib/vm/system-vm-workspace.py")
CI_PARSER = pathlib.Path("tests/ci-kvm-profile.py")
PRODUCERS = frozenset((
    "_report_pid1_handoff_failure",
    "_report_workspace_bootstrap_failure",
))
EMITTER_METHODS = frozenset(("write", "debug", "info", "warning", "error", "exception"))
EMITTER_NAMES = frozenset(("print", *EMITTER_METHODS))
DUPLICATE_REGISTRY_NAME = re.compile(
    r"(?:WORKSPACE_BOOTSTRAP_OPERATIONS|WORKSPACE_FAILURE_MESSAGE_RE|"
    r"WORKSPACE_DIAGNOSTIC_.*(?:STAGES?|ERRNO|OPERATIONS|(?:RE|REGEX|PATTERN))|"
    r"WORKSPACE_(?:PID1_)?HANDOFF_STAGES)\Z")


def _targets(statement: ast.stmt) -> list[str]:
    nodes = []
    if isinstance(statement, (ast.Assign, ast.AnnAssign)):
        nodes = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    names = []
    for target in nodes:
        names.extend(node.id for node in ast.walk(target) if isinstance(node, ast.Name))
    return names


def _function(tree: ast.AST, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    return next((node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and node.name == name), None)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _has_call(node: ast.AST, name: str) -> bool:
    return any(isinstance(child, ast.Call) and _call_name(child) == name
               for child in ast.walk(node))


def _registered_prefixes(tree: ast.AST) -> set[str]:
    decoder = _function(tree, "decode_workspace_diagnostic")
    if decoder is None:
        return set()
    values: set[str] = set()
    for statement in tree.body:
        if not isinstance(statement, ast.Assign):
            continue
        if (any(isinstance(target, ast.Name)
                and target.id == "WORKSPACE_DIAGNOSTIC_PREFIX"
                for target in statement.targets)
                and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)):
            values.add(statement.value.value)
    for statement in decoder.body:
        if not isinstance(statement, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "prefixes"
                   for target in statement.targets):
            continue
        values.update(
            node.value for node in ast.walk(statement.value)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and node.value.startswith("workspace"))
    return values


def _call_contains_prefix(call: ast.Call, prefixes: set[str], tainted: set[str]) -> bool:
    for node in ast.walk(call):
        if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and any(prefix in node.value for prefix in prefixes)):
            return True
        if (isinstance(node, ast.Name)
                and (node.id in tainted or node.id == "WORKSPACE_DIAGNOSTIC_PREFIX")):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "WORKSPACE_DIAGNOSTIC_PREFIX":
            return True
    return False


def _emitter_call(call: ast.Call, aliases: set[str]) -> bool:
    if isinstance(call.func, ast.Name):
        return call.func.id in aliases or call.func.id == "print"
    return isinstance(call.func, ast.Attribute) and call.func.attr in EMITTER_METHODS


def _source_diagnostics(relative: pathlib.Path, tree: ast.AST,
                        prefixes: set[str], *, contract: bool) -> list[str]:
    diagnostics = []
    nodes = list(ast.walk(tree))
    parents = {child: parent for parent in nodes for child in ast.iter_child_nodes(parent)}

    def lexical_scope(node: ast.AST) -> ast.AST:
        current = parents.get(node)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                    ast.Lambda, ast.ClassDef)):
                return current
            current = parents.get(current)
        return tree

    def parent_scope(scope: ast.AST) -> ast.AST | None:
        current = parents.get(scope)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                    ast.Lambda, ast.ClassDef, ast.Module)):
                return current
            current = parents.get(current)
        return None

    scopes = [node for node in nodes if isinstance(
        node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef))]
    tainted_by_scope: dict[ast.AST, set[str]] = {scope: set() for scope in scopes}
    emitter_aliases_by_scope: dict[ast.AST, set[str]] = {scope: set() for scope in scopes}

    def inherited_names(scope: ast.AST, values: dict[ast.AST, set[str]]) -> set[str]:
        inherited: set[str] = set()
        ancestor = parent_scope(scope)
        while ancestor is not None:
            inherited.update(values.get(ancestor, set()))
            ancestor = parent_scope(ancestor)
        return inherited

    def expression_has_prefix(value: ast.AST, visible: set[str]) -> bool:
        return any(
            (isinstance(node, ast.Constant) and isinstance(node.value, str)
             and any(prefix in node.value for prefix in prefixes))
            or (isinstance(node, ast.Name)
                and (node.id == "WORKSPACE_DIAGNOSTIC_PREFIX" or node.id in visible))
            or (isinstance(node, ast.Attribute)
                and node.attr == "WORKSPACE_DIAGNOSTIC_PREFIX")
            for node in ast.walk(value))

    # Track aliases in their lexical scope, while making module aliases visible
    # to functions and outer-scope aliases visible to nested functions.
    for statement in nodes:
        if not isinstance(statement, ast.ImportFrom):
            continue
        scope = lexical_scope(statement)
        for alias in statement.names:
            if alias.name == "WORKSPACE_DIAGNOSTIC_PREFIX":
                tainted_by_scope[scope].add(alias.asname or alias.name)
            if alias.name in EMITTER_NAMES:
                emitter_aliases_by_scope[scope].add(alias.asname or alias.name)

    changed = True
    while changed:
        changed = False
        for statement in nodes:
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            value = statement.value
            if value is None:
                continue
            scope = lexical_scope(statement)
            visible_tainted = inherited_names(scope, tainted_by_scope)
            visible_tainted.update(tainted_by_scope[scope])
            if expression_has_prefix(value, visible_tainted):
                for name in _targets(statement):
                    if name not in tainted_by_scope[scope]:
                        tainted_by_scope[scope].add(name)
                        changed = True

            visible_emitters = inherited_names(scope, emitter_aliases_by_scope)
            visible_emitters.update(emitter_aliases_by_scope[scope])
            value_is_emitter = (
                isinstance(value, ast.Name)
                and (value.id in EMITTER_NAMES or value.id in visible_emitters))
            value_is_emitter = value_is_emitter or (
                isinstance(value, ast.Attribute) and value.attr in EMITTER_METHODS)
            if value_is_emitter:
                for name in _targets(statement):
                    if name not in emitter_aliases_by_scope[scope]:
                        emitter_aliases_by_scope[scope].add(name)
                        changed = True

    if contract:
        module_statement_ids = {id(statement) for statement in tree.body}
        contract_registry_names: set[str] = set()
    else:
        module_statement_ids = set()
        contract_registry_names = set()

    for statement in nodes:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            for name in _targets(statement):
                if DUPLICATE_REGISTRY_NAME.fullmatch(name):
                    duplicate = (not contract or id(statement) not in module_statement_ids
                                 or name in contract_registry_names)
                    if duplicate:
                        diagnostics.append(
                            f"{relative}:{statement.lineno}: duplicate workspace diagnostic registry {name}")
                    elif contract:
                        contract_registry_names.add(name)
        scope = lexical_scope(statement)
        emitter_names = inherited_names(scope, emitter_aliases_by_scope)
        emitter_names.update(emitter_aliases_by_scope[scope])
        prefix_names = inherited_names(scope, tainted_by_scope)
        prefix_names.update(tainted_by_scope[scope])
        if isinstance(statement, ast.Call) and _emitter_call(statement, emitter_names) \
                and _call_contains_prefix(statement, prefixes, prefix_names):
            diagnostics.append(
                f"{relative}:{statement.lineno}: raw workspace diagnostic prefix bypasses the contract")
        if not contract and isinstance(statement, ast.Call) and isinstance(statement.func, ast.Attribute) \
                and statement.func.attr == "compile" \
                and isinstance(statement.func.value, ast.Name) \
                and statement.func.value.id == "re" \
                and any(isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and any(prefix in node.value for prefix in prefixes)
                        for argument in statement.args for node in ast.walk(argument)):
            diagnostics.append(
                f"{relative}:{statement.lineno}: duplicate workspace diagnostic parser regex")
    return diagnostics


def check_repository(root: pathlib.Path) -> list[str]:
    contract_path = root / CONTRACT
    parser_path = root / CI_PARSER
    try:
        contract_source = contract_path.read_text(encoding="utf-8")
        contract_tree = ast.parse(contract_source, filename=str(CONTRACT))
        parser_tree = ast.parse(parser_path.read_text(encoding="utf-8"), filename=str(CI_PARSER))
    except (OSError, SyntaxError, UnicodeError) as error:
        return [f"workspace diagnostic contract sources are unavailable: {error}"]

    diagnostics: list[str] = []
    required_contract_functions = {
        "encode_workspace_diagnostic", "decode_workspace_diagnostic",
        "normalize_workspace_diagnostic_errno", "workspace_diagnostic_is_primary",
    }
    missing = required_contract_functions - {
        node.name for node in contract_tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    if missing:
        diagnostics.append(
            f"{CONTRACT}: missing shared diagnostic functions: {', '.join(sorted(missing))}")

    required_registries = {
        "WORKSPACE_DIAGNOSTIC_LOOKUP_STAGES",
        "WORKSPACE_DIAGNOSTIC_HANDOFF_STAGES",
        "WORKSPACE_DIAGNOSTIC_BOOTSTRAP_OPERATIONS",
        "WORKSPACE_DIAGNOSTIC_ERRNO_MAX",
        "WORKSPACE_DIAGNOSTIC_JOURNAL_GREP",
    }
    declared = {name for statement in contract_tree.body for name in _targets(statement)}
    if absent := required_registries - declared:
        diagnostics.append(
            f"{CONTRACT}: missing central diagnostic registries: {', '.join(sorted(absent))}")

    for producer in PRODUCERS:
        function = _function(contract_tree, producer)
        if function is None or not _has_call(function, "encode_workspace_diagnostic"):
            diagnostics.append(
                f"{CONTRACT}: producer {producer} must use encode_workspace_diagnostic")

    sender = _function(contract_tree, "_send_pid1_pidfd_and_wait_for_ack")
    if sender is None or not _has_call(sender, "_open_pid_namespace_for_children") \
            or _has_call(sender, "_open_pid_namespace_for_pid"):
        diagnostics.append(
            f"{CONTRACT}: direct intermediate must transfer its pid_for_children namespace fd")
    verifier = _function(contract_tree, "_verify_received_pid1")
    if verifier is None or _has_call(verifier, "_open_pid_namespace_for_pid") \
            or _has_call(verifier, "_pid_namespace_identity_for_pid"):
        diagnostics.append(
            f"{CONTRACT}: host verifier must inspect only the transferred namespace fd")

    diagnostic_record = _function(parser_tree, "_safe_workspace_diagnostic_record")
    if (diagnostic_record is None or not any(
            isinstance(node, ast.Call)
            and ((isinstance(node.func, ast.Name)
                  and node.func.id == "decode_workspace_diagnostic")
                 or (isinstance(node.func, ast.Attribute)
                     and node.func.attr == "decode_workspace_diagnostic"))
            for node in ast.walk(diagnostic_record))):
        diagnostics.append(
            f"{CI_PARSER}: journal record parser must call the shared diagnostic decoder")
    summarizer = _function(parser_tree, "summarize_workspace_unit_journal_output")
    if summarizer is None or not _has_call(summarizer, "_safe_workspace_diagnostic_record"):
        diagnostics.append(
            f"{CI_PARSER}: journal summarizer must route records through the shared decoder")

    prefixes = _registered_prefixes(contract_tree)
    if not prefixes:
        diagnostics.append(f"{CONTRACT}: diagnostic decoder has no registered prefixes")
    else:
        grep_pattern = next(("".join(
            node.value for node in ast.walk(statement.value)
            if isinstance(node, ast.Constant) and isinstance(node.value, str))
            for statement in contract_tree.body
            if isinstance(statement, ast.Assign)
            and any(isinstance(target, ast.Name)
                    and target.id == "WORKSPACE_DIAGNOSTIC_JOURNAL_GREP"
                    for target in statement.targets)), "")
        if missing_prefixes := {prefix for prefix in prefixes if prefix not in grep_pattern}:
            diagnostics.append(
                f"{CONTRACT}: diagnostic journal filter omits registered prefixes: "
                f"{', '.join(sorted(missing_prefixes))}")

    for directory in (root / "lib/vm", root / "tests", root / "scripts", root / "tools"):
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*.py")):
            relative = path.relative_to(root)
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(relative))
            except (OSError, SyntaxError, UnicodeError) as error:
                diagnostics.append(f"{relative}: cannot inspect workspace diagnostic drift: {error}")
                continue
            diagnostics.extend(_source_diagnostics(
                relative, tree, prefixes, contract=(relative == CONTRACT)))

    ci_errno_use = any(
        isinstance(node, ast.Attribute) and node.attr == "errorcode"
        and isinstance(node.value, ast.Name) and node.value.id == "errno"
        for node in ast.walk(parser_tree))
    if ci_errno_use:
        diagnostics.append(
            f"{CI_PARSER}: diagnostic errno normalization must use the shared contract")
    return diagnostics


def main() -> int:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--root", type=pathlib.Path, default=ROOT,
                                 help=argparse.SUPPRESS)
    args = argument_parser.parse_args()
    diagnostics = check_repository(args.root.resolve())
    if diagnostics:
        print("Workspace diagnostic contract failed:", file=sys.stderr)
        for diagnostic in diagnostics:
            print(f"  {diagnostic}", file=sys.stderr)
        return 1
    print("Workspace diagnostic contract passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
