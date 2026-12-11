#!/usr/bin/env python3
"""Validate CI stage references against the shared reporting enum."""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
REPORTER = pathlib.Path("lib/vm/vm-stage-reporting.py")
SHELL_STAGE_ARRAY = re.compile(r"\bstage_refs\s*=\s*\((.*?)\)", re.DOTALL)
SHELL_STAGE_ASSIGNMENT = re.compile(r"\bstage_report_ref\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\b")
SHELL_DIRECT_STAGE = re.compile(r"--stage(?:=|\s+)([A-Z][A-Z0-9_]*)\b")
SHELL_REFERENCE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
STAGE_KEYWORD_APIS = frozenset({"run_process", "run", "invoke_lab"})


def registered_stage_references(root: pathlib.Path) -> set[str]:
    """Read enum member names from the one authoritative runtime definition."""
    path = root / REPORTER
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name != "Stage":
            continue
        return {
            target.id
            for statement in node.body
            if isinstance(statement, ast.Assign)
            for target in statement.targets
            if isinstance(target, ast.Name)
        }
    raise ValueError(f"{path}: authoritative Stage enum is missing")


def _stage_member(node: ast.AST) -> str | None:
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "Stage"):
        return node.attr
    return None


def _annotation_is_stage(annotation: ast.AST | None) -> bool:
    return annotation is not None and any(
        isinstance(node, ast.Name) and node.id == "Stage" for node in ast.walk(annotation))


def _typed_stage_parameter(node: ast.AST, parameter: str, parents: dict[ast.AST, ast.AST]) -> bool:
    current = node
    while current in parents:
        current = parents[current]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arguments = current.args
            return any(arg.arg == parameter and _annotation_is_stage(arg.annotation)
                       for arg in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs))
    return False


def _expression_error(node: ast.AST, refs: set[str],
                     parents: dict[ast.AST, ast.AST]) -> str | None:
    member = _stage_member(node)
    if member is not None:
        return None if member in refs else f"Stage.{member} is not registered"
    if isinstance(node, ast.Constant) and node.value is None:
        return None
    if isinstance(node, ast.IfExp):
        return (_expression_error(node.body, refs, parents)
                or _expression_error(node.orelse, refs, parents))
    if isinstance(node, ast.Name) and _typed_stage_parameter(node, node.id, parents):
        return None
    return "stage reporting must use a registered Stage member or a Stage-typed parameter"


def validate_python_source(relative: pathlib.Path, source: str,
                           refs: set[str]) -> list[str]:
    try:
        tree = ast.parse(source, filename=str(relative))
    except SyntaxError as error:
        return [f"{relative}:{error.lineno}: Python syntax error: {error.msg}"]
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    diagnostics = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        candidates: list[tuple[ast.AST, str]] = []
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        function = node.func.id if isinstance(node.func, ast.Name) else ""
        if method in {"timed_stage", "progress"} and node.args:
            candidates.append((node.args[0], f"{method} argument"))
        elif function in {"timed_run", "_timed_ci_stage"} and node.args:
            candidates.append((node.args[0], f"{function} argument"))
        if method in STAGE_KEYWORD_APIS or function in STAGE_KEYWORD_APIS:
            candidates.extend((keyword.value, "stage argument")
                              for keyword in node.keywords if keyword.arg == "stage")
        for expression, description in candidates:
            error = _expression_error(expression, refs, parents)
            if error:
                diagnostics.append(f"{relative}:{node.lineno}: invalid {description}: {error}")
    return diagnostics


def validate_shell_source(relative: pathlib.Path, source: str,
                          refs: set[str]) -> list[str]:
    diagnostics = []
    for match in SHELL_STAGE_ARRAY.finditer(source):
        for reference in SHELL_REFERENCE.findall(match.group(1)):
            if reference not in refs:
                diagnostics.append(
                    f"{relative}: invalid stage reference {reference} in stage_refs array")
    for match in SHELL_STAGE_ASSIGNMENT.finditer(source):
        reference = match.group(1)
        if reference not in refs:
            diagnostics.append(f"{relative}: invalid stage reference {reference} in stage_report_ref")
    for match in SHELL_DIRECT_STAGE.finditer(source):
        reference = match.group(1)
        if reference not in refs:
            diagnostics.append(f"{relative}: invalid --stage reference {reference}")
    return diagnostics


def _reporting_sources(root: pathlib.Path) -> list[pathlib.Path]:
    python_sources = sorted(path for path in (root / "lib/vm").rglob("*.py")
                            if path.relative_to(root) != REPORTER)
    python_sources.extend(sorted(
        path for path in (root / "tests").glob("ci-*.py")
        if not path.name.endswith(".test.py")))
    shell_sources = [root / "scripts/validate"]
    shell_sources.extend(sorted((root / "tests").glob("ci-*.sh")))
    return [path for path in (*python_sources, *shell_sources) if path.is_file()]


def check_repository(root: pathlib.Path) -> list[str]:
    refs = registered_stage_references(root)
    diagnostics = []
    for path in _reporting_sources(root):
        relative = path.relative_to(root)
        source = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            diagnostics.extend(validate_python_source(relative, source, refs))
        else:
            diagnostics.extend(validate_shell_source(relative, source, refs))
    return diagnostics


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT,
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        diagnostics = check_repository(args.root.resolve())
    except (OSError, ValueError, SyntaxError) as error:
        print(f"CI stage contract could not be checked: {error}", file=sys.stderr)
        return 2
    if diagnostics:
        print("CI stage reporting contract failed:", file=sys.stderr)
        for diagnostic in diagnostics:
            print(f"  {diagnostic}", file=sys.stderr)
        return 1
    print("CI stage reporting contract passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
