#!/usr/bin/env python3
"""Validate GIVEN/WHEN/THEN docstring style in Python unit tests."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Iterable, Sequence
from pathlib import Path

GWT_PREFIXES: tuple[str, ...] = ("GIVEN", "WHEN", "THEN")
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


def _non_empty_lines(docstring: str) -> list[str]:
    """Return stripped non-empty docstring lines."""
    return [line.strip() for line in docstring.splitlines() if line.strip()]


def _validate_gwt_docstring(docstring: str) -> list[str]:
    """Validate GIVEN/WHEN/THEN order in a docstring."""
    lines = _non_empty_lines(docstring)
    errors: list[str] = []
    if len(lines) < 3:
        return ["docstring must contain at least three non-empty lines for GIVEN/WHEN/THEN."]

    for index, prefix in enumerate(GWT_PREFIXES):
        if not lines[index].startswith(prefix):
            errors.append(f"docstring line {index + 1} must start with '{prefix}'.")
    return errors


def _is_test_node(node: FunctionNode) -> bool:
    """Return whether the function node is a unit test target."""
    return node.name.startswith("test_")


def _check_test_node(node: FunctionNode, location: str) -> list[str]:
    """Validate a single test node."""
    docstring = ast.get_docstring(node, clean=True)
    if not docstring:
        return [f"{location}: missing docstring."]

    return [f"{location}: {error}" for error in _validate_gwt_docstring(docstring)]


def check_python_source(source: str, filename: str = "<string>") -> list[str]:
    """Validate GIVEN/WHEN/THEN docstrings for `test_*` functions and methods."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        line = exc.lineno or 0
        column = exc.offset or 0
        return [f"{filename}:{line}:{column}: unable to parse Python source: {exc.msg}"]

    errors: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_test_node(node):
            location = f"{filename}: line {node.lineno}, function `{node.name}`"
            errors.extend(_check_test_node(node, location))
            continue

        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_test_node(member):
                    location = f"{filename}: line {member.lineno}, method `{node.name}.{member.name}`"
                    errors.extend(_check_test_node(member, location))
    return errors


def check_python_file(file_path: Path) -> list[str]:
    """Validate a single Python file."""
    try:
        source = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"{file_path}: unable to read file: {exc}"]
    return check_python_source(source, filename=str(file_path))


def _collect_python_files(paths: Iterable[Path]) -> list[Path]:
    """Collect Python files from file and directory paths."""
    files: set[Path] = set()
    for path in paths:
        if path.is_file() and path.suffix == ".py":
            files.add(path)
        elif path.is_dir():
            files.update(candidate for candidate in path.rglob("*.py") if candidate.is_file())
    return sorted(files)


def check_paths(paths: Sequence[str | Path]) -> list[str]:
    """Validate Python files from a sequence of paths."""
    normalized = [Path(path) if not isinstance(path, Path) else path for path in paths]
    python_files = _collect_python_files(normalized)
    if not python_files:
        joined = ", ".join(str(path) for path in normalized)
        return [f"No Python files found in: {joined}"]

    errors: list[str] = []
    for file_path in python_files:
        errors.extend(check_python_file(file_path))
    return errors


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description=("Validate that test function docstrings use GIVEN/WHEN/THEN in the first three non-empty lines.")
    )
    parser.add_argument("paths", nargs="+", help="Python file or directory paths to validate.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run command line validation."""
    args = _parse_args(argv)
    errors = check_paths(args.paths)
    if errors:
        for error in errors:
            print(error)  # noqa: T201
        return 1

    print("No GIVEN/WHEN/THEN docstring violations found.")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
