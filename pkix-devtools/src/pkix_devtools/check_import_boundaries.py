# SPDX-FileCopyrightText: Copyright 2026
#
# SPDX-License-Identifier: Apache-2.0

"""Fail if a Python file imports a module that the rules of its directory do not permit.

    check-import-boundaries [--pyproject pyproject.toml]

The rules are a table in `pyproject.toml`, one entry per directory (relative to the file). An entry is a list of the
modules that the files below the directory must not import, or a table with the lists `forbid` and `allow`; a module
stands for its submodules too:

    [tool.pkix-devtools.import-boundaries]
    "mock_ca" = ["resources", "cryptography"]
    "src/my_library" = { allow = ["pyasn1", "cryptography"], forbid = ["cryptography.x509"] }

With `allow`, every module that is not listed is reported, except the standard library and the top-level package of
the file itself. `forbid` wins over `allow`.

A relative import is checked by its absolute name. Packages are expected next to `pyproject.toml` or in `src/`.

A rule that forbids nothing and a directory without Python files are errors, so that a mistyped rule or a renamed
directory does not leave a rule that checks nothing.
"""

import argparse
import ast
import sys
import tomllib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


def read_rule(directory: str, rule: Any) -> Tuple[List[str], Optional[List[str]]]:
    """Return the forbidden and the allowed modules of a rule; without an allow-list the second is None.

    :raises ValueError: If the rule has another form or forbids nothing.
    """
    table = {"forbid": rule} if isinstance(rule, list) else rule
    if not isinstance(table, dict):
        raise ValueError(f"{directory}: the rule must be a list of modules or a table with forbid and allow")
    if unknown := sorted(table.keys() - {"forbid", "allow"}):
        raise ValueError(f"{directory}: unknown key {', '.join(unknown)}, a rule has forbid and allow")
    for names in table.values():
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            raise ValueError(f"{directory}: forbid and allow must be lists of module names")
        if wrong := [name for name in names if not all(part.isidentifier() for part in name.split("."))]:
            raise ValueError(f"{directory}: {', '.join(map(repr, wrong))} is not a module name")
    if "allow" not in table and not table.get("forbid"):
        raise ValueError(f"{directory}: the rule forbids nothing")
    return table.get("forbid", []), table.get("allow")


def package_of(path: Path) -> Tuple[str, ...]:
    """Return the names of the package that contains a file, given its path relative to pyproject.toml."""
    parts = path.parent.parts
    return parts[1:] if parts[:1] == ("src",) else parts


def imported_modules(source: str, package: Tuple[str, ...]) -> List[Tuple[str, ...]]:
    """Return the names of each import of a source text, anywhere in it.

    ``import a.b`` gives ``("a.b",)``. ``from a import b`` gives ``("a", "a.b")``, because ``b`` can be a submodule.

    :param package: The package of the file, for relative imports.
    :return: The imports in the order of their names. One that goes beyond the top package is as written: ``..a``.
    """
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update((alias.name,) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level > len(package):
                found.add(("." * node.level + (node.module or ""),))
                continue
            base = package[: len(package) - node.level + 1] if node.level else ()
            module = ".".join([*base, *([node.module] if node.module else [])])
            found.update((module, f"{module}.{alias.name}") for alias in node.names)
    return sorted(found)


def _covers(names: Iterable[str], imported: str) -> bool:
    return any(imported == name or imported.startswith(name + ".") for name in names)


def violations(root: Path, rules: Dict[str, Any]) -> List[str]:
    """Return one line per import that a rule does not permit, and per rule whose directory has no Python file.

    :raises ValueError: If a rule is not one, see :func:`read_rule`.
    """
    found: List[str] = []
    for directory, rule in rules.items():
        forbidden, allowed = read_rule(directory, rule)
        files = sorted((root / directory).rglob("*.py"))
        if not files:
            found.append(f"{directory}: no Python files, the rule checks nothing")
        for path in files:
            file = path.relative_to(root)
            package = package_of(file)
            lines = []
            for names in imported_modules(path.read_text(encoding="utf-8"), package):
                if names[0].startswith("."):
                    lines.append(f"{file} imports {names[0]}, a relative import beyond the top package")
                elif hits := [name for name in names if _covers(forbidden, name)]:
                    lines.extend(f"{file} imports {name}, which {directory}/ must not" for name in hits)
                elif allowed is not None:
                    permitted = [*allowed, *package[:1], *sys.stdlib_module_names]
                    if not any(_covers(permitted, name) for name in names):
                        lines.append(f"{file} imports {names[-1]}, which is not in the allow-list of {directory}/")
            found.extend(dict.fromkeys(lines))
    return found


def main(argv: Optional[List[str]] = None) -> int:
    """Run the tool."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    args = parser.parse_args(argv)
    config = tomllib.loads(args.pyproject.read_text(encoding="utf-8"))
    rules = config.get("tool", {}).get("pkix-devtools", {}).get("import-boundaries")
    if not rules or not isinstance(rules, dict):
        print(f"{args.pyproject} has no [tool.pkix-devtools.import-boundaries] table")
        return 2
    wrong = []
    for directory, rule in rules.items():
        try:
            read_rule(directory, rule)
        except ValueError as err:
            wrong.append(str(err))
    if wrong:
        print("\n".join(wrong))
        return 2
    found = violations(args.pyproject.parent, rules)
    for line in found:
        print(line)
    print(f"{len(found)} import rule violation(s)" if found else f"imports keep the rules of {len(rules)} directories")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
