"""CI AST Static Check — Bans dynamic f-string/concatenated SQL inside text() or execute().

Finding H defense-in-depth guardrail: because `clinicsphere_app` sets transaction-local RLS
variables, arbitrary SQL injection would bypass RLS. Every SQL statement MUST be parameterized
SQLAlchemy ORM or a static constant literal `text(...)` with bound parameters.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

FORBIDDEN_FUNCS = {"text", "execute", "exec_driver_sql"}


def scan_source(source: str, filename: str) -> list[str]:
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name not in FORBIDDEN_FUNCS or not node.args:
            continue

        first_arg = node.args[0]
        if isinstance(first_arg, ast.JoinedStr):
            violations.append(
                f"{filename}:{node.lineno}: f-string forbidden inside {func_name}()"
            )
        elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Add, ast.Mod)):
            violations.append(
                f"{filename}:{node.lineno}: string concatenation/% formatting forbidden"
                f" inside {func_name}()"
            )
        elif (
            isinstance(first_arg, ast.Call)
            and isinstance(first_arg.func, ast.Attribute)
            and first_arg.func.attr == "format"
        ):
            violations.append(
                f"{filename}:{node.lineno}: .format() forbidden inside {func_name}()"
            )

    return violations


def scan_directory(root: Path) -> list[str]:
    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        # SQLite WAL pragma setup uses bounded integer PRAGMA on local non-PHI rate-limit DB only
        if path.name == "sqlite_wal.py":
            continue
        source = path.read_text(encoding="utf-8")
        violations.extend(scan_source(source, str(path)))
    return violations


def main() -> int:
    api_app = Path(__file__).resolve().parent.parent / "app"
    violations = scan_directory(api_app)
    if violations:
        print("AST SQL-INJECTION GUARD FAILED:")
        for v in violations:
            print(f"  - {v}")
        return 1
    print(f"AST SQL-injection guard PASSED across {api_app}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
