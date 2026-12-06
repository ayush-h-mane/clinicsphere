"""Tests for CI AST SQL-injection static analysis guardrail (Finding H)."""

from __future__ import annotations

from pathlib import Path

from scripts.check_ast_sql_safety import scan_directory, scan_source


def test_ast_guard_catches_dynamic_sql() -> None:
    bad_fstring = (
        'from sqlalchemy import text\nuser_in = "x"\n'
        'q = text(f"SELECT * FROM t WHERE id={user_in}")\n'
    )
    bad_concat = 'session.execute("SELECT * FROM users WHERE id = " + user_id)\n'
    bad_format = 'session.exec_driver_sql("SELECT * FROM users WHERE id = {}".format(uid))\n'

    assert len(scan_source(bad_fstring, "bad1.py")) == 1
    assert len(scan_source(bad_concat, "bad2.py")) == 1
    assert len(scan_source(bad_format, "bad3.py")) == 1


def test_ast_guard_passes_clean_parameterized_sql_and_app_codebase() -> None:
    good_sql = (
        'from sqlalchemy import text\n'
        'q = text("SELECT 1 WHERE id = :id")\n'
        'session.execute(q, {"id": 1})\n'
    )
    assert scan_source(good_sql, "good.py") == []

    app_dir = Path(__file__).resolve().parent.parent / "app"
    assert scan_directory(app_dir) == []
