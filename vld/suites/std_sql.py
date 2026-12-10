"""Public std.sql differential execution against CPython's SQLite engine."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from vld.comparator import Observation
from vld.generator import DecisionLog, GeneratedCase, SplitMix64
from vld.kova_build_inputs import KovaBuildInputs
from vld.kova_mod_builder import build_cached_kova_mod_harness
from vld.suites.stdlib_blackbox import BlackBoxSuite
from vld.toolchain_probe import compute_sha256_file

TARGET = "kova-std-sql"
ORACLE = "python-sqlite3-engine"
HARNESS = Path(__file__).resolve().parents[1] / "workers" / "kova_std_sql_harness.kova"
OPERATIONS = ("bind", "commit", "rollback", "missing_table")
TEXT = ("", "O'Reilly", "éclair 日本語", "line 1\nline 2", "?' \" :name", "🍵")


def _sqlite(request: dict) -> Observation:
    operation = request["operation"]
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        db.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY, body TEXT)")
        if operation == "bind":
            key, body = request["key"], request["body"]
            db.execute("INSERT INTO entries (id, body) VALUES (?, ?)", (key, body))
            row = db.execute("SELECT body FROM entries WHERE id = ?", (key,)).fetchone()
            return Observation(ORACLE, "ok", value=row[0] if row else None)
        if operation == "missing_table":
            try:
                db.execute("DELETE FROM absent")
            except sqlite3.OperationalError as error:
                return Observation(ORACLE, "reject", error_category="sql_error", detail=str(error))
            return Observation(ORACLE, "ok", value=None)
        db.execute("BEGIN")
        db.execute("INSERT INTO entries (id, body) VALUES (1, 'in transaction')")
        if operation == "commit":
            db.commit()
        else:
            db.rollback()
        return Observation(ORACLE, "ok", value=db.execute("SELECT COUNT(*) FROM entries").fetchone()[0])


def _generate(seed: int, index: int) -> GeneratedCase:
    rng = SplitMix64(seed ^ ((index + 1) * 0x9E3779B97F4A7C15))
    log = DecisionLog()
    operation = OPERATIONS[log.draw(rng, len(OPERATIONS))]
    key = log.draw(rng, 1 << 32) - (1 << 31)
    body = "".join(TEXT[log.draw(rng, len(TEXT))] for _ in range(log.draw(rng, 6)))
    request = {"operation": operation, "key": key, "body": body}
    return GeneratedCase(
        f"fuzz-sql-{seed}-{index}", seed, index, "edge",
        json.dumps(request, ensure_ascii=False).encode("utf-8"), tuple(log.decisions),
    )


@contextmanager
def _target(compiler: Path):
    inputs = KovaBuildInputs.from_compiler(compiler)
    binary = build_cached_kova_mod_harness(compiler, HARNESS, mod_name="vld_kova_std_sql", build_inputs=inputs)
    locks = {
        TARGET: {"language": "kova", "underlying_impl": "std.sql",
                 "build": {**inputs.metadata(), "artifact_sha256": compute_sha256_file(binary)},
                 "source_sha256": hashlib.sha256(HARNESS.read_bytes()).hexdigest()},
        ORACLE: {"language": "python", "version": sqlite3.sqlite_version, "underlying_impl": "sqlite3",
                 "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
    }

    def observe(request: dict) -> Observation:
        operation = request["operation"]
        if operation not in OPERATIONS:
            raise ValueError(f"unknown SQL operation: {operation}")
        with tempfile.TemporaryDirectory(prefix="vld-std-sql-") as directory:
            proc = subprocess.run(
                [str(binary), directory, operation, str(request.get("key", 0)), request.get("body", "")],
                capture_output=True, timeout=5,
            )
            result = Path(directory) / "result.txt"
            error = Path(directory) / "error.txt"
            if proc.returncode == 0 and result.is_file():
                raw = result.read_bytes().decode("utf-8")
                value = raw if operation == "bind" else json.loads(raw)
                return Observation(TARGET, "ok", value=value)
            if proc.returncode == 1 and error.is_file():
                return Observation(TARGET, "reject", error_category="sql_error", detail=error.read_text(encoding="utf-8"))
            return Observation(TARGET, "infra_error", detail=f"SQL harness exited {proc.returncode}: {proc.stderr!r}")

    yield observe, locks
    if KovaBuildInputs.from_compiler(compiler) != inputs:
        raise RuntimeError("Kova compiler or SDK changed during the SQL run")


SQL_SUITE = BlackBoxSuite(
    "std_sql", TARGET, ORACLE, "contract.std.sql.sqlite_subset.v1",
    (
        ("sql-bind-quoted-text", {"operation": "bind", "key": 10, "body": "O'Reilly ? ' quotes"}),
        ("sql-bind-unicode", {"operation": "bind", "key": -42, "body": "日本語 🍵\né"}),
        ("sql-bind-empty", {"operation": "bind", "key": 0, "body": ""}),
        ("sql-bind-max-i64", {"operation": "bind", "key": (1 << 63) - 1, "body": "maximum"}),
        ("sql-commit", {"operation": "commit"}),
        ("sql-rollback", {"operation": "rollback"}),
        ("sql-missing-table", {"operation": "missing_table"}),
    ),
    _generate, _sqlite, _target,
)
