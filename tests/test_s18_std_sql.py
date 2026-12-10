"""VLD-S18 exercises std.sql through its public SDK surface."""

import json
import tempfile
import unittest
from pathlib import Path

from vld.suites.std_sql import SQL_SUITE, _generate, _sqlite

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestStdSql(unittest.TestCase):
    def test_sqlite_oracle_observes_transaction_and_binding_semantics(self):
        cases = {name: _sqlite(request) for name, request in SQL_SUITE.corpus}
        self.assertEqual(cases["sql-bind-quoted-text"].value, "O'Reilly ? ' quotes")
        self.assertEqual(cases["sql-commit"].value, 1)
        self.assertEqual(cases["sql-rollback"].value, 0)
        self.assertEqual(cases["sql-missing-table"].error_category, "sql_error")

    def test_generator_and_required_target(self):
        self.assertEqual(_generate(42, 0), _generate(42, 0))
        self.assertIn("operation", json.loads(_generate(42, 0).raw_bytes))
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FileNotFoundError):
            SQL_SUITE.run(REPO_ROOT, kova_binary=Path(tmp) / "kova")
