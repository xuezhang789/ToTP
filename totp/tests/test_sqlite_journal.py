import sqlite3
from contextlib import closing
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import SimpleTestCase


class SQLiteJournalTests(SimpleTestCase):
    databases = {"default"}

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "test #1.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE example (n INTEGER)")
            db.execute("INSERT INTO example VALUES (1)")
        self.default = connection.copy()
        self.default.settings_dict["NAME"] = self.path
        self.default.settings_dict["OPTIONS"].update(timeout=0.02, init_command="PRAGMA synchronous=FULL")
        self.addCleanup(self.default.close)
        self.enterContext(patch("totp.management.commands.sqlite_journal.connection", self.default))

    def command(self, *args):
        out = StringIO()
        call_command("sqlite_journal", *args, stdout=out, stderr=StringIO())
        return out.getvalue()

    def test_status_is_read_only_and_switches_persist_across_connections(self):
        self.assertIn("journal_mode=delete", self.command())
        for mode in ("wal", "wal", "delete"):
            with self.subTest(mode=mode):
                status = self.command("--set", mode)
                self.assertIn(f"journal_mode={mode}", status)
                self.assertIn("synchronous=FULL (2)", status)
                self.assertEqual(status, self.command())
                with closing(sqlite3.connect(self.path)) as db:
                    self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], mode)
                    self.assertEqual(db.execute("SELECT n FROM example").fetchall(), [(1,)])

    def test_rejects_missing_empty_and_non_file_databases(self):
        missing = self.path.with_name("missing.sqlite3")
        empty = self.path.with_name("empty.sqlite3")
        empty.touch()
        for name in (missing, empty, ":memory:", "file:tmp?mode=memory", ""):
            self.default.settings_dict["NAME"] = name
            with self.subTest(name=name), self.assertRaises(CommandError):
                self.command("--set", "wal")
        self.assertFalse(missing.exists())
        self.assertEqual(empty.stat().st_size, 0)
        self.default.settings_dict["NAME"] = self.path
        with patch.object(self.default, "vendor", "other"), self.assertRaises(CommandError):
            self.command()

    def test_does_not_close_or_commit_active_transaction(self):
        with self.default.cursor() as cursor:
            cursor.execute("BEGIN IMMEDIATE")
            cursor.execute("UPDATE example SET n=2")
            with self.assertRaisesMessage(CommandError, "事务"):
                self.command("--set", "wal")
            self.assertTrue(self.default.connection.in_transaction)
            cursor.execute("ROLLBACK")
            cursor.execute("SELECT n FROM example")
            self.assertEqual(cursor.fetchone(), (1,))

    def test_busy_database_remains_unchanged(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaisesMessage(CommandError, "繁忙"):
                self.command("--set", "wal")
        self.assertIn("journal_mode=delete", self.command())

    def test_does_not_enable_wal_with_reduced_durability(self):
        self.default.settings_dict["OPTIONS"]["init_command"] = "PRAGMA synchronous=NORMAL"
        self.assertIn("synchronous=NORMAL (1)", self.command())
        with self.assertRaisesMessage(CommandError, "FULL"):
            self.command("--set", "wal")
        self.assertIn("journal_mode=delete", self.command())

    def test_detects_lower_synchronization_on_reopen_and_reverts(self):
        initial, reopen, revert = (self.default.copy() for _ in range(3))
        reopen.settings_dict["OPTIONS"]["init_command"] = "PRAGMA synchronous=NORMAL"
        with patch.object(self.default, "copy", side_effect=[initial, reopen, revert]):
            with self.assertRaisesMessage(CommandError, "已恢复 DELETE"):
                self.command("--set", "wal")
        self.assertIn("journal_mode=delete", self.command())
