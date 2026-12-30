"""Tests of the parts of `update` that decide whether people keep their access.

The switch itself needs systemd; docs/updating.md says how it is tried out.
"""

import dataclasses
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lore_auth_server.config import Config, load_config
from lore_auth_server.probe import Answer, _compare, _expected, copy_data
from lore_auth_server.service import Authority
from lore_auth_server.store import Store
from lore_auth_server.tokens import TokenIssuer
from lore_auth_server.update import READ_SCRIPT, WRITE_SCRIPT, UpdateError, _number, _same, write_config

REPO = "urc-" + "a" * 32
W = {"read", "write"}
# The tables as version 0.1.0 made them.
SCHEMA_0_1 = """
CREATE TABLE users (name TEXT PRIMARY KEY, display_name TEXT NOT NULL, password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
    visible_to_users INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE repositories (resource_id TEXT PRIMARY KEY, name TEXT NOT NULL, creator TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL);
CREATE TABLE grants (user_name TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE, resource_id TEXT NOT NULL,
    access TEXT NOT NULL DEFAULT 'write', push_protected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_name, resource_id));
CREATE TABLE servers (url TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE api_keys (key_hash TEXT PRIMARY KEY, user_name TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
"""


class CompareTest(unittest.TestCase):
    def compare(self, answer, before, after=None):
        return _compare({"ann": answer}, {"ann": before}, {"ann": after or before})

    def test_the_same_access_is_fine(self):
        self.assertEqual(self.compare(Answer({REPO: W}), (False, {REPO: W})), [])
        self.assertEqual(self.compare(Answer({REPO: W | {"new-right"}}), (False, {REPO: W})), [])

    def test_lost_smaller_and_unexpected_access(self):
        self.assertIn("lost access", self.compare(Answer({}), (False, {REPO: W}))[0])
        self.assertIn("less access", self.compare(Answer({REPO: {"read"}}), (False, {REPO: W}))[0])
        self.assertIn("nobody gave", self.compare(Answer({REPO: W}), (False, {}))[0])
        self.assertIn("refused", self.compare(Answer({}, "INTERNAL", False), (False, {REPO: W}))[0])

    def test_an_older_version_may_leave_out_what_creators_got_later(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            config = Config("https://a.test:1", "https://a.test:2", ["a.test"], data_dir=Path(folder))
            store = Store(config.db_path)
            self.addCleanup(store.close)
            store.add_user("ann", "ann-password")
            store.add_repository(REPO, "game", creator="ann")
            expected = _expected(Authority(config, store, TokenIssuer(config)))
            for rights in (W, W | {"owner"}):
                self.assertEqual(_compare({"ann": Answer({REPO: rights})}, expected, expected), [])
            self.assertIn("less access", _compare({"ann": Answer({REPO: {"read"}})}, expected, expected)[0])

    def test_a_disabled_user_has_to_be_refused(self):
        self.assertEqual(self.compare(Answer({}, "UNAUTHENTICATED", True), (True, {})), [])
        self.assertIn("let in", self.compare(Answer({}), (True, {}))[0])
        self.assertIn("refused", self.compare(Answer({}, "UNAUTHENTICATED", True), (False, {REPO: W}))[0])

    def test_access_given_or_taken_meanwhile_is_not_a_fault(self):
        for answer in (Answer({REPO: W}), Answer({})):
            self.assertEqual(self.compare(answer, (False, {}), (False, {REPO: W})), [])
            self.assertEqual(self.compare(answer, (False, {REPO: W}), (False, {})), [])


class DataTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.config = Config("https://a.test:1", "https://a.test:2", ["a.test"], data_dir=self.folder)
        store = Store(self.config.db_path)
        store.add_user("root", "root-password", is_admin=True)
        store.add_user("ann", "ann-password")
        store.add_repository(REPO, "game", creator="root")
        store.grant("ann", REPO)
        store.close()
        TokenIssuer(self.config)
        self.path = self.folder / "config.toml"
        write_config(self.config, self.path)

    def script(self, text):
        done = subprocess.run([sys.executable, "-c", text, str(self.path)], capture_output=True, text=True, check=True)
        return done.stdout

    def test_the_written_configuration_reads_back(self):
        config = dataclasses.replace(self.config, repository_create="admins", admin_api=False, access_token_ttl_minutes=5)
        write_config(config, self.path)
        self.assertEqual(load_config(self.path), config)

    def test_trying_changes_leaves_no_trace(self):
        before = json.loads(self.script(READ_SCRIPT))
        self.assertEqual(before["access"]["ann"][REPO], ["read", "write"])
        self.script(WRITE_SCRIPT)
        after = json.loads(self.script(READ_SCRIPT))
        self.assertEqual(before, after)
        _same(before, after, "")

    def test_any_difference_stops_the_update(self):
        before = json.loads(self.script(READ_SCRIPT))
        for change in (
            lambda d: d["access"]["ann"].update({REPO: None}),
            lambda d: d["access"]["ann"].update({REPO: ["read"]}),
            lambda d: d["access"]["ann"].update({"urc-*": ["read"]}),
            lambda d: d["access"].pop("ann"),
            lambda d: d["passwords"].update({"ann": "other"}),
            lambda d: d["repositories"].pop(REPO),
            lambda d: d["key"].update({"keys": []}),
        ):
            after = json.loads(json.dumps(before))
            change(after)
            with self.assertRaises(UpdateError):
                _same(before, after, "different")

    def test_a_copy_of_data_in_use_is_whole(self):
        store = Store(self.config.db_path)  # as the running service has it, with changes not in the main file yet
        store.add_user("late", "late-password")
        copy_data(self.folder, self.folder / "copy")
        copied = dataclasses.replace(self.config, data_dir=self.folder / "copy")
        other = Store(copied.db_path)
        self.assertEqual([u.name for u in other.list_users()], ["ann", "late", "root"])
        self.assertEqual(TokenIssuer(copied).kid, TokenIssuer(self.config).kid)
        other.close()
        store.close()


class SchemaTest(unittest.TestCase):
    def test_the_schema_only_grows(self):
        """An older version has to go on working after a newer one opened its database."""
        import sqlite3

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.db"
            old = sqlite3.connect(path)
            old.executescript(SCHEMA_0_1)
            tables = [r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
            before = {t: old.execute(f"PRAGMA table_info({t})").fetchall() for t in tables}
            old.close()
            Store(path).close()
            new = sqlite3.connect(path)
            for table, columns in before.items():
                now = new.execute(f"PRAGMA table_info({table})").fetchall()
                self.assertEqual(now[:len(columns)], columns, table)
                for _, name, _, required, default, _ in now[len(columns):]:
                    self.assertTrue(default is not None or not required, f"{table}.{name} needs a default")
            self.assertEqual(new.execute("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'").fetchone()[0], 0)
            new.close()

    def test_versions_are_compared_as_numbers(self):
        self.assertLess(_number("0.9.0"), _number("0.10.0"))


if __name__ == "__main__":
    unittest.main()
