"""Tests of the rules: who may create, share and delete repositories."""

import tempfile
import unittest
from pathlib import Path

from lore_auth_server import __version__
from lore_auth_server.store import RULES, Store

from .test_admin_api import REPO_A, AdminApiTest as Api

DEFAULTS = {"repositoryCreate": "everyone", "repositoryShare": "creator", "repositoryManage": "creator"}


class RulesApiTest(Api):
    """Only the tests here run: the inherited ones belong to their own module."""

    def test_everyone_reads_and_administrators_change(self):
        self.assertEqual(self.call("GET", "/api/v1/rules", self.alice)[1], {"rules": DEFAULTS})
        self.assertEqual(self.call("PATCH", "/api/v1/rules", self.alice, {"repositoryShare": "admins"})[0], 403)
        status, body = self.call("PATCH", "/api/v1/rules", self.root, {"repositoryShare": "admins"})[:2]
        self.assertEqual((status, body["rules"]), (200, {**DEFAULTS, "repositoryShare": "admins"}))
        self.assertEqual(self.call("GET", "/api/v1/rules", self.alice)[1], body)

    def test_wrong_values_change_nothing(self):
        for body in ({"repositoryShare": "nobody"}, {"other": "admins"}, {"repositoryShare": 1},
                     {"repositoryCreate": "admins", "repositoryManage": "everyone"}):
            self.assertEqual(self.call("PATCH", "/api/v1/rules", self.root, body)[0], 400, body)
        self.assertEqual(self.call("GET", "/api/v1/rules", self.root)[1], {"rules": DEFAULTS})

    def test_sharing_by_the_rule(self):
        grant = {"user": "bob", "repository": REPO_A[4:]}
        self.assertEqual(self.call("PUT", "/api/v1/grants", self.alice, grant)[0], 200)
        self.store.set_rules({"repositoryShare": "admins"})
        self.assertEqual(self.call("PUT", "/api/v1/grants", self.alice, grant)[0], 403)
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.alice, grant)[0], 403)
        # What was given stays, and an administrator is never shut out.
        self.assertIn(REPO_A, self.store.grants_of("bob"))
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.root, grant)[0], 204)

    def test_the_configuration_gives_the_first_value(self):
        store, url = self.start_server(repository_create="admins")
        store.add_user("root", "root-password", is_admin=True)
        self.assertEqual(self.call("GET", "/api/v1/rules", self.root, url=url)[1]["rules"]["repositoryCreate"], "admins")
        self.call("PATCH", "/api/v1/rules", self.root, {"repositoryCreate": "everyone"}, url=url)
        self.assertEqual(self.call("GET", "/api/v1/rules", self.root, url=url)[1]["rules"]["repositoryCreate"], "everyone")

    def test_the_version_is_for_administrators(self):
        self.assertEqual(self.call("GET", "/api/v1/server", self.alice)[0], 403)
        body = self.call("GET", "/api/v1/server", self.root)[1]
        self.assertEqual((body["name"], body["version"]), ("lore-auth-server", __version__))


for name in dir(Api):
    if name.startswith("test_") and name not in RulesApiTest.__dict__:
        setattr(RulesApiTest, name, None)
del Api


class RulesStoreTest(unittest.TestCase):
    def test_a_value_of_a_newer_version_counts_as_the_strictest(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(Path(folder) / "auth.db")
            store._execute("INSERT INTO settings (name, value) VALUES ('rule.repositoryShare', 'team-leads')")
            self.assertEqual(store.rules()["repositoryShare"], RULES["repositoryShare"][-1])
            store.close()
