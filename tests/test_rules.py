"""Tests of the rules: who may create, share and delete repositories."""

import tempfile
import unittest
from pathlib import Path

from lore_auth_server import __version__
from lore_auth_server.store import RULES, Store

from .test_admin_api import REPO_A, AdminApiTest as Api

DEFAULTS = {"repositoryCreate": "everyone", "repositoryShare": "creator", "repositoryManage": "creator", "userInvite": "admins",
            "publicRepositories": "forbidden"}


class RulesApiTest(Api):
    """Only the tests here run: the inherited ones belong to their own module."""

    def test_everyone_reads_and_administrators_change(self):
        self.assertEqual(self.call("GET", "/api/v1/rules", self.alice)[1], {"rules": DEFAULTS, "can": {"create": True, "invite": False}})
        self.assertEqual(self.call("PATCH", "/api/v1/rules", self.alice, {"repositoryShare": "admins"})[0], 403)
        status, body = self.call("PATCH", "/api/v1/rules", self.root, {"repositoryShare": "admins"})[:2]
        self.assertEqual((status, body["rules"]), (200, {**DEFAULTS, "repositoryShare": "admins"}))
        self.assertEqual(self.call("GET", "/api/v1/rules", self.alice)[1]["rules"], body["rules"])

    def test_wrong_values_change_nothing(self):
        for body in ({"repositoryShare": "nobody"}, {"other": "admins"}, {"repositoryShare": 1},
                     {"repositoryCreate": "admins", "repositoryManage": "everyone"}):
            self.assertEqual(self.call("PATCH", "/api/v1/rules", self.root, body)[0], 400, body)
        self.assertEqual(self.call("GET", "/api/v1/rules", self.root)[1]["rules"], DEFAULTS)

    def test_sharing_by_the_rule(self):
        grant = {"user": "bob", "repository": REPO_A[4:]}
        self.assertEqual(self.call("PUT", "/api/v1/grants", self.alice, grant)[0], 200)
        self.store.set_rules({"repositoryShare": "admins"})
        self.assertEqual(self.call("PUT", "/api/v1/grants", self.alice, grant)[0], 403)
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.alice, grant)[0], 403)
        # What was given stays, and an administrator is never shut out.
        self.assertIn(REPO_A, self.store.grants_of("bob"))
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.root, grant)[0], 204)

    def test_members_share_by_the_rule_and_only_add(self):
        self.store.add_user("carol", "carol-password")
        self.store.grant("bob", REPO_A)
        bob = self.token("bob")
        give = lambda **more: self.call("PUT", "/api/v1/grants", bob, {"user": "carol", "repository": REPO_A[4:], **more})[0]
        self.assertEqual(give(), 403, "only the creator by default")
        self.store.set_rules({"repositoryShare": "members"})
        self.assertEqual(give(access="read"), 200)
        self.assertEqual(give(access="write"), 200)
        self.assertEqual(give(access="write", pushProtected=True), 403)
        self.assertEqual(give(access="read"), 403, "narrowing takes access away")
        self.assertEqual(self.call("DELETE", "/api/v1/grants", bob, {"user": "carol", "repository": REPO_A[4:]})[0], 403)
        self.store.grant("carol", REPO_A, "write", True)
        self.assertEqual(give(access="write"), 403, "it would take the protected branches away")
        self.assertEqual(self.call("PUT", "/api/v1/grants", bob, {"user": "carol", "repository": "*"})[0], 403)
        # The creator goes on changing and taking away; reading only is not enough to share.
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.alice, {"user": "carol", "repository": REPO_A[4:]})[0], 204)
        self.store.grant("bob", REPO_A, "read")
        self.assertEqual(give(access="read"), 403)

    def test_what_the_caller_may_do(self):
        self.store.grant("bob", REPO_A)
        bob, path = self.token("bob"), f"/api/v1/rules?repository={REPO_A[4:]}"
        can = lambda token: self.call("GET", path, token)[1]["can"]
        no = {"transfer": False, "administer": False}
        self.assertEqual(can(bob), {"create": True, "invite": False, "write": True, "share": False, "unshare": False, "manage": False, **no})
        self.store.set_rules({"repositoryShare": "members", "repositoryCreate": "admins"})
        self.assertEqual(can(bob), {"create": False, "invite": False, "write": True, "share": True, "unshare": False, "manage": False, **no})
        self.assertEqual(can(self.alice), {"create": False, "invite": False, "write": True, "share": True, "unshare": True, "manage": True, "transfer": True, "administer": True})
        self.store.set_rules({"repositoryShare": "admins", "repositoryManage": "admins"})
        self.assertEqual(can(self.alice), {"create": False, "invite": False, "write": True, "share": False, "unshare": False, "manage": False,
                                           "transfer": False, "administer": True})
        self.assertEqual(set(can(self.root).values()), {True})
        self.store.grant("bob", REPO_A, access="read")
        self.assertFalse(can(bob)["write"])
        self.store.revoke("bob", REPO_A)
        self.assertEqual(self.call("GET", path, bob)[0], 403)

    def test_a_hidden_rule_is_told_to_administrators_only(self):
        change = {"repositoryCreate": "admins", "repositoryShare": "admins", "hidden": ["repositoryCreate", "repositoryShare"]}
        status, body = self.call("PATCH", "/api/v1/rules", self.root, change)[:2]
        self.assertEqual((status, body["hidden"]), (200, ["repositoryCreate", "repositoryShare"]))
        body = self.call("GET", "/api/v1/rules", self.alice)[1]
        self.assertEqual(body, {"rules": {"repositoryManage": "creator", "userInvite": "admins", "publicRepositories": "forbidden"},
                                "can": {"create": False, "invite": False}})
        refused = self.call("PUT", "/api/v1/grants", self.alice, {"user": "bob", "repository": REPO_A[4:]})
        self.assertEqual(refused[0], 403)
        self.assertNotIn("only", refused[1]["error"]["message"])
        for wrong in (["other"], [1], "repositoryCreate"):
            self.assertEqual(self.call("PATCH", "/api/v1/rules", self.root, {"hidden": wrong})[0], 400)
        self.assertEqual(self.call("PATCH", "/api/v1/rules", self.root, {"hidden": []})[1]["hidden"], [])
        self.assertIn("repositoryCreate", self.call("GET", "/api/v1/rules", self.alice)[1]["rules"])

    def test_the_configuration_gives_the_first_value(self):
        store, url = self.start_server(repository_create="admins")
        store.add_user("root", "root-password", is_admin=True)
        self.root = self.issuer.user_token(store.get_user("root"))[0]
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
