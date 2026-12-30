"""Giving a repository to another person, and what its creator may do."""

import unittest

from lore_auth_server.service import Authority
from lore_auth_server.store import ConflictError
from tests.test_admin_api import REPO_A, REPO_B, AdminApiTest

GAME = f"/api/v1/repositories/{REPO_A[4:]}/creator"


class TransferTest(AdminApiTest):
    def setUp(self):
        super().setUp()
        self.bob = self.token("bob")
        self.authority = Authority(self.base_config, self.store, self.issuer)

    def give(self, user, token, path=GAME):
        return self.call("PUT", path, token, {"user": user})

    def rights(self, name, rid=REPO_A):
        return self.authority.permissions(self.store.get_user(name), rid)

    def about(self, token):
        return self.call("GET", f"/api/v1/rules?repository={REPO_A[4:]}", token)[1]

    def test_the_creator_gives_it_away_and_goes_on_writing(self):
        self.store.revoke("alice", REPO_A)  # a creator needs no grant
        self.store.grant("bob", REPO_A, "read")
        self.assertEqual(self.rights("alice"), ["read", "write", "owner"])
        before = self.about(self.alice)
        self.assertEqual((before["creator"], before["can"]["transfer"], before["can"]["administer"]), ("alice", True, True))
        status, body, _ = self.give("bob", self.alice)
        self.assertEqual((status, body), (200, {"repository": REPO_A[4:], "repositoryName": "game", "creator": "bob", "previous": "alice"}))
        self.assertEqual(self.rights("bob"), ["read", "write", "owner"])
        self.assertEqual(self.rights("alice"), ["read", "write"])
        can = self.about(self.alice)["can"]
        self.assertEqual([can[k] for k in ("write", "share", "unshare", "manage", "transfer", "administer")], [True] + [False] * 5)
        self.assertEqual(self.about(self.bob)["creator"], "bob")
        # Nothing is left to take it back with; the new creator decides about the previous one.
        self.assertError(self.give("alice", self.alice), 403, "forbidden")
        self.assertError(self.call("DELETE", "/api/v1/grants", self.alice, {"user": "bob", "repository": "game"}), 403, "forbidden")
        self.assertEqual(self.call("DELETE", "/api/v1/grants", self.bob, {"user": "alice", "repository": "game"})[0], 204)
        self.assertIsNone(self.rights("alice"))

    def test_what_the_previous_creator_was_given_stays(self):
        self.store.grant("alice", REPO_A, "write", push_protected=True)
        self.give("bob", self.root)
        self.assertEqual(self.rights("alice"), ["read", "write", "push-protected"])
        self.give("alice", self.root)
        self.store.grant("bob", REPO_A, "read")  # less than a creator has
        self.give("alice", self.root)  # to the same person: nothing changes
        self.assertEqual(self.store.grant_details("bob", REPO_A)[0].access, "read")

    def test_nobody_else_gives_it(self):
        self.store.grant("bob", REPO_A, "write", push_protected=True)
        self.assertError(self.give("bob", self.bob), 403, "forbidden")
        self.assertError(self.give("alice", self.alice, "/api/v1/repositories/secret/creator"), 403, "forbidden")
        self.assertError(self.give("alice", self.alice, "/api/v1/repositories/*/creator"), 403, "forbidden")
        self.assertError(self.call("PUT", GAME, None, {"user": "bob"}), 401, "unauthenticated")
        self.assertEqual([self.store.get_repository(r).creator for r in (REPO_A, REPO_B)], ["alice", ""])
        # The rule for everyone who writes lets them share, not give it away.
        self.store.set_rules({"repositoryShare": "members"})
        self.assertError(self.give("bob", self.bob), 403, "forbidden")

    def test_the_rules_about_creators_count(self):
        for rule in ("repositoryManage", "repositoryShare"):
            self.store.set_rules({rule: "admins"})
            self.assertError(self.give("bob", self.alice), 403, "forbidden")
            self.assertFalse(self.about(self.alice)["can"]["transfer"])
            self.assertEqual(self.give("alice", self.root)[0], 200)
            self.store.set_rules({rule: "creator"})
        self.assertEqual(self.give("bob", self.alice)[0], 200)

    def test_to_whom(self):
        self.store.set_disabled("bob", True)
        self.assertError(self.give("bob", self.alice), 404, "not_found")
        self.assertError(self.give("bob", self.root), 409, "conflict")
        for token in (self.alice, self.root):
            self.assertError(self.give("nobody", token), 404, "not_found")
            self.assertError(self.give("", token), 400, "invalid_request")
        self.assertError(self.give("alice", self.root, f"/api/v1/repositories/{'d' * 32}/creator"), 404, "not_found")
        self.assertEqual(self.store.get_repository(REPO_A).creator, "alice")

    def test_a_repository_without_a_creator_gets_one(self):
        status, body, _ = self.give("bob", self.root, "/api/v1/repositories/secret/creator")
        self.assertEqual((status, body["previous"]), (200, None))
        self.assertEqual(self.rights("bob", REPO_B), ["read", "write", "owner"])

    def test_two_at_once(self):
        self.store.transfer_repository(REPO_A, "bob", expected="alice")
        with self.assertRaises(ConflictError):
            self.store.transfer_repository(REPO_A, "root", expected="alice")
        self.assertEqual(self.store.get_repository(REPO_A).creator, "bob")

    def test_invitations_of_the_previous_creator_stop(self):
        self.store.set_rules({"userInvite": "everyone"})
        self.assertEqual(self.call("POST", "/api/v1/invitations", self.alice, {"repository": "game"})[0], 201)
        self.give("bob", self.alice)
        self.assertFalse(self.call("GET", "/api/v1/invitations", self.alice)[1]["invitations"][0]["works"])

    def test_blocked_people_are_told_to_those_who_manage_access(self):
        self.store.grant("bob", REPO_A, "read")
        self.store.add_user("carl", "carl-password")
        self.store.grant("carl", REPO_A)
        carl = self.token("carl")
        self.store.set_disabled("bob", True)
        seen = lambda token: {g["user"]: g.get("disabled") for g in self.call("GET", "/api/v1/grants?repository=game", token)[1]["grants"]}
        for token in (self.root, self.alice):
            self.assertEqual(seen(token), {"alice": False, "bob": True, "carl": False})
        self.assertEqual(seen(carl), {"alice": None, "bob": None, "carl": None})


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(TransferTest(name) for name in vars(TransferTest) if name.startswith("test_"))


if __name__ == "__main__":
    unittest.main()
