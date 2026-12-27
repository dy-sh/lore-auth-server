"""What ends a sign-in: a new password, blocking, removing, revoking the key, signing out."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

import grpc

from lore_auth_server.proto import auth_api_pb2 as pb
from lore_auth_server.proto import user_api_pb2 as user_pb
from lore_auth_server.store import Store
from tests.test_admin_api import REPO_A, AdminApiTest
from tests.test_flow import FlowTest, bearer


class SignOutApiTest(AdminApiTest):
    def works(self, token) -> bool:
        status, body, _ = self.call("GET", "/api/v1/me", token)
        self.assertIn(status, (200, 401), body)
        return status == 200

    def test_new_password_from_an_administrator_ends_every_sign_in(self):
        self.assertEqual(self.call("PUT", "/api/v1/users/alice/password", self.root, {"password": "another-password"})[0], 204)
        self.assertFalse(self.works(self.alice))
        self.assertTrue(self.works(self.token("alice")))
        self.assertTrue(self.works(self.root))

    def test_own_new_password_keeps_the_sign_in_that_asked(self):
        other = self.token("alice")
        change = {"currentPassword": "alice-password", "password": "another-password"}
        self.assertEqual(self.call("PUT", "/api/v1/me/password", self.alice, change)[0], 204)
        self.assertTrue(self.works(self.alice))
        self.assertFalse(self.works(other))
        # The next change by somebody else ends that one as well.
        self.store.set_password("alice", "third-password")
        self.assertFalse(self.works(self.alice))

    def test_blocking_ends_sign_ins_for_good(self):
        self.call("PATCH", "/api/v1/users/alice", self.root, {"disabled": True})
        self.assertError(self.call("GET", "/api/v1/me", self.alice), 403, "user_disabled")
        self.call("PATCH", "/api/v1/users/alice", self.root, {"disabled": False})
        self.assertFalse(self.works(self.alice))

    def test_sign_out(self):
        self.assertError(self.call("POST", "/api/v1/users/bob/sign-out", self.alice), 403, "forbidden")
        self.assertError(self.call("POST", "/api/v1/users/nobody/sign-out", self.root), 404, "not_found")
        self.assertEqual(self.call("POST", "/api/v1/users/alice/sign-out", self.root)[0], 204)
        self.assertFalse(self.works(self.alice))
        self.assertIsNotNone(self.store.check_password("alice", "alice-password"))

    def test_namesake_of_a_removed_person_starts_clean(self):
        self.assertEqual(self.call("DELETE", "/api/v1/users/alice", self.root)[0], 204)
        self.assertEqual(self.store.get_repository(REPO_A).creator, "")
        # Removed before this version: the repository still names them.
        self.store.add_repository("urc-" + "d" * 32, "older", creator="alice")
        self.call("POST", "/api/v1/users", self.root, {"name": "alice", "password": "alice-password"})
        self.assertFalse(self.works(self.alice))
        self.assertEqual([r.creator for r in self.store.list_repositories()], ["", "", ""])


class SignOutFlowTest(FlowTest):
    def repositories(self, token: str):
        return self.auth.LookupUserPermissions(pb.LookupUserPermissionsRequest(), metadata=bearer(token))

    def refused(self, token: str):
        with self.assertRaises(grpc.RpcError) as caught:
            self.repositories(token)
        self.assertEqual(caught.exception.code(), grpc.StatusCode.UNAUTHENTICATED)

    def test_revoked_key_ends_only_its_sign_ins(self):
        key = self.store.create_api_key("root", "build")
        machine = self.auth.ExchangeAPIKeyForUserToken(pb.ExchangeAPIKeyForUserTokenRequest(api_key=key)).user_token.user_token
        person = self.browser_login("root", "root-password").user_token
        self.repositories(machine)
        self.store.revoke_api_keys("root")
        self.refused(machine)
        self.repositories(person)

    def test_repository_token_names_people_until_its_sign_in_ends(self):
        self.store.add_user("dave", "dave-password", "Dave")
        self.store.grant("dave", REPO_A)
        key = self.store.create_api_key("dave", "build")
        machine = self.auth.ExchangeAPIKeyForUserToken(pb.ExchangeAPIKeyForUserTokenRequest(api_key=key)).user_token.user_token
        person = self.browser_login("dave", "dave-password").user_token

        def access(token):
            return self.auth.ExchangeUserTokenForMultiresourceToken(
                pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_A]), metadata=bearer(token)).token.user_token

        def names(token):
            answer = self.users.UserGet(user_pb.UserGetRequest(id=["dave"]), metadata=bearer(token))
            return [u.display_name for u in answer.user]

        by_key, by_password = access(machine), access(person)
        self.assertEqual((names(by_key), names(by_password)), (["Dave"], ["Dave"]))
        self.store.revoke_api_keys("dave")
        self.assertEqual(names(by_password), ["Dave"])
        with self.assertRaises(grpc.RpcError):
            names(by_key)

    def test_new_password_ends_the_sign_in(self):
        self.store.add_user("carol", "carol-password")
        token = self.browser_login("carol", "carol-password").user_token
        self.store.set_password("carol", "another-password")
        self.refused(token)


class OlderVersionTest(unittest.TestCase):
    def test_sign_ins_of_an_older_version_go_on_until_ended(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "old.db"
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE users (name TEXT PRIMARY KEY, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, "
                       "is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)")
            db.execute("INSERT INTO users VALUES ('alice', 'Alice', 'x', 0, 0, 0)")
            db.commit()
            db.close()
            store = Store(path)
            self.addCleanup(store.close)
            counts = lambda: store.sign_in_counts(store.get_user("alice"), "old-token", "", "")
            self.assertTrue(counts())
            store.revoke_api_keys("alice")  # there are none: nothing to end
            self.assertTrue(counts())
            store.create_api_key("alice")
            store.revoke_api_keys("alice")
            self.assertFalse(counts())


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (SignOutApiTest, SignOutFlowTest):
        suite.addTests(case(name) for name in vars(case) if name.startswith("test_"))
    suite.addTests(loader.loadTestsFromTestCase(OlderVersionTest))
    return suite


if __name__ == "__main__":
    unittest.main()
