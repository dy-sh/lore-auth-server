"""Tests of open repositories: read by everyone on the server, or by anyone without an account."""

import base64
import json
import sqlite3
import tempfile
import unittest
from concurrent import futures
from pathlib import Path

import grpc

from lore_auth_server.proto import auth_api_pb2 as pb
from lore_auth_server.proto import auth_api_pb2_grpc as pb_grpc
from lore_auth_server.proto import user_api_pb2 as user_pb
from lore_auth_server.proto import user_api_pb2_grpc as user_grpc
from lore_auth_server.service import GUEST, Authority, add_services
from lore_auth_server.store import Store

from .test_admin_api import REPO_A, REPO_B, REPO_C, AdminApiTest as Api
from .test_flow import bearer


class VisibilityApiTest(Api):
    """Only the tests here run: the inherited ones belong to their own module."""

    def put(self, token, value, repository=REPO_A):
        return self.call("PUT", f"/api/v1/repositories/{repository[4:]}/visibility", token, {"visibility": value})

    def about(self, token, repository=REPO_A):
        return self.call("GET", f"/api/v1/rules?repository={repository[4:]}", token)

    def test_who_may_open_a_repository(self):
        bob = self.token("bob")
        self.assertEqual(self.about(bob)[0], 403)
        self.assertEqual(self.about(self.alice)[1]["visibility"], {"value": "closed", "allowed": ["closed", "server"]})
        self.assertEqual(self.put(bob, "server")[0], 403)
        status, body, _ = self.put(self.alice, "server")
        self.assertEqual((status, body["value"]), (200, "server"))
        # Now bob reads it, and that is all.
        body = self.about(bob)[1]
        self.assertEqual(body["visibility"], {"value": "server", "allowed": []})
        self.assertFalse(body["can"]["write"] or body["can"]["share"] or body["can"]["manage"])
        self.assertEqual(self.put(bob, "closed")[0], 403)
        self.assertEqual(self.put(self.alice, "public")[0], 403, "only an administrator")
        self.assertEqual(self.put(self.root, "public")[0], 409, "forbidden by the rule")
        self.store.set_rules({"publicRepositories": "allowed"})
        self.assertEqual(self.put(self.alice, "public")[0], 403)
        self.assertEqual(self.put(self.root, "public")[1]["allowed"], ["closed", "server", "public"])
        self.assertEqual(self.put(self.alice, "closed")[0], 200, "its creator may always close it")
        self.assertEqual(self.about(bob)[0], 403)

    def test_wrong_requests(self):
        self.assertEqual(self.put(self.root, "open")[0], 400)
        self.assertEqual(self.put(self.root, "server", REPO_C)[0], 404)
        self.assertEqual(self.put(self.alice, "server", REPO_C)[0], 403)
        self.assertEqual(self.call("PUT", "/api/v1/repositories/*/visibility", self.root, {"visibility": "server"})[0], 404)
        self.store.set_rules({"repositoryShare": "admins"})
        self.assertEqual(self.put(self.alice, "server")[0], 403)

    def test_what_a_guest_may_ask(self):
        self.store.set_rules({"publicRepositories": "allowed"})
        self.assertFalse(self.call("GET", "/.well-known/lore-admin")[1]["guests"])
        guest = self.issuer.user_token(GUEST)[0]
        self.assertEqual(self.call("GET", "/api/v1/me", guest)[0], 401, "nothing is public yet")
        self.store.set_visibility(REPO_A, "public")
        self.store.set_visibility(REPO_B, "server")
        self.assertTrue(self.call("GET", "/.well-known/lore-admin")[1]["guests"])
        self.assertTrue(self.call("GET", "/api/v1/me", guest)[1]["guest"])
        body = self.about(guest)[1]
        self.assertEqual(body["can"], {"create": False, "invite": False, "write": False, "share": False, "unshare": False, "manage": False,
                                       "transfer": False, "administer": False})
        self.assertEqual(self.about(guest, REPO_B)[0], 403)
        for method, path, sent in (
            ("GET", "/api/v1/users", None), ("GET", f"/api/v1/grants?repository={REPO_A[4:]}", None),
            ("GET", "/api/v1/servers", None), ("GET", "/api/v1/repositories", None), ("GET", "/api/v1/invitations", None),
            ("POST", "/api/v1/invitations", {"repository": REPO_A[4:]}),
            ("PUT", "/api/v1/grants", {"user": "bob", "repository": REPO_A[4:]}),
            ("PUT", "/api/v1/me/password", {"current": "guest-password", "new": "guest-password"}),
        ):
            self.assertEqual(self.call(method, path, guest, sent)[0], 403, path)
        self.assertEqual(self.put(guest, "closed")[0], 403)

    def test_the_loosest_rules_give_a_guest_nothing_more(self):
        self.store.set_rules({"publicRepositories": "allowed", "userInvite": "everyone", "repositoryShare": "members"})
        # Left from an account that once had this name.
        self.store.add_repository(REPO_C, "old", creator="guest")
        self.store.set_visibility(REPO_A, "public")
        guest = self.issuer.user_token(GUEST)[0]
        self.assertFalse(any(self.about(guest)[1]["can"].values()))
        self.assertEqual(self.about(guest, REPO_C)[0], 403)
        self.assertEqual(self.put(guest, "server", REPO_C)[0], 403)

    def test_nobody_takes_the_name(self):
        for name in ("guest", "Guest"):
            with self.assertRaises(ValueError):
                self.store.add_user(name, "guest-password")


class GuestFlowTest(unittest.TestCase):
    def setUp(self):
        Api.setUpClass.__func__(self.__class__)
        self.addCleanup(self.key_dir.cleanup)
        self.store = Store(Path(self.key_dir.name) / "guest.db")
        self.addCleanup(self.store.close)
        self.store.add_user("alice", "alice-password", "Alice")
        for rid, name in ((REPO_A, "open"), (REPO_B, "team"), (REPO_C, "secret")):
            self.store.add_repository(rid, name, creator="alice")
        self.store.set_visibility(REPO_A, "public")
        self.store.set_visibility(REPO_B, "server")
        self.store.set_rules({"publicRepositories": "allowed"})
        server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
        add_services(Authority(self.base_config, self.store, self.issuer), server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        self.addCleanup(server.stop, None)
        channel = grpc.insecure_channel(f"127.0.0.1:{port}")
        self.addCleanup(channel.close)
        self.auth, self.registry = pb_grpc.UrcAuthApiStub(channel), user_grpc.RepositoryRegistryServiceStub(channel)
        self.users = user_grpc.UserServiceStub(channel)

    def sign_in(self) -> str:
        request = pb.ExchangeExternalTokenForUserTokenRequest(token_type="guest", external_token="guest")
        return self.auth.ExchangeExternalTokenForUserToken(request).user_token.user_token

    def access(self, token: str, *resources: str) -> list[dict]:
        request = pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=resources)
        answer = self.auth.ExchangeUserTokenForMultiresourceToken(request, metadata=bearer(token))
        return json.loads(base64.urlsafe_b64decode(answer.token.user_token.split(".")[1] + "=="))["resources"]

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(grpc.RpcError) as caught:
            result = call(*args, **kwargs)
            list(result) if hasattr(result, "__iter__") else None
        self.assertEqual(caught.exception.code(), code)

    def test_a_guest_reads_public_repositories_only(self):
        token = self.sign_in()
        self.assertEqual(self.access(token, REPO_A, REPO_B, REPO_C), [{"resource_id": REPO_A, "permission": ["read"]}])
        listed = [r.id.hex() for r in self.registry.RepositoryList(user_pb.RepositoryListRequest(), metadata=bearer(token))]
        self.assertEqual(listed, [REPO_A[4:]])
        denied = grpc.StatusCode.PERMISSION_DENIED
        self.refused(denied, self.access, token, REPO_B)
        self.refused(denied, self.access, token, "urc-*")
        new = user_pb.RepositoryRegisterRequest(id=bytes(16), name="mine")
        self.refused(denied, self.registry.RepositoryRegister, new, metadata=bearer(token))
        gone = user_pb.RepositoryUnregisterRequest(id=bytes.fromhex(REPO_A[4:]))
        self.refused(denied, self.registry.RepositoryUnregister, gone, metadata=bearer(token))
        # The names in the history are shown, looking people up is not for guests.
        names = self.users.UserGet(user_pb.UserGetRequest(id=["alice"]), metadata=bearer(token))
        self.assertEqual(names.user[0].display_name, "Alice")
        self.refused(denied, self.users.UserFind, user_pb.UserFindRequest(username="alice"), metadata=bearer(token))

    def test_a_signed_in_user_reads_what_is_open(self):
        self.store.add_user("bob", "bob-password")
        token = self.issuer.user_token(self.store.get_user("bob"))[0]
        self.assertEqual([r["permission"] for r in self.access(token, REPO_A, REPO_B, REPO_C)], [["read"], ["read"]])
        self.store.grant("bob", REPO_B)
        self.assertEqual(self.access(token, REPO_B)[0]["permission"], ["read", "write"], "a grant gives more")

    def test_the_rule_closes_everything_at_once(self):
        token = self.sign_in()
        self.store.set_rules({"publicRepositories": "forbidden"})
        self.refused(grpc.StatusCode.UNAUTHENTICATED, self.access, token, REPO_A)
        self.refused(grpc.StatusCode.PERMISSION_DENIED, self.sign_in)
        self.store.set_rules({"publicRepositories": "allowed"})
        self.assertTrue(self.access(token, REPO_A), "each repository keeps its setting")

    def test_an_account_named_guest_from_before_keeps_guests_out(self):
        with self.store._lock:
            self.store._db.execute("INSERT INTO users (name, display_name, password_hash, created_at) VALUES ('guest', 'Guest', 'x', 0)")
        self.refused(grpc.StatusCode.PERMISSION_DENIED, self.sign_in)


class MigrationTest(unittest.TestCase):
    def test_repositories_of_an_older_version_stay_closed(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "old.db"
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE repositories (resource_id TEXT PRIMARY KEY, name TEXT NOT NULL, "
                       "creator TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)")
            db.execute("INSERT INTO repositories VALUES (?, 'game', 'alice', 0)", (REPO_A,))
            db.commit()
            db.close()
            store = Store(path)
            self.addCleanup(store.close)
            self.assertEqual(store.get_repository(REPO_A).visibility, "closed")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (GuestFlowTest, MigrationTest):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(VisibilityApiTest(name) for name in vars(VisibilityApiTest) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
