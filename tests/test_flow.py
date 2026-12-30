"""End-to-end test of the auth protocol against an in-process server (plain text, loopback)."""

import base64
import json
import socket
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from concurrent import futures
from pathlib import Path

import grpc

from lore_auth_server.config import Config
from lore_auth_server.proto import auth_api_pb2 as pb
from lore_auth_server.proto import auth_api_pb2_grpc as pb_grpc
from lore_auth_server.proto import rebac_api_pb2 as rebac_pb
from lore_auth_server.proto import rebac_api_pb2_grpc as rebac_grpc
from lore_auth_server.proto import user_api_pb2 as user_pb
from lore_auth_server.proto import user_api_pb2_grpc as user_grpc
from lore_auth_server.service import Authority, add_services
from lore_auth_server.store import Store
from lore_auth_server.tokens import TokenIssuer
from lore_auth_server.web import start_web_server

REPO_A = "urc-" + "a" * 32
REPO_B = "urc-" + "b" * 32
REPO_NEW = "urc-" + "c" * 32


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def bearer(token: str):
    return (("authorization", f"Bearer {token}"),)


class FlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        grpc_port, web_port = free_port(), free_port()
        cls.config = Config(
            public_grpc_url=f"http://127.0.0.1:{grpc_port}",
            public_web_url=f"http://127.0.0.1:{web_port}",
            audience=["lore.example.com"],
            grpc_listen=f"127.0.0.1:{grpc_port}",
            web_listen=f"127.0.0.1:{web_port}",
            data_dir=Path(cls.tmp.name),
        )
        cls.store = Store(cls.config.db_path)
        cls.store.add_user("alice", "alice-password")
        cls.store.add_user("root", "root-password", is_admin=True)
        cls.store.add_repository(REPO_A, "game")
        cls.store.add_repository(REPO_B, "secret")
        cls.store.grant("alice", REPO_A)

        authority = Authority(cls.config, cls.store, TokenIssuer(cls.config))
        cls.server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
        add_services(authority, cls.server)
        cls.server.add_insecure_port(cls.config.grpc_listen)
        cls.server.start()
        cls.web = start_web_server(authority)
        channel = grpc.insecure_channel(cls.config.grpc_listen)
        cls.auth = pb_grpc.UrcAuthApiStub(channel)
        cls.rebac = rebac_grpc.RebacApiStub(channel)
        cls.registry = user_grpc.RepositoryRegistryServiceStub(channel)
        cls.users = user_grpc.UserServiceStub(channel)

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.server.stop(None)
        cls.store.close()
        cls.tmp.cleanup()

    def browser_login(self, user: str, password: str) -> pb.UserToken | None:
        started = self.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="state-1"))
        self.assertTrue(started.login_url.startswith(self.config.public_web_url + "/login?session="))
        with urllib.request.urlopen(started.login_url) as page:
            self.assertIn(b"Sign in to Lore", page.read())
        form = urllib.parse.urlencode({"session": started.session_code, "username": user, "password": password})
        try:
            urllib.request.urlopen(f"{self.config.public_web_url}/login", data=form.encode())
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 401)
        polled = self.auth.GetAuthSession(
            pb.GetAuthSessionRequest(session_code=started.session_code, client_state="state-1")
        )
        return polled.user_token if polled.HasField("user_token") else None

    def test_browser_login_and_repository_access(self):
        self.assertIsNone(self.browser_login("alice", "wrong-password"))
        token = self.browser_login("alice", "alice-password")
        self.assertIsNotNone(token)
        self.assertEqual(token.user_id, "alice")

        exchanged = self.auth.ExchangeUserTokenForMultiresourceToken(
            pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_A]), metadata=bearer(token.user_token)
        )
        claims = json.loads(
            base64.urlsafe_b64decode(exchanged.token.user_token.split(".")[1] + "==")
        )
        self.assertEqual(claims["resources"], [{"resource_id": REPO_A, "permission": ["read", "write"]}])
        self.assertEqual(claims["aud"], ["lore.example.com"])

        with self.assertRaises(grpc.RpcError) as denied:
            self.auth.ExchangeUserTokenForMultiresourceToken(
                pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_B]),
                metadata=bearer(token.user_token),
            )
        self.assertEqual(denied.exception.code(), grpc.StatusCode.PERMISSION_DENIED)

        check = self.auth.CheckUserPermission(
            pb.CheckUserPermissionRequest(resource_id=[REPO_A, REPO_B]), metadata=bearer(token.user_token)
        )
        self.assertEqual([p.resource_id for p in check.allowed_resource_permission], [REPO_A])
        self.assertEqual([p.resource_id for p in check.denied_resource_permission], [REPO_B])

        listed = self.auth.LookupUserPermissions(
            pb.LookupUserPermissionsRequest(resource_filter="urc"), metadata=bearer(token.user_token)
        )
        self.assertEqual([p.resource_id for p in listed.resource_permission], [REPO_A])

    def app_sign_in(self, session: str, user: str, password: str) -> tuple[int, dict]:
        request = urllib.request.Request(
            f"{self.config.public_web_url}/api/sign-in",
            data=json.dumps({"session": session, "username": user, "password": password}).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_app_sign_in_without_browser(self):
        with urllib.request.urlopen(f"{self.config.public_web_url}/api/sign-in") as r:
            self.assertEqual(json.load(r), {"passwordSignIn": True, "passwordChange": True})
        started = self.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="app"))
        status, body = self.app_sign_in(started.session_code, "alice", "wrong-password")
        self.assertEqual((status, body["error"]["code"]), (401, "wrong_credentials"))
        status, body = self.app_sign_in(started.session_code, "alice", "alice-password")
        self.assertEqual((status, body["user"]), (200, "alice"))
        polled = self.auth.GetAuthSession(pb.GetAuthSessionRequest(session_code=started.session_code, client_state="app"))
        self.assertEqual(polled.user_token.user_id, "alice")
        status, body = self.app_sign_in(started.session_code, "alice", "alice-password")
        self.assertEqual((status, body["error"]["code"]), (410, "session_expired"))

    def test_app_sign_in_refuses_disabled_users_and_bad_requests(self):
        self.store.add_user("bob", "bob-password")
        self.store.set_disabled("bob", True)
        started = self.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="app"))
        status, body = self.app_sign_in(started.session_code, "bob", "bob-password")
        self.assertEqual((status, body["error"]["code"]), (401, "wrong_credentials"))
        request = urllib.request.Request(f"{self.config.public_web_url}/api/sign-in", data=b"session=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(request)
        self.assertEqual(e.exception.code, 415)

    def test_session_is_single_use(self):
        started = self.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="s"))
        empty = self.auth.GetAuthSession(pb.GetAuthSessionRequest(session_code=started.session_code, client_state="s"))
        self.assertFalse(empty.HasField("user_token"))

    def test_requests_without_token_are_rejected(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.auth.CheckUserPermission(pb.CheckUserPermissionRequest(resource_id=[REPO_A]))
        self.assertEqual(e.exception.code(), grpc.StatusCode.UNAUTHENTICATED)

    def test_creator_gets_access_and_admin_sees_everything(self):
        token = self.browser_login("alice", "alice-password")
        self.rebac.CreateResource(
            rebac_pb.CreateResourceRequest(resource_id=REPO_NEW, resource_name="new"), metadata=bearer(token.user_token)
        )
        self.auth.ExchangeUserTokenForMultiresourceToken(
            pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_NEW]), metadata=bearer(token.user_token)
        )
        admin = self.browser_login("root", "root-password")
        listed = self.auth.LookupUserPermissions(pb.LookupUserPermissionsRequest(), metadata=bearer(admin.user_token))
        self.assertEqual({p.resource_id for p in listed.resource_permission}, {REPO_A, REPO_B, REPO_NEW})
        self.rebac.DeleteResource(rebac_pb.DeleteResourceRequest(resource_id=REPO_NEW), metadata=bearer(admin.user_token))

    def refused(self, call, request, token, code):
        with self.assertRaises(grpc.RpcError) as e:
            result = call(request, metadata=bearer(token.user_token))
            if hasattr(result, "__next__"):
                list(result)
        self.assertEqual(e.exception.code(), code)

    def test_repository_registry(self):
        alice = self.browser_login("alice", "alice-password")
        root = self.browser_login("root", "root-password")
        if self.store.get_user("mallory") is None:
            self.store.add_user("mallory", "mallory-password")
        mallory = self.browser_login("mallory", "mallory-password")
        r, code, rid = self.registry, grpc.StatusCode, bytes.fromhex("d" * 32)
        register = user_pb.RepositoryRegisterRequest(id=rid, name="tools")
        r.RepositoryRegister(register, metadata=bearer(alice.user_token))
        r.RepositoryRegister(register, metadata=bearer(alice.user_token))  # a retried create
        self.refused(r.RepositoryRegister, register, mallory, code.PERMISSION_DENIED)
        other = user_pb.RepositoryRegisterRequest(id=rid, name="other")
        self.refused(r.RepositoryRegister, other, alice, code.ALREADY_EXISTS)
        listed = {x.id: list(x.permission) for x in r.RepositoryList(user_pb.RepositoryListRequest(), metadata=bearer(alice.user_token))}
        self.assertEqual(listed[rid], ["read", "write", "owner"])
        self.assertNotIn(bytes.fromhex("b" * 32), listed)
        self.assertEqual(list(r.RepositoryList(user_pb.RepositoryListRequest(), metadata=bearer(mallory.user_token))), [])

        rename = user_pb.RepositoryRenameRequest
        self.store.grant("mallory", "urc-" + "d" * 32)
        self.refused(r.RepositoryRename, rename(id=rid, name="mine"), mallory, code.PERMISSION_DENIED)
        self.refused(r.RepositoryRename, rename(id=rid, name="game"), alice, code.ALREADY_EXISTS)
        self.refused(r.RepositoryRename, rename(id=rid, name=""), alice, code.INVALID_ARGUMENT)
        self.refused(r.RepositoryRename, rename(id=b"short", name="x"), alice, code.INVALID_ARGUMENT)
        self.refused(r.RepositoryRename, rename(id=bytes(16), name="x"), root, code.NOT_FOUND)
        r.RepositoryRename(rename(id=rid, name="toolbox"), metadata=bearer(alice.user_token))
        r.RepositoryRename(rename(id=rid, name="toolbox"), metadata=bearer(alice.user_token))  # repeated
        r.RepositoryRename(rename(id=rid, name="toolkit"), metadata=bearer(root.user_token))
        renamed = self.store.get_repository("urc-" + "d" * 32)
        self.assertEqual((renamed.name, renamed.creator), ("toolkit", "alice"))
        self.assertEqual(self.store.grants_of("mallory"), ["urc-" + "d" * 32])

        unregister = user_pb.RepositoryUnregisterRequest(id=rid)
        self.refused(r.RepositoryUnregister, unregister, mallory, code.PERMISSION_DENIED)
        r.RepositoryUnregister(unregister, metadata=bearer(alice.user_token))
        self.assertIsNone(self.store.get_repository("urc-" + "d" * 32))
        with self.assertRaises(grpc.RpcError) as e:
            r.RepositoryRename(rename(id=rid, name="x"))
        self.assertEqual(e.exception.code(), code.UNAUTHENTICATED)

    def test_user_directory(self):
        meta = bearer(self.browser_login("alice", "alice-password").user_token)
        got = self.users.UserGet(user_pb.UserGetRequest(id=["root", "nobody"]), metadata=meta)
        self.assertEqual([(u.id, u.username) for u in got.user], [("root", "root")])
        for query, expected in (({"username": "alice"}, ["alice"]), ({"display_name": "root"}, ["root"]), ({"username": "x"}, [])):
            found = self.users.UserFind(user_pb.UserFindRequest(**query), metadata=meta)
            self.assertEqual([u.id for u in found.user], expected)
        with self.assertRaises(grpc.RpcError):
            self.users.UserGet(user_pb.UserGetRequest(id=["root"]))

    def test_api_key_login(self):
        key = self.store.create_api_key("alice", "ci")
        response = self.auth.ExchangeExternalTokenForUserToken(
            pb.ExchangeExternalTokenForUserTokenRequest(external_token=key, token_type="api-key")
        )
        self.assertEqual(response.user_token.user_id, "alice")
        with self.assertRaises(grpc.RpcError):
            self.auth.ExchangeAPIKeyForUserToken(pb.ExchangeAPIKeyForUserTokenRequest(api_key="lak_wrong"))

    def test_access_levels_and_pushes_to_protected_branches(self):
        authority = Authority(self.config, self.store, TokenIssuer(self.config))
        self.store.add_user("reader", "reader-password")
        self.store.add_user("lead", "lead-password")
        self.store.grant("reader", REPO_A, "read")
        self.assertEqual(authority.permissions(self.store.get_user("reader"), REPO_A), ["read"])
        self.assertIsNone(authority.permissions(self.store.get_user("reader"), REPO_B))
        # A grant to every repository and one to this repository add up.
        self.store.grant("reader", "urc-*", "write")
        self.assertEqual(authority.permissions(self.store.get_user("reader"), REPO_A), ["read", "write"])
        self.store.revoke("reader", "urc-*")
        self.store.grant("lead", REPO_A, "write", push_protected=True)
        self.assertEqual(authority.permissions(self.store.get_user("lead"), REPO_A), ["read", "write", "push-protected"])
        # Pushing to protected branches needs write access: a read grant drops it.
        self.store.grant("lead", REPO_A, "read", push_protected=True)
        self.assertEqual(authority.permissions(self.store.get_user("lead"), REPO_A), ["read"])
        self.assertIn("push-protected", authority.permissions(self.store.get_user("root"), REPO_A))
        with self.assertRaises(ValueError):
            self.store.grant("lead", REPO_A, "everything")
        token = self.browser_login("reader", "reader-password")
        exchanged = self.auth.ExchangeUserTokenForMultiresourceToken(
            pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_A]), metadata=bearer(token.user_token)
        )
        claims = json.loads(base64.urlsafe_b64decode(exchanged.token.user_token.split(".")[1] + "=="))
        self.assertEqual(claims["resources"], [{"resource_id": REPO_A, "permission": ["read"]}])

    def test_grants_made_before_access_levels_stay_write(self):
        import sqlite3

        path = Path(self.tmp.name) / "old.db"
        db = sqlite3.connect(path)
        db.executescript(
            "CREATE TABLE users (name TEXT PRIMARY KEY, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, "
            "is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);"
            "CREATE TABLE grants (user_name TEXT NOT NULL, resource_id TEXT NOT NULL, PRIMARY KEY (user_name, resource_id));"
            "INSERT INTO users VALUES ('old', 'old', 'x', 0, 0, 0);"
            f"INSERT INTO grants VALUES ('old', '{REPO_A}');"
        )
        db.commit()
        db.close()
        store = Store(path)
        try:
            [grant] = store.grant_details("old")
            self.assertEqual((grant.access, grant.push_protected), ("write", False))
            # Users made before administrators could be listed to everyone stay unlisted.
            self.assertFalse(store.get_user("old").visible_to_users)
        finally:
            store.close()

    def test_jwks_is_served(self):
        with urllib.request.urlopen(f"{self.config.public_web_url}/jwks.json") as r:
            self.assertEqual(json.load(r)["keys"][0]["alg"], "RS256")


if __name__ == "__main__":
    unittest.main()
