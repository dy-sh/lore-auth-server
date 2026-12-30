"""The list of sign-ins: when, how, until when, and ending one of them."""

import base64
import contextlib
import io
import json
import time
import unittest

import grpc

from lore_auth_server.cli import _admin_command, build_parser
from lore_auth_server.proto import auth_api_pb2 as pb
from lore_auth_server.proto import user_api_pb2 as user_pb
from tests.test_admin_api import AdminApiTest
from tests.test_flow import REPO_A, FlowTest, bearer


def token_id(token: str) -> str:
    claims = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["jti"]


class SignInsApiTest(AdminApiTest):
    def listed(self, name, token=None):
        status, body, _ = self.call("GET", f"/api/v1/users/{name}/sign-ins", token or self.root)
        self.assertEqual(status, 200, body)
        return body

    def works(self, token) -> bool:
        return self.call("GET", "/api/v1/me", token)[0] == 200

    def test_a_sign_in_from_before_is_listed_once_it_is_used(self):
        self.assertEqual(self.listed("alice"), {"lastSignInAt": None, "total": 0, "signIns": []})
        for _ in range(2):
            self.assertTrue(self.works(self.alice))
        body = self.listed("alice")
        self.assertEqual((body["total"], len(body["signIns"])), (1, 1))
        found = body["signIns"][0]
        self.assertEqual(set(found), {"id", "method", "keyLabel", "signedInAt", "expiresAt", "current"})
        self.assertEqual((found["id"], found["method"], found["current"]), (token_id(self.alice), "password", False))
        self.assertEqual(body["lastSignInAt"], found["signedInAt"])
        self.assertTrue(self.listed("alice", self.alice)["signIns"][0]["current"])

    def test_checks_of_the_service_are_no_sign_ins(self):
        check = self.issuer.user_token(self.store.get_user("bob"), check=True)[0]
        self.assertTrue(self.works(check))
        self.assertEqual(self.listed("bob")["total"], 0)
        self.assertIsNone(self.listed("bob")["lastSignInAt"])

    def test_one_is_ended_and_the_others_go_on(self):
        other = self.token("alice")
        self.assertTrue(self.works(self.alice) and self.works(other))
        path = f"/api/v1/users/alice/sign-ins/{token_id(self.alice)}"
        self.assertEqual(self.call("DELETE", path, self.root)[0], 204)
        self.assertError(self.call("GET", "/api/v1/me", self.alice), 401, "unauthenticated")
        self.assertTrue(self.works(other))
        self.assertEqual([s["id"] for s in self.listed("alice")["signIns"]], [token_id(other)])
        self.assertError(self.call("DELETE", path, self.root), 404, "not_found")
        self.assertIsNotNone(self.listed("alice")["lastSignInAt"])

    def test_people_see_and_end_only_their_own(self):
        bob, second = self.token("bob"), self.token("alice")
        self.assertTrue(self.works(bob) and self.works(self.alice) and self.works(second))
        bobs = f"/api/v1/users/bob/sign-ins/{token_id(bob)}"
        self.assertError(self.call("GET", "/api/v1/users/bob/sign-ins", self.alice), 403, "forbidden")
        self.assertError(self.call("GET", "/api/v1/users/nobody/sign-ins", self.alice), 403, "forbidden")
        self.assertError(self.call("DELETE", bobs, self.alice), 403, "forbidden")
        # Somebody else's sign-in under one's own name, also for an administrator.
        for token in (self.alice, self.root):
            self.assertError(self.call("DELETE", f"/api/v1/users/alice/sign-ins/{token_id(bob)}", token), 404, "not_found")
        self.assertTrue(self.works(bob))
        self.assertEqual(self.call("DELETE", f"/api/v1/users/alice/sign-ins/{token_id(second)}", self.alice)[0], 204)
        self.assertFalse(self.works(second))
        self.assertTrue(self.works(self.alice))
        self.assertError(self.call("GET", "/api/v1/users/nobody/sign-ins", self.root), 404, "not_found")

    def test_what_ends_them_all_empties_the_list(self):
        self.works(self.alice)
        other = self.token("alice")
        self.works(other)
        change = {"currentPassword": "alice-password", "password": "another-password"}
        self.assertEqual(self.call("PUT", "/api/v1/me/password", self.alice, change)[0], 204)
        self.assertEqual([s["id"] for s in self.listed("alice")["signIns"]], [token_id(self.alice)])
        # The kept one can be ended by itself too.
        self.call("DELETE", f"/api/v1/users/alice/sign-ins/{token_id(self.alice)}", self.root)
        self.assertFalse(self.works(self.alice))
        self.works(self.token("alice"))
        self.call("POST", "/api/v1/users/alice/sign-out", self.root)
        self.assertEqual(self.listed("alice")["total"], 0)

    def test_expired_ones_are_gone_and_a_long_list_is_cut(self):
        alice, now = self.store.get_user("alice"), int(time.time())
        self.store.add_sign_in(alice, "old", alice.stamp, "password", "", now - 100, now - 1)
        self.assertEqual(self.listed("alice")["total"], 0)
        for i in range(105):
            self.store.add_sign_in(alice, f"t{i}", alice.stamp, "password", "", now - i, now + 1000)
        body = self.listed("alice")
        self.assertEqual((body["total"], len(body["signIns"]), body["signIns"][0]["id"]), (105, 100, "t0"))
        self.assertEqual(self.store._query("SELECT count(*) FROM sign_ins WHERE token_id = 'old'")[0][0], 0)

    def test_command_line(self):
        def run(*line):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                _admin_command(build_parser().parse_args(line), self.store, self.base_config)
            return out.getvalue()

        self.works(self.alice)
        other = self.token("alice")
        self.works(other)
        self.assertIn(token_id(self.alice), run("user", "sign-ins", "alice"))
        run("user", "sign-out", "alice", token_id(self.alice))
        self.assertFalse(self.works(self.alice))
        self.assertTrue(self.works(other))
        run("user", "sign-out", "alice")
        self.assertFalse(self.works(other))
        with self.assertRaises(ValueError):
            run("user", "sign-ins", "nobody")


class SignInsFlowTest(FlowTest):
    def test_how_people_signed_in(self):
        self.store.add_user("fay", "fay-password")
        self.store.grant("fay", REPO_A)
        person = self.browser_login("fay", "fay-password").user_token
        keys = [self.store.create_api_key("fay", label) for label in ("build", "backup")]
        machines = [self.auth.ExchangeAPIKeyForUserToken(pb.ExchangeAPIKeyForUserTokenRequest(api_key=k)).user_token.user_token for k in keys]
        found = {s.id: (s.method, s.key_label) for s in self.store.sign_ins("fay")}
        self.assertEqual(found, {token_id(person): ("password", None), token_id(machines[0]): ("key", "build"),
                                 token_id(machines[1]): ("key", "backup")})
        self.assertGreater(self.store.get_user("fay").last_sign_in, time.time() - 60)

        def access(token):
            return self.auth.ExchangeUserTokenForMultiresourceToken(
                pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=[REPO_A]), metadata=bearer(token)).token.user_token

        def names(token):
            return self.users.UserGet(user_pb.UserGetRequest(id=["fay"]), metadata=bearer(token))

        # Access to repositories is not a sign-in of its own, and ends with the one it was made for.
        by_person, by_machine = access(person), access(machines[0])
        names(by_person)
        self.assertEqual(len(self.store.sign_ins("fay")), 3)
        self.store.end_sign_in("fay", token_id(person))
        for refused in (lambda: names(by_person), lambda: access(person)):
            with self.assertRaises(grpc.RpcError) as caught:
                refused()
            self.assertEqual(caught.exception.code(), grpc.StatusCode.UNAUTHENTICATED)
        names(by_machine)
        self.store.revoke_api_keys("fay")
        self.assertEqual(self.store.sign_ins("fay"), [])


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (SignInsApiTest, SignInsFlowTest):
        suite.addTests(case(name) for name in vars(case) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
