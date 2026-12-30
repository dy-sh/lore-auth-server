"""An issued password: an administrator chose it, so the person replaces it when they first sign in with it."""

import json
import re
import unittest
import urllib.error
import urllib.parse
import urllib.request

import grpc

from lore_auth_server.proto import auth_api_pb2 as pb
from tests.test_admin_api import AdminApiTest
from tests.test_flow import REPO_A, FlowTest, bearer


class IssuedApiTest(AdminApiTest):
    def issued(self, name) -> bool:
        listed = self.call("GET", "/api/v1/users", self.root)[1]["users"]
        return next(u["mustChangePassword"] for u in listed if u["name"] == name)

    def test_a_password_from_an_administrator_is_to_be_replaced(self):
        status, body, _ = self.call("POST", "/api/v1/users", self.root, {"name": "carol", "password": "issued-password"})
        self.assertEqual((status, body["mustChangePassword"]), (201, True))
        self.call("POST", "/api/v1/users", self.root, {"name": "robot", "password": "issued-password", "mustChange": False})
        self.assertFalse(self.issued("robot"))
        self.assertFalse(self.issued("alice"))
        self.call("PUT", "/api/v1/users/alice/password", self.root, {"password": "issued-password"})
        self.assertTrue(self.issued("alice"))
        self.call("PUT", "/api/v1/users/alice/password", self.root, {"password": "issued-password", "mustChange": False})
        self.assertFalse(self.issued("alice"))
        # An administrator's own new password is nobody else's.
        self.call("PUT", "/api/v1/users/root/password", self.root, {"password": "another-password"})
        self.assertFalse(self.store.get_user("root").password_issued)
        self.assertError(self.call("POST", "/api/v1/users", self.token("root"), {"name": "x", "password": "issued-password", "mustChange": 1}),
                         400, "invalid_request")

    def test_only_administrators_are_told(self):
        self.call("PUT", "/api/v1/users/bob/password", self.root, {"password": "issued-password"})
        for user in self.call("GET", "/api/v1/users", self.alice)[1]["users"]:
            self.assertFalse({"mustChangePassword", "lastSignInAt"} & user.keys())

    def test_every_own_password_settles_it(self):
        change = {"currentPassword": "issued-password", "password": "own-password"}
        self.store.set_password("alice", "issued-password", issued=True)
        same = {**change, "password": "issued-password"}
        self.assertError(self.call("PUT", "/api/v1/me/password", self.token("alice"), same), 400, "invalid_request")
        self.assertEqual(self.call("PUT", "/api/v1/me/password", self.token("alice"), change)[0], 204)
        self.assertFalse(self.issued("alice"))
        # By a link.
        self.store.set_password("alice", "issued-password", issued=True)
        _, token = self.store.create_link("password", 60, user_name="alice")
        self.assertEqual(self.store.accept_password(token, "own-password"), "alice")
        self.assertFalse(self.issued("alice"))
        # With a version that doesn't know of issued passwords, put back for a while.
        self.store.set_password("alice", "issued-password", issued=True)
        self.store._execute("UPDATE users SET password_hash = 'scrypt$other', stamp = 'other' WHERE name = 'alice'")
        self.assertFalse(self.issued("alice"))

    def test_an_invited_person_chose_it_themselves(self):
        _, token = self.store.create_link("invite", 60)
        self.assertTrue(self.store.accept_invitation(token, "carol", "own-password"))
        self.assertFalse(self.issued("carol"))


class IssuedFlowTest(FlowTest):
    """Every way to sign in, for a person with an issued password."""

    def setUp(self):
        for name in ("dora", "eve"):
            if self.store.get_user(name) is None:
                self.store.add_user(name, "eves-password")
        self.store.grant("dora", REPO_A)
        self.store.set_password("dora", "issued-password", issued=True)

    def start(self) -> str:
        return self.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="s")).session_code

    def finish(self, session: str) -> pb.UserToken | None:
        polled = self.auth.GetAuthSession(pb.GetAuthSessionRequest(session_code=session, client_state="s"))
        return polled.user_token if polled.HasField("user_token") else None

    def works(self, token: pb.UserToken) -> bool:
        try:
            self.auth.LookupUserPermissions(pb.LookupUserPermissionsRequest(), metadata=bearer(token.user_token))
            return True
        except grpc.RpcError:
            return False

    def page(self, lang="en", **form) -> tuple[int, str]:
        request = urllib.request.Request(f"{self.config.public_web_url}/login", urllib.parse.urlencode(form).encode(),
                                         {"Accept-Language": lang})
        try:
            with urllib.request.urlopen(request) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def app(self, session: str, password="issued-password", **more) -> tuple[int, str | None]:
        body = {"session": session, "username": "dora", "password": password, **more}
        request = urllib.request.Request(f"{self.config.public_web_url}/api/sign-in", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as answer:
                return answer.status, json.load(answer)["passwordChanged"]
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)["error"]["code"]

    def ticket(self, session: str, password="issued-password") -> str:
        status, text = self.page(session=session, username="dora", password=password)
        self.assertEqual(status, 200)
        self.assertIn("Choose your own password", text)
        self.assertNotIn(password, text)
        return re.search(r'name="ticket" value="([^"]+)"', text)[1]

    def test_the_page_asks_for_an_own_password(self):
        session = self.start()
        ticket = self.ticket(session)
        self.assertIsNone(self.finish(session), "not signed in yet")
        step = {"session": session, "ticket": ticket, "username": "dora"}
        for password, again, said in (("short", "short", "at least 8"), ("own-password", "other-password", "different"),
                                      ("issued-password", "issued-password", "you were given")):
            status, text = self.page(**step, password=password, again=again)
            self.assertEqual(status, 400)
            self.assertIn(said, text)
        self.assertIsNone(self.finish(session))
        status, text = self.page(**step, password="own-password", again="own-password")
        self.assertEqual(status, 200)
        self.assertIn("Signed in", text)
        token = self.finish(session)
        self.assertEqual(token.user_id, "dora")
        self.assertTrue(self.works(token))
        # The next sign-in is the usual one.
        session = self.start()
        self.assertIn("Signed in", self.page(session=session, username="dora", password="own-password")[1])
        self.assertIsNone(self.store.check_password("dora", "issued-password"))

    def test_the_page_speaks_the_readers_language(self):
        text = self.page("ru", session=self.start(), username="dora", password="issued-password")[1]
        self.assertIn('lang="ru"', text)
        self.assertNotIn("Choose your own password", text)

    def test_the_step_needs_the_issued_password_first(self):
        session = self.start()
        own = {"password": "own-password", "again": "own-password"}
        for ticket in ("guess", "\u00e9"):
            self.assertEqual(self.page(session=session, ticket=ticket, username="dora", **own)[0], 410)
        ticket = self.ticket(session)
        self.assertEqual(self.page(session=session, ticket="guess", username="dora", **own)[0], 410)
        self.assertEqual(self.page(session=self.start(), ticket=ticket, username="dora", **own)[0], 410)
        # Somebody else's name in the form changes nothing about whose password it is.
        self.assertEqual(self.page(session=session, ticket=ticket, username="eve", **own)[0], 200)
        self.assertIsNotNone(self.store.check_password("eve", "eves-password"))
        self.assertIsNotNone(self.store.check_password("dora", "own-password"))
        self.assertEqual(self.page(session=session, ticket=ticket, username="dora", password="third-password", again="third-password")[0], 410)

    def test_a_step_begun_before_another_reset_or_blocking_is_void(self):
        own = {"username": "dora", "password": "own-password", "again": "own-password"}
        session = self.start()
        ticket = self.ticket(session)
        self.store.set_password("dora", "second-issued", issued=True)
        self.assertEqual(self.page(session=session, ticket=ticket, **own)[0], 410)
        self.assertIsNotNone(self.store.check_password("dora", "second-issued"))
        session = self.start()
        ticket = self.ticket(session, "second-issued")
        self.store.set_disabled("dora", True)
        self.addCleanup(self.store.set_disabled, "dora", False)
        self.assertEqual(self.page(session=session, ticket=ticket, **own)[0], 410)
        self.assertIsNone(self.finish(session))

    def test_an_app_that_knows_the_code(self):
        session = self.start()
        self.assertEqual(self.app(session, "wrong-password", newPassword="own-password"), (401, "wrong_credentials"))
        self.assertEqual(self.app(session), (404, "password_change_required"))
        self.assertEqual(self.app(session, newPassword="short"), (400, "password_too_short"))
        self.assertEqual(self.app(session, newPassword="issued-password"), (400, "password_unchanged"))
        self.assertEqual(self.app(session, newPassword=12345678), (400, "bad_request"))
        self.assertIsNone(self.finish(session))
        self.assertEqual(self.app(session, newPassword="own-password"), (200, True))
        self.assertTrue(self.works(self.finish(session)))
        # A new password nobody asked for is not taken.
        self.assertEqual(self.app(self.start(), "own-password", newPassword="third-password"), (200, False))
        self.assertIsNotNone(self.store.check_password("dora", "own-password"))

    def test_an_older_app_goes_on_in_the_browser(self):
        # It takes 404 for a service without the form, and opens the page with a new session.
        self.assertEqual(self.app(self.start())[0], 404)
        session = self.start()
        ticket = self.ticket(session)
        self.page(session=session, ticket=ticket, username="dora", password="own-password", again="own-password")
        self.assertTrue(self.works(self.finish(session)))

    def test_a_key_signs_in_all_the_same(self):
        key = self.store.create_api_key("dora", "build")
        token = self.auth.ExchangeAPIKeyForUserToken(pb.ExchangeAPIKeyForUserTokenRequest(api_key=key)).user_token
        self.assertTrue(self.works(token))
        # Replacing the password leaves the machine alone.
        self.assertEqual(self.app(self.start(), newPassword="own-password"), (200, True))
        self.assertTrue(self.works(token))


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (IssuedApiTest, IssuedFlowTest):
        suite.addTests(case(name) for name in vars(case) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
