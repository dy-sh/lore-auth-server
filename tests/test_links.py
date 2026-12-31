"""Tests of invitations, password links and the letters that carry them."""

import dataclasses
import re
import smtplib
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from lore_auth_server.config import MailConfig, load_config
from lore_auth_server.i18n import language
from lore_auth_server.links import APP_LINK_PREFIX

from .test_admin_api import OPENER, REPO_A, REPO_B
from .test_admin_api import AdminApiTest as Api

INVITATIONS = "/api/v1/invitations"


class LinksTest(Api):
    """Only the tests here run: the inherited ones belong to their own module."""

    def invite(self, token=None, **body):
        return self.call("POST", INVITATIONS, token or self.root, body)[:2]

    def page(self, url, form=None, lang=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(url, data=data, headers={"Accept-Language": lang} if lang else {})
        try:
            with OPENER.open(request) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def join(self, url, name="carol", password="carol-password", again=None, **more):
        return self.page(url, {"username": name, "password": password, "again": again or password, **more})

    def test_an_invited_person_makes_an_account_once(self):
        status, body = self.invite(repository="game", access="read", server="lore://lore.example.com:41337",
                                   appLink=APP_LINK_PREFIX + "s=1&p=2")
        self.assertEqual((status, body["repositoryName"], body["invitedBy"], body["works"], body["sent"]),
                         (201, "game", "root", True, False))
        url = body["url"]
        self.assertTrue(url.startswith(self.url + "/invite/"))
        for _ in range(3):  # a messenger that looks at the link does not use it up
            status, text = self.page(url)
            self.assertEqual(status, 200)
        self.assertIn("Root invites you to the project game", text)
        listed = self.call("GET", INVITATIONS, self.root)[1]["invitations"]
        self.assertEqual([i["id"] for i in listed], [body["id"]])
        self.assertNotIn("url", listed[0])
        # Refused answers leave the invitation as it was, with what was typed.
        for form, code, said in (
            ({"name": "bad name"}, 400, "Latin letters"),
            ({"password": "short"}, 400, "at least 8"),
            ({"again": "other-password"}, 400, "different"),
            ({"name": "Alice"}, 409, "taken"),
        ):
            status, text = self.join(url, **form)
            self.assertEqual(status, code, form)
            self.assertIn(said, text)
        self.assertIsNone(self.store.get_user("carol"))
        status, text = self.page(url, {"username": "carol", "name": "Carol <b>", "password": "carol-password", "again": "carol-password"})
        self.assertEqual(status, 200)
        self.assertIn("lore://lore.example.com:41337", text)
        self.assertIn("rovalt://open?s=1&amp;p=2", text)
        carol = self.store.check_password("carol", "carol-password")
        self.assertEqual((carol.display_name, carol.is_admin), ("Carol <b>", False))
        self.assertEqual([(g.resource_id, g.access) for g in self.store.grant_details("carol")], [(REPO_A, "read")])
        self.assertEqual(self.join(url, name="dave")[0], 410)
        self.assertEqual(self.page(url)[0], 410)
        self.assertIsNone(self.store.get_user("dave"))
        self.assertEqual(self.call("GET", INVITATIONS, self.root)[1]["invitations"], [])

    def test_the_server_is_named_with_its_port(self):
        """Two services of one host name are told apart: by the Lore server, or by the page itself."""
        page = urllib.parse.urlparse(self.url).netloc
        listed = [s.url for s in self.store.list_servers()]
        for url in listed:
            self.store.remove_server(url)
        self.assertRegex(page, r":\d+$")
        user = self.call("POST", "/api/v1/users/alice/password-link", self.root, {})[1]["url"]
        self.assertIn(f"For alice on {page}.", self.page(user)[1])
        self.store.add_server("lore://lore.example.com:41344")
        self.assertIn("For alice on lore.example.com:41344.", self.page(user)[1])
        self.assertIn("Для alice на сервере lore.example.com:41344.", self.page(user, lang="ru")[1])
        # Several: the page cannot tell which one is meant, an invitation says it.
        self.store.add_server("lore://lore.example.com:41337")
        self.assertIn(f"For alice on {page}.", self.page(user)[1])
        invited = self.invite(repository="game", server="lore://lore.example.com:41337")[1]["url"]
        self.assertIn("to the project game on lore.example.com:41337.", self.page(invited)[1])
        changed = self.page(user, {"password": "new-password", "again": "new-password"})[1]
        self.assertIn(f"Sign in to {page} as alice", changed)

    def test_one_link_makes_one_account_at_the_same_time(self):
        url = self.invite(repository="game")[1]["url"]
        codes = []
        threads = [threading.Thread(target=lambda n=n: codes.append(self.join(url, name=f"p{n}")[0])) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(codes), [200] + [410] * 5)
        self.assertEqual(len([u for u in self.store.list_users() if u.name.startswith("p")]), 1)

    def test_expired_withdrawn_and_renewed(self):
        body = self.invite(repository="game")[1]
        with mock.patch("time.time", return_value=time.time() + 8 * 86400):
            self.assertEqual(self.store.find_link(body["url"].rsplit("/", 1)[1]).open, False)
            self.assertFalse(self.store.accept_invitation(body["url"].rsplit("/", 1)[1], "late", "late-password"))
        status, renewed = self.call("POST", f"{INVITATIONS}/{body['id']}/renew", self.root, {})[:2]
        self.assertEqual((status, renewed["repositoryName"]), (200, "game"))
        self.assertEqual((self.page(body["url"])[0], self.page(renewed["url"])[0]), (410, 200))
        self.assertEqual(self.call("DELETE", f"{INVITATIONS}/{renewed['id']}", self.root)[0], 204)
        self.assertEqual(self.page(renewed["url"])[0], 410)
        self.assertEqual(self.call("DELETE", f"{INVITATIONS}/{renewed['id']}", self.root)[0], 404)

    def test_a_refused_renewal_changes_nothing(self):
        self.store.set_rules({"userInvite": "everyone"})
        body = self.invite(self.alice, repository="game")[1]
        self.store.set_rules({"userInvite": "admins"})
        self.assertEqual(self.call("POST", f"{INVITATIONS}/{body['id']}/renew", self.root, {})[0], 409)
        self.assertEqual([i.id for i in self.store.invitations()], [body["id"]])

    def test_who_may_invite(self):
        self.assertEqual(self.invite(self.alice, repository="game")[0], 403)
        self.store.set_rules({"userInvite": "everyone"})
        status, body = self.invite(self.alice, repository="game")
        self.assertEqual((status, body["invitedBy"]), (201, "alice"))
        for wrong in ({}, {"repository": "*"}, {"repository": REPO_B[4:]}, {"repository": "game", "admin": True},
                      {"repository": "game", "pushProtected": True}):
            self.assertEqual(self.invite(self.alice, **wrong)[0], 403, wrong)
        bob = self.token("bob")
        self.assertEqual(self.invite(bob, repository="game")[0], 403)
        self.store.grant("bob", REPO_A)
        self.assertEqual(self.invite(bob, repository="game")[0], 403, "sharing is still the creator's")
        self.store.set_rules({"repositoryShare": "members"})
        self.assertEqual(self.invite(bob, repository="game")[0], 201)
        # Own invitations only, for those who aren't administrators.
        self.assertEqual([i["invitedBy"] for i in self.call("GET", INVITATIONS, bob)[1]["invitations"]], ["bob"])
        self.assertEqual(self.call("DELETE", f"{INVITATIONS}/{body['id']}", bob)[0], 404)
        self.assertEqual(len(self.call("GET", INVITATIONS, self.root)[1]["invitations"]), 2)
        self.assertTrue(self.call("GET", f"/api/v1/rules?repository={REPO_A[4:]}", bob)[1]["can"]["invite"])

    def test_an_invitation_is_worth_what_its_author_may_do_now(self):
        self.store.set_rules({"userInvite": "everyone"})
        url = self.invite(self.alice, repository="game")[1]["url"]
        self.store.set_disabled("alice", True)
        self.assertEqual(self.join(url)[0], 410)
        self.store.set_disabled("alice", False)
        self.store.set_rules({"userInvite": "admins"})
        self.assertEqual(self.join(url)[0], 410)
        self.store.set_rules({"userInvite": "everyone"})
        self.assertEqual(self.page(url)[0], 200)
        self.store.add_user("boss", "boss-password", is_admin=True)
        as_admin = self.invite(self.token("boss"), admin=True)[1]["url"]
        everything = self.invite(self.token("boss"), repository="*")[1]["url"]
        self.store.set_admin("boss", False)
        self.assertEqual((self.join(as_admin)[0], self.join(everything)[0]), (410, 410))
        self.store.remove_repository(REPO_A)
        self.assertEqual(self.join(url)[0], 410)
        self.store.remove_user("alice")
        self.assertIsNone(self.store.find_link(url.rsplit("/", 1)[1]))

    def test_an_administrator_invites_an_administrator(self):
        url = self.invite(admin=True, displayName="Dan")[1]["url"]
        self.assertEqual(self.join(url, name="dan", name_="x")[0], 200)
        dan = self.store.get_user("dan")
        self.assertEqual((dan.is_admin, dan.display_name), (True, "Dan"))

    def test_wrong_values_are_refused(self):
        for body in ({"email": "no address"}, {"email": "a@b.c\nBcc: d@e.f"}, {"send": True}, {"access": "all"},
                     {"appLink": "https://evil.test"}, {"appLink": "file://x"}, {"server": "lore://other.test:1"},
                     {"language": "xx"}, {"displayName": "a\nb"}, {"access": "read", "pushProtected": True}):
            self.assertEqual(self.invite(**body)[0], 400, body)
        self.assertEqual(self.invite(repository="nothing")[0], 404)
        self.assertEqual(self.store.invitations(), [])

    def test_guessing_is_slowed_down(self):
        url = self.invite()[1]["url"]
        for _ in range(5):
            self.assertEqual(self.page(self.url + "/invite/guess")[0], 410)
        self.assertEqual(self.page(url)[0], 429)

    def test_a_password_link(self):
        path = "/api/v1/users/alice/password-link"
        self.assertEqual(self.call("POST", path, self.alice, {})[0], 403)
        first = self.call("POST", path, self.root, {})[1]["url"]
        status, body = self.call("POST", path, self.root, {})[:2]
        self.assertEqual((status, self.page(first)[0], self.page(body["url"])[0]), (201, 410, 200))
        self.assertIsNotNone(self.store.check_password("alice", "alice-password"), "the old one works until then")
        self.assertEqual(self.page(body["url"], {"password": "fresh-password", "again": "other-password"})[0], 400)
        self.assertEqual(self.page(body["url"], {"username": "bob", "password": "fresh-password", "again": "fresh-password"})[0], 200)
        self.assertIsNotNone(self.store.check_password("alice", "fresh-password"))
        self.assertIsNotNone(self.store.check_password("bob", "bob-password"))
        self.assertEqual(self.page(body["url"])[0], 410)
        # Neither kind opens the page of the other, and a changed password ends a waiting link.
        other = self.call("POST", path, self.root, {})[1]["url"]
        self.assertEqual(self.page(other.replace("/password/", "/invite/"))[0], 410)
        self.store.set_password("alice", "set-elsewhere")
        self.assertEqual(self.page(other)[0], 410)
        self.assertEqual(self.call("POST", "/api/v1/users/nobody/password-link", self.root, {})[0], 404)

    def test_the_address_is_private(self):
        self.assertEqual(self.call("PATCH", "/api/v1/users/bob", self.root, {"email": "bob@example.com"})[1]["email"], "bob@example.com")
        seen = {u["name"]: u for u in self.call("GET", "/api/v1/users", self.alice)[1]["users"]}
        self.assertNotIn("email", seen["bob"])
        self.assertEqual(self.call("PATCH", "/api/v1/users/bob", self.root, {"email": ""})[1]["email"], "")

    def test_pages_speak_the_readers_language(self):
        url = self.invite(repository="game")[1]["url"]
        text = self.page(url, lang="ru-RU,ru;q=0.9,en;q=0.8")[1]
        self.assertIn('<html lang="ru">', text)
        self.assertNotIn("Create your account", text)
        self.assertIn("Create your account", self.page(url, lang="de")[1])
        self.assertEqual([language(a) for a in (None, "", "de, ru;q=0.5", "en;q=0.1, ru;q=0", ";;q=x,")], ["en", "en", "ru", "en", "en"])

    # Letters

    def with_mail(self):
        config = MailConfig("mail.test", "Lore <lore@example.com>")
        store, url = self.start_server(mail=config)
        store.add_user("root", "root-password", "Root\nBcc: x", is_admin=True)
        store.add_repository(REPO_A, "game", creator="root")
        self.root = self.issuer.user_token(store.get_user("root"))[0]
        return store, url

    def test_the_letter_carries_the_link(self):
        _, url = self.with_mail()
        with mock.patch("smtplib.SMTP") as smtp:
            body = self.call("POST", INVITATIONS, self.root, {"repository": "game", "email": "carol@example.com", "send": True, "language": "ru"}, url=url)[1]
        server = smtp.return_value.__enter__.return_value if smtp.return_value.__enter__.called else smtp.return_value
        self.assertTrue(body["sent"])
        self.assertTrue(server.starttls.called or smtp.return_value.starttls.called)
        sent = (server.send_message.call_args or smtp.return_value.send_message.call_args)
        letter = sent.args[0]
        self.assertEqual((letter["To"], letter["From"], letter["Bcc"]), ("carol@example.com", "Lore <lore@example.com>", None))
        self.assertIn(body["url"], letter.get_content())
        self.assertRegex(letter.get_content(), "[\u0400-\u04ff]")
        self.assertTrue(self.call("GET", INVITATIONS, self.root, url=url)[1]["mail"])

    def test_a_letter_that_fails_leaves_the_link(self):
        _, url = self.with_mail()
        for error in (OSError("no route"), smtplib.SMTPAuthenticationError(535, b"no"), smtplib.SMTPServerDisconnected("gone")):
            with mock.patch("smtplib.SMTP", side_effect=error):
                status, body = self.call("POST", INVITATIONS, self.root, {"email": "carol@example.com", "send": True}, url=url)[:2]
            self.assertEqual((status, body["sent"]), (201, False))
            self.assertTrue(body["mailError"])
            self.assertEqual(self.page(body["url"])[0], 200)
        # Without a mail server the answer says so too.
        self.root = self.token("root")
        self.assertIn("no mail server", self.invite(email="a@example.com", send=True)[1]["mailError"])

    def test_letters_are_counted(self):
        _, url = self.with_mail()
        with mock.patch("smtplib.SMTP"):
            sent = [self.call("POST", INVITATIONS, self.root, {"email": "c@example.com", "send": True}, url=url)[1]["sent"] for _ in range(32)]
        self.assertEqual(sent, [True] * 30 + [False] * 2)


for _name in dir(Api):
    if _name.startswith("test_") and _name not in LinksTest.__dict__:
        setattr(LinksTest, _name, None)
del Api


class MailConfigTest(unittest.TestCase):
    def load(self, mail):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text('[server]\npublic_grpc_url = "https://a"\npublic_web_url = "https://a"\n'
                            f'[tokens]\naudience = ["a"]\n{mail}', encoding="utf-8")
            return load_config(path)

    def test_a_mistake_turns_letters_off_and_nothing_else(self):
        good = '[mail]\nhost = "m"\nfrom = "Lore <l@example.com>"\n'
        config = self.load(good)
        self.assertEqual(config.mail, MailConfig("m", "Lore <l@example.com>"))
        self.assertEqual(dataclasses.replace(config, mail=None).mail_problem, "")
        for bad in ('[mail]\nhost = "m"\n', good + "prot = 1\n", good + 'port = "25"\n', good + 'security = "ssl"\n',
                    good + 'username = "u"\n', good + 'security = "none"\nusername = "u"\npassword_file = "p"\n'):
            config = self.load(bad)
            self.assertIsNone(config.mail, bad)
            self.assertTrue(re.search("mail", config.mail_problem), bad)
