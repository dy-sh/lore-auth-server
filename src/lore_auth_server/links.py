"""One-time links: the pages where an invited person makes an account and where a forgotten
password is replaced, and the letters that carry these links."""

from __future__ import annotations

import html
import logging
from urllib.parse import parse_qs, urlparse

from . import mail
from .i18n import tr
from .service import Authority
from .store import MIN_PASSWORD_LENGTH, USER_NAME_RE, ConflictError, Link

log = logging.getLogger(__name__)

PATHS = {"invite": "/invite/", "password": "/password/"}
# Links that may open an app from the last page; anything else could start any program.
APP_LINK_PREFIX = "rovalt://open?"


def url(authority: Authority, kind: str, token: str) -> str:
    return f"{authority.config.public_web_url}{PATHS[kind]}{token}"


def _host(authority: Authority, link: Link) -> str:
    """The server as people know it, with its port: several servers may share a host name."""
    listed = [link.server] if link.server else [server.url for server in authority.store.list_servers()]
    return urlparse(listed[0] if len(listed) == 1 else authority.config.public_web_url).netloc


def _author(authority: Authority, link: Link) -> str:
    user = authority.store.get_user(link.created_by) if link.created_by else None
    return user.display_name if user else ""


def _project(authority: Authority, link: Link) -> str:
    repository = authority.store.get_repository(link.resource_id) if link.resource_id else None
    return repository.name if repository else ""


def _invitation_line(authority: Authority, link: Link, lang: str) -> str:
    who, project, host = _author(authority, link), _project(authority, link), _host(authority, link)
    if who and project:
        return tr(lang, "{who} invites you to the project {project} on {host}.", who=who, project=project, host=host)
    if who:
        return tr(lang, "{who} invites you to the server {host}.", who=who, host=host)
    if project:
        return tr(lang, "You are invited to the project {project} on {host}.", project=project, host=host)
    return tr(lang, "You are invited to the server {host}.", host=host)


def send(authority: Authority, link: Link, address: str, link_url: str, lang: str) -> None:
    """Mails the link; raises MailError."""
    config = authority.config.mail
    if config is None:
        raise mail.MailError("no mail server is configured")
    if link.kind == "invite":
        project = _project(authority, link)
        subject = tr(lang, "Invitation to {name}", name=project or _host(authority, link))
        lines = [_invitation_line(authority, link, lang), tr(lang, "Create your account here:")]
        term = tr(lang, "The link works once, for {days} days.", days=authority.config.invitation_ttl_days)
    else:
        subject = tr(lang, "New password for {host}", host=_host(authority, link))
        lines = [tr(lang, "Set a new password for {name} on {host}:", name=link.user or "", host=_host(authority, link))]
        term = tr(lang, "The link works once, for {hours} hours. If you did not ask for it, do nothing: the old password stays.",
                  hours=authority.config.password_link_ttl_hours)
    mail.send(config, address, subject, "\n\n".join([*lines, link_url, term]) + "\n")


_FIELD = """  <label for="{id}">{label}</label>
  <input id="{id}" name="{id}" value="{value}" {extra}>
"""


def field(ident: str, label: str, value: str = "", extra: str = "") -> str:
    return _FIELD.format(id=ident, label=html.escape(label), value=html.escape(value), extra=extra)


class LinkPages:
    """Answers GET and POST of the links as (status, body of the page)."""

    def __init__(self, authority: Authority, throttle):
        self.a = authority
        self.throttle = throttle

    @staticmethod
    def handles(path: str) -> bool:
        return any(path.startswith(prefix) for prefix in PATHS.values())

    def _find(self, path: str, address: str) -> tuple[Link | None, str]:
        kind = next(kind for kind, prefix in PATHS.items() if path.startswith(prefix))
        token = path[len(PATHS[kind]):]
        link = self.a.store.find_link(token)
        if link is None:
            self.throttle.fail(address)
        if link is None or link.kind != kind or not self.a.link_works(link):
            return None, token
        return link, token

    @staticmethod
    def _gone(lang: str) -> tuple[int, str]:
        text = tr(lang, "It was already used, has expired or was withdrawn. Ask for a new one.")
        return 410, f"<h1>{html.escape(tr(lang, 'This link no longer works'))}</h1><p>{html.escape(text)}</p>"

    @staticmethod
    def _busy(lang: str) -> tuple[int, str]:
        return 429, f"<h1>{html.escape(tr(lang, 'Too many attempts. Try again in a few minutes.'))}</h1>"

    def get(self, path: str, address: str, lang: str) -> tuple[int, str]:
        if self.throttle.blocked(address):
            return self._busy(lang)
        link, _ = self._find(path, address)
        return (200, self._form(link, lang)) if link else self._gone(lang)

    def _form(self, link: Link, lang: str, given: dict[str, str] | None = None, error: str = "") -> str:
        e = html.escape
        given = given or {}
        password = field("password", tr(lang, "Password"), "",
                          f'type="password" autocomplete="new-password" minlength="{MIN_PASSWORD_LENGTH}" required')
        password += field("again", tr(lang, "Password once more"), "", 'type="password" autocomplete="new-password" required')
        if link.kind == "invite":
            title, intro, button = tr(lang, "Create your account"), _invitation_line(self.a, link, lang), tr(lang, "Create account")
            fields = field("username", tr(lang, "User name"), given.get("username", ""),
                            'autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" autofocus required')
            hint = tr(lang, "Latin letters and digits. You sign in with it, and it stays in the history of versions: it can't be changed later.")
            fields += f'  <p class="hint">{e(hint)}</p>\n'
            fields += field("name", tr(lang, "Your name, as others see it"), given.get("name", link.display_name), 'autocomplete="name" maxlength="128"')
        else:
            title, button = tr(lang, "New password"), tr(lang, "Save password")
            intro = tr(lang, "For {name} on {host}.", name=link.user or "", host=_host(self.a, link))
            fields = f'  <input type="hidden" name="username" autocomplete="username" value="{e(link.user or "")}">\n'
        problem = f'  <p class="error">{e(error)}</p>\n' if error else ""
        return f'<h1>{e(title)}</h1>\n<p>{e(intro)}</p>\n<form method="post">\n{fields}{password}  <button type="submit">{e(button)}</button>\n{problem}</form>'

    def post(self, path: str, raw: bytes, address: str, lang: str) -> tuple[int, str]:
        if self.throttle.blocked(address):
            return self._busy(lang)
        link, token = self._find(path, address)
        if link is None:
            return self._gone(lang)
        form = {k: v[0] for k, v in parse_qs(raw.decode(errors="replace")).items()}
        password = form.get("password", "")
        given = {"username": form.get("username", "").strip(), "name": " ".join(form.get("name", "").split())[:128]}

        def again(status: int, error: str) -> tuple[int, str]:
            return status, self._form(link, lang, given, error)

        if link.kind == "invite" and not USER_NAME_RE.match(given["username"]):
            return again(400, tr(lang, "A user name has Latin letters, digits and . _ - @, and starts with a letter or a digit."))
        if len(password) < MIN_PASSWORD_LENGTH:
            return again(400, tr(lang, "The password must have at least {n} characters.", n=MIN_PASSWORD_LENGTH))
        if password != form.get("again", ""):
            return again(400, tr(lang, "The passwords are different."))
        if link.kind == "password":
            name = self.a.store.accept_password(token, password)
            if name is None:
                return self._gone(lang)
            log.info("user %s set a new password by a link from %s", name, address)
            text = tr(lang, "Sign in to {host} as {name} with the new password.", host=_host(self.a, link), name=name)
            return 200, f"<h1>{html.escape(tr(lang, 'Password changed'))}</h1><p>{html.escape(text)}</p>"
        try:
            if not self.a.store.accept_invitation(token, given["username"], password, given["name"]):
                return self._gone(lang)
        except ConflictError:
            return again(409, tr(lang, "This user name is taken. Choose another one."))
        log.info("user %s joined by an invitation of %s from %s", given["username"], link.created_by or "the server's console", address)
        return 200, self._joined(link, given["username"], lang)

    def _joined(self, link: Link, name: str, lang: str) -> str:
        e = html.escape
        body = f"<h1>{e(tr(lang, 'Your account is ready'))}</h1>\n"
        body += f"<p>{e(tr(lang, 'Sign in from your app as {name} with the password you have just chosen.', name=name))}</p>"
        if link.server:
            body += f'\n<p class="label">{e(tr(lang, "Server address"))}</p><p class="value">{e(link.server)}</p>'
        if link.app_link:
            body += f'\n<a class="button" href="{e(link.app_link)}">{e(tr(lang, "Open the project in Rovalt"))}</a>'
        return body
