"""Optional HTTPS JSON admin API: remote management of users, grants and API keys.

The protocol is specified in docs/admin-api.md. It is served on the login page
listener and uses the same store operations as the command line.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from email.message import Message
from typing import Any, BinaryIO, Protocol
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__, i18n, links, mail
from .service import GUEST, OWNER, Authority
from .store import ALL_REPOSITORIES, RULES, VISIBILITIES, WRITE, ApiKey, ConflictError, Link, NotFoundError, Repository, User, api_key_id, server_url
from .tokens import TokenError, TokenExpired
from .update import update_command

log = logging.getLogger(__name__)

PROTOCOL = "lore-admin"
VERSION = 1
DISCOVERY_PATH = "/.well-known/lore-admin"
BASE = "/api/v1"
FEATURES = ["users", "grants", "grant-access", "repositories", "api-keys", "servers", "password-change", "admin-visibility",
            "rules", "rule-visibility", "server-info", "invitations", "password-links", "email", "visibility",
            "sign-out", "password-change-required", "sign-ins", "repository-creator", "blocked-grants"]
MAX_BODY_BYTES = 8192
_DRAIN_LIMIT_BYTES = 1 << 20
MAX_TEXT_LENGTH = 128  # display names and API key labels
MAX_SIGN_INS = 100  # in one answer, the latest ones: a build machine signs in many times a day
MAX_OPEN_INVITATIONS = 50  # of one user who isn't an administrator
MAX_LETTERS_PER_HOUR = 30  # sent for one user: this service must not become a way to mail strangers
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class Throttle(Protocol):
    window: int

    def blocked(self, address: str) -> bool: ...

    def fail(self, address: str) -> None: ...


@dataclass
class Response:
    status: int
    body: dict | None = None
    headers: dict[str, str] = field(default_factory=dict)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


@dataclass(frozen=True)
class _Route:
    method: str
    pattern: tuple[str | None, ...]  # None marks a path parameter
    handler: str
    admin: bool = True
    guest: bool = False  # also for someone without an account
    body: bool = False
    query: frozenset[str] = frozenset()


def _route(method: str, path: str, handler: str, **options) -> _Route:
    pattern = tuple(None if part == "{}" else part for part in path.split("/"))
    if "query" in options:
        options["query"] = frozenset(options["query"])
    return _Route(method, pattern, handler, **options)


ROUTES = [
    _route("GET", "me", "get_me", admin=False, guest=True),
    _route("PUT", "me/password", "change_own_password", body=True, admin=False),
    _route("GET", "users", "list_users", admin=False),
    _route("POST", "users", "create_user", body=True),
    _route("PATCH", "users/{}", "update_user", body=True),
    _route("DELETE", "users/{}", "delete_user"),
    _route("PUT", "users/{}/password", "set_password", body=True),
    _route("POST", "users/{}/sign-out", "sign_out_user"),
    _route("GET", "users/{}/sign-ins", "list_sign_ins", admin=False),
    _route("DELETE", "users/{}/sign-ins/{}", "end_sign_in", admin=False),
    _route("POST", "users/{}/password-link", "create_password_link", body=True),
    _route("GET", "invitations", "list_invitations", admin=False),
    _route("POST", "invitations", "create_invitation", body=True, admin=False),
    _route("POST", "invitations/{}/renew", "renew_invitation", body=True, admin=False),
    _route("DELETE", "invitations/{}", "delete_invitation", admin=False),
    _route("GET", "grants", "list_grants", query={"user", "repository"}, admin=False),
    _route("PUT", "grants", "put_grant", body=True, admin=False),
    _route("DELETE", "grants", "delete_grant", body=True, admin=False),
    _route("GET", "repositories", "list_repositories"),
    _route("PUT", "repositories/{}/visibility", "set_visibility", body=True, admin=False),
    _route("PUT", "repositories/{}/creator", "transfer_repository", body=True, admin=False),
    _route("GET", "api-keys", "list_api_keys", query={"user"}),
    _route("POST", "api-keys", "create_api_key", body=True),
    _route("DELETE", "api-keys/{}", "delete_api_keys"),
    _route("GET", "rules", "get_rules", query={"repository"}, admin=False, guest=True),
    _route("PATCH", "rules", "change_rules", body=True),
    _route("GET", "server", "get_server"),
    _route("GET", "servers", "list_servers", admin=False),
    _route("PUT", "servers", "put_server", body=True),
    _route("DELETE", "servers", "delete_server", body=True),
]


@dataclass
class _Call:
    user: User
    address: str
    params: list[str]
    query: dict[str, str]
    body: dict[str, Any]
    token_id: str = ""


_KINDS = {bool: "boolean", str: "string", list: "list"}


def _unauthenticated(message: str, invalid_token: bool = True) -> ApiError:
    challenge = 'Bearer error="invalid_token"' if invalid_token else "Bearer"
    return ApiError(401, "unauthenticated", message, {"WWW-Authenticate": challenge})


def _bad_request(message: str) -> ApiError:
    return ApiError(400, "invalid_request", message)


def _fields(body: dict[str, Any], required: dict[str, type], optional: dict[str, type] | None = None) -> dict[str, Any]:
    """Check that `body` has exactly the allowed fields with the expected JSON types."""
    allowed = {**required, **(optional or {})}
    for name in body:
        if name not in allowed:
            raise _bad_request(f"unknown field: {name}")
    for name in required:
        if name not in body:
            raise _bad_request(f"{name} is required")
    for name, value in body.items():
        kind = allowed[name]
        if not isinstance(value, kind):
            raise _bad_request(f"{name} must be a {_KINDS[kind]}")
    return body


def _text(value: str, name: str) -> str:
    value = value.strip()
    if len(value) > MAX_TEXT_LENGTH:
        raise _bad_request(f"{name} must be at most {MAX_TEXT_LENGTH} characters")
    if _CONTROL_CHARS.search(value):
        raise _bad_request(f"{name} must not contain control characters")
    return value


def _not_empty(value: str, name: str) -> str:
    if not value:
        raise _bad_request(f"{name} must not be empty")
    return value


def _timestamp(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _repository_id(resource_id: str) -> str:
    """Lore repository ID (as `lore repository list` shows it) or '*' for all repositories."""
    if resource_id == ALL_REPOSITORIES:
        return "*"
    return resource_id.removeprefix("urc-")


def _user_json(user: User, private: bool = True) -> dict:
    """`private`: with what only administrators see."""
    return {
        **({"email": user.email, "mustChangePassword": user.password_issued,
            "lastSignInAt": _timestamp(user.last_sign_in) if user.last_sign_in else None} if private else {}),
        "name": user.name,
        "displayName": user.display_name,
        "admin": user.is_admin,
        "disabled": user.disabled,
        "visibleToUsers": user.visible_to_users,
    }


def _api_key_json(key: ApiKey) -> dict:
    return {"id": key.id, "user": key.user, "label": key.label, "createdAt": _timestamp(key.created_at)}


class AdminApi:
    def __init__(self, authority: Authority, throttle: Throttle, password_throttle: Throttle | None = None):
        self.a = authority
        self.store = authority.store
        self.throttle = throttle
        # Wrong current passwords, counted per account: guessing one needs its token already.
        self.password_throttle = password_throttle or throttle
        self.enabled = authority.config.admin_api
        self._letters: dict[str, list[float]] = {}
        self._letters_lock = threading.Lock()

    def handles(self, path: str) -> bool:
        return self.enabled and (path == DISCOVERY_PATH or path == BASE or path.startswith(BASE + "/"))

    def handle(self, method: str, target: str, headers: Message, rfile: BinaryIO, address: str) -> Response:
        try:
            return self._dispatch(method, target, headers, rfile, address)
        except ApiError as e:
            return Response(e.status, {"error": {"code": e.code, "message": e.message}}, e.headers)
        except Exception:
            log.exception("admin API: %s %s failed", method, urlparse(target).path)
            return Response(500, {"error": {"code": "internal", "message": "internal server error"}})

    def discovery(self) -> dict:
        return {"protocol": PROTOCOL, "version": VERSION, "base": BASE, "features": list(FEATURES),
                "guests": self.a.guests()}

    def _dispatch(self, method: str, target: str, headers: Message, rfile: BinaryIO, address: str) -> Response:
        url = urlparse(target)
        if url.path == DISCOVERY_PATH:
            if method != "GET":
                raise ApiError(405, "method_not_allowed", "use GET", {"Allow": "GET"})
            return Response(200, self.discovery())

        rest = url.path[len(BASE):].strip("/")
        segments = [unquote(part) for part in rest.split("/")] if rest else []
        candidates = [
            r for r in ROUTES
            if len(r.pattern) == len(segments)
            and all(p is None or p == s for p, s in zip(r.pattern, segments, strict=True))
        ]
        if not candidates:
            raise ApiError(404, "not_found", "no such endpoint")
        route = next((r for r in candidates if r.method == method), None)
        if route is None:
            allowed = ", ".join(sorted({r.method for r in candidates}))
            raise ApiError(405, "method_not_allowed", f"use {allowed}", {"Allow": allowed})

        raw_body = self._read_body(headers, rfile) if route.body else b""
        user, token_id = self._authenticate(headers.get("Authorization"), address)
        if route.admin and not user.is_admin:
            raise ApiError(403, "forbidden", "administrator rights required")
        if user is GUEST and not route.guest:
            raise ApiError(403, "forbidden", "sign in with an account")
        query = self._query(url.query, route.query)
        body = self._parse_body(headers, raw_body)
        params = [s for p, s in zip(route.pattern, segments, strict=True) if p is None]
        call = _Call(user, address, params, query, body, token_id)
        try:
            return getattr(self, route.handler)(call)
        except NotFoundError as e:
            raise ApiError(404, "not_found", str(e)) from None
        except (ConflictError, sqlite3.IntegrityError) as e:
            raise ApiError(409, "conflict", str(e)) from None
        except ValueError as e:
            raise _bad_request(str(e)) from None

    def _authenticate(self, header: str | None, address: str) -> tuple[User, str]:
        if not header:
            raise _unauthenticated("authorization required", invalid_token=False)
        scheme, _, token = header.strip().partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            raise _unauthenticated("use Authorization: Bearer <user token>", invalid_token=False)
        try:
            claims = self.a.issuer.verify(token)
        except TokenExpired:
            raise _unauthenticated("token expired, sign in again") from None
        except TokenError as e:
            # Valid tokens are never throttled: only addresses that keep sending
            # forged or foreign tokens are slowed down.
            if self.throttle.blocked(address):
                raise ApiError(
                    429, "too_many_requests", "too many invalid tokens, try again later",
                    {"Retry-After": str(self.throttle.window)},
                ) from None
            self.throttle.fail(address)
            log.warning("admin API: rejected token from %s: %s", address, e)
            raise _unauthenticated("invalid token") from None
        if "resources" in claims:
            raise _unauthenticated("this is a repository access token, use the user token")
        named = self.a.get_user(str(claims.get("sub", "")))
        if named is None:
            raise _unauthenticated("unknown user")
        if named.disabled:
            raise ApiError(403, "user_disabled", "this account is disabled")
        if self.a.user_of(claims) is None:
            raise _unauthenticated("this sign-in was ended, sign in again")
        return named, str(claims.get("jti", ""))

    @staticmethod
    def _query(raw: str, allowed: frozenset[str]) -> dict[str, str]:
        try:
            parsed = parse_qs(raw, keep_blank_values=True, strict_parsing=bool(raw))
        except ValueError:
            raise _bad_request("malformed query string") from None
        query = {}
        for name, values in parsed.items():
            if name not in allowed:
                raise _bad_request(f"unknown query parameter: {name}")
            if len(values) != 1:
                raise _bad_request(f"query parameter {name} must be given once")
            query[name] = _not_empty(values[0], name)
        return query

    @staticmethod
    def _read_body(headers: Message, rfile: BinaryIO) -> bytes:
        if headers.get("Transfer-Encoding"):
            raise _bad_request("send the request body with a Content-Length header")
        try:
            length = int(headers.get("Content-Length") or 0)
        except ValueError:
            raise _bad_request("invalid Content-Length") from None
        if length < 0:
            raise _bad_request("invalid Content-Length")
        if length > MAX_BODY_BYTES:
            # Closing the connection with unread data makes TCP reset it, and the
            # client may lose the response; read moderately sized bodies first.
            if length <= _DRAIN_LIMIT_BYTES:
                rfile.read(length)
            raise ApiError(413, "payload_too_large", f"request body must be at most {MAX_BODY_BYTES} bytes")
        return rfile.read(length) if length else b""

    @staticmethod
    def _parse_body(headers: Message, raw: bytes) -> dict[str, Any]:
        if not raw:
            return {}
        content_type = (headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(415, "unsupported_media_type", "send the request body as application/json")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise _bad_request("request body is not valid JSON") from None
        if not isinstance(data, dict):
            raise _bad_request("request body must be a JSON object")
        return data

    def _audit(self, call: _Call, message: str, *args) -> None:
        log.info("admin %s from %s: " + message, call.user.name, call.address, *args)

    def _require_user(self, name: str) -> User:
        user = self.store.get_user(name)
        if user is None:
            raise NotFoundError(f"no such user: {name}")
        return user

    def _grant_json(self, call: _Call, user: str, resource_id: str, names: dict[str, str], repository: Repository | None = None) -> dict:
        """`repository`: the one asked about. Whether the person is blocked is told to those who manage who has it."""
        person = self.store.get_user(user)
        told = self.a.may_manage(call.user, repository or self._repository(resource_id), "repositoryShare")
        found = self.store.grant_details(user, resource_id)
        access, push_protected = (found[0].access, found[0].push_protected) if found else ("write", False)
        return {
            "user": user,
            "repository": _repository_id(resource_id),
            "repositoryName": names.get(resource_id),
            "access": access,
            "pushProtected": push_protected,
            **({"disabled": person is not None and person.disabled} if told else {}),
        }

    def _require_own(self, call: _Call, resource_id: str) -> None:
        """A user who isn't an administrator may change who has a repository only if they created it and the rules let creators."""
        if not self.a.may_manage(call.user, self._repository(resource_id), "repositoryShare"):
            creators = self.a.rules()["repositoryShare"] != "admins"
            who = "an administrator or the repository's creator" if creators else "an administrator"
            raise ApiError(403, "forbidden", self.a.refusal("repositoryShare", who, "do this"))

    def _repository(self, resource_id: str) -> Repository | None:
        return self.store.get_repository(resource_id) if resource_id != ALL_REPOSITORIES else None

    def _require_share(self, call: _Call, user: str, resource_id: str, access: str, push_protected: bool) -> None:
        """Who may give this access. A member who shares by the rule only adds: never takes away or
        narrows what a person has, and never gives pushes to protected branches."""
        repository = self._repository(resource_id)
        if self.a.may_manage(call.user, repository, "repositoryShare"):
            return
        if not self.a.may_share(call.user, repository):
            self._require_own(call, resource_id)
        if push_protected:
            raise ApiError(403, "forbidden", "you may not give pushes to protected branches")
        has = self.store.grant_details(user, resource_id)
        if has and (has[0].push_protected or (has[0].access == "write" and access == "read")):
            raise ApiError(403, "forbidden", "you may not take away access this person has")

    def _require_access(self, call: _Call, resource_id: str) -> None:
        """Anyone who can use a repository may see who else can."""
        if call.user.is_admin:
            return
        if self._repository(resource_id) is None or self.a.permissions(call.user, resource_id) is None:
            raise ApiError(403, "forbidden", "you have no access to this repository")

    def _repository_names(self) -> dict[str, str]:
        return {r.resource_id: r.name for r in self.store.list_repositories()}

    # Endpoints

    def get_me(self, call: _Call) -> Response:
        user = call.user
        return Response(200, {"name": user.name, "displayName": user.display_name, "admin": user.is_admin, "email": user.email,
                              "guest": user is GUEST})

    def list_users(self, call: _Call) -> Response:
        users = self.store.list_users()
        # Everyone may see whom they can share a repository with; disabled accounts only administrators.
        # Administrators can use every repository without working in it: others see one only
        # where it is a person of a repository they share (its creator or holding a grant to it).
        if not call.user.is_admin:
            seen = self._people_around(call.user.name)
            users = [u for u in users if not u.disabled and (not u.is_admin or u.visible_to_users or u.name in seen)]
        return Response(200, {"users": [_user_json(u, call.user.is_admin) for u in users]})

    def _people_around(self, name: str) -> set[str]:
        """The creators and grant holders of the repositories `name` can use."""
        mine = set(self.store.grants_of(name))
        everything = ALL_REPOSITORIES in mine
        people: set[str] = set()
        for repository in self.store.list_repositories():
            rid = repository.resource_id
            if not (everything or rid in mine or repository.creator == name):
                continue
            if repository.creator:
                people.add(repository.creator)
            people.update(user for user, _ in self.store.list_grants(None, rid))
        people.update(user for user, _ in self.store.list_grants(None, ALL_REPOSITORIES))
        return people

    def create_user(self, call: _Call) -> Response:
        body = _fields(call.body, {"name": str, "password": str},
                       {"displayName": str, "admin": bool, "email": str, "mustChange": bool})
        name = body["name"]
        email = mail.check_address(body["email"]) if body.get("email") else ""
        display_name = _text(body.get("displayName", ""), "displayName")
        is_admin = body.get("admin", False)
        self.store.add_user(name, body["password"], display_name, is_admin, issued=body.get("mustChange", True))
        if email:
            self.store.set_email(name, email)
        self._audit(call, "created user %s%s", name, " (administrator)" if is_admin else "")
        return Response(201, _user_json(self._require_user(name)))

    def update_user(self, call: _Call) -> Response:
        body = _fields(call.body, {}, {"displayName": str, "admin": bool, "disabled": bool, "visibleToUsers": bool, "email": str})
        if not body:
            raise _bad_request("nothing to change: send displayName, admin, disabled, visibleToUsers or email")
        name = call.params[0]
        display_name = _text(body["displayName"], "displayName") if "displayName" in body else None
        self._require_user(name)
        if name == call.user.name and (body.get("admin") is False or body.get("disabled") is True):
            raise ApiError(409, "conflict", "you cannot remove your own administrator rights or disable yourself")
        if "email" in body:
            self.store.set_email(name, mail.check_address(body["email"]) if body["email"] else "")
        if display_name is not None:
            self.store.set_display_name(name, display_name)
        if "admin" in body:
            self.store.set_admin(name, body["admin"])
        if "disabled" in body:
            self.store.set_disabled(name, body["disabled"])
        if "visibleToUsers" in body:
            self.store.set_visible_to_users(name, body["visibleToUsers"])
        changes = ", ".join(
            f"{key}={body[key]!r}" for key in ("displayName", "admin", "disabled", "visibleToUsers", "email") if key in body
        )
        self._audit(call, "updated user %s: %s", name, changes)
        return Response(200, _user_json(self._require_user(name)))

    def set_password(self, call: _Call) -> Response:
        body = _fields(call.body, {"password": str}, {"mustChange": bool})
        name = call.params[0]
        # Somebody else's password is known to two people until its owner replaces it.
        self.store.set_password(name, body["password"], issued=body.get("mustChange", name != call.user.name))
        self._audit(call, "changed the password of user %s", name)
        return Response(204)

    def sign_out_user(self, call: _Call) -> Response:
        name = call.params[0]
        self.store.end_sign_ins(name)
        self._audit(call, "ended every sign-in of user %s", name)
        return Response(204)

    def _require_self(self, call: _Call, name: str) -> None:
        """Sign-ins are seen and ended by their owner and administrators."""
        if name != call.user.name and not call.user.is_admin:
            raise ApiError(403, "forbidden", "you may see and end only your own sign-ins")
        self._require_user(name)

    def list_sign_ins(self, call: _Call) -> Response:
        name = call.params[0]
        self._require_self(call, name)
        found = self.store.sign_ins(name)
        last = self.store.get_user(name).last_sign_in
        return Response(200, {
            "lastSignInAt": _timestamp(last) if last else None,
            "total": len(found),
            "signIns": [
                {"id": s.id, "method": s.method or None, "keyLabel": s.key_label, "signedInAt": _timestamp(s.created_at),
                 "expiresAt": _timestamp(s.expires_at), "current": s.id == call.token_id}
                for s in found[:MAX_SIGN_INS]
            ],
        })

    def end_sign_in(self, call: _Call) -> Response:
        name, sign_in = call.params
        self._require_self(call, name)
        self.store.end_sign_in(name, sign_in)
        who = "admin" if call.user.is_admin else "user"
        log.info("%s %s from %s: ended a sign-in of user %s", who, call.user.name, call.address, name)
        return Response(204)

    def change_own_password(self, call: _Call) -> Response:
        body = _fields(call.body, {"currentPassword": str, "password": str})
        name = call.user.name
        if self.password_throttle.blocked(name):
            raise ApiError(
                429, "too_many_requests", "too many wrong passwords, try again later",
                {"Retry-After": str(self.password_throttle.window)},
            )
        if self.store.check_password(name, body["currentPassword"]) is None:
            self.password_throttle.fail(name)
            log.warning("admin API: wrong current password of user %s from %s", name, call.address)
            raise ApiError(403, "wrong_password", "the current password is wrong")
        if call.user.password_issued and body["currentPassword"] == body["password"]:
            raise _bad_request("choose a password other than the one you were given")
        # The other sign-ins end; the one asking goes on.
        self.store.set_password(name, body["password"], keep=call.token_id)
        log.info("user %s changed their password from %s", name, call.address)
        return Response(204)

    def delete_user(self, call: _Call) -> Response:
        name = call.params[0]
        if name == call.user.name:
            raise ApiError(409, "conflict", "you cannot delete your own account")
        self.store.remove_user(name)
        self._audit(call, "deleted user %s", name)
        return Response(204)

    # Links: the answer to creating one is the only place that has it

    def _invitation_json(self, link: Link, names: dict[str, str]) -> dict:
        return {
            "id": link.id,
            "email": link.email,
            "displayName": link.display_name,
            "admin": link.is_admin,
            "repository": _repository_id(link.resource_id) if link.resource_id else None,
            "repositoryName": names.get(link.resource_id),
            "access": link.access,
            "pushProtected": link.push_protected,
            "invitedBy": link.created_by,
            "createdAt": _timestamp(link.created_at),
            "expiresAt": _timestamp(link.expires_at),
            "works": self.a.link_works(link),
        }

    def _deliver(self, call: _Call, link: Link, token: str, address: str, body: dict) -> dict:
        """The link itself, mailed when asked. A letter that fails leaves the link to be passed on by hand."""
        url = links.url(self.a, link.kind, token)
        answer = {"url": url, "expiresAt": _timestamp(link.expires_at), "sent": False, "mailError": None}
        if body.get("send"):
            try:
                self._count_letter(call.user.name)
                links.send(self.a, link, address, url, body.get("language", "en"))
                answer["sent"] = True
                self._audit(call, "mailed a link (%s) to %s", link.kind, address)
            except mail.MailError as e:
                log.warning("could not mail a link to %s: %s", address, e)
                answer["mailError"] = str(e)
        return answer

    def _count_letter(self, user: str) -> None:
        with self._letters_lock:
            recent = [t for t in self._letters.get(user, []) if t > time.time() - 3600]
            if len(recent) >= MAX_LETTERS_PER_HOUR:
                raise mail.MailError("too many letters in an hour, pass the link on yourself")
            self._letters[user] = [*recent, time.time()]

    @staticmethod
    def _check_delivery(body: dict, address: str) -> None:
        if body.get("send") and not address:
            raise _bad_request("sending needs an email address")
        if body.get("language", "en") not in i18n.LANGUAGES:
            raise _bad_request(f"language must be one of: {', '.join(i18n.LANGUAGES)}")

    def list_invitations(self, call: _Call) -> Response:
        names = self._repository_names()
        found = self.store.invitations(None if call.user.is_admin else call.user.name)
        return Response(200, {"invitations": [self._invitation_json(i, names) for i in found],
                              "mail": self.a.config.mail is not None})

    def create_invitation(self, call: _Call) -> Response:
        body = _fields(call.body, {}, {"email": str, "displayName": str, "admin": bool, "repository": str, "access": str,
                                       "pushProtected": bool, "server": str, "appLink": str, "send": bool, "language": str})
        user, admin = call.user, body.get("admin", False)
        address = mail.check_address(body["email"]) if body.get("email") else ""
        self._check_delivery(body, address)
        access, push_protected = body.get("access", "write"), body.get("pushProtected", False)
        if access not in ("read", "write"):
            raise _bad_request("access must be \"read\" or \"write\"")
        if push_protected and access == "read":
            raise _bad_request("pushProtected needs write access")
        resource_id = self.store.resolve_repository(body["repository"]) if body.get("repository") else ""
        if not user.is_admin:
            repository = self._repository(resource_id) if resource_id else None
            if admin or push_protected or repository is None or not self.a.may_invite(user, repository):
                why = "you may invite only to a repository you may share, without administrator rights"
                if self.a.rules()["userInvite"] != "everyone":
                    why = self.a.refusal("userInvite", "administrators", "invite new people")
                raise ApiError(403, "forbidden", why)
            if len(self.store.invitations(user.name)) >= MAX_OPEN_INVITATIONS:
                raise ApiError(409, "conflict", "too many invitations wait for an answer: withdraw some first")
        elif resource_id and resource_id != ALL_REPOSITORIES and self.store.get_repository(resource_id) is None:
            raise NotFoundError(f"unknown repository: {body['repository']}")
        server = server_url(body["server"]) if body.get("server") else ""
        if server and urlparse(server).hostname not in self.a.config.audience:
            raise _bad_request("server is not one of this service")
        app_link = body.get("appLink", "")
        if app_link and (not app_link.startswith(links.APP_LINK_PREFIX) or len(app_link) > 2000 or _CONTROL_CHARS.search(app_link)):
            raise _bad_request(f"appLink must start with {links.APP_LINK_PREFIX}")
        link, token = self.store.create_link(
            "invite", self.a.config.invitation_ttl_days * 86400, created_by=user.name, email=address,
            display_name=_text(body.get("displayName", ""), "displayName"), is_admin=int(admin), resource_id=resource_id,
            access=access, push_protected=int(push_protected), server=server, app_link=app_link)
        self._audit(call, "invited %s to %s%s", address or "a person", _repository_id(resource_id) if resource_id else "the server",
                    " as an administrator" if admin else "")
        answer = self._deliver(call, link, token, address, body)
        return Response(201, {**self._invitation_json(link, self._repository_names()), **answer})

    def _own_invitation(self, call: _Call) -> Link:
        found = self.store.invitations(None if call.user.is_admin else call.user.name)
        link = next((i for i in found if i.id == call.params[0]), None)
        if link is None:
            raise NotFoundError(f"no such invitation: {call.params[0]}")
        return link

    def renew_invitation(self, call: _Call) -> Response:
        body = _fields(call.body, {}, {"send": bool, "language": str})
        link = self._own_invitation(call)
        self._check_delivery(body, link.email)
        ttl = self.a.config.invitation_ttl_days * 86400
        # Asked before anything changes: a refusal leaves the invitation as it was.
        if not self.a.link_works(replace(link, expires_at=int(time.time()) + ttl)):
            raise ApiError(409, "conflict", "this invitation no longer works: its author may not invite there any more")
        link, token = self.store.renew_invitation(link.id, ttl)
        self._audit(call, "renewed the invitation of %s", link.email or "a person")
        answer = self._deliver(call, link, token, link.email, body)
        return Response(200, {**self._invitation_json(link, self._repository_names()), **answer})

    def delete_invitation(self, call: _Call) -> Response:
        link = self._own_invitation(call)
        self.store.remove_invitation(link.id)
        self._audit(call, "withdrew the invitation of %s", link.email or "a person")
        return Response(204)

    def create_password_link(self, call: _Call) -> Response:
        body = _fields(call.body, {}, {"send": bool, "language": str})
        user = self._require_user(call.params[0])
        self._check_delivery(body, user.email)
        if user.disabled:
            raise ApiError(409, "conflict", "this account is disabled")
        link, token = self.store.create_link("password", self.a.config.password_link_ttl_hours * 3600,
                                             created_by=call.user.name, user_name=user.name)
        self._audit(call, "made a password link for user %s", user.name)
        return Response(201, self._deliver(call, link, token, user.email, body))

    def list_grants(self, call: _Call) -> Response:
        user = call.query.get("user")
        if user is not None:
            self._require_user(user)
        repository = call.query.get("repository")
        resource_id = self.store.resolve_repository(repository) if repository is not None else None
        names = self._repository_names()
        if not call.user.is_admin:
            # Who has the repository: its grants and the grants of every repository, for anyone who has it too.
            if resource_id is None:
                raise ApiError(403, "forbidden", "administrator rights required to list every grant")
            self._require_access(call, resource_id)
            pairs = self.store.list_grants(user, resource_id) + self.store.list_grants(user, ALL_REPOSITORIES)
            repository = self._repository(resource_id)
            return Response(200, {"grants": [self._grant_json(call, u, rid, names, repository) for u, rid in pairs]})
        grants = [self._grant_json(call, u, rid, names) for u, rid in self.store.list_grants(user, resource_id)]
        return Response(200, {"grants": grants})

    def _grant_target(self, call: _Call, optional: dict[str, type] | None = None) -> tuple[str, str]:
        body = _fields(call.body, {"user": str, "repository": str}, optional)
        user = _not_empty(body["user"], "user")
        resource_id = self.store.resolve_repository(_not_empty(body["repository"], "repository"))
        if not self.a.may_share(call.user, self._repository(resource_id)):
            self._require_own(call, resource_id)
        self._require_user(user)
        if not call.user.is_admin and self.store.get_user(user).disabled:
            raise NotFoundError(f"no such user: {user}")
        return user, resource_id

    def put_grant(self, call: _Call) -> Response:
        user, resource_id = self._grant_target(call, {"access": str, "pushProtected": bool})
        access = call.body.get("access", "write")
        push_protected = call.body.get("pushProtected", False)
        if access not in ("read", "write"):
            raise _bad_request("access must be \"read\" or \"write\"")
        if push_protected and access == "read":
            raise _bad_request("pushProtected needs write access")
        self._require_share(call, user, resource_id, access, push_protected)
        self.store.grant(user, resource_id, access, push_protected)
        self._audit(call, "granted %s %s access to %s%s", user, access, _repository_id(resource_id),
                    " with pushes to protected branches" if push_protected else "")
        return Response(200, self._grant_json(call, user, resource_id, self._repository_names()))

    def delete_grant(self, call: _Call) -> Response:
        user, resource_id = self._grant_target(call)
        self._require_own(call, resource_id)
        self.store.revoke(user, resource_id)
        self._audit(call, "revoked access of %s to %s", user, _repository_id(resource_id))
        return Response(204)

    def list_repositories(self, call: _Call) -> Response:
        repositories = [
            {"id": _repository_id(r.resource_id), "name": r.name, "creator": r.creator or None, "visibility": r.visibility}
            for r in self.store.list_repositories()
        ]
        return Response(200, {"repositories": repositories})

    def transfer_repository(self, call: _Call) -> Response:
        user = _not_empty(_fields(call.body, {"user": str})["user"], "user")
        resource_id = self.store.resolve_repository(call.params[0])
        repository = self._repository(resource_id)
        if repository is None and call.user.is_admin:
            raise NotFoundError(f"unknown repository: {call.params[0]}")
        if not self.a.may_transfer(call.user, repository):
            rules = self.a.rules()
            closed = next((r for r in ("repositoryManage", "repositoryShare") if rules[r] == "admins"), None)
            who = "an administrator" if closed else "an administrator or the repository's creator"
            raise ApiError(403, "forbidden", self.a.refusal(closed or "repositoryManage", who, "give it to another person"))
        if not call.user.is_admin and self._require_user(user).disabled:
            raise NotFoundError(f"no such user: {user}")
        previous = self.store.transfer_repository(resource_id, user, expected=repository.creator)
        self._audit(call, "gave repository %s to %s (its creator was %s)", repository.name, user, previous or "unknown")
        return Response(200, {"repository": _repository_id(resource_id), "repositoryName": repository.name,
                              "creator": user, "previous": previous or None})

    def set_visibility(self, call: _Call) -> Response:
        visibility = _fields(call.body, {"visibility": str})["visibility"]
        if visibility not in VISIBILITIES:
            raise _bad_request(f"visibility must be one of: {', '.join(VISIBILITIES)}")
        resource_id = self.store.resolve_repository(call.params[0])
        repository = self._repository(resource_id)
        if repository is None and call.user.is_admin:
            raise NotFoundError(f"unknown repository: {call.params[0]}")
        allowed = self.a.visibilities(call.user, repository)
        if visibility not in allowed:
            if call.user.is_admin:
                raise ApiError(409, "conflict", "public repositories are forbidden on this server")
            if allowed:
                raise ApiError(403, "forbidden", "only an administrator may open a repository to everyone")
            self._require_own(call, resource_id)
        self.store.set_visibility(resource_id, visibility)
        self._audit(call, "made repository %s %s (it was %s)", repository.name, visibility, repository.visibility)
        return Response(200, self._visibility_json(call.user, self._repository(resource_id)))

    def _visibility_json(self, user: User, repository: Repository | None) -> dict:
        return {"value": repository.visibility if repository else "closed", "allowed": self.a.visibilities(user, repository)}

    def get_rules(self, call: _Call) -> Response:
        repository = call.query.get("repository")
        return Response(200, self._rules_json(call, self.store.resolve_repository(repository) if repository else None))

    def _rules_json(self, call: _Call, resource_id: str | None = None) -> dict:
        """The rules the caller may see, and what the caller may do, hidden rules included."""
        rules, hidden, user = self.a.rules(), self.store.hidden_rules(), call.user
        about = {}
        can = {"create": self.a.may_create(user), "invite": self.a.may_invite(user)}
        if resource_id is not None:
            self._require_access(call, resource_id)
            repository = self._repository(resource_id)
            can["invite"] = self.a.may_invite(user, repository)
            can["write"] = WRITE in (self.a.permissions(user, resource_id) or [])
            can["share"] = self.a.may_share(user, repository)
            can["unshare"] = self.a.may_manage(user, repository, "repositoryShare")
            can["manage"] = self.a.may_manage(user, repository, "repositoryManage")
            can["transfer"] = repository is not None and self.a.may_transfer(user, repository)
            can["administer"] = OWNER in (self.a.permissions(user, resource_id) or [])
            about = {"visibility": self._visibility_json(user, repository)}
            if user is not GUEST:
                about["creator"] = repository.creator or None if repository else None
        if user.is_admin:
            return {"rules": rules, "hidden": hidden, "can": can, **about}
        return {"rules": {name: value for name, value in rules.items() if name not in hidden}, "can": can, **about}

    def change_rules(self, call: _Call) -> Response:
        before = self.a.rules()
        changes = dict(_fields(call.body, {}, {**{name: str for name in RULES}, "hidden": list}))
        hidden = changes.pop("hidden", None)
        if hidden is not None and not all(isinstance(name, str) and name in RULES for name in hidden):
            raise _bad_request(f"hidden must list rules: {', '.join(RULES)}")
        self.store.set_rules(changes)
        if hidden is not None and set(hidden) != set(self.store.hidden_rules()):
            self.store.set_hidden_rules(hidden)
            self._audit(call, "hid these rules from users: %s", ", ".join(self.store.hidden_rules()) or "none")
        after = self.a.rules()
        for name in RULES:
            if before[name] != after[name]:
                self._audit(call, "changed rule %s from %s to %s", name, before[name], after[name])
        return Response(200, self._rules_json(call))

    def get_server(self, call: _Call) -> Response:
        return Response(200, {"name": "lore-auth-server", "version": __version__, "updateCommand": update_command()})

    def list_api_keys(self, call: _Call) -> Response:
        user = call.query.get("user")
        if user is not None:
            self._require_user(user)
        return Response(200, {"apiKeys": [_api_key_json(k) for k in self.store.api_keys(user)]})

    def create_api_key(self, call: _Call) -> Response:
        body = _fields(call.body, {"user": str}, {"label": str})
        user = body["user"]
        label = _text(body.get("label", ""), "label")
        secret = self.store.create_api_key(user, label)
        key_id = api_key_id(secret)
        key = next(k for k in self.store.api_keys(user) if k.id == key_id)
        self._audit(call, "created API key %s for user %s (label %r)", key_id, user, label)
        return Response(201, {**_api_key_json(key), "key": secret})

    def delete_api_keys(self, call: _Call) -> Response:
        name = call.params[0]
        self._require_user(name)
        revoked = self.store.revoke_api_keys(name)
        self._audit(call, "revoked %d API key(s) of user %s", revoked, name)
        return Response(200, {"revoked": revoked})

    def list_servers(self, call: _Call) -> Response:
        return Response(200, {"servers": [{"url": s.url, "label": s.label} for s in self.store.list_servers()]})

    def put_server(self, call: _Call) -> Response:
        body = _fields(call.body, {"url": str}, {"label": str})
        server = self.store.add_server(_not_empty(body["url"], "url"), _text(body.get("label", ""), "label"))
        self._audit(call, "added server %s", server.url)
        return Response(200, {"url": server.url, "label": server.label})

    def delete_server(self, call: _Call) -> Response:
        body = _fields(call.body, {"url": str})
        self.store.remove_server(_not_empty(body["url"], "url"))
        self._audit(call, "removed server %s", body["url"])
        return Response(204)
