"""SQLite storage for users, repository grants, repositories, API keys and Lore servers."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ALL_REPOSITORIES = "urc-*"
USER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$")
REPOSITORY_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# scheme://host[:port], nothing after it.
SERVER_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s?#@]+$")
MIN_PASSWORD_LENGTH = 8


class NotFoundError(ValueError):
    """The named user or repository does not exist."""


class ConflictError(ValueError):
    """The change conflicts with existing data (duplicate user, ambiguous repository name)."""


# The schema only ever grows: new tables, new columns with a default. An older version keeps
# working on a database a newer one has opened, so an update can be undone without restoring
# the database, which would lose what people did since. `lore-auth-server update` checks this.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name          TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    disabled      INTEGER NOT NULL DEFAULT 0,
    visible_to_users INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS repositories (
    resource_id TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    creator     TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    user_name      TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    resource_id    TEXT NOT NULL,
    access         TEXT NOT NULL DEFAULT 'write',
    push_protected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_name, resource_id)
);
CREATE TABLE IF NOT EXISTS servers (
    url        TEXT PRIMARY KEY,
    label      TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_hash   TEXT PRIMARY KEY,
    user_name  TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    label      TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
"""

# Rules of the service an administrator can change, with their values; the first one is the default,
# the last one the strictest. "creator" means the repository's creator and administrators; "members"
# also everyone who may write to it.
RULES = {
    "repositoryCreate": ("everyone", "admins"),
    "repositoryShare": ("creator", "members", "admins"),
    "repositoryManage": ("creator", "admins"),
}

# scrypt parameters: about 16 MiB of memory per hash.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p))
    return hmac.compare_digest(candidate.hex(), digest)


def _hash_api_key(key: str) -> str:
    # API keys are long random strings, so a plain digest is sufficient.
    return hashlib.sha256(key.encode()).hexdigest()


def api_key_id(key: str) -> str:
    """Public identifier of an API key: a prefix of its digest, safe to show."""
    return _hash_api_key(key)[:12]


def _check_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")


def resource_for(repository: str) -> str:
    """Map a repository ID or '*' to a Lore resource ID (urc-<id> or urc-*)."""
    if repository in ("*", "all", ALL_REPOSITORIES):
        return ALL_REPOSITORIES
    if repository.startswith("urc-"):
        repository = repository[4:]
    if not REPOSITORY_ID_RE.match(repository):
        raise ValueError(f"not a repository ID: {repository}")
    return f"urc-{repository}"


# Access levels of a grant: reading (clone, get changes) or writing as well.
READ = "read"
WRITE = "write"
ACCESS_LEVELS = (READ, WRITE)


@dataclass
class Grant:
    user: str
    resource_id: str
    access: str
    push_protected: bool


@dataclass
class User:
    name: str
    display_name: str
    is_admin: bool
    disabled: bool
    # An administrator listed to every user, who may then share repositories with them.
    visible_to_users: bool = False


@dataclass
class Repository:
    resource_id: str
    name: str
    creator: str


@dataclass
class Server:
    url: str
    label: str


def server_url(url: str) -> str:
    """A Lore server address as stored: `scheme://host[:port]`, lower-case scheme."""
    url = url.strip().rstrip("/")
    scheme, sep, rest = url.partition("://")
    url = f"{scheme.lower()}{sep}{rest}"
    if not SERVER_URL_RE.match(url):
        raise ValueError(f"not a server address: {url!r} (expected e.g. lore://lore.example.com:41337)")
    return url


@dataclass
class ApiKey:
    id: str
    user: str
    label: str
    created_at: int


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.executescript(SCHEMA)
            # Grants made before access levels existed are write access, as they were.
            columns = {r[1] for r in self._db.execute("PRAGMA table_info(grants)").fetchall()}
            if "access" not in columns:
                self._db.execute("ALTER TABLE grants ADD COLUMN access TEXT NOT NULL DEFAULT 'write'")
            if "push_protected" not in columns:
                self._db.execute("ALTER TABLE grants ADD COLUMN push_protected INTEGER NOT NULL DEFAULT 0")
            user_columns = {r[1] for r in self._db.execute("PRAGMA table_info(users)").fetchall()}
            if "visible_to_users" not in user_columns:
                self._db.execute("ALTER TABLE users ADD COLUMN visible_to_users INTEGER NOT NULL DEFAULT 0")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _execute(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    # Users

    def add_user(self, name: str, password: str, display_name: str = "", is_admin: bool = False) -> None:
        if not USER_NAME_RE.match(name):
            raise ValueError("user name may contain letters, digits and _ . @ - (max 64 chars)")
        _check_password(password)
        if self.get_user(name):
            raise ConflictError(f"user {name} already exists")
        self._execute(
            "INSERT INTO users (name, display_name, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?)",
            (name, display_name or name, hash_password(password), int(is_admin), int(time.time())),
        )

    _USER_COLUMNS = "name, display_name, is_admin, disabled, visible_to_users"

    @staticmethod
    def _user(r: sqlite3.Row) -> User:
        return User(r["name"], r["display_name"], bool(r["is_admin"]), bool(r["disabled"]), bool(r["visible_to_users"]))

    def get_user(self, name: str) -> User | None:
        rows = self._query(f"SELECT {self._USER_COLUMNS} FROM users WHERE name = ?", (name,))
        return self._user(rows[0]) if rows else None

    def list_users(self) -> list[User]:
        return [self._user(r) for r in self._query(f"SELECT {self._USER_COLUMNS} FROM users ORDER BY name")]

    def check_password(self, name: str, password: str) -> User | None:
        rows = self._query("SELECT password_hash FROM users WHERE name = ?", (name,))
        stored = rows[0]["password_hash"] if rows else hash_password("timing-equalizer")
        ok = verify_password(password, stored)
        user = self.get_user(name) if rows else None
        if ok and user and not user.disabled:
            return user
        return None

    def set_password(self, name: str, password: str) -> None:
        _check_password(password)
        if not self._execute("UPDATE users SET password_hash = ? WHERE name = ?", (hash_password(password), name)):
            raise NotFoundError(f"no such user: {name}")

    def set_display_name(self, name: str, display_name: str) -> None:
        if not self._execute("UPDATE users SET display_name = ? WHERE name = ?", (display_name or name, name)):
            raise NotFoundError(f"no such user: {name}")

    def set_admin(self, name: str, is_admin: bool) -> None:
        if not self._execute("UPDATE users SET is_admin = ? WHERE name = ?", (int(is_admin), name)):
            raise NotFoundError(f"no such user: {name}")

    def set_visible_to_users(self, name: str, visible: bool) -> None:
        if not self._execute("UPDATE users SET visible_to_users = ? WHERE name = ?", (int(visible), name)):
            raise NotFoundError(f"no such user: {name}")

    def set_disabled(self, name: str, disabled: bool) -> None:
        if not self._execute("UPDATE users SET disabled = ? WHERE name = ?", (int(disabled), name)):
            raise NotFoundError(f"no such user: {name}")

    def remove_user(self, name: str) -> None:
        if not self._execute("DELETE FROM users WHERE name = ?", (name,)):
            raise NotFoundError(f"no such user: {name}")

    # Repositories

    def add_repository(self, resource_id: str, name: str, creator: str = "") -> None:
        self._execute(
            "INSERT INTO repositories (resource_id, name, creator, created_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(resource_id) DO UPDATE SET name = excluded.name",
            (resource_id, name, creator, int(time.time())),
        )

    def rename_repository(self, resource_id: str, name: str) -> None:
        """Records a new name. Grants are kept by ID, so they stay as they are."""
        with self._lock:
            # One statement: two renames to the same name cannot both pass the check.
            renamed = self._db.execute(
                "UPDATE repositories SET name = ?1 WHERE resource_id = ?2 "
                "AND NOT EXISTS (SELECT 1 FROM repositories WHERE name = ?1 AND resource_id <> ?2)",
                (name, resource_id),
            ).rowcount
        if not renamed:
            if self.get_repository(resource_id) is None:
                raise NotFoundError(f"unknown repository: {resource_id}")
            raise ConflictError(f"another repository is named {name}")

    def remove_repository(self, resource_id: str) -> None:
        self._execute("DELETE FROM repositories WHERE resource_id = ?", (resource_id,))
        self._execute("DELETE FROM grants WHERE resource_id = ?", (resource_id,))

    def get_repository(self, resource_id: str) -> Repository | None:
        rows = self._query("SELECT resource_id, name, creator FROM repositories WHERE resource_id = ?", (resource_id,))
        return Repository(rows[0]["resource_id"], rows[0]["name"], rows[0]["creator"]) if rows else None

    def list_repositories(self) -> list[Repository]:
        rows = self._query("SELECT resource_id, name, creator FROM repositories ORDER BY name")
        return [Repository(r["resource_id"], r["name"], r["creator"]) for r in rows]

    def resolve_repository(self, name_or_id: str) -> str:
        """Resource ID for a repository name, repository ID or '*'."""
        try:
            return resource_for(name_or_id)
        except ValueError:
            rows = self._query("SELECT resource_id FROM repositories WHERE name = ?", (name_or_id,))
            if len(rows) == 1:
                return rows[0]["resource_id"]
            if len(rows) > 1:
                raise ConflictError(f"repository name {name_or_id} is ambiguous, use its ID") from None
            raise NotFoundError(f"unknown repository: {name_or_id} (use its 32-character ID)") from None

    # Lore servers that use this service, for clients to find every repository

    def add_server(self, url: str, label: str = "") -> Server:
        url = server_url(url)
        self._execute(
            "INSERT INTO servers (url, label, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(url) DO UPDATE SET label = excluded.label",
            (url, label, int(time.time())),
        )
        return Server(url, label)

    def remove_server(self, url: str) -> None:
        if not self._execute("DELETE FROM servers WHERE url = ?", (server_url(url),)):
            raise NotFoundError(f"no such server: {url}")

    def list_servers(self) -> list[Server]:
        return [Server(r["url"], r["label"]) for r in self._query("SELECT url, label FROM servers ORDER BY url")]

    # Grants

    def grant(self, user: str, resource_id: str, access: str = WRITE, push_protected: bool = False) -> None:
        """Gives `user` access to `resource_id`, or changes the access they have: `read` (clone and get
        changes) or `write` (also push, branches, locks); `push_protected` lets a writer push to
        protected branches."""
        if access not in ACCESS_LEVELS:
            raise ValueError(f"access must be one of {', '.join(ACCESS_LEVELS)}")
        if not self.get_user(user):
            raise NotFoundError(f"no such user: {user}")
        self._execute(
            "INSERT INTO grants (user_name, resource_id, access, push_protected) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (user_name, resource_id) DO UPDATE SET access = excluded.access, "
            "push_protected = excluded.push_protected",
            (user, resource_id, access, int(push_protected and access == WRITE)),
        )

    def revoke(self, user: str, resource_id: str) -> None:
        self._execute("DELETE FROM grants WHERE user_name = ? AND resource_id = ?", (user, resource_id))

    def grants_of(self, user: str) -> list[str]:
        rows = self._query("SELECT resource_id FROM grants WHERE user_name = ? ORDER BY resource_id", (user,))
        return [r["resource_id"] for r in rows]

    def grant_details(self, user: str | None = None, resource_id: str | None = None) -> list[Grant]:
        """Grants with their access, optionally limited to one user and/or one exact resource ID."""
        rows = self._query(
            "SELECT user_name, resource_id, access, push_protected FROM grants WHERE (?1 IS NULL OR user_name = ?1) "
            "AND (?2 IS NULL OR resource_id = ?2) ORDER BY user_name, resource_id",
            (user, resource_id),
        )
        return [Grant(r["user_name"], r["resource_id"], r["access"], bool(r["push_protected"])) for r in rows]

    def list_grants(self, user: str | None = None, resource_id: str | None = None) -> list[tuple[str, str]]:
        """(user, resource ID) pairs, optionally limited to one user and/or one exact resource ID."""
        rows = self._query(
            "SELECT user_name, resource_id FROM grants WHERE (?1 IS NULL OR user_name = ?1) "
            "AND (?2 IS NULL OR resource_id = ?2) ORDER BY user_name, resource_id",
            (user, resource_id),
        )
        return [(r["user_name"], r["resource_id"]) for r in rows]

    # Rules

    def rules(self, defaults: dict[str, str] | None = None) -> dict[str, str]:
        """Every rule with its value: as set, else from `defaults`, else the built-in default."""
        stored = {r["name"]: r["value"] for r in self._query("SELECT name, value FROM settings")}
        result = {}
        for name, values in RULES.items():
            # A value this version does not know (set by a newer one) is not guessed at: the strictest applies.
            value = stored.get(f"rule.{name}", (defaults or {}).get(name, values[0]))
            result[name] = value if value in values else values[-1]
        return result

    def set_rules(self, changes: dict[str, str]) -> None:
        """Sets the given rules, all or none of them."""
        for name, value in changes.items():
            if name not in RULES:
                raise ValueError(f"unknown rule: {name} (known: {', '.join(RULES)})")
            if value not in RULES[name]:
                raise ValueError(f"{name} must be one of: {', '.join(RULES[name])}")
        if not changes:
            return
        rows = [part for name, value in changes.items() for part in (f"rule.{name}", value)]
        self._execute(
            f"INSERT INTO settings (name, value) VALUES {', '.join(['(?, ?)'] * len(changes))} "
            "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            tuple(rows),
        )

    def hidden_rules(self) -> list[str]:
        """The rules users who aren't administrators are not told about."""
        stored = self._stored_hidden()
        return [name for name in RULES if name in stored]

    def _stored_hidden(self) -> set[str]:
        rows = self._query("SELECT value FROM settings WHERE name = 'rules.hidden'")
        return set(rows[0]["value"].split()) if rows else set()

    def set_hidden_rules(self, names: list[str]) -> None:
        """Hides exactly these rules; one a newer version hid stays hidden there."""
        for name in names:
            if name not in RULES:
                raise ValueError(f"unknown rule: {name} (known: {', '.join(RULES)})")
        kept = {name for name in self._stored_hidden() if name not in RULES}
        self._execute(
            "INSERT INTO settings (name, value) VALUES ('rules.hidden', ?) "
            "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            (" ".join(sorted({*names, *kept})),),
        )

    # API keys

    def create_api_key(self, user: str, label: str = "") -> str:
        if not self.get_user(user):
            raise NotFoundError(f"no such user: {user}")
        key = "lak_" + secrets.token_urlsafe(32)
        self._execute(
            "INSERT INTO api_keys (key_hash, user_name, label, created_at) VALUES (?, ?, ?, ?)",
            (_hash_api_key(key), user, label, int(time.time())),
        )
        return key

    def user_for_api_key(self, key: str) -> User | None:
        rows = self._query("SELECT user_name FROM api_keys WHERE key_hash = ?", (_hash_api_key(key),))
        if not rows:
            return None
        user = self.get_user(rows[0]["user_name"])
        return user if user and not user.disabled else None

    def api_keys(self, user: str | None = None) -> list[ApiKey]:
        """API keys without their secrets, of one user or of everyone."""
        rows = self._query(
            "SELECT key_hash, user_name, label, created_at FROM api_keys WHERE (?1 IS NULL OR user_name = ?1) "
            "ORDER BY user_name, created_at",
            (user,),
        )
        return [ApiKey(r["key_hash"][:12], r["user_name"], r["label"], r["created_at"]) for r in rows]

    def list_api_keys(self, user: str) -> list[tuple[str, str, int]]:
        return [(k.id, k.label, k.created_at) for k in self.api_keys(user)]

    def revoke_api_keys(self, user: str) -> int:
        return self._execute("DELETE FROM api_keys WHERE user_name = ?", (user,))
