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


class SamePasswordError(ValueError):
    """The password to replace an issued one is that same password."""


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
    visibility  TEXT NOT NULL DEFAULT 'closed',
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
CREATE TABLE IF NOT EXISTS kept_sign_ins (
    token_id  TEXT PRIMARY KEY,
    user_name TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    stamp     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sign_ins (
    token_id   TEXT PRIMARY KEY,
    user_name  TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    stamp      TEXT NOT NULL DEFAULT '',
    method     TEXT NOT NULL DEFAULT '',
    key_id     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ended      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sign_ins_of_user ON sign_ins (user_name, created_at);
CREATE TABLE IF NOT EXISTS links (
    token_hash     TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    created_by     TEXT REFERENCES users(name) ON DELETE CASCADE,
    user_name      TEXT REFERENCES users(name) ON DELETE CASCADE,
    email          TEXT NOT NULL DEFAULT '',
    display_name   TEXT NOT NULL DEFAULT '',
    is_admin       INTEGER NOT NULL DEFAULT 0,
    resource_id    TEXT NOT NULL DEFAULT '',
    access         TEXT NOT NULL DEFAULT 'write',
    push_protected INTEGER NOT NULL DEFAULT 0,
    server         TEXT NOT NULL DEFAULT '',
    app_link       TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    used_at        INTEGER
);
"""

# Rules of the service an administrator can change, with their values from the loosest to the
# strictest; the first one is the default unless RULE_DEFAULTS has another. "creator" means the
# repository's creator and administrators; "members" also everyone who may write to it.
RULES = {
    "repositoryCreate": ("everyone", "admins"),
    "repositoryShare": ("creator", "members", "admins"),
    "repositoryManage": ("creator", "admins"),
    # Who invites new people: "everyone" only to a repository they may give access to.
    "userInvite": ("everyone", "admins"),
    # Whether a repository may be read without an account. Forbidding it closes every public one at once.
    "publicRepositories": ("allowed", "forbidden"),
}
RULE_DEFAULTS = {"userInvite": "admins", "publicRepositories": "forbidden"}

# Who reads a repository without a grant: nobody, every signed-in user, or anyone at all.
VISIBILITIES = ("closed", "server", "public")
# The name of those who read public repositories without an account; nobody else may take it.
GUEST_NAME = "guest"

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


def _new_stamp() -> str:
    return secrets.token_urlsafe(12)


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
    # Where password links are sent; shown to administrators and the user only.
    email: str = ""
    # Carried by the tokens of the sign-ins that still count; a new one ends all earlier ones.
    # Empty until the first change for people added before stamps existed, as in their tokens.
    stamp: str = ""
    # The password was chosen by an administrator: the person replaces it when they sign in with it.
    password_issued: bool = False
    # When they last signed in, 0 when not known.
    last_sign_in: int = 0


@dataclass
class SignIn:
    """A sign-in that still counts: one user token."""

    id: str
    method: str  # "password", "key", or empty when made before sign-ins were kept and not known
    key_label: str | None
    created_at: int
    expires_at: int


@dataclass
class Link:
    """A one-time link: an invitation (`invite`) or a new password (`password`) for `user`.
    Only a digest of its secret is kept, so a lost link is replaced, not shown again."""

    id: str
    kind: str
    created_by: str | None  # None: made with the command line on the server's host
    user: str | None
    email: str
    display_name: str
    is_admin: bool
    resource_id: str
    access: str
    push_protected: bool
    server: str
    app_link: str
    created_at: int
    expires_at: int
    used: bool

    @property
    def open(self) -> bool:
        return not self.used and self.expires_at > time.time()


@dataclass
class Repository:
    resource_id: str
    name: str
    creator: str
    visibility: str = "closed"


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
            if "email" not in user_columns:
                self._db.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
            if "stamp" not in user_columns:
                self._db.execute("ALTER TABLE users ADD COLUMN stamp TEXT NOT NULL DEFAULT ''")
            # The hash of the password an administrator chose. It is compared with the one in use, so any
            # version that changes the password, also one that doesn't know this column, clears the demand.
            if "issued_password" not in user_columns:
                self._db.execute("ALTER TABLE users ADD COLUMN issued_password TEXT NOT NULL DEFAULT ''")
            if "last_sign_in" not in user_columns:
                self._db.execute("ALTER TABLE users ADD COLUMN last_sign_in INTEGER NOT NULL DEFAULT 0")
            if "visibility" not in {r[1] for r in self._db.execute("PRAGMA table_info(repositories)").fetchall()}:
                self._db.execute("ALTER TABLE repositories ADD COLUMN visibility TEXT NOT NULL DEFAULT 'closed'")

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

    def add_user(self, name: str, password: str, display_name: str = "", is_admin: bool = False, issued: bool = False) -> None:
        """`issued`: the person has to choose another password when they first sign in with this one."""
        if not USER_NAME_RE.match(name):
            raise ValueError("user name may contain letters, digits and _ . @ - (max 64 chars)")
        _check_password(password)
        if name.lower() == GUEST_NAME:
            raise ValueError(f"the name {GUEST_NAME} is kept for those without an account")
        if self.get_user(name):
            raise ConflictError(f"user {name} already exists")
        hashed = hash_password(password)
        self._execute(
            "INSERT INTO users (name, display_name, password_hash, issued_password, is_admin, created_at, stamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, display_name or name, hashed, hashed if issued else "", int(is_admin), int(time.time()), _new_stamp()),
        )
        self._execute(self._DISOWN, (name,))

    # A new person does not inherit the repositories of a removed one with the same name.
    _DISOWN = "UPDATE repositories SET creator = '' WHERE creator = ?"

    _USER_COLUMNS = ("name, display_name, is_admin, disabled, visible_to_users, email, stamp, last_sign_in, "
                     "password_hash = issued_password AS password_issued")

    @staticmethod
    def _user(r: sqlite3.Row) -> User:
        return User(r["name"], r["display_name"], bool(r["is_admin"]), bool(r["disabled"]),
                    bool(r["visible_to_users"]), r["email"], r["stamp"], bool(r["password_issued"]), r["last_sign_in"])

    def get_user(self, name: str) -> User | None:
        rows = self._query(f"SELECT {self._USER_COLUMNS} FROM users WHERE name = ?", (name,))
        return self._user(rows[0]) if rows else None

    def list_users(self) -> list[User]:
        return [self._user(r) for r in self._query(f"SELECT {self._USER_COLUMNS} FROM users ORDER BY name")]

    def check_password(self, name: str, password: str) -> User | None:
        # The user first: a password replaced while this one is checked leaves them with an old stamp.
        user = self.get_user(name)
        rows = self._query("SELECT password_hash FROM users WHERE name = ?", (name,))
        stored = rows[0]["password_hash"] if rows else hash_password("timing-equalizer")
        ok = verify_password(password, stored)
        if ok and user and not user.disabled:
            return user
        return None

    def set_password(self, name: str, password: str, keep: str = "", issued: bool = False) -> None:
        """A new password; ends every sign-in of the user but the one whose token has the ID `keep`.
        `issued`: as in `add_user`."""
        _check_password(password)
        stamp, hashed = _new_stamp(), hash_password(password)
        if not self._execute("UPDATE users SET password_hash = ?, issued_password = ?, stamp = ? WHERE name = ?",
                             (hashed, hashed if issued else "", stamp, name)):
            raise NotFoundError(f"no such user: {name}")
        self._execute("DELETE FROM kept_sign_ins WHERE user_name = ?", (name,))
        if keep:
            self._execute("INSERT INTO kept_sign_ins (token_id, user_name, stamp) VALUES (?, ?, ?)", (keep, name, stamp))
        self._execute("DELETE FROM links WHERE kind = 'password' AND user_name = ?", (name,))

    def replace_issued_password(self, user: User, password: str) -> User | None:
        """The person's own password instead of the issued one they have just signed in with. None when
        that one was replaced meanwhile. Nothing has to end: a new sign-in needs the new password."""
        _check_password(password)
        rows = self._query("SELECT password_hash FROM users WHERE name = ?", (user.name,))
        if not rows:
            return None
        if verify_password(password, rows[0]["password_hash"]):
            raise SamePasswordError("choose a password other than the one you were given")
        if not self._execute(
            "UPDATE users SET password_hash = ?, issued_password = '' WHERE name = ? AND password_hash = ? "
            "AND issued_password = password_hash AND stamp = ? AND disabled = 0",
            (hash_password(password), user.name, rows[0]["password_hash"], user.stamp),
        ):
            return None
        self._execute("DELETE FROM links WHERE kind = 'password' AND user_name = ?", (user.name,))
        return self.get_user(user.name)

    def end_sign_ins(self, name: str) -> None:
        """Tokens issued to the user so far stop working: they sign in again everywhere."""
        if not self._execute("UPDATE users SET stamp = ? WHERE name = ?", (_new_stamp(), name)):
            raise NotFoundError(f"no such user: {name}")
        self._execute("DELETE FROM kept_sign_ins WHERE user_name = ?", (name,))

    def sign_in_counts(self, user: User, token_id: str, stamp: str, key_id: str) -> bool:
        """Whether a token with these marks still stands for `user`: not ended since, and its API key not revoked."""
        if self._query("SELECT 1 FROM sign_ins WHERE token_id = ? AND ended = 1", (token_id,)):
            return False
        if key_id and not self._query("SELECT 1 FROM api_keys WHERE substr(key_hash, 1, 12) = ? AND user_name = ?",
                                      (key_id, user.name)):
            return False
        if stamp == user.stamp:
            return True
        return bool(self._query("SELECT 1 FROM kept_sign_ins WHERE token_id = ? AND user_name = ? AND stamp = ?",
                                (token_id, user.name, user.stamp)))

    def add_sign_in(self, user: User, token_id: str, stamp: str, method: str, key_id: str, created_at: int, expires_at: int) -> None:
        """Keeps a sign-in for the list; one that is there already stays as it is."""
        with self._lock:
            self._db.execute("DELETE FROM sign_ins WHERE expires_at < ?", (int(time.time()),))
            added = self._db.execute(
                "INSERT OR IGNORE INTO sign_ins (token_id, user_name, stamp, method, key_id, created_at, expires_at) "
                "SELECT ?, name, ?, ?, ?, ?, ? FROM users WHERE name = ?",
                (token_id, stamp, method, key_id, created_at, expires_at, user.name)).rowcount
            if added:
                self._db.execute("UPDATE users SET last_sign_in = max(last_sign_in, ?) WHERE name = ?", (created_at, user.name))

    def knows_sign_in(self, token_id: str) -> bool:
        return bool(self._query("SELECT 1 FROM sign_ins WHERE token_id = ?", (token_id,)))

    def sign_ins(self, name: str) -> list[SignIn]:
        """The sign-ins of the user that still count (as `sign_in_counts` says), the latest first."""
        rows = self._query(
            "SELECT s.token_id, s.method, s.created_at, s.expires_at, k.label FROM sign_ins s "
            "JOIN users u ON u.name = s.user_name "
            "LEFT JOIN api_keys k ON s.key_id <> '' AND substr(k.key_hash, 1, 12) = s.key_id AND k.user_name = s.user_name "
            "WHERE s.user_name = ? AND s.ended = 0 AND s.expires_at >= ? AND (s.key_id = '' OR k.key_hash IS NOT NULL) "
            "AND (s.stamp = u.stamp OR EXISTS (SELECT 1 FROM kept_sign_ins c WHERE c.token_id = s.token_id "
            "AND c.user_name = s.user_name AND c.stamp = u.stamp)) ORDER BY s.created_at DESC, s.token_id",
            (name, int(time.time())))
        return [SignIn(r["token_id"], r["method"], r["label"], r["created_at"], r["expires_at"]) for r in rows]

    def end_sign_in(self, name: str, sign_in_id: str) -> None:
        """Ends one sign-in of the user; the others go on. It stays in the table until its token expires."""
        if not self._execute("UPDATE sign_ins SET ended = 1 WHERE token_id = ? AND user_name = ? AND ended = 0",
                             (sign_in_id, name)):
            raise NotFoundError(f"no such sign-in of {name}: {sign_in_id}")

    def set_email(self, name: str, email: str) -> None:
        if not self._execute("UPDATE users SET email = ? WHERE name = ?", (email, name)):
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
        if disabled:
            self.end_sign_ins(name)  # enabling the account later does not bring them back

    def remove_user(self, name: str) -> None:
        if not self._execute("DELETE FROM users WHERE name = ?", (name,)):
            raise NotFoundError(f"no such user: {name}")
        self._execute(self._DISOWN, (name,))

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

    def transfer_repository(self, resource_id: str, user: str, expected: str | None = None) -> str:
        """Makes `user` the creator of the repository and returns the previous one, who keeps writing to it
        by a grant. `expected`: who has to be the creator still, or nothing changes."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                repository = self._db.execute("SELECT creator FROM repositories WHERE resource_id = ?", (resource_id,)).fetchone()
                if repository is None:
                    raise NotFoundError(f"unknown repository: {resource_id}")
                previous = repository["creator"]
                if expected is not None and previous != expected:
                    raise ConflictError("the repository has another creator already")
                person = self._db.execute("SELECT disabled FROM users WHERE name = ?", (user,)).fetchone()
                if person is None:
                    raise NotFoundError(f"no such user: {user}")
                if person["disabled"]:
                    raise ConflictError(f"user {user} is disabled")
                if previous != user:
                    self._db.execute("UPDATE repositories SET creator = ? WHERE resource_id = ?", (user, resource_id))
                    self._db.execute(
                        "INSERT INTO grants (user_name, resource_id, access) SELECT name, ?, 'write' FROM users WHERE name = ? "
                        "ON CONFLICT (user_name, resource_id) DO UPDATE SET access = excluded.access", (resource_id, previous))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return previous

    def remove_repository(self, resource_id: str) -> None:
        self._execute("DELETE FROM repositories WHERE resource_id = ?", (resource_id,))
        self._execute("DELETE FROM grants WHERE resource_id = ?", (resource_id,))

    _REPOSITORY_COLUMNS = "resource_id, name, creator, visibility"

    @staticmethod
    def _repository(r: sqlite3.Row) -> Repository:
        # A value set by a newer version is not guessed at: the repository stays closed.
        visibility = r["visibility"] if r["visibility"] in VISIBILITIES else "closed"
        return Repository(r["resource_id"], r["name"], r["creator"], visibility)

    def get_repository(self, resource_id: str) -> Repository | None:
        rows = self._query(f"SELECT {self._REPOSITORY_COLUMNS} FROM repositories WHERE resource_id = ?", (resource_id,))
        return self._repository(rows[0]) if rows else None

    def list_repositories(self) -> list[Repository]:
        return [self._repository(r) for r in self._query(f"SELECT {self._REPOSITORY_COLUMNS} FROM repositories ORDER BY name")]

    def set_visibility(self, resource_id: str, visibility: str) -> None:
        if visibility not in VISIBILITIES:
            raise ValueError(f"visibility must be one of: {', '.join(VISIBILITIES)}")
        if self._execute("UPDATE repositories SET visibility = ? WHERE resource_id = ?", (visibility, resource_id)) == 0:
            raise NotFoundError("unknown repository")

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
            value = stored.get(f"rule.{name}", (defaults or {}).get(name, RULE_DEFAULTS.get(name, values[0])))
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

    # One-time links

    _LINK_COLUMNS = ("kind", "created_by", "user_name", "email", "display_name", "is_admin", "resource_id", "access",
                     "push_protected", "server", "app_link")

    @staticmethod
    def _link(r: sqlite3.Row) -> Link:
        return Link(r["token_hash"][:12], r["kind"], r["created_by"], r["user_name"], r["email"], r["display_name"],
                    bool(r["is_admin"]), r["resource_id"], r["access"], bool(r["push_protected"]), r["server"],
                    r["app_link"], r["created_at"], r["expires_at"], r["used_at"] is not None)

    def create_link(self, kind: str, ttl_seconds: int, **fields) -> tuple[Link, str]:
        """A new link and its secret, which is not kept. A new password link replaces the user's earlier ones."""
        now, token = int(time.time()), secrets.token_urlsafe(32)
        values = {"access": WRITE, **fields, "kind": kind}
        columns = [c for c in self._LINK_COLUMNS if c in values]
        with self._lock:
            # Long gone ones, used or not.
            self._db.execute("DELETE FROM links WHERE expires_at < ?", (now - 30 * 86400,))
            if kind == "password":
                self._db.execute("DELETE FROM links WHERE kind = 'password' AND user_name = ?", (fields["user_name"],))
            self._db.execute(
                f"INSERT INTO links (token_hash, created_at, expires_at, {', '.join(columns)}) "
                f"VALUES (?, ?, ?, {', '.join('?' * len(columns))})",
                (_hash_api_key(token), now, now + ttl_seconds, *(values[c] for c in columns)),
            )
        found = self.find_link(token)
        assert found is not None
        return found, token

    def find_link(self, token: str) -> Link | None:
        rows = self._query("SELECT * FROM links WHERE token_hash = ?", (_hash_api_key(token),))
        return self._link(rows[0]) if rows else None

    def invitations(self, created_by: str | None = None) -> list[Link]:
        """Invitations nobody has used yet, also the expired ones; of one user or of everyone."""
        rows = self._query(
            "SELECT * FROM links WHERE kind = 'invite' AND used_at IS NULL AND (?1 IS NULL OR created_by = ?1) "
            "ORDER BY created_at DESC, token_hash", (created_by,))
        return [self._link(r) for r in rows]

    def renew_invitation(self, link_id: str, ttl_seconds: int) -> tuple[Link, str]:
        """The same invitation with a new secret and term; the earlier link stops working."""
        now, token = int(time.time()), secrets.token_urlsafe(32)
        renewed = self._execute(
            "UPDATE links SET token_hash = ?, created_at = ?, expires_at = ? "
            "WHERE substr(token_hash, 1, 12) = ? AND kind = 'invite' AND used_at IS NULL",
            (_hash_api_key(token), now, now + ttl_seconds, link_id),
        )
        found = self.find_link(token) if renewed else None
        if found is None:
            raise NotFoundError(f"no such invitation: {link_id}")
        return found, token

    def remove_invitation(self, link_id: str) -> None:
        if not self._execute(
            "DELETE FROM links WHERE substr(token_hash, 1, 12) = ? AND kind = 'invite' AND used_at IS NULL", (link_id,)
        ):
            raise NotFoundError(f"no such invitation: {link_id}")

    def accept_invitation(self, token: str, name: str, password: str, display_name: str = "") -> bool:
        """Creates the invited person with their access, all or nothing; False when the link no longer works."""
        if not USER_NAME_RE.match(name):
            raise ValueError("user name may contain letters, digits and _ . @ - (max 64 chars)")
        _check_password(password)
        hashed, now = hash_password(password), int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                rows = self._db.execute(
                    "UPDATE links SET used_at = ? WHERE token_hash = ? AND kind = 'invite' AND used_at IS NULL "
                    "AND expires_at > ? RETURNING *", (now, _hash_api_key(token), now)).fetchall()
                if rows:
                    link = self._link(rows[0])
                    if self._db.execute("SELECT 1 FROM users WHERE lower(name) = lower(?)", (name,)).fetchone():
                        raise ConflictError(f"user {name} already exists")
                    self._db.execute(
                        "INSERT INTO users (name, display_name, password_hash, is_admin, email, created_at, stamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (name, display_name or link.display_name or name, hashed, int(link.is_admin), link.email, now, _new_stamp()))
                    self._db.execute(self._DISOWN, (name,))
                    if link.resource_id and not link.is_admin:
                        self._db.execute(
                            "INSERT INTO grants (user_name, resource_id, access, push_protected) VALUES (?, ?, ?, ?)",
                            (name, link.resource_id, link.access, int(link.push_protected)))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return bool(rows)

    def accept_password(self, token: str, password: str) -> str | None:
        """Sets the new password of the link's user, whose name it returns; None when the link no longer works."""
        _check_password(password)
        now = int(time.time())
        with self._lock:
            rows = self._db.execute(
                "UPDATE links SET used_at = ? WHERE token_hash = ? AND kind = 'password' AND used_at IS NULL "
                "AND expires_at > ? RETURNING user_name", (now, _hash_api_key(token), now)).fetchall()
        if not rows:
            return None
        self.set_password(rows[0]["user_name"], password)
        return rows[0]["user_name"]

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
        """Also ends the sign-ins made with these keys: their tokens name the key."""
        found = self.get_user(user)
        if found and not found.stamp and self.api_keys(user):
            self.end_sign_ins(user)  # tokens of earlier versions don't name it: all of them end
        return self._execute("DELETE FROM api_keys WHERE user_name = ?", (user,))
