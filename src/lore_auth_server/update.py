"""Updates an installed service (Linux, systemd) without putting people's access at risk.

What could cost people their access, and what is done about it:

- The new version does not work here. It is installed next to the running one and started on a copy
  of the data, with the real configuration and certificate, before anything is switched.
- The new version reads people's access differently, or changes the database so that the old one
  cannot go back. Both versions read the same copy, before and after the new one opened it, and the
  answers have to be the same; the old one also has to write to it.
- It works on the copy and not in place. The running service is checked right after the switch, for
  every user; if anything is wrong, the old version is put back by itself.
- Going back loses what people did meanwhile. Only the program goes back, never the database: a
  repository created or access given in between stays. The backup is for a damaged disk or database.
- The signing key changes and everyone is signed out. It is never written, and compared after the switch.
- The connection to the server breaks halfway. The switch does not depend on it and runs to its end.

The layout: `<root>/venv` (what the systemd unit starts) becomes a link to `<root>/versions/<version>`.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, fields, replace
from pathlib import Path

from . import __version__
from .config import Config, load_config
from .probe import loopback

REPOSITORY = "dy-sh/lore-auth-server"
BACKUPS = Path("/var/backups")
KEEP_BACKUPS = 5
BACKUP_RE = re.compile(r"^\d{8}-\d{6}-\d+\.\d+\.\d+$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
# People are without the service while the new version starts: longer than this and the old one returns.
START_TIMEOUT = 30
# How long the new version has to run without a restart to count as working.
SETTLE = 10

# Run by both versions' own Python on a copy of the data: what each makes of it.
READ_SCRIPT = """
import json, sys
from pathlib import Path
from lore_auth_server.config import load_config
from lore_auth_server.service import Authority
from lore_auth_server.store import Store
from lore_auth_server.tokens import TokenIssuer
config = load_config(Path(sys.argv[1]))
store = Store(config.db_path)
issuer = TokenIssuer(config)
authority = Authority(config, store, issuer)
repositories = {r.resource_id: [r.name, r.creator] for r in store.list_repositories()}
asked = sorted({*repositories, "urc-*", *(rid for _, rid in store.list_grants())})
users = {u.name: [u.display_name, u.is_admin, u.disabled] for u in store.list_users()}
access = {u.name: {rid: authority.permissions(u, rid) for rid in asked} for u in store.list_users()}
passwords = {r[0]: r[1] for r in store._query("SELECT name, password_hash FROM users")}
keys = {r[0]: r[1] for r in store._query("SELECT key_hash, user_name FROM api_keys")}
servers = {s.url: s.label for s in store.list_servers()} if hasattr(store, "list_servers") else None
print(json.dumps({"key": issuer.jwks, "repositories": repositories, "users": users, "access": access,
                  "passwords": passwords, "keys": keys, "servers": servers}))
"""

# The everyday changes, made and undone on the copy.
WRITE_SCRIPT = """
import secrets, sys
from pathlib import Path
from lore_auth_server.config import load_config
from lore_auth_server.store import Store
store = Store(load_config(Path(sys.argv[1])).db_path)
name, rid = "update-check-" + secrets.token_hex(4), "urc-" + secrets.token_hex(16)
store.add_user(name, "update-check-password", "Check")
assert store.check_password(name, "update-check-password"), "a new user cannot sign in"
store.set_password(name, "update-check-password-2")
assert store.check_password(name, "update-check-password-2"), "a changed password does not work"
assert store.user_for_api_key(store.create_api_key(name, "check")), "a new API key does not work"
store.add_repository(rid, name, creator="")
store.grant(name, rid)
assert rid in store.grants_of(name), "given access is not kept"
store.revoke(name, rid)
store.set_disabled(name, True)
store.remove_repository(rid)
store.remove_user(name)
print("ok")
"""


class UpdateError(Exception):
    """The update cannot go on; nothing has been switched unless the message says so."""


@dataclass
class Install:
    service: str
    # `<root>/venv`: what the unit starts, a folder at first and a link to a version later.
    link: Path
    config_path: Path
    user: str
    group: str

    @property
    def root(self) -> Path:
        return self.link.parent

    @property
    def versions(self) -> Path:
        return self.root / "versions"

    @property
    def state_path(self) -> Path:
        return self.versions / "state.json"


# What it says also goes to a file: the connection that shows it may be gone.
_log_file: Path | None = None


def say(text: str) -> None:
    try:
        print(text, flush=True)
    except OSError:
        pass
    if _log_file:
        try:
            with open(_log_file, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
        except OSError:
            pass


def _run(command: list[str], timeout: float = 120, **options) -> subprocess.CompletedProcess:
    """Runs a command away from the terminal: Ctrl+C and a lost connection do not reach it."""
    options.setdefault("stdin", subprocess.DEVNULL if "input" not in options else None)
    if options["stdin"] is None:
        del options["stdin"]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=timeout, start_new_session=True, cwd="/", **options
    )


def _systemctl(*args: str, timeout: float = 150) -> str:
    done = _run(["systemctl", *args], timeout=timeout)
    if done.returncode:
        raise UpdateError(f"systemctl {' '.join(args)}: {done.stderr.strip() or done.stdout.strip()}")
    return done.stdout


def _properties(service: str, *names: str) -> dict[str, str]:
    out = _systemctl("show", service, "-p", ",".join(names))
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def find_install(service: str) -> Install:
    p = _properties(service, "LoadState", "ExecStart", "User", "Group", "ActiveState")
    if p.get("LoadState") != "loaded":
        raise UpdateError(f"there is no systemd service {service}; name yours with --service")
    found = re.search(r"argv\[\]=(\S+/bin/lore-auth-server) --config (\S+) serve ;", p.get("ExecStart", ""))
    if not found or Path(found[1]).parent.parent.name != "venv":
        raise UpdateError(
            f"{service} is not started as <folder>/venv/bin/lore-auth-server --config <file> serve; "
            "update it by hand (docs/updating.md)"
        )
    user = p.get("User") or "root"
    group = p.get("Group") or _run(["id", "-gn", user]).stdout.strip()
    return Install(service, Path(found[1]).parent.parent, Path(found[2]), user, group)


def update_command() -> str | None:
    """How an administrator updates this service, for clients to show; None where `update` does not work."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        unit = re.search(r"/([^/\n]+)\.service", Path("/proc/self/cgroup").read_text())
    except OSError:
        unit = None
    prefix = Path(sys.prefix)
    link = prefix.parent.parent / "venv" if prefix.parent.name == "versions" else prefix
    if not unit or link.name != "venv":
        return None
    service = "" if unit[1] == "lore-auth-server" else f" --service {unit[1]}"
    return f"sudo {link}/bin/lore-auth-server update{service}"


def _number(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:3])


def write_config(config: Config, path: Path) -> None:
    """The configuration as a file every version reads. Without the mail server: a copy sends no letters."""
    sections = {
        "server": ("public_grpc_url", "public_web_url", "grpc_listen", "web_listen", "tls_cert", "tls_key", "admin_api", "data_dir"),
        "tokens": ("audience", "issuer", "user_token_ttl_hours", "access_token_ttl_minutes", "login_session_ttl_minutes"),
        "policy": ("repository_create",),
        "links": ("invitation_ttl_days", "password_link_ttl_hours"),
    }
    if {f.name for f in fields(Config)} - {"mail", "mail_problem"} != {name for names in sections.values() for name in names}:
        raise UpdateError("a setting is missing from the configuration made for the check")
    text = ""
    for section, names in sections.items():
        text += f"[{section}]\n"
        for name in names:
            value = getattr(config, name)
            text += f"{name} = {json.dumps(str(value) if isinstance(value, Path) else value)}\n"
    path.write_text(text, encoding="utf-8")


class Updater:
    def __init__(self, install: Install, new: Path, going_back: bool = False):
        self.install = install
        self.new = new
        self.old = install.link.resolve()
        self.going_back = going_back
        self.config = load_config(install.config_path)
        self.new_version = self._version(new)
        self.old_version = self._version(self.old)
        # The key every sign-in was made with; it has to stay the same whatever happens.
        self.key_path = self.config.signing_key_path
        try:
            self.key_id = json.loads((self.config.data_dir / "jwks.json").read_text())["keys"][0]["kid"]
        except (OSError, ValueError, LookupError):
            raise UpdateError(f"no published key in {self.config.data_dir}/jwks.json; has the service ever started?") from None

    # Everything that opens the data runs as the service's user: a file made by root beside the
    # database would lock the service out of it.
    def _as_service(self, command: list[str], timeout: float = 120, **options) -> subprocess.CompletedProcess:
        return _run(command, timeout, user=self.install.user, group=self.install.group, extra_groups=self._groups(), **options)

    def _groups(self) -> list[int]:
        return [int(g) for g in _run(["id", "-G", self.install.user]).stdout.split()]

    def _version(self, prefix: Path) -> str:
        done = _run([str(prefix / "bin/python"), "-c", "import lore_auth_server as s; print(s.__version__)"])
        if done.returncode:
            raise UpdateError(f"{prefix} does not start: {_last(done.stderr)}")
        return done.stdout.strip()

    def _script(self, prefix: Path, script: str, config: Path, what: str) -> str:
        done = self._as_service([str(prefix / "bin/python"), "-c", script, str(config)])
        if done.returncode:
            raise UpdateError(f"{what}: {_last(done.stderr)}")
        return done.stdout

    def _probe(self, config: Path, wait: float, expect: str | None = None, sign_in: tuple[str, str] | None = None) -> list[str]:
        """Checks a running service with this version's own eyes, whichever version runs."""
        command = [sys.executable, "-m", "lore_auth_server.probe", str(config), "--wait", str(wait), "--expect-key", self.key_id]
        if expect:
            command += ["--expect-version", expect]
        options = {}
        if sign_in:
            command += ["--sign-in", sign_in[0]]
            options["input"] = sign_in[1] + "\n"
        try:
            done = self._as_service(command, timeout=wait + 300, **options)
        except subprocess.TimeoutExpired:
            return ["the check itself did not finish"]
        if done.returncode:
            return [_last(done.stderr)]
        return json.loads(done.stdout)

    # Before the switch

    def check_current(self) -> None:
        if _properties(self.install.service, "ActiveState")["ActiveState"] != "active":
            raise UpdateError(f"{self.install.service} is not running; start it and see that people can sign in first")
        problems = self._probe(self.install.config_path, wait=10)
        if problems:
            raise UpdateError(
                "the service has a problem already, before the update: " + "; ".join(problems[:5])
                + ". See docs/troubleshooting.md"
            )

    def backup(self) -> Path:
        """The database, the key and the configuration, as they are now."""
        name = self.install.service
        folder = BACKUPS / name
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o700)
        size = sum(f.stat().st_size for f in self.config.data_dir.glob("auth.db*"))
        for place in (folder, self.install.root, Path("/var/tmp")):
            if shutil.disk_usage(place).free < 5 * size + 300 * 1024 * 1024:
                raise UpdateError(f"not enough free space in {place}")
        target = folder / f"{time.strftime('%Y%m%d-%H%M%S')}-{self.old_version}"
        with self._workspace() as work:
            self._copy_data(work)
            shutil.copytree(work, target)
        shutil.copyfile(self.install.config_path, target / "config.toml")
        for path in (target, *target.iterdir()):
            os.chown(path, 0, 0)
            path.chmod(0o700 if path.is_dir() else 0o600)
        # Only its own: people keep copies here too.
        made = [p for p in folder.iterdir() if p.is_dir() and BACKUP_RE.match(p.name)]
        for stale in sorted(made)[:-KEEP_BACKUPS]:
            shutil.rmtree(stale, ignore_errors=True)
        return target

    def _workspace(self) -> tempfile.TemporaryDirectory:
        work = tempfile.TemporaryDirectory(prefix="lore-auth-update-", dir="/var/tmp", ignore_cleanup_errors=True)
        shutil.chown(work.name, self.install.user, self.install.group)
        return work

    def _copy_data(self, work: str) -> None:
        script = "import sys; from pathlib import Path; from lore_auth_server.probe import copy_data; copy_data(Path(sys.argv[1]), Path(sys.argv[2]))"
        done = self._as_service([sys.executable, "-c", script, str(self.config.data_dir), work])
        if done.returncode:
            raise UpdateError(f"the data cannot be copied: {_last(done.stderr)}")

    def rehearse(self) -> None:
        """The whole update on a copy of the data, ending with a sign-in to the new version."""
        with self._workspace() as work:
            self._copy_data(work)
            ports = _free_ports(2)
            config = replace(
                self.config, data_dir=Path(work),
                grpc_listen=f"127.0.0.1:{ports[0]}", web_listen=f"127.0.0.1:{ports[1]}",
            )
            path = Path(work) / "config.toml"
            write_config(config, path)
            shutil.chown(path, self.install.user, self.install.group)

            old, new = f"version {self.old_version}", f"version {self.new_version}"
            if self.going_back:
                # The version left behind may be the broken one: only the one to come has to work.
                self._script(self.new, READ_SCRIPT, path, f"{new} cannot read the data")
                self._script(self.new, WRITE_SCRIPT, path, f"{new} cannot change the data")
                self._serve_copy(path, work)
                return
            before = json.loads(self._script(self.old, READ_SCRIPT, path, f"{old} cannot read a copy of the data"))
            after = json.loads(self._script(self.new, READ_SCRIPT, path, f"{new} cannot read the data"))
            _same(before, after, f"{new} reads the data differently")
            self._script(self.new, WRITE_SCRIPT, path, f"{new} cannot change the data")
            back = json.loads(self._script(self.old, READ_SCRIPT, path, f"{old} could not be put back: it cannot read the data after {new}"))
            _same(before, back, f"{old} could not be put back: it reads the data differently after {new}")
            self._script(self.old, WRITE_SCRIPT, path, f"{old} could not be put back: it cannot change the data after {new}")

            self._serve_copy(path, work)

    def _serve_copy(self, path: Path, work: str) -> None:
        name, password = f"update-check-{secrets.token_hex(4)}", secrets.token_urlsafe(16)
        # Only in the copy: a person to sign in as.
        add = "import sys; from pathlib import Path; from lore_auth_server.config import load_config; from lore_auth_server.store import Store; " \
              "Store(load_config(Path(sys.argv[1])).db_path).add_user(sys.argv[2], sys.stdin.readline().strip())"
        done = self._as_service([str(self.new / "bin/python"), "-c", add, str(path), name], input=password + "\n")
        if done.returncode:
            raise UpdateError(f"version {self.new_version} cannot add a user: {_last(done.stderr)}")
        log_path = Path(work) / "serve.log"
        with open(log_path, "w") as log:
            server = subprocess.Popen(
                # Not its `lore-auth-server` script: in a folder moved from `venv` that starts whatever `venv` is now.
                [str(self.new / "bin/python"), "-m", "lore_auth_server", "--config", str(path), "serve"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, cwd="/",
                user=self.install.user, group=self.install.group, extra_groups=self._groups(),
            )
        try:
            problems = self._probe(path, wait=20, expect=self.new_version, sign_in=(name, password))
            if server.poll() is not None:
                raise UpdateError(f"version {self.new_version} does not start with your configuration: {_last(log_path.read_text())}")
            if problems:
                raise UpdateError(f"version {self.new_version} does not work with your data: " + "; ".join(problems[:5]))
        finally:
            server.terminate()
            try:
                server.wait(15)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()

    # The switch

    def switch(self, backup: Path) -> None:
        """Starts the new version in place of the old one, and puts the old one back if it does not work."""
        # From here to the end nothing stops it halfway: not Ctrl+C, not a lost connection.
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        old = self._versioned_old()
        problem = None
        try:
            self._write_state({"previous": old.name, "switched": time.strftime("%Y-%m-%dT%H:%M:%S"), "backup": str(backup)})
            _point(self.install.link, self.new)
            problem = self._restart_and_check(self.new, self.new_version)
        except Exception as e:  # noqa: BLE001 - whatever happened, people need a working service
            problem = str(e) or type(e).__name__
        if problem is None:
            return
        say(f"The new version does not work in place: {problem}")
        say(f"Putting version {self.old_version} back...")
        failed = None
        for _ in range(3):
            try:
                self._restore_key(backup)
                _point(self.install.link, old)
                failed = self._restart_and_check(old, None)
            except Exception as e:  # noqa: BLE001
                failed = str(e) or type(e).__name__
            if failed is None:
                break
        if failed:
            raise UpdateError(
                f"version {self.old_version} is back in place but does not answer: {failed}. "
                f"See: journalctl -u {self.install.service} -n 50. Nothing in the data was undone; a copy is in {backup}"
            )
        self._write_state({})
        raise UpdateError(
            f"version {self.new_version} was not kept: {problem}. Version {self.old_version} is running again and has been "
            "checked; everyone has the same access, and nothing people did meanwhile is lost"
        )

    def _restore_key(self, backup: Path) -> None:
        """The signing key as it was, should the new version have replaced it."""
        saved = (backup / "signing-key.pem").read_bytes()
        if self.key_path.exists() and self.key_path.read_bytes() == saved:
            return
        fresh = self.key_path.with_suffix(".restored")
        fresh.unlink(missing_ok=True)
        with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(saved)
        shutil.chown(fresh, self.install.user, self.install.group)
        os.replace(fresh, self.key_path)

    def _versioned_old(self) -> Path:
        """The old version's folder under `versions`; the first update moves `venv` there and leaves a link."""
        link = self.install.link
        if link.is_symlink():
            return self.old
        name = self.old_version if VERSION_RE.match(self.old_version) else "previous"
        target = self.install.versions / name
        if target.exists():
            target = self.install.versions / f"{name}-{int(time.time())}"
        # The folder and a link to it change places without a moment when `venv` leads nowhere: first the
        # link comes in through a second link to where the folder goes, then the folder takes its place.
        aside = link.with_name("venv.old")
        aside.unlink(missing_ok=True)
        aside.symlink_to(target)
        target.symlink_to(aside)
        if _exchange(link, aside):
            _exchange(target, aside)
            aside.unlink()
        else:
            # A file system without the exchange: two steps, one right after the other.
            target.unlink()
            os.rename(link, target)
            os.rename(aside, link)
        self.old = target
        return target

    def _restart_and_check(self, prefix: Path, expect: str | None) -> str | None:
        """What is wrong with the version at `prefix` once the service runs it; None when all is well."""
        for _ in range(3):
            problem = self._start_and_check(prefix, expect)
            # An outgoing connection of another program may hold the port for a moment.
            if problem is None or "bind" not in problem and "in use" not in problem:
                break
            time.sleep(2)
        return problem

    def _start_and_check(self, prefix: Path, expect: str | None) -> str | None:
        service = self.install.service
        _run(["systemctl", "reset-failed", service])
        _systemctl("restart", service)
        started = _properties(service, "MainPID", "NRestarts")
        deadline = time.monotonic() + START_TIMEOUT
        # A process that ends is seen at once, without waiting for it to answer.
        while not self._listening():
            if self._ended(started):
                return f"it stops right after the start: {self._last_words()}"
            if time.monotonic() > deadline:
                return f"it does not answer in {START_TIMEOUT} seconds"
            time.sleep(0.2)
        problems = self._probe(self.install.config_path, wait=5, expect=expect)
        if problems:
            return "; ".join(problems[:5])
        settled = time.monotonic() + SETTLE
        while time.monotonic() < settled:
            if self._ended(started):
                return f"it stops by itself soon after the start: {self._last_words()}"
            time.sleep(0.5)
        command = Path(f"/proc/{started['MainPID']}/cmdline").read_bytes().split(b"\0")[0].decode()
        if Path(command).parent.parent.resolve() != prefix.resolve():
            return f"the service runs {command} instead"
        return None

    def _ended(self, started: dict[str, str]) -> bool:
        now = _properties(self.install.service, "MainPID", "NRestarts", "ActiveState")
        return now.pop("ActiveState") != "active" or now != started

    def _listening(self) -> bool:
        """Whether both listeners take connections."""
        for listen in (self.config.grpc_listen, self.config.web_listen):
            try:
                socket.create_connection(loopback(listen), 1).close()
            except OSError:
                return False
        return True

    def _last_words(self) -> str:
        found = _run(["journalctl", "-u", self.install.service, "-n", "30", "-o", "cat", "--no-pager"]).stdout
        # systemd's own lines about the unit say less than the program's.
        own = [line for line in found.splitlines() if "Error" in line or "error" in line]
        return _last("\n".join(own) or found)

    def _write_state(self, state: dict) -> None:
        temporary = self.install.state_path.with_suffix(".new")
        temporary.write_text(json.dumps(state))
        os.replace(temporary, self.install.state_path)

    def clean(self) -> None:
        """Only this version and the one before it are kept."""
        keep = {self.new.resolve(), self.old.resolve(), Path(sys.prefix).resolve()}
        for folder in self.install.versions.iterdir():
            if folder.is_dir() and not folder.is_symlink() and folder.resolve() not in keep:
                shutil.rmtree(folder, ignore_errors=True)

    def go(self, only_check: bool) -> None:
        say(f"{self.install.service}: version {self.old_version} -> {self.new_version}")
        if not self.going_back:
            say("Checking the running service...")
            self.check_current()
        say("Trying the change on a copy of the data...")
        self.rehearse()
        if only_check:
            say(f"Version {self.new_version} works with your data and settings. Nothing was changed.")
            return
        backup = self.backup()
        say(f"Backup: {backup}")
        say("Switching. The service restarts, which takes a few seconds...")
        self.switch(backup)
        self.clean()
        say(f"Done: version {self.new_version} is running, and everyone has the same access as before.")


def _last(text: str) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return lines[-1].strip() if lines else "no explanation given"


def _free_ports(count: int) -> list[int]:
    open_ones = [socket.socket() for _ in range(count)]
    try:
        for s in open_ones:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in open_ones]
    finally:
        for s in open_ones:
            s.close()


def _same(before: dict, after: dict, what: str) -> None:
    """Two readings of the same data. A right more to someone who has access already is a new right of
    a new version; anything less, or access out of nowhere, is not."""
    for part in ("key", "repositories", "users", "passwords", "keys", "servers"):
        if before[part] is not None and after[part] is not None and before[part] != after[part]:
            raise UpdateError(f"{what} ({part})")
    for user, access in before["access"].items():
        for rid, rights in access.items():
            now = after["access"].get(user, {}).get(rid)
            if (rights is None) != (now is None) or not set(rights or []) <= set(now or []):
                raise UpdateError(f"{what}: {user} has {now or 'no access'} to {rid} instead of {rights or 'no access'}")


def _point(link: Path, target: Path) -> None:
    """Makes the link lead to `target`, in one step."""
    fresh = link.with_name("venv.new")
    fresh.unlink(missing_ok=True)
    fresh.symlink_to(target)
    os.replace(fresh, link)
    folder = os.open(link.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def _exchange(a: Path, b: Path) -> bool:
    """Makes two names change places at once; False when the file system cannot."""
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        return False
    at_cwd, exchange = -100, 2
    return rename(at_cwd, os.fsencode(a), at_cwd, os.fsencode(b), exchange) == 0


# Getting a version


def _latest() -> str:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPOSITORY}/tags?per_page=100", headers={"User-Agent": "lore-auth-server"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            names = [tag["name"].removeprefix("v") for tag in json.load(answer)]
    except (OSError, ValueError) as e:
        raise UpdateError(f"the list of versions cannot be read ({e}); name the version: update 1.2.3") from None
    versions = [n for n in names if VERSION_RE.match(n)]
    if not versions:
        raise UpdateError("no versions are published")
    return max(versions, key=_number)


def fetch(install: Install, version: str | None, source: str | None) -> Path:
    """Installs a version into its own folder; what runs is not touched."""
    name = version or f"local-{time.strftime('%Y%m%d%H%M%S')}"
    target = install.versions / name
    if target.exists():
        if target.resolve() == install.link.resolve():
            return target
        # Left by an update that did not finish, or tried before: made anew.
        shutil.rmtree(target)
    say(f"Installing {source or 'version ' + name} into {target}...")
    package = source or f"https://github.com/{REPOSITORY}/archive/refs/tags/v{version}.tar.gz"
    base = getattr(sys, "_base_executable", None) or sys.executable
    done = _run([base, "-m", "venv", str(target)], timeout=300)
    if not done.returncode:
        done = _run([str(target / "bin/pip"), "install", "--disable-pip-version-check", "--no-input", package], timeout=1200)
    if not done.returncode:
        done = _run([str(target / "bin/python"), "-m", "lore_auth_server", "--version"])
    if done.returncode:
        shutil.rmtree(target, ignore_errors=True)
        raise UpdateError(f"the new version cannot be installed: {_last(done.stderr or done.stdout)}. Nothing was changed")
    return target


def _lock(install: Install):
    import fcntl

    handle = open(install.versions / ".lock", "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise UpdateError("another update is running") from None
    return handle


def _update(args) -> None:
    global _log_file
    install = find_install(args.service)
    # Folders made here are read by the service's own user, whatever the shell's umask is.
    os.umask(0o022)
    install.versions.mkdir(exist_ok=True)
    _log_file = install.versions / "update.log"
    lock = _lock(install)
    running, own = install.link.resolve(), Path(sys.prefix).resolve()

    if args.cmd == "rollback":
        try:
            previous = json.loads(install.state_path.read_text()).get("previous")
        except (OSError, ValueError):
            previous = None
        if not previous or not (install.versions / previous).is_dir():
            raise UpdateError("there is no earlier version to go back to")
        updater = Updater(install, install.versions / previous, going_back=True)
        updater.go(args.check)
        return

    if own != running and own.parent == install.versions.resolve() and not args.source and args.version in (None, __version__):
        # Run by the new version itself, installed next to the running one.
        updater = Updater(install, own)
        if _number(updater.new_version) < _number(updater.old_version):
            raise UpdateError(f"version {updater.old_version} is newer; to go back, use rollback")
        if running == own or (updater.new_version == updater.old_version and not own.name.startswith("local-")):
            say(f"Version {updater.old_version} is installed already.")
            return
        updater.go(args.check)
        return

    if args.version and not VERSION_RE.match(args.version):
        raise UpdateError("a version looks like 1.2.3")
    version = None if args.source else args.version or _latest()
    if version:
        if version == __version__:
            say(f"Version {version} is installed already.")
            return
        if _number(version) < _number(__version__):
            raise UpdateError(f"version {__version__} is newer than {version}; to go back, use rollback")
    new = fetch(install, version, args.source)
    # The new version does the rest: it knows best what it needs. The lock goes free with this process image.
    lock.close()
    command = [str(new / "bin/python"), "-m", "lore_auth_server", "update", "--service", args.service]
    os.execv(command[0], command + (["--check"] if args.check else []))


def run(args) -> int:
    if not sys.platform.startswith("linux") or not shutil.which("systemctl"):
        print("error: update works on Linux with systemd; for other systems see docs/updating.md", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print("error: run it as root (sudo)", file=sys.stderr)
        return 1
    try:
        _update(args)
    except UpdateError as e:
        say(f"error: {e}")
        return 1
    except subprocess.TimeoutExpired as e:
        say(f"error: {e.cmd[0]} did not finish in time; nothing was switched")
        return 1
    except KeyboardInterrupt:
        say("Stopped; nothing was changed.")
        return 130
    return 0
