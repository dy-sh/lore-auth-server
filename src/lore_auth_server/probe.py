"""Checks of a running service from the outside, used while updating it (`update.py`).

Runs as the service's own user: `python -m lore_auth_server.probe <config> [--expect-version V] [--sign-in NAME]`.
It never writes to the service's data. It works on a copy of the database, so a newer version of this
code may look at a service whose database it must not touch yet.
"""

from __future__ import annotations

import argparse
import http.client
import json
import shutil
import socket
import sqlite3
import ssl
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, replace
from pathlib import Path

import grpc

from .config import Config, load_config
from .proto import auth_api_pb2 as pb
from .proto import auth_api_pb2_grpc as pb_grpc
from .service import OWNER, Authority
from .store import Store
from .tokens import TokenIssuer

CALL_TIMEOUT = 10
# People checked one by one; a service with more is checked by this many of them.
MAX_USERS = 500


def copy_data(data_dir: Path, target: Path) -> None:
    """A consistent copy of a running service's data: the database as one moment saw it, and the signing key."""
    target.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(f"file:{urllib.parse.quote(str(data_dir / 'auth.db'))}?mode=ro", uri=True, timeout=20)
    copy = sqlite3.connect(target / "auth.db")
    try:
        source.backup(copy)
        found = copy.execute("PRAGMA integrity_check").fetchone()[0]
        if found != "ok":
            raise RuntimeError(f"the database is damaged: {found}")
    finally:
        copy.close()
        source.close()
    key = target / "signing-key.pem"
    shutil.copyfile(data_dir / "signing-key.pem", key)
    key.chmod(0o600)


def loopback(listen: str) -> tuple[str, int]:
    """Where to reach a listener from the same machine."""
    host, port = listen.rsplit(":", 1)
    host = host.strip("[]")
    return {"0.0.0.0": "127.0.0.1", "": "127.0.0.1", "::": "::1"}.get(host, host), int(port)


class Client:
    """Talks to the service at its listeners on this machine, under the name clients use."""

    def __init__(self, config: Config):
        self.config = config
        host, port = loopback(config.grpc_listen)
        address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        options = [("grpc.enable_http_proxy", 0)]
        if config.tls_cert:
            name = urllib.parse.urlparse(config.public_grpc_url).hostname or host
            roots = Path(config.tls_cert).read_bytes()
            options.append(("grpc.ssl_target_name_override", name))
            self.channel = grpc.secure_channel(address, grpc.ssl_channel_credentials(roots), options)
        else:
            self.channel = grpc.insecure_channel(address, options)
        self.auth = pb_grpc.UrcAuthApiStub(self.channel)

    def close(self) -> None:
        self.channel.close()

    def web(self, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, bytes]:
        host, port = loopback(self.config.web_listen)
        connection = http.client.HTTPConnection(host, port, timeout=CALL_TIMEOUT)
        if self.config.tls_cert:
            context = ssl.create_default_context(cafile=self.config.tls_cert)
            # The file holds the certificate and its issuers, not always the root.
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            raw = socket.create_connection((host, port), CALL_TIMEOUT)
            name = urllib.parse.urlparse(self.config.public_web_url).hostname or host
            connection.sock = context.wrap_socket(raw, server_hostname=name)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            connection.request(method, path, json.dumps(body) if body is not None else None, headers)
            answer = connection.getresponse()
            return answer.status, answer.read()
        finally:
            connection.close()


def _bearer(token: str):
    return (("authorization", f"Bearer {token}"),)


@dataclass
class Answer:
    """What the service gave one user: rights by repository, or why it refused."""

    rights: dict[str, set[str]]
    refused: str = ""
    unknown: bool = False


def _expected(known: Authority) -> dict[str, tuple[bool, dict[str, set[str]]]]:
    """By user: whether they are disabled, and their rights by repository, as the data says."""
    # The service asked may be a version before 0.5.0, which gave creators everything but `owner`.
    newer = {OWNER}
    return {
        u.name: (u.disabled, {rid: set(known.permissions(u, rid) or []) - (set() if u.is_admin else newer)
                              for rid in known.visible_repositories(u)})
        for u in known.store.list_users()[:MAX_USERS]
    }


def _ask(client: Client, known: Authority) -> dict[str, Answer]:
    """What the running service gives everyone."""
    answers = {}
    for user in known.store.list_users()[:MAX_USERS]:
        metadata = _bearer(known.issuer.user_token(user, check=True)[0])
        try:
            found = client.auth.LookupUserPermissions(
                pb.LookupUserPermissionsRequest(), metadata=metadata, timeout=CALL_TIMEOUT
            )
            answers[user.name] = Answer({p.resource_id: set(p.permission) for p in found.resource_permission})
        except grpc.RpcError as e:
            answers[user.name] = Answer({}, f"{e.code().name} {e.details()}", e.code() == grpc.StatusCode.UNAUTHENTICATED)
    # The token a Lore server takes, signed with the key it knows.
    for user in known.store.list_users():
        rights = answers.get(user.name, Answer({})).rights
        if rights:
            given = client.auth.ExchangeUserTokenForMultiresourceToken(
                pb.ExchangeUserTokenForMultiresourceTokenRequest(resource_id=list(rights)[:1]),
                metadata=_bearer(known.issuer.user_token(user, check=True)[0]), timeout=CALL_TIMEOUT,
            )
            known.issuer.verify(given.token.user_token)
            break
    return answers


def _compare(answers: dict[str, Answer], before: dict, after: dict) -> list[str]:
    """Whether everyone got the access the data gives them. People work meanwhile, so the data is
    read before and after the questions: an answer is right when it fits either reading."""
    problems = []
    for name, answer in answers.items():
        readings = [r[name] for r in (before, after) if name in r]
        if len(readings) < 2 and answer.refused:
            continue  # created or deleted just now
        disabled = [r[0] for r in readings]
        if answer.refused:
            if not (any(disabled) and answer.unknown):
                problems.append(f"{name} is refused: {answer.refused}")
            continue
        if all(disabled):
            problems.append(f"{name} is disabled but let in")
            continue
        for rid in {*answer.rights, *(rid for _, rights in readings for rid in rights)}:
            given = answer.rights.get(rid)
            possible = [rights.get(rid) for _, rights in readings]
            if given is None:
                if None not in possible:
                    problems.append(f"{name} lost access to {rid}")
            elif all(p is None for p in possible):
                problems.append(f"{name} got access to {rid} that nobody gave")
            elif not any(p is not None and p <= given for p in possible):
                problems.append(f"{name} has less access to {rid}: {sorted(given)}")
    return problems


def _read(config: Config, folder: Path) -> tuple[Authority, Store]:
    copy_data(config.data_dir, folder)
    copied = replace(config, data_dir=folder)
    store = Store(copied.db_path)
    return Authority(copied, store, TokenIssuer(copied)), store


def _sign_in(client: Client, name: str, password: str) -> None:
    """A whole sign-in, as an app does it."""
    started = client.auth.StartAuthSession(pb.StartAuthSessionRequest(client_state="update-check"), timeout=CALL_TIMEOUT)
    status, page = client.web("GET", f"/login?session={started.session_code}")
    if status != 200 or b"password" not in page:
        raise RuntimeError(f"the sign-in page answered {status}")
    status, body = client.web(
        "POST", "/api/sign-in", {"session": started.session_code, "username": name, "password": password}
    )
    if status != 200:
        raise RuntimeError(f"a sign-in with the right password answered {status}: {body[:200]!r}")
    done = client.auth.GetAuthSession(
        pb.GetAuthSessionRequest(session_code=started.session_code, client_state="update-check"), timeout=CALL_TIMEOUT
    )
    if done.user_token.user_id != name:
        raise RuntimeError("a finished sign-in gave no token")


def check(config: Config, expect_version: str | None = None, expect_key: str | None = None, sign_in: str | None = None, password: str = "") -> list[str]:
    """What is wrong with the running service; empty when all is well."""
    with tempfile.TemporaryDirectory(prefix="lore-auth-probe-") as tmp:
        known, store = _read(config, Path(tmp) / "before")
        client = Client(config)
        try:
            client.auth.HealthCheck(pb.HealthCheckRequest(), timeout=CALL_TIMEOUT)
            status, body = client.web("GET", "/health")
            if status != 200:
                return [f"/health answered {status}"]
            keys = json.loads(client.web("GET", "/jwks.json")[1])
            published = json.loads((config.data_dir / "jwks.json").read_text())
            changed = expect_key is not None and known.issuer.kid != expect_key
            if changed or keys != known.issuer.jwks or published != known.issuer.jwks:
                return ["the signing key is not the one the sign-ins were made with: everyone would be signed out"]
            before = _expected(known)
            answers = _ask(client, known)
            later, later_store = _read(config, Path(tmp) / "after")
            try:
                problems = _compare(answers, before, _expected(later))
            finally:
                later_store.close()
            if problems:
                return problems
            if config.admin_api:
                status, body = client.web("GET", "/.well-known/lore-admin")
                if status != 200 or json.loads(body).get("protocol") != "lore-admin":
                    return [f"the admin API answered {status}"]
                admin = next((u for u in store.list_users() if u.is_admin and not u.disabled), None)
                if expect_version and admin and "server-info" in json.loads(body)["features"]:
                    status, body = client.web("GET", "/api/v1/server", token=known.issuer.user_token(admin, check=True)[0])
                    running = json.loads(body).get("version")
                    if running != expect_version:
                        return [f"version {running} is running instead of {expect_version}"]
            if sign_in:
                _sign_in(client, sign_in, password)
            return []
        finally:
            client.close()
            store.close()


def main() -> None:
    p = argparse.ArgumentParser(prog="lore_auth_server.probe")
    p.add_argument("config", type=Path)
    p.add_argument("--expect-version")
    p.add_argument("--expect-key", help="ID of the signing key that has to be in use")
    p.add_argument("--sign-in", help="also sign in as this user; the password comes on stdin")
    p.add_argument("--wait", type=float, default=0, help="keep trying for this many seconds")
    args = p.parse_args()
    password = sys.stdin.readline().rstrip("\n") if args.sign_in else ""
    config = load_config(args.config)
    deadline = time.monotonic() + args.wait
    while True:
        try:
            problems = check(config, args.expect_version, args.expect_key, args.sign_in, password)
        except Exception as e:  # noqa: BLE001 - whatever is wrong is the answer
            problems = [f"{type(e).__name__}: {e.details() if isinstance(e, grpc.RpcError) else e}"]
        if not problems or time.monotonic() >= deadline:
            break
        time.sleep(1)
    print(json.dumps(problems))


if __name__ == "__main__":
    main()
