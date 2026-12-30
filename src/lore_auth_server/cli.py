"""Command line: run the server and manage users, repositories and grants."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import threading
import time
from concurrent import futures
from pathlib import Path

import grpc

from . import __version__, mail
from .config import DEFAULT_CONFIG_PATH, Config, load_config
from .service import Authority, add_services
from .store import MIN_PASSWORD_LENGTH, RULES, VISIBILITIES, NotFoundError, Store
from .tokens import TokenIssuer
from .web import start_web_server

log = logging.getLogger("lore_auth_server")


def _jwks_path(config: Config) -> Path:
    return config.data_dir / "jwks.json"


def serve(config: Config) -> None:
    if config.mail_problem:
        log.error("no letters will be sent: %s", config.mail_problem)
    store = Store(config.db_path)
    issuer = TokenIssuer(config)
    authority = Authority(config, store, issuer)

    # loreserver reads the public key from this file ([server.auth.jwk] endpoint = "file://...").
    jwks = _jwks_path(config)
    jwks.write_text(json.dumps(issuer.jwks))
    os.chmod(jwks, 0o644)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
    add_services(authority, server)
    if config.tls_cert:
        credentials = grpc.ssl_server_credentials(
            [(Path(config.tls_key).read_bytes(), Path(config.tls_cert).read_bytes())]
        )
        server.add_secure_port(config.grpc_listen, credentials)
    else:
        server.add_insecure_port(config.grpc_listen)
    server.start()
    log.info("gRPC listener on %s (%s)", config.grpc_listen, "tls" if config.tls_cert else "plain text")
    web = start_web_server(authority)
    log.info("advertised auth_url: %s", config.public_grpc_url)

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    log.info("shutting down")
    web.shutdown()
    server.stop(grace=5).wait()


def _read_password(args) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise SystemExit("passwords do not match")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise SystemExit(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    return password


def _when(seconds: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(seconds))


def lore_config_snippet(config: Config) -> str:
    return f"""# Add to the loreserver config (for example /etc/lore/config/local.toml)
# and restart loreserver. Remove resource_claim if it is present.

[server.auth]
jwt_issuer = "{config.issuer}"
jwt_audience = {json.dumps(config.audience)}

[server.auth.jwk]
endpoint = "file://{_jwks_path(config).as_posix()}"

[environment.endpoint]
auth_url = "{config.public_grpc_url}"
# Lets repositories be renamed (loreserver 0.15 or later).
user_url = "{config.public_grpc_url}"
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lore-auth-server", description="Minimal user/password auth service for Lore.")
    p.add_argument("--config", type=Path, default=Path(os.environ.get("LORE_AUTH_CONFIG", DEFAULT_CONFIG_PATH)))
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("serve", help="run the service")
    sub.add_parser("lore-config", help="print the loreserver configuration for this service")

    user = sub.add_parser("user", help="manage users").add_subparsers(dest="action", required=True)
    add = user.add_parser("add", help="create a user")
    add.add_argument("name")
    add.add_argument("--display-name", default="")
    add.add_argument("--admin", action="store_true", help="full access to all repositories")
    add.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    must_change = "the person has to choose their own password when they first sign in with this one"
    add.add_argument("--must-change", action="store_true", help=must_change)
    pw = user.add_parser("passwd", help="change a password")
    pw.add_argument("name")
    pw.add_argument("--password-stdin", action="store_true")
    pw.add_argument("--must-change", action="store_true", help=must_change)
    for name, help_text in (("remove", "delete a user"), ("disable", "block sign-in"), ("enable", "allow sign-in"),
                            ("make-admin", "grant administrator rights"), ("drop-admin", "revoke administrator rights"),
                            ("show-admin", "list an administrator to every user"),
                            ("hide-admin", "list an administrator only where they work")):
        user.add_parser(name, help=help_text).add_argument("name")
    user.add_parser("sign-ins", help="when and how a user signed in, and which sign-ins still work").add_argument("name")
    out = user.add_parser("sign-out", help="end every sign-in, or one of them")
    out.add_argument("name")
    out.add_argument("id", nargs="?", help="only this one, as `user sign-ins` shows it")
    user.add_parser("list", help="list users and their grants")
    user.add_parser("password-link", help="print a one-time link to set a new password").add_argument("name")

    invite = sub.add_parser("invite", help="one-time links with which people make their accounts").add_subparsers(dest="action", required=True)
    inew = invite.add_parser("create", help="print a new invitation link")
    inew.add_argument("repository", nargs="?", help="repository name, 32-character ID, or * for all repositories")
    inew.add_argument("--read-only", action="store_true")
    inew.add_argument("--admin", action="store_true", help="the invited person becomes an administrator")
    invite.add_parser("list", help="list the invitations nobody has used")
    invite.add_parser("remove", help="withdraw an invitation").add_argument("id")
    sub.add_parser("mail-test", help="send a letter to try the mail settings").add_argument("address")

    grant = sub.add_parser("grant", help="give a user access to a repository, or change it")
    grant.add_argument("user")
    grant.add_argument("repository", help="repository name, 32-character ID, or * for all repositories")
    grant.add_argument("--read-only", action="store_true", help="clone and get changes only: no push, branches or locks")
    grant.add_argument("--push-protected", action="store_true", help="may also push to protected branches")
    revoke = sub.add_parser("revoke", help="take access away")
    revoke.add_argument("user")
    revoke.add_argument("repository")

    repo = sub.add_parser("repo", help="manage known repositories").add_subparsers(dest="action", required=True)
    repo.add_parser("list", help="list repositories")
    radd = repo.add_parser("add", help="register a repository created before this service was enabled")
    radd.add_argument("id", help="repository ID, as shown by `lore repository list`")
    radd.add_argument("name")
    rvis = repo.add_parser("visibility", help="who reads a repository without a grant: nobody, everyone signed in, or anyone at all")
    rvis.add_argument("repository")
    rvis.add_argument("value", choices=VISIBILITIES)
    rtr = repo.add_parser("transfer", help="make another user the creator; the previous one keeps write access")
    rtr.add_argument("repository")
    rtr.add_argument("user")
    rrm = repo.add_parser("remove", help="forget a repository")
    rrm.add_argument("repository")

    srv = sub.add_parser("server", help="Lore servers that use this service").add_subparsers(dest="action", required=True)
    srv.add_parser("list", help="list servers")
    sadd = srv.add_parser("add", help="add a server, so that clients find its repositories")
    sadd.add_argument("url", help="server address, e.g. lore://lore.example.com:41337")
    sadd.add_argument("--label", default="")
    srv.add_parser("remove", help="forget a server").add_argument("url")

    rules = sub.add_parser("rules", help="who may create, share and delete repositories").add_subparsers(dest="action", required=True)
    rules.add_parser("list", help="list the rules")
    rset = rules.add_parser("set", help="change a rule")
    rset.add_argument("name", choices=RULES)
    rset.add_argument("value")
    for name, help_text in (("hide", "don't tell a rule to users who aren't administrators"), ("show", "tell it again")):
        rules.add_parser(name, help=help_text).add_argument("name", choices=RULES)

    for name, help_text in (("update", "update the installed service, checked on a copy of its data first (Linux, as root)"),
                            ("rollback", "go back to the version before the last update (Linux, as root)")):
        up = sub.add_parser(name, help=help_text)
        up.add_argument("--service", default="lore-auth-server", help="systemd service to update")
        up.add_argument("--check", action="store_true", help="only check on a copy of the data, change nothing")
        if name == "update":
            up.add_argument("version", nargs="?", help="version to install (the latest one by default)")
            up.add_argument("--from", dest="source", help="install this package (a file, folder or URL) instead")

    key = sub.add_parser("apikey", help="API keys for scripts and CI").add_subparsers(dest="action", required=True)
    kc = key.add_parser("create", help="create an API key (printed once)")
    kc.add_argument("user")
    kc.add_argument("--label", default="")
    key.add_parser("list", help="list a user's API keys").add_argument("user")
    key.add_parser("revoke", help="delete all API keys of a user").add_argument("user")
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=os.environ.get("LORE_AUTH_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    if args.cmd in ("update", "rollback"):
        # The service's own unit says which configuration it uses.
        from .update import run

        raise SystemExit(run(args))
    config = load_config(args.config)

    if args.cmd == "serve":
        serve(config)
        return
    if args.cmd == "lore-config":
        print(lore_config_snippet(config))
        return

    store = Store(config.db_path)
    try:
        _admin_command(args, store, config)
    except ValueError as e:
        raise SystemExit(f"error: {e}") from None


def _admin_command(args, store: Store, config: Config) -> None:
    if args.cmd == "user":
        if args.action == "add":
            store.add_user(args.name, _read_password(args), args.display_name, args.admin, issued=args.must_change)
            print(f"user {args.name} created")
        elif args.action == "passwd":
            store.set_password(args.name, _read_password(args), issued=args.must_change)
            print("password changed")
        elif args.action == "password-link":
            if store.get_user(args.name) is None:
                raise NotFoundError(f"no such user: {args.name}")
            _, token = store.create_link("password", config.password_link_ttl_hours * 3600, user_name=args.name)
            print(f"{config.public_web_url}/password/{token}")
        elif args.action == "remove":
            store.remove_user(args.name)
            print(f"user {args.name} removed")
        elif args.action in ("disable", "enable"):
            store.set_disabled(args.name, args.action == "disable")
            print(f"user {args.name} {args.action}d")
        elif args.action == "sign-out":
            if args.id:
                store.end_sign_in(args.name, args.id)
                print("sign-in ended")
            else:
                store.end_sign_ins(args.name)
                print(f"every sign-in of {args.name} ended")
        elif args.action == "sign-ins":
            user = store.get_user(args.name)
            if user is None:
                raise NotFoundError(f"no such user: {args.name}")
            print(f"last sign-in: {_when(user.last_sign_in) if user.last_sign_in else 'not known'}")
            for s in store.sign_ins(args.name):
                how = f"key {s.key_label}".rstrip() if s.method == "key" else s.method or "-"
                print(f"{s.id}  {_when(s.created_at)}  until {_when(s.expires_at)}  {how}")
        elif args.action in ("make-admin", "drop-admin"):
            store.set_admin(args.name, args.action == "make-admin")
            print("done")
        elif args.action in ("show-admin", "hide-admin"):
            store.set_visible_to_users(args.name, args.action == "show-admin")
            print("done")
        elif args.action == "list":
            names = {r.resource_id: r.name for r in store.list_repositories()}
            for u in store.list_users():
                flags = ", ".join(f for f, on in (("admin", u.is_admin), ("listed", u.is_admin and u.visible_to_users),
                                                   ("disabled", u.disabled), ("must change password", u.password_issued)) if on)
                grants = [
                    ("all" if g.resource_id == "urc-*" else names.get(g.resource_id, g.resource_id))
                    + (" (read)" if g.access == "read" else " (+protected)" if g.push_protected else "")
                    for g in store.grant_details(u.name)
                ]
                print(f"{u.name:<20} {flags:<16} {', '.join(grants) or '-'}")
    elif args.cmd == "invite":
        if args.action == "create":
            resource = store.resolve_repository(args.repository) if args.repository else ""
            _, token = store.create_link("invite", config.invitation_ttl_days * 86400, resource_id=resource,
                                         access="read" if args.read_only else "write", is_admin=int(args.admin))
            print(f"{config.public_web_url}/invite/{token}")
        elif args.action == "list":
            names = {r.resource_id: r.name for r in store.list_repositories()}
            for i in store.invitations():
                state = "waits" if i.open else "expired"
                print(f"{i.id}  {state:<8} by {i.created_by or '-':<16} {names.get(i.resource_id, i.resource_id) or '-':<24} {i.email}")
        elif args.action == "remove":
            store.remove_invitation(args.id)
            print("done")
    elif args.cmd == "mail-test":
        if config.mail is None:
            raise SystemExit(f"error: {config.mail_problem or 'no [mail] section in the configuration'}")
        try:
            mail.send(config.mail, args.address, "Lore sign-in service", "Letters from this service arrive.\n")
        except mail.MailError as e:
            raise SystemExit(f"error: {e}") from None
        print(f"sent to {args.address}")
    elif args.cmd in ("grant", "revoke"):
        resource = store.resolve_repository(args.repository)
        if args.cmd == "grant":
            if args.read_only and args.push_protected:
                raise SystemExit("--push-protected needs write access: drop --read-only")
            store.grant(args.user, resource, "read" if args.read_only else "write", args.push_protected)
        else:
            store.revoke(args.user, resource)
        print("done")
    elif args.cmd == "repo":
        if args.action == "list":
            for r in store.list_repositories():
                print(f"{r.name:<30} {r.resource_id[4:]}  creator: {r.creator or '-':<16} {r.visibility}")
        elif args.action == "add":
            resource = store.resolve_repository(args.id)
            store.add_repository(resource, args.name)
            print(f"repository {args.name} registered")
        elif args.action == "transfer":
            previous = store.transfer_repository(store.resolve_repository(args.repository), args.user)
            print(f"{args.user} is the creator now" + (f"; {previous} keeps write access" if previous not in ("", args.user) else ""))
        elif args.action == "visibility":
            store.set_visibility(store.resolve_repository(args.repository), args.value)
            if args.value == "public" and store.rules()["publicRepositories"] != "allowed":
                print("saved, but closed until you allow it: rules set publicRepositories allowed")
            else:
                print("done")
        elif args.action == "remove":
            store.remove_repository(store.resolve_repository(args.repository))
            print("done")
    elif args.cmd == "server":
        if args.action == "list":
            for s in store.list_servers():
                print(f"{s.url:<40} {s.label}")
        elif args.action == "add":
            print(f"server {store.add_server(args.url, args.label).url} added")
        elif args.action == "remove":
            store.remove_server(args.url)
            print("done")
    elif args.cmd == "rules":
        if args.action == "set":
            store.set_rules({args.name: args.value})
        elif args.action in ("hide", "show"):
            others = [name for name in store.hidden_rules() if name != args.name]
            store.set_hidden_rules([*others, args.name] if args.action == "hide" else others)
        hidden = store.hidden_rules()
        for name, value in store.rules({"repositoryCreate": config.repository_create}).items():
            print(f"{name:<18} {value:<10} (one of: {', '.join(RULES[name])}){'  hidden from users' if name in hidden else ''}")
    elif args.cmd == "apikey":
        if args.action == "create":
            print(store.create_api_key(args.user, args.label))
        elif args.action == "list":
            for prefix, label, created in store.list_api_keys(args.user):
                print(f"{prefix}...  {label}  created {created}")
        elif args.action == "revoke":
            print(f"{store.revoke_api_keys(args.user)} key(s) revoked")
