"""gRPC implementation of the Lore auth protocol: epic_urc.UrcAuthApi, ucs.auth.RebacApi and lore.user.v1."""

from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field

import grpc

from .config import Config
from .proto import auth_api_pb2 as pb
from .proto import auth_api_pb2_grpc as pb_grpc
from .proto import rebac_api_pb2 as rebac_pb
from .proto import rebac_api_pb2_grpc as rebac_grpc
from .proto import user_api_pb2 as user_pb
from .proto import user_api_pb2_grpc as user_grpc
from .store import ALL_REPOSITORIES, GUEST_NAME, WRITE, ConflictError, Link, Repository, Store, User, api_key_id
from .tokens import TokenError, TokenIssuer

log = logging.getLogger(__name__)

# Actions understood by loreserver. Any of them lets a user read the repository;
# `write` is needed to push, create branches, lock files and set metadata;
# `push-protected` to push to a protected branch; the rest unlock privileged operations.
READ_ACTIONS = ["read"]
# Someone without an account. Not in the database: there is no password to try and nothing to grant.
GUEST = User(GUEST_NAME, "Guest", False, False)
USER_ACTIONS = ["read", "write"]
# What the creator of a repository has besides: Lore lets its `owner` change the list of files that can't be
# merged, protect branches and release other people's locks. Renaming and deleting are asked of this service.
OWNER = "owner"
ADMIN_ACTIONS = ["read", "write", "push-protected", "admin", "owner", "migrate", "obliterate"]


@dataclass
class LoginSession:
    client_state: str
    created_at: float
    user: User | None = None
    # Who gave the right password and still has to choose their own, and the secret of the form that asks for it.
    waiting: User | None = None
    ticket: str = ""


@dataclass
class LoginSessions:
    """Browser login sessions, kept in memory. A session lives for a few minutes."""

    ttl_seconds: int
    _sessions: dict[str, LoginSession] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self, client_state: str) -> str:
        code = secrets.token_urlsafe(24)
        with self._lock:
            self._expire()
            self._sessions[code] = LoginSession(client_state, time.time())
        return code

    def exists(self, code: str) -> bool:
        with self._lock:
            self._expire()
            session = self._sessions.get(code)
            return session is not None and session.user is None

    def complete(self, code: str, user: User) -> bool:
        with self._lock:
            self._expire()
            session = self._sessions.get(code)
            if session is None or session.user is not None:
                return False
            session.user = user
            return True

    def ask_password(self, code: str, user: User) -> str | None:
        """`user` gave the right password, an issued one: the secret with which their own may follow."""
        with self._lock:
            self._expire()
            session = self._sessions.get(code)
            if session is None or session.user is not None:
                return None
            session.waiting, session.ticket = user, secrets.token_urlsafe(24)
            return session.ticket

    def asked(self, code: str, ticket: str) -> User | None:
        """Who the form with this secret was shown to."""
        with self._lock:
            self._expire()
            session = self._sessions.get(code)
            if session is None or session.user is not None or session.waiting is None:
                return None
            return session.waiting if hmac.compare_digest(session.ticket.encode(), ticket.encode()) else None

    def extend(self, code: str) -> None:
        """Gives a session its full time again, so that it does not end between two steps of a sign-in."""
        with self._lock:
            if code in self._sessions:
                self._sessions[code].created_at = time.time()

    def take(self, code: str, client_state: str) -> User | None:
        """The signed-in user of a completed session; the session is consumed."""
        with self._lock:
            self._expire()
            session = self._sessions.get(code)
            if session is None or session.client_state != client_state or session.user is None:
                return None
            del self._sessions[code]
            return session.user

    def _expire(self) -> None:
        deadline = time.time() - self.ttl_seconds
        for code in [c for c, s in self._sessions.items() if s.created_at < deadline]:
            del self._sessions[code]


class Authority:
    """Shared state and access rules used by the gRPC services and the login page."""

    def __init__(self, config: Config, store: Store, issuer: TokenIssuer):
        self.config = config
        self.store = store
        self.issuer = issuer
        self.sessions = LoginSessions(config.login_session_ttl_minutes * 60)

    def rules(self) -> dict[str, str]:
        """The rules in force; the configuration file gives a rule its value until one is set."""
        return self.store.rules({"repositoryCreate": self.config.repository_create})

    def guests(self) -> bool:
        """Whether someone without an account is let in: the rule allows it and there is something to
        read. An account of that name, made before it was kept for guests, keeps them out."""
        return (self.rules()["publicRepositories"] == "allowed" and self.store.get_user(GUEST_NAME) is None
                and any(r.visibility == "public" for r in self.store.list_repositories()))

    def get_user(self, name: str) -> User | None:
        """The user a token names. A guest has no account and is known only while guests are let in."""
        user = self.store.get_user(name)
        return GUEST if user is None and name == GUEST_NAME and self.guests() else user

    def user_of(self, claims: dict) -> User | None:
        """The user of a verified token, or None when they are gone or this sign-in has been ended."""
        user = self.get_user(str(claims.get("sub", "")))
        if user is None or user is GUEST:
            return user
        sign_in, stamp, key_id = self.sign_in_id(claims), str(claims.get("stamp", "")), str(claims.get("key", ""))
        if not self.store.sign_in_counts(user, sign_in, stamp, key_id):
            return None
        if sign_in and "resources" not in claims and "check" not in claims and not self.store.knows_sign_in(sign_in):
            # Made before sign-ins were kept. Tokens without a stamp, older still, don't say how.
            method = "key" if key_id else "password" if stamp else ""
            self.store.add_sign_in(user, sign_in, stamp, method, key_id, int(claims.get("iat", 0)), int(claims["exp"]))
        return user

    @staticmethod
    def sign_in_id(claims: dict) -> str:
        """The sign-in a verified token belongs to: its own ID, or for repository access the one it was made with."""
        return str(claims.get("sign_in") or claims.get("jti", ""))

    def opens(self, user: User, repository: Repository | None) -> bool:
        """Whether `repository` is open for `user` to read without a grant."""
        if repository is None or repository.visibility == "closed":
            return False
        if repository.visibility == "public":
            return self.rules()["publicRepositories"] == "allowed"
        return user is not GUEST

    def visibilities(self, user: User, repository: Repository | None) -> list[str]:
        """What `user` may set the visibility of `repository` to: its creator opens it to the people
        of the server (as the rule about sharing lets them), only an administrator to everyone."""
        if not self.may_manage(user, repository, "repositoryShare"):
            return []
        public = user.is_admin and self.rules()["publicRepositories"] == "allowed"
        return ["closed", "server", *(["public"] if public else [])]

    def may_create(self, user: User) -> bool:
        if user is GUEST:
            return False
        return user.is_admin or self.rules()["repositoryCreate"] == "everyone"

    def may_manage(self, user: User, repository: Repository | None, rule: str) -> bool:
        """Whether `user` may do what `rule` is about to `repository`: administrators always, its creator by the rule."""
        if user.is_admin:
            return True
        return repository is not None and user is not GUEST and repository.creator == user.name and self.rules()[rule] != "admins"

    def may_transfer(self, user: User, repository: Repository | None) -> bool:
        """Whether `user` may make someone else the creator. It is managing the repository and giving
        access to it at once, so both rules have to let creators."""
        return all(self.may_manage(user, repository, rule) for rule in ("repositoryManage", "repositoryShare"))

    def may_share(self, user: User, repository: Repository | None) -> bool:
        """Whether `user` may give someone access to `repository`: as `may_manage`, and by the rule
        everyone who may write to it. Taking access away stays with the creator and administrators."""
        if self.may_manage(user, repository, "repositoryShare"):
            return True
        if repository is None or self.rules()["repositoryShare"] != "members":
            return False
        return WRITE in (self.permissions(user, repository.resource_id) or [])

    def may_invite(self, user: User, repository: Repository | None = None) -> bool:
        """Whether `user` may invite a new person: administrators always; by the rule everyone, to a
        repository they may give access to (without `repository`: to some)."""
        if user.is_admin:
            return True
        if user is GUEST:
            return False
        if self.rules()["userInvite"] != "everyone":
            return False
        return repository is None or self.may_share(user, repository)

    def link_works(self, link: Link | None) -> bool:
        """Whether a link can still be used. An invitation is worth what its author may do now: one
        from a blocked person, or to a repository they no longer share, does nothing."""
        if link is None or not link.open:
            return False
        if link.kind == "password":
            user = self.store.get_user(link.user or "")
            return user is not None and not user.disabled
        repository = None
        if link.resource_id and link.resource_id != ALL_REPOSITORIES:
            repository = self.store.get_repository(link.resource_id)
            if repository is None:
                return False
        if link.created_by is None:
            return True
        author = self.store.get_user(link.created_by)
        if author is None or author.disabled:
            return False
        return author.is_admin or (repository is not None and not link.is_admin and not link.push_protected
                                   and self.may_invite(author, repository))

    def refusal(self, rule: str, who: str, action: str) -> str:
        """Why `rule` refuses `action`; a hidden rule is not told."""
        if rule in self.store.hidden_rules():
            return f"you may not {action}: ask an administrator"
        return f"only {who} may {action}"

    def login_url(self, session_code: str) -> str:
        return f"{self.config.public_web_url}/login?session={session_code}"

    def permissions(self, user: User, resource_id: str) -> list[str] | None:
        """Actions `user` may perform on `resource_id`, or None when it has no access."""
        if user.disabled:
            return None
        if user.is_admin:
            return list(ADMIN_ACTIONS)
        # A grant to the repository and one to every repository add up: the wider access wins.
        grants = [g for g in self.store.grant_details(user.name) if g.resource_id in (ALL_REPOSITORIES, resource_id)]
        creator, opened = False, False
        if resource_id != ALL_REPOSITORIES:
            repository = self.store.get_repository(resource_id)
            creator = repository is not None and repository.creator == user.name and user is not GUEST
            opened = self.opens(user, repository)
        if not grants and not creator:
            return list(READ_ACTIONS) if opened else None
        # The creator of a repository always writes to it.
        writes = creator or any(g.access == WRITE for g in grants)
        if not writes:
            return list(READ_ACTIONS)
        protected = any(g.push_protected for g in grants if g.access == WRITE)
        return [*USER_ACTIONS, *(["push-protected"] if protected else []), *([OWNER] if creator else [])]

    def visible_repositories(self, user: User) -> list[str]:
        known = [r.resource_id for r in self.store.list_repositories()]
        return [rid for rid in known if self.permissions(user, rid) is not None]

    def user_from_context(self, context: grpc.ServicerContext) -> User:
        """The user behind the request's `authorization` header, or abort UNAUTHENTICATED."""
        return self.sign_in_from_context(context)[0]

    def sign_in_from_context(self, context: grpc.ServicerContext) -> tuple[User, dict]:
        """As `user_from_context`, with the claims of the token."""
        header = dict(context.invocation_metadata()).get("authorization", "")
        token = header[7:] if header.lower().startswith("bearer ") else header
        if not token:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "authorization header required")
        try:
            claims = self.issuer.verify(token)
        except TokenError as e:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, str(e))
        user = self.user_of(claims)
        if user is None or user.disabled:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "unknown or disabled user, or this sign-in was ended")
        return user, claims

    def member_from_context(self, context: grpc.ServicerContext) -> User:
        """As `user_from_context`, but not a guest: they see the names in the history, and look nobody up."""
        user = self.user_from_context(context)
        if user is GUEST:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "sign in with an account")
        return user

    def user_token_message(self, user: User, key_id: str = "") -> pb.UserToken:
        token_id = uuid.uuid4().hex
        token, expires_at = self.issuer.user_token(user, key_id, token_id)
        if user is not GUEST:
            self.store.add_sign_in(user, token_id, user.stamp, "key" if key_id else "password", key_id, int(time.time()), expires_at)
        return pb.UserToken(user_token=token, expires_at=expires_at, user_id=user.name, user_name=user.display_name)


class UrcAuthApi(pb_grpc.UrcAuthApiServicer):
    def __init__(self, authority: Authority):
        self.a = authority

    def HealthCheck(self, request, context):
        return pb.HealthCheckResponse(status="ok")

    # Interactive (browser) login: the client starts a session, opens the
    # login URL and polls GetAuthSession until the user has signed in.

    def StartAuthSession(self, request, context):
        if not request.client_state:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "client_state required")
        code = self.a.sessions.start(request.client_state)
        return pb.StartAuthSessionResponse(session_code=code, login_url=self.a.login_url(code))

    def GetAuthSession(self, request, context):
        user = self.a.sessions.take(request.session_code, request.client_state)
        if user is None:
            return pb.GetAuthSessionResponse()
        log.info("user %s signed in via browser", user.name)
        return pb.GetAuthSessionResponse(user_token=self.a.user_token_message(user))

    def RefreshAuthSession(self, request, context):
        context.abort(grpc.StatusCode.UNIMPLEMENTED, "sign in again when the token expires")

    # Non-interactive login: `lore auth login --token-type api-key --token <key>`, and without an
    # account, to read public repositories: `lore auth login --token-type guest --token guest`.

    def ExchangeExternalTokenForUserToken(self, request, context):
        if request.token_type == GUEST_NAME:
            if not self.a.guests():
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "this server has no public repositories")
            return pb.ExchangeExternalTokenForUserTokenResponse(user_token=self.a.user_token_message(GUEST))
        if request.token_type not in ("api-key", "api_key", "apikey"):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"unsupported token type {request.token_type!r}")
        return pb.ExchangeExternalTokenForUserTokenResponse(user_token=self._user_for_key(request.external_token, context))

    def ExchangeAPIKeyForUserToken(self, request, context):
        return pb.ExchangeAPIKeyForUserTokenResponse(user_token=self._user_for_key(request.api_key, context))

    def _user_for_key(self, key: str, context) -> pb.UserToken:
        user = self.a.store.user_for_api_key(key)
        if user is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid API key")
        log.info("user %s signed in with an API key", user.name)
        return self.a.user_token_message(user, api_key_id(key))

    # Authorization: the client trades its user token for a short-lived token
    # that lists the repositories it may access; loreserver checks that list.

    def ExchangeUserTokenForMultiresourceToken(self, request, context):
        user, claims = self.a.sign_in_from_context(context)
        resources = []
        for resource_id in request.resource_id:
            actions = self.a.permissions(user, resource_id)
            if actions is not None:
                resources.append({"resource_id": resource_id, "permission": actions})
        if not resources:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "no access to the requested repositories")
        token, expires_at = self.a.issuer.access_token(user, resources, str(claims.get("key", "")), self.a.sign_in_id(claims))
        return pb.ExchangeUserTokenForMultiresourceTokenResponse(
            token=pb.UserToken(user_token=token, expires_at=expires_at, user_id=user.name, user_name=user.display_name)
        )

    def CheckUserPermission(self, request, context):
        caller = self.a.user_from_context(context)
        user = caller
        if request.HasField("target_user") and request.target_user.user_token:
            try:
                claims = self.a.issuer.verify(request.target_user.user_token)
            except TokenError as e:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, str(e))
            user = self.a.user_of(claims) or caller
        allowed, denied = [], []
        for resource_id in request.resource_id:
            actions = self.a.permissions(user, resource_id)
            if actions is None:
                denied.append(pb.ResourcePermission(resource_id=resource_id))
            else:
                allowed.append(pb.ResourcePermission(resource_id=resource_id, permission=actions))
        return pb.CheckUserPermissionResponse(allowed_resource_permission=allowed, denied_resource_permission=denied)

    def LookupUserPermissions(self, request, context):
        user = self.a.user_from_context(context)
        prefix = request.resource_filter or ""
        result = [
            pb.ResourcePermission(resource_id=rid, permission=self.a.permissions(user, rid))
            for rid in self.a.visible_repositories(user)
            if rid.startswith(prefix)
        ]
        return pb.LookupUserPermissionsResponse(resource_permission=result)

    # User metadata, used by clients to show display names.

    def VerifyUser(self, request, context):
        self.a.user_from_context(context)
        try:
            claims = self.a.issuer.verify(request.target_user.user_token)
        except TokenError as e:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, str(e))
        user = self.a.user_of(claims)
        if user is None:
            context.abort(grpc.StatusCode.NOT_FOUND, "unknown user")
        return pb.VerifyUserResponse(user_info=pb.UserInfo(user_id=user.name, display_name=user.display_name))

    def GetUserInfo(self, request, context):
        self.a.user_from_context(context)
        infos = []
        for user_id in request.user_id:
            user = self.a.store.get_user(user_id)
            if user:
                infos.append(pb.UserInfo(user_id=user.name, display_name=user.display_name))
        return pb.GetUserInfoResponse(user_info=infos)

    def GetUserId(self, request, context):
        self.a.member_from_context(context)
        wanted = request.user_display_name
        for user in self.a.store.list_users():
            if wanted in (user.name, user.display_name):
                return pb.GetUserIdResponse(user_info=pb.UserInfo(user_id=user.name, display_name=user.display_name))
        context.abort(grpc.StatusCode.NOT_FOUND, "unknown user")

    def GetProviderUserId(self, request, context):
        self.a.user_from_context(context)
        return pb.GetProviderUserIdResponse(user_id=request.user_id, provider_user_id=request.user_id)


class Registry:
    """The repositories loreserver reports, shared by both protocols it may report them with."""

    def __init__(self, authority: Authority):
        self.a = authority

    def _who(self, action: str) -> str:
        who = "the creator or an administrator" if self.a.rules()["repositoryManage"] == "creator" else "administrators"
        return self.a.refusal("repositoryManage", who, action)

    def _create(self, user: User, resource_id: str, name: str, context) -> None:
        if not self.a.may_create(user):
            why = self.a.refusal("repositoryCreate", "administrators", "create repositories")
            context.abort(grpc.StatusCode.PERMISSION_DENIED, why)
        self.a.store.add_repository(resource_id, name, creator=user.name)
        log.info("user %s created repository %s (%s)", user.name, name, resource_id)

    def _delete(self, user: User, resource_id: str, context) -> None:
        repository = self.a.store.get_repository(resource_id)
        if not self.a.may_manage(user, repository, "repositoryManage"):
            context.abort(grpc.StatusCode.PERMISSION_DENIED, self._who("delete"))
        self.a.store.remove_repository(resource_id)
        log.info("user %s deleted repository %s", user.name, resource_id)


class RebacApi(Registry, rebac_grpc.RebacApiServicer):
    """loreserver registers repositories here when it is given only `auth_url`."""

    def CreateResource(self, request, context):
        user = self.a.user_from_context(context)
        if self.a.store.get_repository(request.resource_id):
            context.abort(grpc.StatusCode.ALREADY_EXISTS, "repository already registered")
        self._create(user, request.resource_id, request.resource_name, context)
        return rebac_pb.CreateResourceResponse()

    def DeleteResource(self, request, context):
        self._delete(self.a.user_from_context(context), request.resource_id, context)
        return rebac_pb.DeleteResourceResponse()


class RepositoryRegistryService(Registry, user_grpc.RepositoryRegistryServiceServicer):
    """loreserver registers, renames and lists repositories here when it is given `user_url`."""

    @staticmethod
    def _resource_id(repository_id: bytes, context) -> str:
        if len(repository_id) != 16:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "a repository ID is 16 bytes")
        return f"urc-{repository_id.hex()}"

    def RepositoryList(self, request, context):
        user = self.a.user_from_context(context)
        for resource_id in self.a.visible_repositories(user):
            permission = self.a.permissions(user, resource_id)
            if permission is not None:
                yield user_pb.RepositoryListResponse(id=bytes.fromhex(resource_id[4:]), permission=permission)

    def RepositoryRegister(self, request, context):
        user = self.a.user_from_context(context)
        resource_id = self._resource_id(request.id, context)
        existing = self.a.store.get_repository(resource_id)
        if existing is None:
            self._create(user, resource_id, request.name, context)
        elif existing.name != request.name:
            context.abort(grpc.StatusCode.ALREADY_EXISTS, "repository registered under another name")
        elif self.a.permissions(user, resource_id) is None:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "no access to this repository")
        return user_pb.RepositoryRegisterResponse()

    def RepositoryUnregister(self, request, context):
        user = self.a.user_from_context(context)
        self._delete(user, self._resource_id(request.id, context), context)
        return user_pb.RepositoryUnregisterResponse()

    def RepositoryRename(self, request, context):
        user = self.a.user_from_context(context)
        resource_id = self._resource_id(request.id, context)
        repository = self.a.store.get_repository(resource_id)
        if not self.a.may_manage(user, repository, "repositoryManage"):
            context.abort(grpc.StatusCode.PERMISSION_DENIED, self._who("rename"))
        if repository is None:
            context.abort(grpc.StatusCode.NOT_FOUND, "unknown repository")
        if not request.name:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "a repository name is required")
        try:
            self.a.store.rename_repository(resource_id, request.name)
        except ConflictError as e:
            context.abort(grpc.StatusCode.ALREADY_EXISTS, str(e))
        if repository.name != request.name:
            log.info("user %s renamed repository %s to %s (%s)", user.name, repository.name, request.name, resource_id)
        return user_pb.RepositoryRenameResponse()


class UserService(user_grpc.UserServiceServicer):
    """The user directory of clients: they ask it instead of UrcAuthApi once the server advertises `user_url`."""

    def __init__(self, authority: Authority):
        self.a = authority

    @staticmethod
    def _message(user: User) -> user_pb.User:
        return user_pb.User(id=user.name, display_name=user.display_name, username=user.name)

    def UserGet(self, request, context):
        self.a.user_from_context(context)
        found = [self.a.store.get_user(user_id) for user_id in request.id]
        return user_pb.UserGetResponse(user=[self._message(u) for u in found if u])

    def UserFind(self, request, context):
        self.a.member_from_context(context)
        if request.WhichOneof("query") == "username":
            user = self.a.store.get_user(request.username)
            found = [user] if user else []
        else:
            found = [u for u in self.a.store.list_users() if u.display_name == request.display_name]
        return user_pb.UserFindResponse(user=[self._message(u) for u in found])


def add_services(authority: Authority, server: grpc.Server) -> None:
    """Everything a Lore server or client may ask this service, on one listener."""
    pb_grpc.add_UrcAuthApiServicer_to_server(UrcAuthApi(authority), server)
    rebac_grpc.add_RebacApiServicer_to_server(RebacApi(authority), server)
    user_grpc.add_UserServiceServicer_to_server(UserService(authority), server)
    user_grpc.add_RepositoryRegistryServiceServicer_to_server(RepositoryRegistryService(authority), server)
