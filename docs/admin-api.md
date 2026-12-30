# Lore admin API, version 1

An open HTTPS JSON protocol for managing the users and repository access of a Lore auth service remotely. [lore-auth-server](../README.md) implements it. Other auth services for Lore may implement it too.

- [Purpose](#purpose)
- [The API is optional](#the-api-is-optional)
- [Conventions](#conventions)
- [Locating the API](#locating-the-api)
- [Discovery](#discovery)
- [Authentication](#authentication)
- [Errors](#errors)
- [Endpoints](#endpoints): [me](#get-me), [users](#users), [grants](#grants), [repositories](#repositories), [API keys](#api-keys), [servers](#servers), [rules](#rules), [invitations](#invitations), [password links](#password-links), [server information](#server-information)
- [Versioning](#versioning)
- [Security considerations](#security-considerations)
- [Notes on lore-auth-server](#notes-on-lore-auth-server)

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## Purpose

Lore servers delegate sign-in and permission checks to an external auth service through the `UrcAuthApi` gRPC protocol. That protocol covers signing in and checking access, but not administration: there is no standard way to create users, reset passwords or give someone access to a repository. Each auth service has its own tools, usually a command line on the server host.

This protocol fills that gap, so that a GUI client can offer the same administration screens for any auth service that implements it. It covers:

- **users**: list, create, change, disable, delete, set passwords;
- **grants**: which user may access which repository;
- **repositories**: the repositories the auth service knows;
- **API keys**: keys for scripts and CI.
- **servers**: the Lore servers that use the auth service, so that a client finds every repository after one sign-in. Teams may run a Lore server per project behind one auth service, and the auth service knows repositories but not where they live.

## The API is optional

- An auth service doesn't have to implement this API, and an administrator may turn it off.
- A client MUST keep working without it. When [discovery](#discovery) fails for any reason (no answer, an HTTP error, a body that isn't the expected JSON, another `protocol`, or a `version` the client doesn't support), the client hides its administration features.
- A server MAY implement only some features. The discovery document lists them, and the client shows only those.

## Conventions

- **Transport.** HTTPS. Plain HTTP is acceptable only for loopback addresses.
- **Bodies.** Request and response bodies are JSON objects encoded as UTF-8, with `Content-Type: application/json`. Field names use camelCase. A request body MUST be sent with `Content-Length`. Servers MAY reject large bodies with `413`.
- **Unknown fields.** Clients MUST ignore response fields they don't know. Servers SHOULD reject request fields and query parameters they don't know with `400 invalid_request`, so that a typo never silently does nothing.
- **Users** are identified by their user name: the `sub` claim of the user token and the `user_id` in `UrcAuthApi`. In paths it is percent-encoded.
- **Repositories** are identified by their Lore repository ID, 32 lowercase hexadecimal characters, as `lore repository list` shows it. `*` means every repository, including future ones. Where a request takes a repository, it accepts a repository ID, `*`, or a repository name, provided the server knows the name and it is unique. Servers MAY also accept the resource form `urc-<ID>`. Responses always use the bare ID or `*`.
- **Timestamps** are ISO 8601 strings in UTC, for example `2026-10-28T09:15:00Z`.
- **Caching.** Responses carry `Cache-Control: no-store`.

## Locating the API

The API lives on an HTTPS origin chosen by the auth service. A server that implements it SHOULD serve it on the origin of its login page: the `login_url` that `UrcAuthApi.StartAuthSession` returns. lore-auth-server does that: the API is on the login page listener (`public_web_url`, for example `https://lore.example.com:41343`).

A client that works with a Lore server therefore tries, in order:

1. the origin (scheme, host and port) of the login URL it saw when the user signed in;
2. an address the user entered.

It then requests the discovery document on that origin.

## Discovery

```http
GET /.well-known/lore-admin
```

No authentication. Response:

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "protocol": "lore-admin",
  "version": 1,
  "base": "/api/v1",
  "features": ["users", "grants", "grant-access", "repositories", "api-keys", "servers", "visibility"],
  "guests": false
}
```

| Field | Meaning |
|---|---|
| `protocol` | Always `lore-admin`. |
| `version` | Major version of the protocol, an integer. This document describes `1`. |
| `base` | Location of the endpoints, resolved against the discovery URL. The paths below are relative to it: `GET /me` means `GET /api/v1/me` here. |
| `features` | The endpoint groups this server offers. Clients ignore names they don't know. |

| Feature | Endpoints |
|---|---|
| — | `GET /me` is always available. |
| `users` | `GET /users`, `POST /users`, `PATCH /users/{name}`, `PUT /users/{name}/password`, `DELETE /users/{name}` |
| `grants` | `GET /grants`, `PUT /grants`, `DELETE /grants` |
| `grant-access` | Grants carry an access level (`access`: `read` or `write`) and `pushProtected`, see [Grants](#grants). Without it every grant is write access. |
| `repositories` | `GET /repositories` |
| `api-keys` | `GET /api-keys`, `POST /api-keys`, `DELETE /api-keys/{name}` |
| `servers` | `GET /servers`, `PUT /servers`, `DELETE /servers` |
| `rules` | `GET /rules`, `PATCH /rules` |
| `rule-visibility` | Rules can be hidden from users, and `GET /rules` says what the caller may do, see [Rules](#rules). |
| `server-info` | `GET /server` |
| `invitations` | `GET`, `POST /invitations`, `POST /invitations/{id}/renew`, `DELETE /invitations/{id}`, see [Invitations](#invitations). |
| `password-links` | `POST /users/{name}/password-link`, see [Password links](#password-links). |
| `email` | Users carry `email` for administrators, which `POST /users` and `PATCH /users/{name}` set (`""` removes it). |
| `visibility` | `PUT /repositories/{id}/visibility`; the discovery document has `guests`, `GET /me` has `guest`, see [Open repositories](#open-repositories). |
| `sign-out` | `POST /users/{name}/sign-out`; a new password, blocking, deleting and revoking keys end the sign-ins they concern. |
| `password-change-required` | `POST /users` and `PUT /users/{name}/password` take `mustChange`, users carry `mustChangePassword`, see [Issued passwords](#issued-passwords). |
| `sign-ins` | `GET /users/{name}/sign-ins`, `DELETE /users/{name}/sign-ins/{id}`; users carry `lastSignInAt` for administrators, see [Sign-ins](#sign-ins). |
| `repository-creator` | `PUT /repositories/{id}/creator`; `GET /rules?repository=…` answers `creator`, `can.transfer` and `can.administer`, see [Giving a repository to another person](#put-repositoriesidcreator). |
| `blocked-grants` | Grants say whether the person is `disabled`, see [Grants](#grants). |
| `password-change` | `PUT /me/password`: every user changes their own password. |
| `admin-visibility` | Users carry `visibleToUsers`, which `PATCH /users/{name}` changes, see [Users](#users). |

A server that has the API turned off answers `404` here, like a server that doesn't implement it.

## Authentication

Every request under `base` carries the user token that the auth service issued when the user signed in:

```http
Authorization: Bearer eyJhbGciOiJSUzI1NiIs...
```

This is the `user_token` from `UrcAuthApi` (`GetAuthSession`, `ExchangeAPIKeyForUserToken` or `ExchangeExternalTokenForUserToken`). Short-lived repository access tokens from `ExchangeUserTokenForMultiresourceToken` are not accepted.

| Status | `code` | When | What the client does |
|---|---|---|---|
| `401` | `unauthenticated` | No token, a malformed, forged, foreign or expired token, a repository access token, a user that no longer exists, or a sign-in that was ended. The response has a `WWW-Authenticate: Bearer` header. | Ask the user to sign in again. |
| `403` | `user_disabled` | The account is disabled. | Tell the user; signing in again won't help. |
| `403` | `forbidden` | The user isn't an administrator. Every endpoint requires administrator rights, except `GET /me`, `GET /servers`, `GET /rules`, `GET /users`, the caller's own sign-ins and sharing a repository the user created (see [Sharing your own repository](#sharing-your-own-repository)). | Hide the administration features. |
| `429` | `too_many_requests` | Too many failed attempts from this address. The `Retry-After` header gives the wait in seconds. | Wait, then retry. |

The server checks the user's current state on every request. Revoked administrator rights, a disabled account or a deleted user take effect at once, even for tokens issued earlier.

A client calls `GET /me` after discovery to decide whether to show administration features at all.

## Errors

Every error response has this body:

```json
{"error": {"code": "not_found", "message": "no such user: carol"}}
```

`code` is stable and meant for programs. `message` is a short English explanation for people, and it can change. Clients MUST handle a code they don't know by its HTTP status.

| Status | `code` | Meaning |
|---|---|---|
| `400` | `invalid_request` | Malformed JSON, a missing, unknown or mistyped field, an unknown query parameter, or a value the server doesn't accept (for example a password that is too short). `message` says what is wrong. |
| `401` | `unauthenticated` | See [Authentication](#authentication). |
| `403` | `user_disabled`, `forbidden` | See [Authentication](#authentication). |
| `404` | `not_found` | Unknown endpoint, user or repository. |
| `405` | `method_not_allowed` | The endpoint exists, but not with this method. The `Allow` header lists the methods it supports. |
| `409` | `conflict` | The user already exists, a repository name is ambiguous (use its ID), or the change would lock the caller out (see [`PATCH /users/{name}`](#patch-usersname)). |
| `413` | `payload_too_large` | The request body is too large. A server MAY close the connection instead of answering. |
| `415` | `unsupported_media_type` | The request body isn't `application/json`. |
| `429` | `too_many_requests` | See [Authentication](#authentication). |
| `500` | `internal` | A server error. Details are in the server log, not in the response. |

## Endpoints

All examples assume `base` is `/api/v1` and leave out the `Authorization` header.

### GET /me

The signed-in user. Available to every user, not only administrators.

```http
GET /api/v1/me
```

```http
HTTP/1.1 200 OK

{"name": "alice", "displayName": "Alice Smith", "admin": false}
```

| Field | Type | Meaning |
|---|---|---|
| `name` | string | User name. |
| `displayName` | string | Name to show in the interface. |
| `admin` | boolean | Whether the user is an administrator and may use the rest of the API. |

### PUT /me/password

Changes the signed-in user's own password. Available to every user; the current password is required.

| Field | Type | |
|---|---|---|
| `currentPassword` | string | Required. |
| `password` | string | Required. The new password. |

```http
PUT /api/v1/me/password
Content-Type: application/json

{"currentPassword": "old long password", "password": "new long password"}
```

```http
HTTP/1.1 204 No Content
```

The old password stops working at once. Servers SHOULD end the user's other sign-ins with it and keep the one whose token came with the request; those that announce `sign-out` do.

It also settles an [issued password](#issued-passwords); the new one has to differ from it.

Errors: `403 wrong_password` when `currentPassword` is wrong, `400 invalid_request` for a new password the server doesn't accept, `429 too_many_requests` after repeated wrong passwords for the account (wait for `Retry-After` seconds). Requires the `password-change` feature.

### Users

A user object:

```json
{"name": "alice", "displayName": "Alice Smith", "admin": false, "disabled": false, "visibleToUsers": false}
```

`disabled` users can't sign in, exchange tokens or use this API. Their grants and API keys are kept.

`visibleToUsers` (with the `admin-visibility` feature) lists an administrator to every user, so that anyone can share a repository with them. It has no effect on users who aren't administrators: everyone sees them anyway.

Administrators also see:

| Field | Type | Meaning |
|---|---|---|
| `email` | string | Where password links are sent, may be empty (feature `email`). |
| `mustChangePassword` | boolean | An administrator chose the password in use and its owner hasn't replaced it yet (feature `password-change-required`). |
| `lastSignInAt` | string or `null` | When the user last signed in, with a password or a key; `null` when that isn't known (feature `sign-ins`). |

#### Issued passwords

A password an administrator sets is known to two people. With the `password-change-required` feature its owner has to choose another one when they first sign in with it. They are never signed in with the issued password itself, and never locked out:

- the sign-in page asks for the new password right after the issued one, so every client that opens the browser works, whatever its version;
- an app with its own form gets `password_change_required` and sends both passwords, see [app-sign-in.md](app-sign-in.md#an-issued-password); an app that doesn't know this answer opens the browser;
- API keys go on signing in: a key isn't the password.

A password the person chose themselves (an invitation, a password link, `PUT /me/password`) needs no change. For an account nobody signs in to by hand, send `"mustChange": false`.

#### GET /users

Available to every user, so that anyone can pick whom to share a repository with. A user who isn't an administrator doesn't see disabled accounts, nor administrators, except those with `visibleToUsers` and those who work in a repository the user can use: its creator or someone with a grant to it. Administrators see everyone.

```http
GET /api/v1/users
```

```http
HTTP/1.1 200 OK

{
  "users": [
    {"name": "alice", "displayName": "Alice Smith", "admin": false, "disabled": false, "visibleToUsers": false},
    {"name": "root", "displayName": "root", "admin": true, "disabled": false, "visibleToUsers": false}
  ]
}
```

#### POST /users

Creates a user.

| Field | Type | |
|---|---|---|
| `name` | string | Required. Can't be changed later. |
| `password` | string | Required. |
| `displayName` | string | Optional. Defaults to `name`. |
| `admin` | boolean | Optional. Defaults to `false`. |
| `mustChange` | boolean | Optional, with the `password-change-required` feature. Defaults to `true`: the password is an [issued](#issued-passwords) one. |

```http
POST /api/v1/users
Content-Type: application/json

{"name": "bob", "password": "correct horse battery", "displayName": "Bob Jones"}
```

```http
HTTP/1.1 201 Created

{"name": "bob", "displayName": "Bob Jones", "admin": false, "disabled": false, "visibleToUsers": false}
```

Errors: `409 conflict` if the user exists, `400 invalid_request` for a name or password the server doesn't accept.

#### PATCH /users/{name}

Changes a user. Send at least one field; fields you leave out keep their values.

| Field | Type | |
|---|---|---|
| `displayName` | string | An empty string resets it to the user name. |
| `admin` | boolean | Grant or revoke administrator rights. |
| `disabled` | boolean | Block or allow sign-in. Blocking ends every sign-in: after it is allowed again, the user signs in anew. |
| `visibleToUsers` | boolean | List an administrator to every user (feature `admin-visibility`). |

```http
PATCH /api/v1/users/bob
Content-Type: application/json

{"admin": true}
```

```http
HTTP/1.1 200 OK

{"name": "bob", "displayName": "Bob Jones", "admin": true, "disabled": false, "visibleToUsers": false}
```

A server SHOULD refuse with `409 conflict` a request that removes the caller's own administrator rights or disables the caller's own account, so that an administrator can't lock themselves out by mistake. Another administrator can still make that change.

Errors: `404 not_found` for an unknown user.

#### PUT /users/{name}/password

Sets a new password. The old one isn't needed: only administrators can call this endpoint.

```http
PUT /api/v1/users/bob/password
Content-Type: application/json

{"password": "new long password"}
```

```http
HTTP/1.1 204 No Content
```

A server that announces `sign-out` also ends every sign-in of the user: tokens issued so far get `401`.

With the `password-change-required` feature the body may carry `mustChange`. It defaults to `true`, the password is an [issued](#issued-passwords) one, and to `false` for the caller's own account.

Errors: `404 not_found`, `400 invalid_request` for a password the server doesn't accept.

#### POST /users/{name}/sign-out

Ends every sign-in of the user, on all computers and for all API keys: tokens issued so far get `401 unauthenticated`. The password and the keys stay, so whoever has them signs in again. Repository access tokens already issued work until they expire. No body, answers `204`. Requires the `sign-out` feature.

Errors: `404 not_found` for an unknown user.

#### Sign-ins

Each user token is a sign-in: a person on one computer, or a machine with a key. Administrators see and end everybody's, other users their own; another name is `403 forbidden`, whether there is such a user or not. Requires the `sign-ins` feature.

##### GET /users/{name}/sign-ins

```http
HTTP/1.1 200 OK

{
  "lastSignInAt": "2026-12-30T08:15:00Z",
  "total": 2,
  "signIns": [
    {"id": "5f0c…", "method": "password", "keyLabel": null, "signedInAt": "2026-12-30T08:15:00Z", "expiresAt": "2027-01-29T08:15:00Z", "current": true},
    {"id": "91ab…", "method": "key", "keyLabel": "build server", "signedInAt": "2026-12-29T22:00:00Z", "expiresAt": "2027-01-28T22:00:00Z", "current": false}
  ]
}
```

| Field | Meaning |
|---|---|
| `lastSignInAt` | the latest sign-in, also one that has ended since; `null` when not known |
| `total` | how many sign-ins still work; a server MAY list only the latest ones |
| `id` | names the sign-in; it isn't secret and can't be used to sign in |
| `method` | `password`, `key`, or `null` when the server doesn't know |
| `keyLabel` | the label of the key, may be empty; `null` for other methods |
| `current` | the request came with this sign-in |

Only sign-ins that still work are listed: not expired, not ended, their key not revoked. The server keeps no addresses and no names of computers. A sign-in made before the server had this feature appears the first time it is used.

##### DELETE /users/{name}/sign-ins/{id}

Ends one sign-in; the others go on. Its token gets `401 unauthenticated`. A repository access token already issued works until it expires. Whoever has the password or the key can sign in again. Answers `204`; `404 not_found` for a sign-in this user doesn't have.

#### DELETE /users/{name}

Deletes a user together with their grants and API keys. Repositories they created stay, without a creator: administrators manage them. A new user with the same name gets none of it: neither those repositories nor the old sign-ins.

```http
DELETE /api/v1/users/bob
```

```http
HTTP/1.1 204 No Content
```

A server SHOULD refuse with `409 conflict` to delete the caller's own account. Errors: `404 not_found`.

### Grants

A grant gives one user access to one repository, or to every repository with `*`. A grant object:

```json
{"user": "alice", "repository": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "repositoryName": "my-game", "access": "write", "pushProtected": false}
```

| Field | Type | Meaning |
|---|---|---|
| `user` | string | User name. |
| `repository` | string | Repository ID, or `*` for every repository. |
| `repositoryName` | string or `null` | The repository's name if the server knows it; `null` for `*` and for unknown repositories. |
| `access` | string | `read` (clone and get changes) or `write` (also push, branches, locks). Only with the `grant-access` feature. |
| `pushProtected` | boolean | The user may also push to protected branches; always `false` for `read`. Only with the `grant-access` feature. |
| `disabled` | boolean | The account is disabled: the grant is kept and works again once the account is allowed to sign in. Only with the `blocked-grants` feature, and only for administrators and the repository's creator (as the rule `repositoryShare` lets them); others don't get the field. |

Grants are only the explicit ones. Access the server gives in other ways, for example to administrators or to the user who created a repository, isn't listed.

#### Sharing your own repository

A user who isn't an administrator may see who has a repository they can use, and manage access to a repository they created, and to no other:

- `GET /grants` with `repository` set to a repository the user can use (they created it, or have a grant to it or to `*`) returns its grants and the `*` grants, so everyone in a repository sees who else is in it. Without `repository`, or for a repository the user can't use, it's `403 forbidden`.
- `PUT /grants` and `DELETE /grants` for that repository. `*` and other repositories are `403 forbidden`, a disabled user as the target is `404 not_found`, as if there were no such user.

Creating users stays with administrators: the creator shares with people who already have an account.

#### GET /grants

Optional query parameters, which can be combined:

| Parameter | Meaning |
|---|---|
| `user` | Only this user's grants. `404` if the user doesn't exist. |
| `repository` | Only grants for exactly this repository (ID, name or `*`). `repository=*` returns the grants for every repository, not all grants. `404` if the repository is unknown. |

```http
GET /api/v1/grants?user=alice
```

```http
HTTP/1.1 200 OK

{
  "grants": [
    {"user": "alice", "repository": "*", "repositoryName": null, "access": "read", "pushProtected": false},
    {"user": "alice", "repository": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "repositoryName": "my-game", "access": "write", "pushProtected": false}
  ]
}
```

#### PUT /grants

Gives a user access to a repository, or changes the access they have. Granting access that already exists isn't an error. With the `grant-access` feature the body may carry `access` (`read` or `write`, default `write`) and `pushProtected` (default `false`); `pushProtected` with `read` is `400 invalid_request`.

```http
PUT /api/v1/grants
Content-Type: application/json

{"user": "alice", "repository": "my-game"}
```

```http
HTTP/1.1 200 OK

{"user": "alice", "repository": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "repositoryName": "my-game", "access": "write", "pushProtected": false}
```

`repository` is a repository ID, `*`, or a known repository name. A server MAY accept the ID of a repository it doesn't know yet. lore-auth-server does, and the grant applies to that repository.

Errors: `404 not_found` for an unknown user or repository name, `409 conflict` for an ambiguous repository name.

#### DELETE /grants

Takes access away. Takes the same body as `PUT /grants`. Revoking a grant that doesn't exist isn't an error. Access the user has in other ways, for example through a `*` grant, stays.

```http
DELETE /api/v1/grants
Content-Type: application/json

{"user": "alice", "repository": "my-game"}
```

```http
HTTP/1.1 204 No Content
```

Errors: `404 not_found` for an unknown user or repository name, `409 conflict` for an ambiguous repository name.

### Repositories

#### GET /repositories

The repositories the auth service knows, sorted by name: those created while it was in charge, which the Lore server registers on creation, and those an administrator registered. It can miss repositories that were created before the auth service was enabled and never registered.

```http
GET /api/v1/repositories
```

```http
HTTP/1.1 200 OK

{
  "repositories": [
    {"id": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "name": "my-game", "creator": "alice"},
    {"id": "0198f3c2a1b47c55a0e2d4f6b8c9e999", "name": "old-project", "creator": null}
  ]
}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Repository ID. |
| `name` | string | Repository name. |
| `creator` | string or `null` | User who created it or was given it, or `null` if unknown. |

#### PUT /repositories/{id}/creator

Gives the repository to another person: they become its creator, with everything that comes with it. For administrators, also when there is no creator, and for the creator while both rules `repositoryManage` and `repositoryShare` let creators. Requires the `repository-creator` feature.

```http
PUT /api/v1/repositories/0198f3c2a1b47c55a0e2d4f6b8c9e012/creator
Content-Type: application/json

{"user": "bob"}
```

```http
HTTP/1.1 200 OK

{"repository": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "repositoryName": "my-game", "creator": "bob", "previous": "alice"}
```

`previous` is `null` when there was none. The previous creator goes on writing: they get a write grant, which the new creator may narrow or take away. They can't take the repository back, and their invitations to it stop working. Giving it to the person who has it already changes nothing.

Errors: `403 forbidden`; `404 not_found` for an unknown repository or user, for users who aren't administrators also a disabled one; `409 conflict` for a disabled user, or when somebody else gave the repository away at the same moment.

The Lore server keeps the name of who first created the repository and shows it in its own lists, so a client takes the creator from this API. For Lore the first creator, while they may write, also stays among those who protect and unprotect branches.

### API keys

API keys let scripts and CI sign in without a browser (`lore auth login --token-type api-key --token <key>`). Each key belongs to a user and acts as that user. Servers store only a digest of the key, so the secret is shown once, when the key is created.

An API key object:

```json
{"id": "3f2a9c1b7d4e", "user": "ci-bot", "label": "build server", "createdAt": "2026-10-28T09:15:00Z"}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Identifier of the key. It isn't secret and can't be used to sign in. |
| `user` | string | The user the key signs in as. |
| `label` | string | Free text, may be empty. |
| `createdAt` | string | When the key was created. |

#### GET /api-keys

Optional query parameter `user`: only this user's keys (`404` if the user doesn't exist). Secrets are never returned.

```http
GET /api/v1/api-keys
```

```http
HTTP/1.1 200 OK

{
  "apiKeys": [
    {"id": "3f2a9c1b7d4e", "user": "ci-bot", "label": "build server", "createdAt": "2026-10-28T09:15:00Z"}
  ]
}
```

#### POST /api-keys

Creates a key. The response is the only time the secret, `key`, is returned. Show it to the administrator once and don't store it.

| Field | Type | |
|---|---|---|
| `user` | string | Required. The user the key signs in as. |
| `label` | string | Optional. |

```http
POST /api/v1/api-keys
Content-Type: application/json

{"user": "ci-bot", "label": "build server"}
```

```http
HTTP/1.1 201 Created

{
  "id": "3f2a9c1b7d4e",
  "user": "ci-bot",
  "label": "build server",
  "createdAt": "2026-10-28T09:15:00Z",
  "key": "lak_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
}
```

Errors: `404 not_found` for an unknown user.

#### DELETE /api-keys/{name}

Revokes **every** API key of user `{name}` and returns how many were revoked. Revoking when there are no keys isn't an error. Sign-ins made with these keys end too, on servers that announce `sign-out`.

```http
DELETE /api/v1/api-keys/ci-bot
```

```http
HTTP/1.1 200 OK

{"revoked": 1}
```

Errors: `404 not_found` for an unknown user.

### Servers

The Lore servers that use this auth service. Clients list them after sign-in to show the repositories of every server, not only the one the user signed in through. A server object:

```json
{"url": "lore://lore.example.com:41344", "label": "Game"}
```

| Field | Type | Meaning |
|---|---|---|
| `url` | string | Server address, `scheme://host[:port]` without a path. The scheme is lower case; a trailing `/` is dropped. |
| `label` | string | Free text, may be empty. |

#### GET /servers

Available to every signed-in user, not only administrators: the list holds addresses, and each server still hides the repositories a user has no access to.

```http
GET /api/v1/servers
```

```http
HTTP/1.1 200 OK

{
  "servers": [
    {"url": "lore://lore.example.com:41337", "label": ""},
    {"url": "lore://lore.example.com:41344", "label": "Game"}
  ]
}
```

#### PUT /servers

Adds a server, or changes its label. Adding a server that is already listed isn't an error.

```http
PUT /api/v1/servers
Content-Type: application/json

{"url": "lore://lore.example.com:41344", "label": "Game"}
```

```http
HTTP/1.1 200 OK

{"url": "lore://lore.example.com:41344", "label": "Game"}
```

Errors: `400 invalid_request` for an address that isn't `scheme://host[:port]`.

#### DELETE /servers

Removes a server from the list. The server itself and its repositories aren't touched.

```http
DELETE /api/v1/servers
Content-Type: application/json

{"url": "lore://lore.example.com:41344"}
```

```http
HTTP/1.1 204 No Content
```

Errors: `404 not_found` for a server that isn't listed.

### Rules

What users who aren't administrators may do. Administrators may always do everything.

| Field | Values | Meaning |
|---|---|---|
| `repositoryCreate` | `everyone`, `admins` | who creates repositories |
| `repositoryShare` | `creator`, `members`, `admins` | who gives access to a repository: its creator and administrators; also every user who may write to it; or administrators only |
| `repositoryManage` | `creator`, `admins` | who deletes and renames a repository |
| `userInvite` | `everyone`, `admins` | who invites new people; with `everyone`, users only to a repository they may share |
| `publicRepositories` | `allowed`, `forbidden` | whether repositories may be open to those without an account; `forbidden` (the default) closes every public one at once and keeps their settings |

With `members`, a user who may write to the repository can add a grant or raise one from `read` to `write`. Removing a grant, narrowing it and `pushProtected` stay with the creator and administrators.

Later versions MAY add rules and values. A client MUST ignore a rule it doesn't know, and MUST NOT change a rule whose value it doesn't know.

#### GET /rules

Available to every signed-in user, so that a client doesn't offer what will be refused. The optional query parameter `repository` (name or ID) adds what the caller may do to that repository; without access to it the answer is `403 forbidden`.

```json
{
  "rules": { "repositoryCreate": "everyone", "repositoryShare": "creator", "repositoryManage": "creator" },
  "hidden": ["repositoryManage"],
  "can": { "create": true, "write": true, "share": true, "unshare": true, "manage": true, "transfer": true, "administer": true },
  "creator": "alice"
}
```

| Field | Meaning |
|---|---|
| `rules` | the rules with their values; a hidden rule is there only for administrators |
| `hidden` | only for administrators: the rules users are not told about |
| `can` | what the caller may do, whether or not they see the rule: `create` repositories, `invite` new people (with `repository`: to it) and, with `repository`, `write` to it (push, lock, change branches), `share` it (give access), `unshare` it (take access away or narrow it) `manage` it (rename and delete), `transfer` it (give it to another person) and `administer` it (Lore's `owner` right: change the list of files that can't be merged, protect branches, release other people's locks) |
| `creator` | with `repository`: who created it or was given it, or `null`; not for guests |

`transfer`, `administer` and `creator` come with the feature `repository-creator`. Without `administer` in the answer the server doesn't give creators that right.

`hidden`, `can` and the `repository` parameter come with the feature `rule-visibility`. A client decides by `can` where it is present, and MUST NOT guess the value of a rule it wasn't given.

#### PATCH /rules

Changes the rules given in the body, all of them or none, and returns every rule as `GET /rules` does. An unknown rule or value answers `400 invalid_request`.

```http
PATCH /api/v1/rules

{ "repositoryShare": "admins", "hidden": ["repositoryShare"] }
```

`hidden`, when given, replaces the whole list of hidden rules.

### Open repositories

A repository is `closed` (only people with a grant, its creator and administrators), `server` (every signed-in user reads it) or `public` (anyone reads it, also without an account). Opening gives reading only: pushes, branches and locks need a grant.

`GET /repositories` lists `visibility`, and `GET /rules?repository=…` adds

```json
"visibility": { "value": "server", "allowed": ["closed", "server", "public"] }
```

where `allowed` lists what the caller may set, empty when they may not change it. `value` stays `public` while the rule `publicRepositories` forbids it; the repository is closed then.

#### PUT /repositories/{id}/visibility

For administrators and, by the rule `repositoryShare`, the repository's creator; only an administrator may set `public`.

```http
PUT /api/v1/repositories/0198f3c2a1b47c55a0e2d4f6b8c9e012/visibility

{ "visibility": "server" }
```

Answers like `visibility` above. Errors: `403 forbidden`; `404 not_found`; `409 conflict` for `public` when the rule forbids it.

#### Guests

While the rule allows it and at least one repository is public, the discovery document has `"guests": true` and anyone may get a user token without an account: `ExchangeExternalTokenForUserToken` with the token type `guest` (any token). It names the user `guest`, which no account may take. Of this API a guest may call only `GET /me`, which answers `"guest": true`, and `GET /rules`; the rest is `403 forbidden`.

### Invitations

An invitation is a one-time link to a page of the service, where a person chooses a user name and a password and gets the access the invitation names.

#### POST /invitations

For administrators, and by the rule `userInvite` for users, who must name a repository they may share. All fields are optional.

| Field | Meaning |
|---|---|
| `repository` | name, ID or `*` (administrators) of what the person gets access to |
| `access`, `pushProtected` | as in [Grants](#grants); `pushProtected` for administrators only |
| `admin` | the person becomes an administrator; for administrators only |
| `displayName`, `email` | what is known of the person; the address becomes theirs |
| `send`, `language` | mail the link to `email`, in this language (`en` by default) |
| `server` | the Lore server's address, shown on the last page |
| `appLink` | a link of the client application, a button on the last page; it must start with `rovalt://open?` |

```json
{
  "id": "3f2a9c01b7de", "email": "", "displayName": "", "admin": false,
  "repository": "0198f3c2a1b47c55a0e2d4f6b8c9e012", "repositoryName": "my-game", "access": "write", "pushProtected": false,
  "invitedBy": "alice", "createdAt": "2026-12-25T20:00:00Z", "expiresAt": "2027-01-01T20:00:00Z", "works": true,
  "url": "https://lore.example.com:41343/invite/…", "sent": false, "mailError": null
}
```

`url` is in this answer only: the server keeps a digest. When the letter could not be sent, `sent` is `false`, `mailError` says why in English, and the link works all the same.

#### GET /invitations

`{"invitations": […], "mail": true}`: the invitations nobody has used, also expired ones; every one for administrators, their own for others. `mail` says whether the service can send letters. `works` is `false` when the link expired or its author may no longer invite there.

#### POST /invitations/{id}/renew

The same invitation with a new link, `id` and term; the earlier link stops working. Takes `send` and `language`, answers like `POST /invitations`.

#### DELETE /invitations/{id}

Withdraws it: `204`.

### Password links

#### POST /users/{name}/password-link

A one-time link with which the user sets a new password; for administrators. The old password works until then. Takes `send` and `language` (the letter goes to the user's `email`) and answers `201` with `url`, `expiresAt`, `sent` and `mailError`. A new link replaces the earlier one.

### Server information

#### GET /server

The software behind the API, for its administrators.

```json
{ "name": "lore-auth-server", "version": "0.5.0", "updateCommand": "sudo /opt/lore-auth-server/venv/bin/lore-auth-server update" }
```

`updateCommand` is what an administrator runs on the server to update it, or `null`. A client MAY show it as text to copy. It MUST NOT run it.

## Versioning

- `version` in the discovery document is the major version of the protocol.
- Compatible changes keep the version: new response fields, new error codes, and new endpoints that come with a new feature name.
- An incompatible change gets a new version and a new `base`. A client that doesn't support the advertised version treats the API as absent.

## Security considerations

- The user token is a bearer credential. Clients send it only over HTTPS, and only to the origin they found for the same auth service.
- An administrator's token controls every account. Its lifetime is the auth service's sign-in lifetime, which can be long. Administrators who don't need remote administration should turn the API off.
- The API is meant for native clients. Servers don't need to send CORS headers, and lore-auth-server sends none, so web pages on other origins can't call it from a browser.
- Servers SHOULD log every change with the administrator's name and address, and MUST NOT log passwords, tokens or API keys.

## Notes on lore-auth-server

- **On by default.** The API is enabled unless `admin_api = false` is set under `[server]` in the configuration file. When it is off, the discovery document and every endpoint answer `404`.
- **Servers.** lore-auth-server doesn't learn server addresses by itself: an administrator lists them (`lore-auth-server server add lore://host:port`, or `PUT /servers`).
- **Same rules as the command line.** The endpoints use the same store operations and checks as the `lore-auth-server` commands, so the results are the same. The API adds the lock-out protection described in [`PATCH /users/{name}`](#patch-usersname) and [`DELETE /users/{name}`](#delete-usersname), and it can change display names, which the command line can't.
- **Limits.** User names: letters, digits and `_ . @ -`, up to 64 characters, starting with a letter or a digit. Passwords: at least 8 characters. Display names and API key labels: up to 128 characters, without control characters; surrounding spaces are trimmed. Request bodies: up to 8 KiB.
- **Throttling.** Valid tokens are never throttled. After 5 invalid tokens (malformed, forged or from another issuer) from one address within 5 minutes, further invalid tokens from it get `429` until the window passes. This counter is separate from the login page's.
- **Logging.** Every change is logged at `INFO`, for example `admin root from 203.0.113.7: created user bob`. Rejected tokens are logged at `WARNING`.
