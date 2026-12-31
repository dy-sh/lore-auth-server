# Users and access

## Managing users

```bash
lore-auth user add alice                    # asks for a password
lore-auth user add bob --display-name "Bob Smith"
lore-auth user add carol --must-change      # carol replaces this password at the first sign-in
lore-auth user passwd alice                 # also takes --must-change
lore-auth user disable alice                # block sign-in, keep grants
lore-auth user sign-ins alice               # when alice last signed in, and which sign-ins still work
lore-auth user sign-out alice               # end every sign-in, keep the password
lore-auth user sign-out alice 5f0c2b…       # end one of them, as `user sign-ins` shows it
lore-auth user make-admin alice
lore-auth user show-admin alice             # list this administrator to every user
lore-auth user remove alice
lore-auth user list

lore-auth user password-link alice          # one-time link to set a new password

lore-auth invite create my-game             # one-time link: the person makes the account themselves
lore-auth invite create my-game --read-only
lore-auth invite list
lore-auth invite remove 3f2a9c01b7de

lore-auth grant alice my-game               # by repository name
lore-auth grant alice 0198f3c2a1b47c55a0e2d4f6b8c9e012   # by ID
lore-auth grant alice '*'                   # every repository, including future ones
lore-auth grant bob my-game --read-only     # clone and get changes, nothing else
lore-auth grant lead my-game --push-protected   # write, and push to protected branches
lore-auth revoke alice my-game

lore-auth repo list
lore-auth repo transfer my-game bob         # bob is its creator now, the previous one keeps write access
lore-auth apikey create ci-bot --label "build server"   # printed once
lore-auth apikey revoke ci-bot

lore-auth server add lore://lore.example.com:41344 --label "Game"   # clients find its repositories
lore-auth server list
lore-auth server remove lore://lore.example.com:41344
```

If you run a Lore server per project, list every server with `lore-auth server add`: after one sign-in, clients find the repositories of all of them (`GET /servers` in the admin API, available to every user).

Changes apply immediately: no token reissue is needed. A user who already has an access token for a repository keeps it until it expires (`access_token_ttl_minutes`, 60 by default).

## Ending access

| What you do | What ends at once | What stays |
|---|---|---|
| `user passwd` | every sign-in of the user | grants, API keys and what was signed in with them later |
| `user sign-out` | every sign-in of the user, also of machines with a key | the password, keys, grants |
| `user sign-out` with an ID | that one sign-in | everything else |
| `apikey revoke` | the keys and the sign-ins made with them | the user's other sign-ins |
| `user disable` | every sign-in; `enable` does not bring them back | the password, keys, grants |
| `user remove` | the account, its grants, keys and sign-ins | repositories they created: they lose their creator, and administrators manage them |

A new user with the name of a removed one starts clean. In every case an access token already issued for a repository works until it expires, up to `access_token_ttl_minutes`. Sign-ins made before version 0.4.0 don't say which key they came from, so the first `apikey revoke` for such a user ends all of them.

`user sign-ins` shows when and how each sign-in was made (a password or which key) and until when it works. Addresses and names of computers are not kept. Users can see and end their own sign-ins through the admin API. A sign-in made before version 0.5.0 is listed once it is used.

## Issued passwords

When an administrator sets somebody's password in a GUI client, that person has to choose their own when they first sign in with it: the sign-in page, or an app that has its own form, asks for it right after the issued one. Nobody is signed in with the issued password itself. API keys are not affected. There is nothing to replace after an invitation or a password link, where people choose the password themselves.

On the command line it is an option, `--must-change` with `user add` and `user passwd`: there one often sets one's own password or that of a script.

Use `--password-stdin` with `user add` and `user passwd` to script account creation.

Administrators can also do all of this remotely, from a GUI client, through the [admin API](admin-api.md). Every user can change their own password there (`PUT /me/password`, with the current one).

A user who isn't an administrator sees administrators in the list of people only where they work together (an administrator who created a repository the user can use or has a grant to it), so administrators don't crowd every list. `user show-admin` lists an administrator to everyone, so that anyone can share a repository with them; `user hide-admin` undoes it.

## Invitations and password links

There are three ways to give someone an account:

1. **A link.** An administrator makes an invitation in a GUI client or with `invite create` and passes the link on in any messenger. The person opens it, chooses a user name and a password, and has the access the invitation names.
2. **A user name and a password** you choose yourself: `user add`.
3. **A letter** with the same link, sent by this service. It needs a mail server, see [Mail](configuration.md#mail).

A link works once, for 7 days (`invitation_ttl_days`). Opening it does not use it up, so previews in messengers are harmless. Only a digest of it is kept: a lost link cannot be shown again, but an invitation can be renewed, which replaces the link. An invitation is worth what its author may do at that moment: one from a blocked person, or to a repository they may no longer share, does nothing.

A forgotten password is replaced with a link too: `user password-link`, or from a GUI client. It works once, for 24 hours (`password_link_ttl_hours`), and the old password works until a new one is set.

Pages and letters name the server with its port, as `lore.example.com:41337`: the address the invitation carries, or the one listed with `server add`. When none or several are listed, they name the address of the page itself.

## Access rules

| Who | Access |
|---|---|
| Administrator | every repository, including delete, lock management and pushes to protected branches |
| User with a write grant for a repository, or the `*` grant | clone, pull, push, branches, locks |
| User with a read-only grant (`--read-only`) | clone and pull only: Lore refuses pushes, new branches, locks and metadata changes |
| User with a write grant and `--push-protected` | as a write grant, and pushes to protected branches |
| Creator of a repository | clone, pull, push on that repository; change its list of files that can't be merged, protect its branches and release other people's locks |
| Any signed-in user, for a repository open to the server | clone and pull only |
| Anyone, for a public repository | clone and pull only, also without an account |
| Anyone else | nothing; the repository is hidden from `lore repository list` |

### Rules

These rules say what people who aren't administrators may do. Administrators may always do everything.

| Rule | Values | |
|---|---|---|
| `repositoryCreate` | `everyone` (default), `admins` | who creates repositories |
| `repositoryShare` | `creator` (default), `members`, `admins` | who gives access to a repository: its creator and administrators; also everyone who may write to it; or administrators only. With `members`, they only add: taking access away, narrowing it and pushes to protected branches stay with the creator and administrators |
| `repositoryManage` | `creator` (default), `admins` | who deletes and renames a repository |
| `userInvite` | `everyone`, `admins` (default) | who invites new people. With `everyone`, a user invites only to a repository they may give access to, never as an administrator, and sees only their own invitations |
| `publicRepositories` | `allowed`, `forbidden` (default) | whether repositories may be public. Forbidding it closes all of them at once; each keeps its setting |

```bash
lore-auth rules list
lore-auth rules set repositoryCreate admins
lore-auth rules hide repositoryCreate          # users are not told this rule
lore-auth rules show repositoryCreate
```

Every user can read the rules, except those an administrator hides. Hiding changes nothing about what is allowed: a client still learns what its own user may do, and a refusal says only to ask an administrator.

Administrators can also change them from a GUI client. A change applies at once, without a restart, and takes nothing away that was given before: access stays, and creators go on working with their repositories.

A rename keeps the id, the grants and every copy; the old address stops working. It needs `user_url` in the Lore server's settings (see `install-linux.md`).

A grant is write access unless it is made with `--read-only` (Lore 0.13 and later tell the two apart). Grants made before access levels existed are write access. Running `grant` again for the same user and repository changes the access. A grant to one repository and the `*` grant add up: the wider access wins.

A protected branch takes pushes only from users with the `push-protected` right: administrators, and users granted `--push-protected` (which needs write access). Everyone else brings changes into it by merging. Only an administrator or the repository's creator can protect or unprotect a branch (Lore 0.13 and later).

### Giving a repository to another person

`repo transfer`, or a GUI client, makes another user the creator. Administrators may do it always, the creator while the rules `repositoryManage` and `repositoryShare` let creators. The new creator gets everything a creator may do. The previous one keeps write access as an ordinary grant, which the new creator may take away, and can't take the repository back.

The new creator's rights in Lore come with their next access token, within `access_token_ttl_minutes`. Lore itself remembers who first created the repository. While that person may still write to it, Lore lets them protect and unprotect branches; narrow their access to reading if they shouldn't.

### Open and public repositories

```bash
lore-auth repo visibility my-game server       # everyone signed in reads it
lore-auth rules set publicRepositories allowed
lore-auth repo visibility my-game public       # anyone reads it, without an account
lore-auth repo visibility my-game closed       # only people with access, as before
```

Its creator opens a repository to the server, by the rule `repositoryShare`; only an administrator makes one public. Opening never gives more than reading.

Think before making a repository public: anyone who knows the server's address can clone it with its whole history and the names of its authors, and Lore has no limit on how much they download. After closing it, access already given works for up to an hour (`access_token_ttl_minutes`), and what was cloned stays with those who cloned it.

Without an account, a repository is cloned like this:

```bash
lore auth login --token-type guest --token guest lore://lore.example.com:41337
lore clone lore://lore.example.com:41337/my-game
```

## Using it as a Lore user

```bash
lore auth login lore://lore.example.com:41337      # opens the browser
lore clone lore://lore.example.com:41337/my-game
lore auth logout --auth-url https://lore.example.com:41342   # or run `lore auth logout` inside a repository
```

GUI clients show the same login page when they need a sign-in. Apps can also show their own user name and password form instead of the page; see [app-sign-in.md](app-sign-in.md).

The client can hold several sign-ins for one server, and keeps using the one it already has. To switch users, sign out first, then sign in again:

```bash
lore auth list                                               # stored sign-ins
lore auth logout --auth-url https://lore.example.com:41342   # removes all sign-ins for this server
lore auth login lore://lore.example.com:41337
```

`lore auth clear` removes the sign-ins for **every** server.

For CI, create an API key and sign in without a browser:

```bash
lore auth login lore://lore.example.com:41337 --token-type api-key --token "$LORE_API_KEY"
```
