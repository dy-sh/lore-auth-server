# Configuration and security

## Configuration reference

See [`config.example.toml`](../config.example.toml). All keys except `public_grpc_url`, `public_web_url` and `tokens.audience` have defaults. Set `LORE_AUTH_CONFIG` to change the default config path and `LORE_AUTH_LOG_LEVEL=DEBUG` for verbose logs.

Without `tls_cert`/`tls_key` both listeners serve plain text. Use that only for local testing with loopback URLs, or behind a reverse proxy that terminates TLS and supports HTTP/2 (gRPC).

`server.admin_api` (default `true`) serves the [admin API](admin-api.md) on the login page listener. Set it to `false` to manage users only with the command line on the server.

`policy.repository_create` is the starting value of the `repositoryCreate` [rule](users-and-access.md#rules). Once the rule is set by a command or from an app, the rule counts.

`links.invitation_ttl_days` (7) and `links.password_link_ttl_hours` (24) say how long [invitations and password links](users-and-access.md#invitations-and-password-links) work.

### Mail

The optional `[mail]` section names a mail server that delivers these links. Without it everything works, and links are passed on by hand.

| Key | |
|---|---|
| `host`, `port` | the mail server (`port` is 587 by default) |
| `security` | `starttls` (default), `tls` (usually port 465) or `none`, for a mail server on this host without a password |
| `from` | the sender, for example `Lore <lore@example.com>` |
| `username`, `password_file` | the sign-in, if the server needs one; the file holds the password alone |

```bash
echo 'the password' | sudo tee /etc/lore-auth-server/mail-password >/dev/null
sudo chown lore-auth: /etc/lore-auth-server/mail-password && sudo chmod 600 /etc/lore-auth-server/mail-password
sudo systemctl restart lore-auth-server
sudo -u lore-auth lore-auth-server mail-test you@example.com
```

Gmail, for example, takes `smtp.gmail.com`, port 587, your address and an app password. A mistake in this section turns letters off and is written to the log; sign-in goes on working. One user can have at most 30 letters sent in an hour.

## Security notes

- An invitation or password link is as good as a password until it is used: pass it on in a private message. Unknown links are throttled per client address like failed passwords.

- Keep `data_dir` private: `signing-key.pem` can mint tokens for any user. Back up `auth.db` and `signing-key.pem` together.
- Deleting `signing-key.pem` invalidates every issued token; users simply sign in again.
- A new password, removing or disabling a user stops new sign-ins and token exchanges at once, see [Ending access](users-and-access.md#ending-access). Access tokens already issued remain valid until they expire.
- Failed password attempts are throttled per client address (5 attempts per 5 minutes).
- The login page is only as safe as its transport: always use HTTPS for remote users.
- An administrator's user token controls every account through the admin API, and it stays valid for `user_token_ttl_hours` (30 days by default). If you only manage users on the server, set `admin_api = false`.
