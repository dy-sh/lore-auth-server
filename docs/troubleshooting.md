# Troubleshooting


| Symptom | Cause and fix |
|---|---|
| `Disconnected from server … failed to get environment config` | loreserver has `[server.grpc.certificate]`. Remove it and keep the certificate only under `[server.quic.certificate]` |
| Repositories are listed without a sign-in (or, up to Lore 0.13, `Repository authorizer: AllowAllRepositoryAuthorizer` in the loreserver log) | `[server.auth]` is missing from the loaded config. Check the file in the `--config` directory |
| loreserver can't reach the auth service, or sign-in hangs after the password | `lore.example.com` doesn't resolve to a reachable address from the loreserver machine. Add it to `/etc/hosts` |
| Certificate errors on clients | The client connects by IP or by another name, or the certificate expired. Use the name from `tokens.audience`, and check `openssl x509 -in /etc/lore-auth-server/tls/fullchain.pem -noout -enddate` |
| Nobody can sign in, the sign-in page doesn't load, but people already signed in keep working | Before 0.2.1, one client that connected and stayed silent (a port scanner) held up the page. `sudo systemctl restart lore-auth-server` (it may take 90 seconds to stop), then update |
| A user still sees repositories after `revoke` | Access tokens already issued remain valid until they expire (`access_token_ttl_minutes`) |
| An app opens the browser instead of its own sign-in form | An administrator set this person's password, and the app is too old to ask for a new one. The page in the browser asks for it |
| Commands run as the wrong user | The client reuses a stored sign-in. Run `lore auth logout --auth-url …` and sign in again |
