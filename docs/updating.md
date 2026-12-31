# Updating

While the service is away nobody can sign in or get access to a repository, and a mistake in its data would lock people out. `update` is made so that neither can happen for long:

```bash
sudo /opt/lore-auth-server/venv/bin/lore-auth-server update
```

It installs the latest version, or the one you name (`update 0.5.1`). `--check` stops before anything is changed. If the systemd service has another name, add `--service <name>`.

## What it does

1. Checks that the running service is healthy. If it already has a problem, the update stops and says which.
2. Installs the new version next to the running one, in `/opt/lore-auth-server/versions/<version>`.
3. Tries the whole change on a copy of your data, with your configuration and certificate:
   - both versions read the same people, repositories, access, passwords and signing key;
   - the old version still reads and changes the data after the new one has opened it, so going back is possible;
   - the new version starts, a person signs in to it, and everyone gets exactly the access they had.
4. Saves the database, the signing key and the configuration in `/var/backups/lore-auth-server` (the last 5 are kept, readable by root only).
5. Switches and restarts the service. This takes about a second.
6. Asks the running service for the access of every user (the first 500) and watches it for 10 seconds.

If step 5 or 6 finds anything wrong, the old version is put back by itself and checked the same way. Losing the connection to the server during the switch, or pressing Ctrl+C, doesn't interrupt it. What happened is also written to `/opt/lore-auth-server/versions/update.log`.

During the restart, work goes on with the access people already have (`access_token_ttl_minutes`). Nobody is signed out. Someone who is typing a password at that very moment has to open the sign-in link again.

## Going back

```bash
sudo /opt/lore-auth-server/venv/bin/lore-auth-server rollback
```

Returns to the version before the last update, with the same checks. Only the program changes. **The database is never put back**: a repository created or access given since the update stays. A setting the older version doesn't have is kept but not applied; for example, [rules](users-and-access.md#rules) set in 0.2.0 have no effect in 0.1.0.

Before 0.5.0 there are no issued passwords and no list of sign-ins. After going back there, people sign in with an issued password as with any other, and a sign-in that was ended on its own works again until it expires; to be sure, end all of that person's sign-ins (`user sign-out`). A repository given to another person stays theirs. After the next update an issued password still in use has to be replaced again.

The older version doesn't have the `update` command if it is 0.1.0; update again as below.

## The first update, from 0.1.0

Version 0.1.0 has no `update` command. Install 0.2.1 next to it, and let it do the update:

```bash
V=/opt/lore-auth-server/versions/0.2.1
sudo mkdir -p /opt/lore-auth-server/versions
sudo python3 -m venv $V
sudo $V/bin/pip install https://github.com/dy-sh/lore-auth-server/archive/refs/tags/v0.2.1.tar.gz
sudo $V/bin/lore-auth-server update
```

`/opt/lore-auth-server/venv` becomes a link to the version in use. The systemd unit, the certificate hook and your commands stay as they are.

`update` needs Linux, systemd, and a unit that starts `<folder>/venv/bin/lore-auth-server --config <file> serve`, as in [install-linux.md](install-linux.md).

## If the data itself is damaged

A broken disk or a deleted file is the only reason to use a backup. Everything done since it was made is lost, so save what is there first:

```bash
sudo systemctl stop lore-auth-server
sudo cp -a /var/lib/lore-auth-server /var/lib/lore-auth-server.damaged
B=/var/backups/lore-auth-server/<backup>
sudo rm -f /var/lib/lore-auth-server/auth.db-wal /var/lib/lore-auth-server/auth.db-shm
sudo install -m 0640 -o lore-auth -g lore-auth $B/auth.db /var/lib/lore-auth-server/auth.db
sudo install -m 0600 -o lore-auth -g lore-auth $B/signing-key.pem /var/lib/lore-auth-server/signing-key.pem
sudo systemctl start lore-auth-server
```

Repositories created after the backup are still on the Lore server: register them again with `lore-auth repo add <ID> <name>`.

## Windows

There is no `update` command on Windows. Don't run `pip install --upgrade` over a running service: files in use can't be replaced, and it is left half updated. Keep the old folder until the new version works:

```powershell
cd C:\lore-auth-server
Stop-ScheduledTask lore-auth-server
Copy-Item data "data-before-update" -Recurse
Rename-Item venv venv-old
py -m venv venv
venv\Scripts\pip install https://github.com/dy-sh/lore-auth-server/archive/refs/tags/v0.5.1.tar.gz
Start-ScheduledTask lore-auth-server
curl.exe https://lore.example.com:41343/health      # ok
```

Then sign in once. If something is wrong, stop the task, delete `venv`, rename `venv-old` back and start the task. Leave `data` as it is: the older version works with it. Nobody can sign in while the task is stopped, so do this at a quiet time.

## For developers

- **The database only grows**: new tables, and new columns with a default. Never rename, remove or reinterpret anything, or the older version could not be put back. `tests/test_update.py` and `update` itself check this.
- `READ_SCRIPT` and `WRITE_SCRIPT` in `update.py` run in the *other* version's Python too, so they use only what 0.1.0 already had.
- To publish a version: change `__version__`, then push a tag `v<version>`.
- To try `update` with your own build: `update --from <folder>`, on a machine you can afford to break. Worth trying: a build that fails at the start, one that fails only in place, one that loses someone's access, one that changes the database, and killing `update` during the switch.
