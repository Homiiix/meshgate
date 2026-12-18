# Move or back up MeshGate Hub

## Move to another server with one command

1. Pick the new server: either a **fresh** server with no MeshGate on it, or **one of this hub's own servers** (for example the Kharej end of your tunnels). Open TCP 8443 there, and TCP 80 if you use a free public certificate. In the dashboard, update all servers first: **Overview → Update all servers**. A server of this hub must run the hub's MeshGate version.
2. On the old hub, open **Overview → Move this hub to another server**. Enter the new server's address, for example `203.0.113.7` or `hub.example.org`. Port 8443 is used unless you add another. Click **Create move command**. From a terminal on the old hub, `sudo meshgate-hub move -to 203.0.113.7` prints the same command.
3. Run the command as root on the new server. It looks like an Add server line:

   ```sh
   curl -fsSk --pinnedpubkey 'sha256//…' https://OLD-HUB:8443/move/<code> | sudo bash
   ```

The command works once, for one hour. It does the following:

1. Downloads this hub's MeshGate version from the old hub.
2. Checks that the old hub and every connected server can reach the new address. If one cannot (port closed, address leads elsewhere, a server blocked from the new IP), it stops before anything changes and names that server. With **Move anyway** (`-force`) it goes ahead, and you run `sudo meshgate node repoint NEW-ADDRESS:8443` on those servers later.
3. Waits for running deployments, tests and updates on the old hub to finish. Then it pauses changes there and copies the settings, encrypted with a new random passphrase.
4. Installs MeshGate on the new server with those settings and starts the hub there. On one of the hub's own servers it only adds the hub: its MeshGate, services and tunnels are not touched.
5. Asks the old hub to move every connected server. Each server checks the new hub's certificate, signing key and its own enrollment before it saves the new address. Tunnels keep running; only each server's control connection restarts.
6. Adds a fresh server to its own hub. A server that was already on the hub just moves to it like the others.

Sign in to the new dashboard with your existing login.

**After the move**

- The old hub stays running, but only to send servers that were offline during the move to the new address when they reconnect. Its dashboard shows where the hub went. Once every server shows online on the new hub, turn the old one off: `sudo systemctl disable --now meshgate-hub`.
- A server too old to follow on its own is named in the result. Update MeshGate there and run `sudo meshgate node repoint NEW-ADDRESS:8443`.
- Moving the dashboard does not move tunnel endpoints. Keep the old server if it still carries tunnel traffic.

**If something goes wrong**

- If the address check, the copy or the installation fails, or you stop the command (Ctrl-C) before servers are moved, the old hub resumes accepting changes and no server changes. The hub started on the new server is stopped. The same happens if the old hub restarts while changes are paused: it no longer knows the move, nothing moved, and it keeps control.
- Once servers are being moved, the move finishes on the old hub even if the command on the new server is interrupted, or the old hub restarts, and the new hub keeps running. See the result with `sudo meshgate-hub move -status` on the old hub.
- The move is cancelled only when every server that could move answered that it cannot use the new hub: then the old hub resumes, every server stays where it was and the new hub is stopped. As soon as one server moved, or may have moved, the old hub retires and sends the others on when they reconnect. It never takes control back.
- After a cancelled attempt the new server keeps a stopped copy of the hub. To try again on the same server, first remove it: on a fresh server remove MeshGate with `sudo meshgate`, then **Uninstall**, and also remove the dashboard; on one of the hub's servers remove only the hub (`sudo systemctl disable --now meshgate-hub`, then delete `/etc/meshgate-hub`, `/usr/local/bin/meshgate-hub` and `/etc/systemd/system/meshgate-hub.service*`, then `sudo systemctl daemon-reload`). Never Uninstall on one of the hub's servers: that also removes its tunnels and its place in the hub. The command prints the right steps for the server it ran on. Then create a new move command.
- If the command dies without cleaning up (for example the server loses power) after the copy, the old hub resumes changes after 20 minutes. To resume at once, run **Cancel move** in the dashboard or `sudo meshgate-hub move -cancel`.
- To move the hub back to a server it moved away from, use a new move command, not `move -undo`. That server still has the retired copy of the hub, so the command first asks you to remove only that copy (the same hub-only steps as above), then run it again. The servers that never noticed the move find the hub at its old address again.
- To go back after a finished move without a new move command:
  1. Turn the new hub off.
  2. On the old hub, run `sudo meshgate-hub move -undo` and then `sudo systemctl restart meshgate-hub`.
  3. On each server, run `sudo meshgate node repoint OLD-ADDRESS:8443`.

  Changes made on the new hub in the meantime are not copied back.

## Back up manually

**Overview → Move this hub → Manual backup, restore and rollback** shows the inventory, prepares the node command and saves a text checklist you can read while the dashboard is down. The checklist is **not** a backup. Run the commands on the indicated servers, not in the browser.

### Routine backups

Wait for changes, tests and updates to finish. Use a new filename in a private directory on the hub:

```sh
sudo meshgate-hub backup /root/hub.mgb
sudo meshgate-hub backup-verify /root/hub.mgb
```

Enter a long, unique passphrase (at least 12 characters) twice when creating a backup and once to verify or restore. There is no recovery key. Store the file off-host and the passphrase separately. Verification checks the archive and prints the creation time, MeshGate version, counts and pinned certificate fingerprint. It does not start or change a hub. Keep the report to compare at restore time.

For scheduled backups, use a unique path and feed the same passphrase **twice**, one line each, from a protected secret source on stdin. Verification takes one line. Do not pass secrets as command arguments. `-json` prints the report for scripts. Check the exit status and periodically test a restore to an unused path:

```sh
sudo meshgate-hub restore /root/hub.mgb -dir /root/hub-rehearsal
```

This produces **unencrypted private state**, not a running service. Protect it like the original. Existing paths are never replaced. The parent must already exist and be trusted.

#### What's in the file

- The latest persisted hub settings: dashboard login hash, server identities and addresses, tunnel definitions and fallback methods, groups, last tests, hub signing key, pinned TLS certificate and private key, and optional ACME files and installer public-certificate setting. MGB1 uses Argon2id and AES-256-GCM. Archive limit: 32 MiB.
- Sessions, session keys, outstanding join links and the first-login password file **do not transfer**. Use the existing login or reset it with `sudo meshgate-hub passwd` after startup. Issue fresh join links when needed. Restoring an older backup can bring back **old logins and removed servers**; review access before exposing it.
- No node-local keys, engine files, panel data, live graphs, logs, caches, systemd overrides or binaries. The installer rebuilds the software bundle. Keep a separate offline release bundle if needed. Only the installer’s `MESHGATE_HUB_PUBLIC_CERT=0` or `1` setting is supported in `hub.env`; other entries cause backup to fail. Reapply custom listen/public addresses and firewall rules separately.

## Move manually with a backup

1. Update the old hub and affected nodes to a version with these commands. Record each `sudo meshgate node status` address. Prepare the new server, a trusted matching or newer `install.sh`, and TCP 8443 (also TCP 80 for public IP certificates). Make and verify a routine backup first.
2. **Old hub:** stop administrative changes. Run `sudo systemctl disable --now meshgate-hub` and check `systemctl is-active meshgate-hub` reports `inactive`. Leave the node and tunnel services running. Repeat the two backup commands with a **new filename** for the final copy. Transfer that file over SSH to `/root/hub.mgb` on the new server, outside the software bundle.
3. **New server:** in a terminal run `sudo bash install.sh --restore-hub /root/hub.mgb`. For offline installation, run the same command with the extracted bundle's `install.sh`. Do not first install a blank hub. Compare the report with the source. Restore does not start the hub, overwrite an installation, change your login or automatically enroll this host.
4. **Never run two copies with the same identity.** Verify the old service is still off or the old server has been isolated. This is a manual check, not a distributed lock. The restored service has a systemd guard that requires the boot link created by `enable`; `start` alone is not enough. Then run:

   ```sh
   sudo systemctl enable --now meshgate-hub
   sudo meshgate-hub info
   sudo meshgate-hub servers
   ```

5. **Existing nodes:** if they use an unchanged hostname and port, update DNS and wait for reconnection. Otherwise, on each affected node (including the old host if it used loopback), substitute the new address:

   ```sh
   sudo meshgate node repoint hub.example.org:8443
   ```

   For IPv6 use `'[2001:db8::1]:8443'`. This checks the pinned TLS certificate, signing key and enrollment before changing just the hub URL. It restarts `meshgate-node`, not tunnel engines. With `-no-service`, restart the control process yourself. If restart fails after saving, retry `sudo systemctl restart meshgate-node`. Do not use `node join` for an existing enrollment.
6. Check server IDs, tunnel health, groups and real traffic before accepting changes. If a node joined after the snapshot, its enrollment is missing: take a fresh backup if possible. Use **Add server** only for genuinely new nodes, including the new hub host if desired. **Moving the dashboard does not move tunnel endpoints.** Keep the old host if it still carries traffic.

Do not run an explicit `install.sh --hub` on the retired host: that requests activation. Routine node updates with this installer leave a disabled, inactive hub off.

### If the manual restore fails

If `--restore-hub` reports an incomplete installation, **keep the new hub off and do not repeat the restore over existing files**. Protect `/etc/meshgate-hub` (it contains unencrypted keys) and preserve the encrypted backup and passphrase.

- If the installer says software repair is available, fix the reported failure (for example, `daemon-reload` or the agent failing to start). Confirm the new hub is inactive and not enabled. Run `sudo bash install.sh` from the **same release** with no `--hub` or `--restore-hub` flag. For offline use, run the extracted bundle's script. This finishes installing the software without restoring the data again. Check the inventory and fingerprint from the original restore report and continue at step 4.
- If repair is unavailable or the state is uncertain, isolate that host and repeat step 3 on a clean server with the verified backup. Do not copy a partial installation over the original. If the move must wait, confirm the new host is off and use the rollback steps below. Take a new final backup after any further changes.

### Roll back a manual move

Disable and stop the new hub first. Do not discard changes made there: preserve a new backup and reconcile any settings, enrollments or credential changes before switching back. On the old host enable and start `meshgate-hub`, reverse DNS or run `node repoint` with each original host and port, and check `meshgate-hub servers` and traffic again. Protect or retire unused copies of the hub keys once the move is settled.
