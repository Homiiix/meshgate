# Back up or move MeshGate Hub

**Overview → Back up or move this hub** shows the inventory, prepares the node command and saves a text checklist you can read while the dashboard is down. The checklist is **not** a backup. Run the commands on the indicated servers, not in the browser.

## Routine backups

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

### What's in the file

- The latest persisted hub settings: dashboard login hash, server identities and addresses, tunnel definitions and fallback methods, groups, last tests, hub signing key, pinned TLS certificate and private key, and optional ACME files and installer public-certificate setting. MGB1 uses Argon2id and AES-256-GCM. Archive limit: 32 MiB.
- Sessions, session keys, outstanding join links and the first-login password file **do not transfer**. Use the existing login or reset it with `sudo meshgate-hub passwd` after startup. Issue fresh join links when needed. Restoring an older backup can bring back **old logins and removed servers**; review access before exposing it.
- No node-local keys, engine files, panel data, live graphs, logs, caches, systemd overrides or binaries. The installer rebuilds the software bundle. Keep a separate offline release bundle if needed. Only the installer’s `MESHGATE_HUB_PUBLIC_CERT=0` or `1` setting is supported in `hub.env`; other entries cause backup to fail. Reapply custom listen/public addresses and firewall rules separately.

## Move to a fresh server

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

## If installation fails

If `--restore-hub` reports an incomplete installation, **keep the new hub off and do not repeat the restore over existing files**. Protect `/etc/meshgate-hub` (it contains unencrypted keys) and preserve the encrypted backup and passphrase.

- If the installer says software repair is available, fix the reported failure (for example, `daemon-reload` or the agent failing to start). Confirm the new hub is inactive and not enabled. Run `sudo bash install.sh` from the **same release** with no `--hub` or `--restore-hub` flag. For offline use, run the extracted bundle's script. This finishes installing the software without restoring the data again. Check the inventory and fingerprint from the original restore report and continue at step 4.
- If repair is unavailable or the state is uncertain, isolate that host and repeat step 3 on a clean server with the verified backup. Do not copy a partial installation over the original. If the move must wait, confirm the new host is off and use the rollback steps below. Take a new final backup after any further changes.

## Roll back

Disable and stop the new hub first. Do not discard changes made there: preserve a new backup and reconcile any settings, enrollments or credential changes before switching back. On the old host enable and start `meshgate-hub`, reverse DNS or run `node repoint` with each original host and port, and check `meshgate-hub servers` and traffic again. Protect or retire unused copies of the hub keys once the move is settled.
