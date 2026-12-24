# Changelog

## [2.14.0]

### Backhaul: the public version only

- **The closed-source Backhaul build is gone.** Versions 2.7.0 to 2.13.0 contained a modified copy of a proprietary Backhaul program. MeshGate had no right to distribute it, and it should not have been there. It is removed from MeshGate, and those releases are withdrawn. Updating also deletes the copies kept on your servers.
- **MeshGate now runs the public [Backhaul](https://github.com/Musixal/Backhaul) 0.7.2 by Musixal** (AGPL-3.0): the author's own release file, checked against its published SHA-256 and downloaded when first used, like the other add-ons. It runs on arm64 too.
- **Removed methods**, because the public Backhaul does not have them: `backhaul-anytls`, `backhaul-xtcpmux`, `backhaul-xwsmux`, `backhaul-tun` and `backhaul-ipx-icmp`, `-ipip`, `-udp`, `-tcp`, `-gre`, `-bip`. A tunnel that uses one **stops working after the update**: edit it in the dashboard and choose another method, for example `backhaul-wssmux`. With the classic menu, delete the tunnel and create it again.
- **New: `backhaul-udp`**, Backhaul's UDP transport, for UDP forwards only. Don't use it for WireGuard or other traffic that can be idle: a flow that gets no answer for 60 seconds receives nothing more while its user keeps sending. `backhaul` and `udp` do not have this limit.
- `backhaul`, `-tcpmux`, `-ws`, `-wss`, `-wsmux` and `-wssmux` stay. **Update both servers of such a tunnel**: the two versions do not understand each other, and a test between them fails.
- **Update the hub first.** It downloads Backhaul from GitHub for servers that cannot. If neither the hub nor a server reaches GitHub, its Backhaul tunnels stay down.
- **`backhaul-wss` no longer sends the real client IP** (PROXY v2): the public version cannot do that over `ws` and `wss`. If your service expects it, use `backhaul-wssmux`, or turn the option off in the tunnel and in the service.
- Backhaul tunnels no longer send the tunnel's secret over the network as their token, but a value derived from it.

### Credits

- [Credits and licences](docs/THIRD-PARTY.md) names the author, licence and conditions of every project MeshGate is based on, runs or contains. The licence texts of the Go modules are in `THIRD_PARTY_LICENSES` and in the offline bundles.

## [2.13.0]

### Users on one IP, the tunnel on another

- **An IP for the forwarded ports only.** The tunnel form has **Users connect to** when the Iran server has more than one IP: the ports are then open on that IP only, while the tunnel itself runs over another one, or over any. This makes an IP useful that works inside Iran but does not reach the Kharej server. On the command line: `-port-ip` for `tunnel create` and `tunnel edit`; the guided menu asks too. "Automatic" works as before.
- **Works with more methods than a chosen tunnel IP.** WireGuard, GENEVE and the methods over IPv6 can offer their ports on one IP too. Add-ons listen on every IP, so it is refused for them. Only the Iran server needs this version, besides the hub.
- The same port can be used by several tunnels of one Iran server, each on its own IP.

### Fixes

- When an edited tunnel passed no traffic and its old settings could not come back either, because another tunnel now had their port, the useless new tunnel stayed on both servers. It is removed now.
- Redeploying or editing a member of a group removed its tunnel and then failed if another tunnel had taken the member's own port meanwhile. The hub now refuses that before it touches the tunnel.

## [2.12.0]

### Servers with several IPs: a tunnel on each

- **Choose the IPs of a tunnel.** When a server has more than one public IP, the tunnel form shows **Iran IP** and **Kharej IP**. A tunnel with a chosen IP sends from and listens on exactly that IP on each server, and accepts packets only from the chosen IP of the other one. "Automatic" works as before, and existing tunnels do not change. On the command line: `-iran-ip` and `-kharej-ip` for `tunnel create`, `tunnel edit` and `test`; the guided menu asks when there is a choice.
- **The same port on two Iran IPs.** The forwarded ports of such a tunnel are open on its Iran IP only, so one tunnel can serve 443 on the first IP and another one 443 on the second.
- **Tests over chosen IPs**, to compare them. Methods that cannot be kept to an IP are skipped, and the test says which.
- **Servers report their IPs by themselves.** `meshgate-hub server ip SERVER` lists them. A public IP that a NAT passes on to the server is added by hand: **Servers → IPs**, or `meshgate-hub server ip SERVER add PUBLIC=INTERNAL`.
- **Not for every method.** Add-ons, WireGuard, GENEVE and the methods over IPv6 use any address of the server; choosing an IP for them is refused. Both servers need this version.
- Before a running tunnel is changed, the hub checks that both servers still have the chosen IPs. The provider must accept packets from every IP; if it does not, the test after setup fails (after an edit, the old settings then come back).

### Moving the hub

- Cancelling a move no longer puts secrets on a command line, where other users of that server could read them.

## [2.11.0]

### Testing

- **Choose the methods.** `meshgate-hub test` now takes `-preset NAME` (`shortlist`, `all`, `kernel`, `encrypted`, `udp`, `ports`, `addons`), `-methods a,b` or `-all`; `meshgate-hub methods -presets` lists each preset and its methods. The dashboard has All, Preset and Custom with search. An unknown method or preset is refused before the test starts, with the list of valid names. The shortlist stays the default.
- **Quick and Deep.** `-mode quick` (the default) compares methods with a short timed sample per direction (0.7 to 4.5 s) and ends as soon as the rate is steady. `-mode deep` searches 4, 8, 16 and 32 streams, measures 20 s per direction with 10 latency probes, and measures the best three methods again; a row shows the mean of both measurements, and is marked unstable when a direction changed by over 20%.
- **Faster Quick tests.** In the isolated test network, Quick on the same eight methods at concurrency 4 took 36–45% of v2.10.0's time: median 20.5 s instead of 56.8 s on a 2 Gbit/s path, 22.9 s instead of 51.2 s unshaped, and 34.9 s instead of 81.1 s with about 80 ms added RTT. The estimate shown before a test says how long your selection should take.
- **Speed above 1 Gbit/s.** The test now counts receiver-confirmed bytes over a timed window instead of moving a fixed 100 MiB. Each row shows the sustained speed (mean of the 100 ms samples without the top and bottom 10%) and the peak (the best second). On a shaped 2 Gbit/s path the readings stayed within 12.5% of an iperf3 reference, and an unshaped path read above 1 Gbit/s. There is no 1 Gbit/s cap.
- **Concurrent setup.** `-concurrency auto|1|2|3|4` (dashboard: Concurrency) sets up several methods at once. Auto picks the lower of the two servers, by CPU cores and available memory, between 1 and 4. Speed is still measured one method at a time, so methods being tested do not split bandwidth between them. Methods that conflict on the wire (for example `xfrm-ipsec` and GRE) never run together, and each method being set up forwards its own port from the base test port up. With eight methods at concurrency 4, the hub finished about 11% faster than at concurrency 1, and the rates matched concurrency 1 within 0.4% (UDP upload excepted).
- **"limited by test host".** When a server's CPU, one of its cores or its network card was at its limit during the measurement, the row and the recommendation say so: the method may be faster than measured. A speed curve that flattens with more streams is not flagged; that means the path is the limit.
- **Partial test.** A custom `-methods` list or a preset other than shortlist and all is reported as a partial test, and the recommendation says it compared only the selected methods.
- **The dashboard's Testing page** has the method picker, Quick/Deep, concurrency, the methods being tested with live rates, and an estimate before starting.
- **Stopping and cleanup.** Ctrl-C in `meshgate-hub test` still only stops watching; `meshgate-hub test stop` stops the test and removes what is being tested first. Test tunnels are removed only when the server confirms, by the identity it recorded, that the tunnel is the test's, so a tunnel that is not the test's is never deleted, even one named `trial` or `tr-…`. Leftovers from a stopped test, a hub restart or a server that was away are removed when that server reconnects, and before the next test starts. If a leftover still cannot be removed, methods that conflict with it are left out and the test names the tunnel and its server; the rest of the test runs. If a test cannot remove the tunnel of a method it just tried, the test stops and names it. This differs from 2.10.1, where any leftover stopped the whole test.
- **Older servers.** A test needs the hub and both servers to support it (the version number alone is not enough). Otherwise it is refused before anything is created, naming the server to update with `meshgate-hub server update -all`. This includes servers on 2.10.1, and `server update -all` updates them too. Servers stay connected and their tunnels keep working. An older hub keeps its old test.
- **Known limit: UDP upload.** UDP upload readings can vary between runs by more than 10% (up to about 20% in the measurements). The cause is the `udp` transport's own congestion control, not the test; treat small differences between runs as noise.

### Editing and testing

- **A failed edit puts the previous tunnel back, even while a test runs.** An edit holds the wire and ports of the old and the new settings from before the old tunnel goes until the edit or its restore has ended, and checks the servers again after waiting for a test. No test can start in between and block the restore, and an edit refused this way changes nothing.
- **A server that goes offline while an edit or redeploy waits leaves the tunnel as it was.** Nothing is removed once a server of the tunnel is offline.
- **A leftover test tunnel never becomes your tunnel by a failed edit.** A failed edit does not restore a leftover test tunnel, and if one server fails to remove it while it is taken over, its test identity stays for the retry. Editing a tunnel is refused while a leftover test tunnel conflicts with its current settings, because a failed edit could not be undone; remove the leftover first.

### Fixes

- A test of a `pck` method no longer leaves firewall rules behind after the tunnel is removed.
- Removing a tunnel removes its firewall rules in one step and skips links that do not exist, so tests spend less time in removal.

### Tunnels

- The `udp` transport now resends a packet after 100 ms instead of 30 ms. A queue that fills on a fast path no longer makes the download rate swing between runs; recovery from real packet loss is slower.

## [2.10.1]

### Changing a tunnel no longer costs you the working one

- **A failed edit brings the old tunnel back.** If a server refuses the new settings, or the new tunnel passes no traffic while the old one did, the hub sets the previous settings up again and the tunnel shows why the edit was not applied. If the previous tunnel cannot be restored either, its settings are kept, so one **Redeploy** brings it back.
- A port that another tunnel already forwards on the same Iran server is refused before anything is touched.
- Edit, Redeploy and changing the backup method are refused while one of the tunnel's servers is offline. Before, the tunnel was removed from the server that was still online, while the hub said it kept running.
- A normal restart or update of the hub waits (up to 90 seconds) for a running edit to end with a working tunnel.
- Changing a tunnel clears the speed result of its previous method.

### Nothing is left behind

- If a server's connection drops during a deploy, the tunnel it may already have created is removed, or stays on record until it can be. Before, it could stay hidden on the server and hold its port, so Redeploy failed and Delete did not remove it. A tunnel that was on the server before the deploy is never removed this way.
- A connection test no longer deletes a tunnel you created on a server yourself under the name `trial`.
- A test tunnel that could not be removed is retried at the start of every test until it is gone. If it still runs on one of the servers being tested, the test stops and names it. Before, it was forgotten after two tries, and every method of every later test failed on its port.
- Test tunnels no longer appear among your own tunnels while a test runs.

### Moving the hub

- A move onto one of the hub's own servers that does not go through no longer tells you to Uninstall MeshGate there. Uninstall would also remove that server's tunnels and its place in the hub. The command and the installer now name only the hub copy to remove.
- If the old hub restarts while a move has changes paused, the hub started on the new server is stopped. The restarted old hub keeps control, and nothing moved. Before, the new hub kept running and the command said the result was unknown.
- The move command keeps its check token and move code off command lines, which every user on the new server can read. A local user could otherwise have taken the hub's settings during the move.
- A new server that reads the hub's settings slowly, or stops reading them, no longer holds up the old hub's dashboard and servers.
- The record that a hub moved is now flushed to disk with its directory, so a power cut right after a move cannot bring the old hub back in control.
- Moving the hub back to a server it moved away from now explains how to remove the retired copy there first, and warns against `move -undo`.
- A server of this hub is recognised by the hub's pinned certificate, not by the address it saved, so a hub reached by a name or a second address can still move onto it. If that server's own MeshGate did not move with the others, the command points it at the hub directly.
- A hub update cannot start while a move is pending, and a stale cancel never touches a newer move.

### Less memory

- Each tunnel with its own network interface (TUN/TAP) uses about 0.7 MB of kernel memory instead of 7 MB. Tunnels with a speed limit keep their limiter.
- MeshGate's services start with less memory.
- Packet tunnels (quic-v1, stealth-ws, stealth-tcp and similar) use smaller buffers under load. Servers on 2.10.0 and 2.10.1 work together.
- The hub writes add-on downloads to disk while checking them instead of holding them in memory (about 70 MB for a 30 MB add-on), and the open dashboard needs less CPU on the hub.

## [2.10.0]

### Move the hub with one command

- **Overview → Move this hub to another server** (or `sudo meshgate-hub move -to NEW_SERVER`) gives you one command to run on a fresh server or on one of the hub's own servers, just like Add server. That command:
  - installs MeshGate there from this hub's own package, with no GitHub access needed (on one of the hub's servers it only adds the hub and leaves its tunnels alone);
  - copies the hub's settings encrypted;
  - starts the hub on the new server;
  - moves every connected server to it.

  Each server first checks that the new hub has the same certificate, signing key and its own enrollment. It keeps its ID, and its tunnels keep running.
- Before anything changes, the old hub and every connected server check that they can reach the new address. The old hub then waits for running deployments, tests and updates to finish and pauses changes while the copy is made. If anything fails before servers move, nothing moves and the old hub resumes accepting changes. Once servers are moving, the move finishes even if the command is interrupted or the old hub restarts, and the old hub never takes control back.
- Servers that were offline during the move follow it the next time they reach the old hub. After the move the old hub only shows where the hub went. `meshgate-hub move -cancel` withdraws a pending move. `meshgate-hub move -undo` makes an old hub usable again.
- Servers need this version to follow a move by themselves. The dashboard names older ones so you can update them first; otherwise run `meshgate node repoint` on them afterwards.

### Fixes

- `install.sh --restore-hub` no longer stops with "cannot check existing MeshGate services" on a fresh server running systemd 255 or newer (Ubuntu 24.04 and later).
- Uninstall also removes the hub's service settings folder `/etc/systemd/system/meshgate-hub.service.d` that a restore leaves behind.

## [2.9.0]

### Back up and move the hub

- `sudo meshgate-hub backup FILE` writes an encrypted backup of the hub, protected by a passphrase you choose (Argon2id + AES-256-GCM). It holds the dashboard login, every server's enrollment and address, tunnels with their fallback methods, groups, last test results, the hub signing key and its pinned certificate. `backup-verify FILE` checks a backup and prints what it contains without touching the hub. `restore FILE -dir NEW_DIR` unpacks it into a new directory for a rehearsal.
- `sudo bash install.sh --restore-hub FILE` sets up a fresh server with the hub from a backup; the offline bundle's `install.sh` works the same way. It refuses a server that already has MeshGate. It never starts the restored hub itself and keeps your existing login. Turn off the old hub, then run `systemctl enable --now meshgate-hub` on the new one.
- `sudo meshgate node repoint HOST:PORT` moves a server to the hub's new address without joining again. It first checks the hub's pinned certificate, its signing key and this server's enrollment. The server keeps its ID, and only the control channel restarts, so tunnels keep running. A different hub or an unreachable address leaves the server unchanged.
- **Overview → Back up or move this hub** in the dashboard shows what a backup contains and prepares the repoint command for the new address. It also saves a step-by-step checklist you can follow while the dashboard is down. The full guide, including rollback, is in `docs/hub-move.md`.
- Login sessions, unused Add server links, files kept on each server (tunnel keys and settings) and program files are not part of the backup.

### Safety fixes

- Add server and update downloads from the hub now contain only the release files listed in `SHA256SUMS`, each checked against its checksum. A backup or any other file placed next to the offline bundle is never handed out.
- A routine MeshGate update on a server whose hub was turned off (for example after a move) no longer turns that old hub back on.
- `meshgate node join` takes the server's identity lock before it uses the one-time code. Two joins at the same moment can no longer waste the code or overwrite each other.

## [2.8.1]

### Server stability fix

- Capped the transmit queue length of TUN/TAP tunnel interfaces to 1000. With the `hyper` profile a multi-queue TUN/TAP interface used `txqueuelen 20000`, which makes the kernel's `mq`/`fq_codel` qdisc reserve about 200 MB of unreclaimable slab per interface; on a 1 GB server this exhausted memory during an EoIP connection test and the OOM killer killed the hub. TUN/TAP interfaces now keep their queue short regardless of profile; kernel tunnel types are unchanged.
- An orphaned test tunnel left behind by an interrupted connection test can no longer exhaust memory when it starts after a reboot.

## [2.8.0]

### More Backhaul methods

- Added `backhaul-xtcpmux` (X-TCP mux) and `backhaul-xwsmux` (X-WebSocket + mux) reverse transports.
- Added `backhaul-tun`: Backhaul's TUN mode with TCP encapsulation. MeshGate gives each tunnel its own TUN name and address block, and the Kharej engine relays the TUN address back to the normal forward target (usually `127.0.0.1`) so services work without binding to the TUN interface. TCP forwards only; token auth, not encrypted.
- Added the IPX raw-packet profiles as separate methods: `backhaul-ipx-icmp`, `backhaul-ipx-ipip`, `backhaul-ipx-udp`, `backhaul-ipx-tcp`, `backhaul-ipx-gre` and `backhaul-ipx-bip`. These use TUN over raw packets, encrypt traffic with AES-256-GCM using a MeshGate-derived PSK, and add an iptables RST-drop rule for the peer while running. TCP forwards only; raw sockets and extra memory are required.
- The Testing shortlist now includes the X transports and `backhaul-tun`; IPX methods are available in the full method list and tunnel builder. Catalog now has 90 methods.

## [2.7.2]

### Hub dashboard

- Restored the MeshGate "M" logo in the hub header and sign-in screen.
- Removed the third-party Telegram link from the hub footer; the footer now only links to the MeshGate GitHub repository.

## [2.7.1]

### Hub dashboard

- The hub dashboard now uses the same visual design as the node web panel: light default with a dark mode toggle, a card-style section menu on desktop and a 2×2 tab bar on mobile, rounded cards, pill status badges, a version/update pill in the header, an "Updated" timestamp in the menu, and a footer with project links.
- All hub views keep their existing behaviour: server overview and updates, live traffic charts, connection testing, tunnels, groups, and join/update dialogs.

## [2.7.0]

### New add-on methods

- **Backhaul** reverse tunnel methods for Kharej → Iran port forwards: `backhaul` (TCP with UDP-over-TCP, so one forward carries both protocols), `backhaul-tcpmux`, `backhaul-ws`, `backhaul-wss` (TLS), `backhaul-wsmux`, `backhaul-wssmux` (TLS + mux) and `backhaul-anytls` (TLS with a configurable SNI, default `www.digikala.com`). The Backhaul TUN/IPX and xtcpmux/xwsmux modes are not included yet.
- These methods ran a closed-source build of Backhaul that MeshGate had no right to distribute. It was removed in 2.14.0, and the releases that contained it were withdrawn.
- Backhaul options follow MeshGate's existing settings: the performance profile maps to Backhaul tuning and buffer profiles, `Send Real Client IP` enables PROXY protocol where the transport supports it, and only AnyTLS exposes the SNI field.
- Backhaul is linux/amd64 only.

## [2.6.1]

### Fixes

- `stealth-ws` works on networks that filter WebSocket by client fingerprint. The plain WebSocket upgrade sent Go's default `Go-http-client/1.1` User-Agent; such a filtered path blackholed the connection a few hundred KB in, so the tunnel came up and pinged but forwarded TCP stalled and "Find best method" reported the method as "not measured". The upgrade now presents a browser User-Agent, which the same filtered path carries at full speed. Protected streams (`STREAM_TLS`) are unchanged.
- AUTO profile switches on layer-4 engine tunnels (`tcp`, `tcpmux`, `pck`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `udpmux`, `game-kcp`, QUIC DATAGRAM and the zero-interface carriers) no longer restart the tunnel. The agent signals the engine instead of restarting it; the engine re-reads the tunnel env file and resizes its carrier pool live: missing connections are dialed at once, surplus ones retire as their streams end. Active forwarded connections survive the tier change. Other engine carriers (stealth, UDP-Crypt, raw IP) keep the restart, and kernel tunnels keep their live txqueuelen change.

## [2.6.0]

### Performance

- Faster, more parallel tunnels. The engine profiles now raise their connection, session and window counts: HYPER runs 16 mux sessions and 48 pooled connections (was 8 and 32), 32 MiB KCP socket buffers and 3 ms KCP ticks; TURBO moves to HYPER's previous session and KCP counts (8 sessions, 16 MiB buffers) and also enables busy polling; ECO runs 4 mux sessions instead of 2 and doubles its KCP windows, UDP flow queues and socket buffer (8 MiB). Engine workers scale to 32 on HYPER and 16 on TURBO on larger hosts, and multi-stream carriers open 6 / 10 / 16 parallel TCP streams (was 4 / 8 / 16).
- Muxed port forwards (`tcpmux`, `wsmux`, `wssmux`, `pck`, `udpmux` and the zero-interface stealth/gaming transports) write each smux frame's header and payload in one vectored write, and a 64 KiB pipe read becomes one whole frame instead of a full frame plus a 1-byte tail frame.
- Multi-stream stealth carriers (`stealth-tcp`, `stealth-ws` and the TURBO/HYPER TCP carrier) coalesce up to 64 KiB of TLS-shaped records into one socket write, buffer their reads and reuse their plaintext buffer, and seal packets straight into the send buffer.
- Carrier packet queues keep 16 KiB per queued packet instead of 64 KiB and have a bounded depth (256/512/1024 by profile), keeping bursts in cache, queue memory small and queueing delay short.
- TURBO now enables Linux busy polling (`SO_BUSY_POLL`) like HYPER, for lower wake-up latency on both TCP carriers and UDP-Crypt sockets.

### Testing

- "Find best method" runs engine-carried methods at the HYPER profile so every method is measured at full engine speed, and a trial no longer trips an AUTO tier change in the middle of its own measurement. Kernel methods keep AUTO, so their direct carrier is not switched on by the trial.

## [2.5.0]

### Hub dashboard

- The Overview page now shows the hub's version and checks GitHub for the latest release, with a clear "Update available" badge when a newer version exists. Servers running an older version are marked in the server list, and the page says how many servers need an update.
- Update the hub from the dashboard: the **Update hub** button installs the latest release and restarts the hub without a terminal. The page shows progress, the installer log if it fails, and reconnects by itself after the restart. The hub keeps its login, servers and tunnels.
- Update every server at once: the **Update all servers** button updates all online servers that run an older version than the hub. Offline and already-current servers are skipped, and one server failing does not stop the others.
- `meshgate-hub update [-status] [-no-wait]` updates the hub itself from the command line, with the same version check and result log.
- Servers running a newer MeshGate than the hub are never downgraded.

## [2.4.1]

### Hub dashboard

- Create a tunnel in three steps: choose the servers, pick a method, then review ports and automatic backup. Search by name or purpose, filter for encryption, or use the last completed test for that route. Comparing methods keeps your draft.
- The dashboard adapts to phones, tablets and wide screens. Long errors wrap, chart labels fit narrow screens, and both themes use clearer status colors.
- Keyboard users can reach filtered methods and keep focus when the catalog changes. Existing CLI commands and tunnel behavior are unchanged.

## [2.4.0]

### Command line

- `meshgate-hub` now does everything the dashboard does, from the command line on the main server: `status`, `servers` / `server add|show|rename|address|update|remove`, `tunnels` / `tunnel create|edit|test|start|stop|redeploy|backup|remove`, `methods`, `test` (start, watch, status, stop, results), `groups` / `group create|edit|show|remove` and `live`. Run `meshgate-hub help`.
- `tunnel create … -method best` uses the last test's recommendation (and its backup).
- Changes wait until both servers applied them and print the result; the exit status says whether the tunnel ended healthy. `-json` for scripts, `-yes` to skip confirmations, `-no-wait` to return at once.
- `meshgate-hub menu` (also option 6 in `sudo meshgate` on the main server) offers the same through numbered screens.
- Tab completion for commands, servers, tunnels, groups and methods is installed with the hub.
- `meshgate-hub trial` still works; it is now `meshgate-hub test`, and Ctrl-C only stops watching (the test keeps running in the hub).

### Fixes

- xgre-ip never started for names of 9-10 characters (all test tunnels): its interface names exceeded Linux's 15 characters. Test tunnels now use 8-character names, and a name/lane combination whose interfaces would not fit is refused when the tunnel is created, with the longest name that works.
- Multi-lane tunnels (ecmp-lanes, xgre, gre with lanes) failed their connectivity check: the probe was bound to the first lane while the peer answers on any lane. It now binds to the tunnel's own address.
- A tunnel test reported "test on node timed out" when the servers had in fact answered (for example "peer not reachable"): a retry started after the time window replaced their answer. The servers' answer is reported now.
- Add-on tests (for example backpack-pck) could fail because the Iran side probed before the Kharej side's echo responder was started. The Kharej side is tested first.
- The hub no longer sends an operation whose caller already gave up waiting (it could create a tunnel the hub never recorded).
- Tunnel names over 10 characters were accepted but could never be deployed; they are refused at once (the name field takes 10 characters).
- Names reserved for test tunnels (`trial`, `tr-…`) are refused for your own tunnels: every test removes tunnels with those names.
- sit (IPv6 only) is no longer part of "test every method", and is refused with forwarded ports at creation.
- Updating a server is refused while a test runs on it (the update blocked the test for minutes).
- Removing a tunnel or group is no longer cut short when the browser tab closes.
- Sign-in: parallel wrong passwords from one address are limited to 5 tries like sequential ones, at most two password checks run at once (each needs 16 MiB), and old failure records are forgotten.

## [2.3.10]

### Add server

- The **Add server** line now installs MeshGate from GitHub instead of downloading it from the hub. It installs the hub's own version (so servers match the dashboard) and checks the installer against the release's SHA256SUMS.
- If GitHub is blocked on the new server (or the release download fails before anything is installed), it falls back to the hub's copy as before, so servers that can only reach the hub still work. A hub running an unpublished build (`-rc`) hands out its own copy.
- An install that fails after it started changing the server stops with the error instead of installing the hub's copy on top.

## [2.3.9]

### Trials

- Fixes trials where every method after the first failed with "port 40080 is already forwarded by tunnel tr-…". When a server's hub connection dropped while a test tunnel was being created, the server kept the tunnel but the hub never learned of it, so it stayed on the test port.
- A trial now removes such leftover test tunnels from both servers before it starts and after any failed method. Tunnels of your own pairs are never touched.
- When a server's connection drops mid-trial, the trial waits up to 60 s for it to reconnect instead of failing the remaining methods as offline; if it stays offline, the trial stops with one message naming it.

## [2.3.8]

### Tunnel speed test

- Trials and the Test button now measure each working tunnel's throughput: the Iran server uploads 100 MB to the Kharej server through the tunnel and downloads 100 MB back (4 streams, at most 25 s each way).
- A tunnel below 300 Mbps in either direction is flagged **slow**. Trials rank tunnels at 300 Mbps or more first, then unmeasured ones, then slow ones; the recommendation, the dashboard (Speed column, tunnel test results) and `meshgate-hub trial` show the speeds.
- Works for kernel tunnels, MeshGate's own layer-4 methods (UDP ones included) and add-ons with a forwarded port.
- Servers on 2.3.7 or older show "update it" instead of a speed; add-on speed tests also need the Kharej server on 2.3.8.

## [2.3.7]

### Hub server updates

- Updating the hub's own server (which restarts the hub) no longer signs you out of the dashboard: sign-ins now survive hub restarts. Logging out and changing the password still end them.
- The Update button now reports the outcome instead of spinning "Updating…" and going quiet: an installer failure shows its last output lines, a server that comes back on the same version says the hub's package is that version too, and no result within 3 minutes shows where to look (`journalctl -u 'meshgate-update-*'`).
- Servers on 2.3.6 or older need one manual update to report installer failures; the other messages work for them already.

## [2.3.6]

### Hub tunnels

- Deploying a tunnel now retries automatically when a server rejects the chosen 10.77 subnet, rolling back and trying the next free index on both servers.
- Fixes subnet collisions when one or both servers run older MeshGate versions without subnet reporting.

## [2.3.5]

### Hub tunnels

- Deploying a tunnel now checks both servers' used 10.77 subnets, including stored tunnels and host interfaces, and picks an index that is free on both.
- Fixes deploy failures when one server already used the subnet chosen on the other.
- Older nodes without subnet reporting fall back to the previous behavior until updated.

## [2.3.4]

### Hub servers

- Servers can be renamed directly from the dashboard.
- Each connected server has an Update button that updates MeshGate on it from the hub's offline bundle.
- Connection status is shown as Connected or Disconnected with last-seen time.
- Nodes on this version or newer can update from the hub; older nodes need one manual update first.

## [2.3.3]

### Kernel tunnels

- GRE, GRETAP, FOU-GRE, 6to4, 6to4-GRE, SIT, IPIP, GUE-IPIP, IPIP6 and IP6IP6 now coexist with existing external or MeshGate keyless tunnels.
- A colliding tunnel switches automatically to a keyed GRE or IP6GRE outer carrier; both servers receive the same key through the setup link.
- The first tunnel in each family remains keyless for router compatibility.
- Clearer error advice if a keyless collision still occurs.

## [2.3.2]

### Testing

- Trial tunnels now use a fresh short name for each method, so a delayed or failed deletion can no longer make later methods fail with `a tunnel named "trial" already exists`.
- Leftover old `trial` tunnels on the servers are cleaned up automatically when a new test starts.
- Test tunnel removal is retried on transient errors before reporting a leftover.

## [2.3.1]

### Hub dashboard

- Check tunnel health and last tested latency from Overview. The redesigned dashboard supports narrow screens and light and dark themes.
- Filter test results by method and see how many matching methods work.
- The dashboard skips hidden tables, releases Live charts when you leave the tab, and pauses polling while the page is hidden.
- Stalled status and Live requests time out after eight seconds so updates can resume without a reload.

No changes to tunnel behavior, configuration, or the Hub API.

## [2.3.0]

### Added

- **MeshGate Hub: one dashboard for all servers.** Servers join with one line from *Add server* and download MeshGate from the dashboard itself, so the Iran side needs no internet access. The dashboard deploys, tests, edits and removes tunnels between any two servers.
- **Testing.** Builds every method between two servers, sends real traffic through it, removes it, and recommends the best method plus a backup. Methods that do not answer within 15 seconds are skipped. Results appear in the dashboard as soon as the test ends.
- **Edit tunnels.** Change the Iran or Kharej server, ports, method, profile and backup; saving rebuilds the tunnel.
- **Groups.** Several tunnels behind one port with health-based failover.
- **Live page.** Bandwidth, ping, loss, traffic totals and server load with graphs (15 minutes to 24 hours).
- **Login with username and password.** `meshgate-hub passwd` sets both.
- **Free browser-trusted certificate.** Optional Let's Encrypt certificate for the dashboard's IP address, renewed automatically; servers keep using the pinned certificate.
- **Simpler installer.** It asks what the server is (dashboard / join a dashboard / install only), the login and the certificate, then prints a summary with the address, login and next steps. `--hub`, `--join`, `--public-cert` and `--user` skip the questions.
- **No sponsor ads.** The sponsor slot in the panel and the Telegram sponsor posts are removed.
- **Server menu.** `sudo meshgate` now shows what runs on the server, the dashboard login, update, logs and uninstall. Tunnels are managed in the dashboard; the stand-alone menu moved to `sudo meshgate classic`.

### Fixed

- A second GRE (or GRETAP / FOU-GRE) tunnel between the same servers failed with "File exists"; tunnels next to an existing keyless GRE now get their own key.
- The install no longer links `/usr/local/bin/c-tunnel` (an old link to MeshGate is removed; a real c-tunnel install is never touched).

## [2.2.0]

### Added

- **Stream encryption.** Pinned TLS 1.3 protects TCP and its mux variants. Protected WS and WSS exchange ephemeral X25519 shares after the standard HTTP Upgrade, verify the pinned listener identity, and use ChaCha20-Poly1305 for authentication and data. WSS keeps its outer TLS layer. Direct and reverse L4 tunnels and supported TCP/WS TUN carriers can use this protection.
- **QUIC DATAGRAM.** Multiplex TCP streams and unreliable UDP datagrams over pinned TLS 1.3. Choose Reno or BBR, optional QUIC wire settings, and adaptive FEC. Datagram sizing uses the path MTU, enforces an upper bound, and preserves datagram boundaries.
- **Adaptive FEC.** Supported TUN gaming FEC methods and QUIC DATAGRAM can use authenticated loss feedback to choose XOR parity. Fixed mode stays the default. Adaptive mode leaves originals on the normal send path.
- **FakeTCP.** Added an optional stateful handshake, peer lifecycle tracking, packet-size validation, and an operator-controlled RST guard. Enable the handshake on both peers.
- **Built-in Proxy.** The node-local SOCKS5 (TCP and UDP) and HTTP/CONNECT service now supports explicit loopback or tunnel-IP listening scopes. CLI and panel management use validated settings, expose status and forwarding guidance, and support optional credentials. Existing proxy configurations retain their listening scope.

### Changed

- **TCP and UDP forwarding.** Added opt-in early TCP chunk variation without increasing padding bytes and kept handshake jitter at zero by default. Improved UDP batch draining, short-burst buffering, and UDP-flow cleanup. KCP sessions carrying `udpmux` use immediate ACKs for low receive load and batch ACKs when sustained receive traffic warrants it.
- **CLI, panel and configuration.** Added stream protection and pinned listener setup, WSS edge settings, QUIC controls, FakeTCP options, and FEC-aware MTU recommendations. The panel and CLI show when the dialer is waiting for the listener's setup link. Backups and setup links preserve protected transport settings.
- **Connection testing.** QUIC DATAGRAM requires a configured tunnel with a pinned listener rather than an unpaired Connection Test probe.
- **Offline and GitHub release packaging.** Linux amd64, arm64, and armv7 bundles ship the proxy systemd unit and checksums for their own assets. Updates restart an active proxy. Release jobs build the source of the selected tag and publish the matching changelog section.

### Security and reliability

- Connection Test starts its speed window after the first delivered bytes or destination ACK. Uploads bound bytes in flight while feedback is slow and grow the window as bytes are confirmed, preventing false zero readings on busy tunnels.
- Protected setup links require a versioned envelope. Stream encryption rejects legacy handshake fallback, requires authenticated stream completion, and bounds unauthenticated WebSocket admission. TUN token proofs use session-bound keys and data framing authenticates FEC metadata before advancing replay state.
- Direct WSS verifies the listener pin. Through a terminating reverse proxy, WSS validates the proxy certificate and separately verifies the tunnel listener pin.
- Proxy listener, credential, and service settings are validated. Passwords stay in the local proxy state and the panel reports only whether one is set.
- On Linux, proxy changes from the CLI and panel use a shared file lock. A failed systemd change restores the prior proxy configuration.
- Release checks validate that the source version matches the tag. Offline package manifests cover the installer and architecture-specific payload. Tar extraction works across UID mappings and leaves file ownership to the installer.

### Pre-release fixes

- Retry TCP and UDP port binds independently. Releasing a busy UDP port restores forwarding while existing TCP streams continue.
- Show upload and download outcomes independently and exclude incomplete measurements from throughput recommendations. Apply the same paired-listener requirement to QUIC DATAGRAM in individual and full Connection Tests.
- Show the measured loopback jitter cost and WebSocket padding overhead beside the stream controls in both interfaces.
- Verify protected listener fingerprints across the backup before writing tunnels or restarting services. A missing or different identity includes recovery instructions.
- Wait for the proxy process to signal readiness after binding its mandatory loopback port. A failed port change triggers configuration rollback.
- Include the install stage, on-disk CLI version and affected systemd unit in partial-upgrade errors, including the panel's update result.
- Distinguish a locally active service from verified peer connectivity in CLI and panel status. Refine light and dark dashboard layouts, navigation, management controls and responsive forms. Fix validation of names and base paths containing hyphens and the confirmation flow when clearing Telegram settings.

- Earlier pre-release verification covered 24 Go packages in normal and race builds, plus Go vet, Go build and 27 Python automation tests. Headless Chrome exercised 14 dialogs and all four main views at 11 widths. Separate browser checks covered the Go API session and CSRF controls. See [the local release handoff](README_HANDOFF.md).

### Final local release

- Connection Test negotiates receiver credit for the download direction, starts measurement on the first confirmed data, and lets ready streams progress independently. Direct probes get a final read within the shared deadline.
- Updated kcp-go to 5.6.48. Cancelled KCP sessions release blocked writers, smux writes retain ownership of in-flight buffers on error, and cancelled forwards close their sockets and drain queued work. SOCKS5 UDP bounds concurrent associations and destination sockets. HTTP CONNECT and SOCKS TCP release idle half-closed relays.
- In local Linux/amd64 benchmarks, framed TCP copy rose from 96.5 to 145.7 MB/s for a 1 MiB transfer, with 35 allocations reduced to 2. The L4 datagram benchmark went from one allocation to zero, SOCKS5 UDP from 11 to 2, and software segmentation of a 60 KiB TUN packet from 74.8 to 32.2 µs. These measurements describe the test host. See the handoff for conditions and limitations.
- The panel uses the backend version and Fold mark on the login screen and dashboard. The four views share light/dark themes, keyboard navigation, a command palette, bilingual tunnel filters, copy feedback, compact port lists and download/upload curves. Live polling preserves unchanged elements. Connection Test keeps its layout across method changes and shows a radial speed gauge.
- The method-payload regression test uses the same 200 ms warm-up and 800 ms measurement window as Connection Test. It still requires positive receiver-confirmed transfer in both directions. A delayed receiver could miss the previous test-only 100 ms window.
- Replaced the old README banner with the Fold hero and added separate screenshots of Overview and Tunnels to the English, Persian and Russian guides. Removed the panel-design footer credit from the interface. Offline archives now carry LICENSE and NOTICE in their verified file lists.
- The preceding local build passed Go vet, all 24 tested packages under the race detector, 27 installer/automation tests, and a Chrome check against the Go panel API. The screenshot pass also checked login, Overview, Tunnels and the mobile footer.

### Path selection, client addresses and panel updates

- **Send Real Client IP.** Like BackPack’s opt-in forwarding feature, MeshGate sends a binary PROXY protocol v2 header before the first application byte on public TCP forwards. Enable PROXY v2 on the destination service first. The CLI, panel, API (`send_real_client_ip`) and peer setup links carry the setting. Switching the active IP pair or compatible backup method preserves it. The IPv6 header-encoding benchmark measured 0 B/op and 0 allocs/op on Linux/amd64.
- **Smart multi-IP.** Configure up to eight local/remote IP pairs, including the primary. The agents score reachable pairs by RTT, jitter and probe loss. A sustained improvement can move a healthy tunnel. On failure they can select another pair or the configured backup method. Authenticated peer coordination gives the listener time to become ready before the dialer switches. Without a control reply the peers retry independently. The score does not measure bandwidth.
- **Panel.** The near-black, macOS-inspired dark theme spans all four views. Polling pauses in hidden tabs or after 75 seconds of inactivity and resumes when the view is active. Skeletons reserve space on the first load, and tab transitions animate only transform and opacity, respecting reduced motion. Hovering shows a timestamped tooltip with download and upload values and a marker on each available curve. The scrolling wave targets 60 fps. The navigation scrolls with the page. The sponsor occupies the desktop sidebar and sits directly below the navigation on mobile.
- **Overview resource meters.** CPU, memory, disk, swap, server download and server upload appear above Tunnel traffic. Each meter shows up to 24 recent samples. The two network meters use the host interface rates and show the peak for each direction over that window.
- **Traffic totals and screenshots.** Overview sums recorded RX and TX across current and archived tunnels. The subtitle identifies the cumulative total. Three pills show download rate, upload rate and the number of tunnels up. Missing counters produce a lower bound when a subtotal is available. All three READMEs use the updated jade Fold banner and the current Overview and Tunnels screenshots.

- Before the resource-meter update, Go vet and all 27 Python installer/automation tests passed. The full Go race run passed all 24 tested packages (607 passing cases including subtests, seven packages without tests). Two raw-socket tests skipped in the unprivileged run. Separate race runs passed both the PCK and ICMP cases, covering all 454 top-level Go tests (609 cases including subtests) across the runs. The additional browser-tagged Chrome test against the Go panel API also passed. Panel review covered 32 visits and captured eight reference screenshots. The preview service was stopped and its port released.

- On the final panel source, Go 1.26.10 passed `go vet ./...` and the uncached race suite. All 609 tests and subtests passed across the full run and the two raw-socket cases run separately on isolated loopback. Chrome checks passed on desktop and mobile in both themes.

### Upgrade

- Upgrade both peers of **protected WS/WSS**, including their mux variants and protected WebSocket TUN carriers, to **v2.2.0** together. This release removes the previous nested TLS exchange. Preserve `/etc/meshgate/transport-identity.pem` on the listener to keep its existing pin.
- Set up a new protected tunnel on the listener first and import its link on the dialer. For an existing proxy, a missing `bind_scope` preserves loopback and local tunnel IP listeners. New proxy settings default to loopback.

## [2.1.1]

### Added — Zero-Interface Mode for Stealth, Gaming & UDP-Crypt Tunnels
- **Zero-Interface Port-Forward Mode (`NoInterface`, `pkg/l4/stealth_transports.go`, `pkg/catalog`, `pkg/tunnel`, `cmd/meshgate-engine`, `scripts/meshgate-kernel.sh`):**
  - New `stealth-tcp`, `stealth-ws`, `game-dtls`, `game-udp`, `game-fec`, `game-dup`, `wg-stealth`, and `rudp-fec` tunnels now default to **zero-interface mode** (`NoInterface: true`) in both CLI and Web Panel, forwarding TCP & UDP ports directly over their exact AES-256-GCM + DPI/TLS/WebSocket/FEC/Dual-Send wire framing with **0 TUN devices in `ip a`** and **0 `iptables` NAT rules**.
  - **100% Backward Compatible with Existing Tunnels & Backups:** Existing TUN tunnels and restored older backups omit `no_interface` (`false`) and keep running on their dedicated `ct-<name>` interfaces untouched; `RestoreBackup` also restores older backups containing legacy methods cleanly.

### Added — Universal & Lightweight Offline Installation
- **Offline Release Bundles (`scripts/build-release.sh`, `install.sh`, `README.md`, `README_FA.md`, `README_RU.md`):**
  - Every GitHub Release now ships lightweight per-arch offline bundles (`meshgate-offline-amd64.zip` ~8.5 MB, `arm64` ~7.6 MB, `armv7` ~7.9 MB, `amd64.tar.gz` ~8.6 MB) plus universal all-arch `meshgate-offline.zip` / `.tar.gz`.
  - `install.sh` auto-detects extracted offline bundles (and supports `--offline <path>`), verifies `SHA256SUMS` with zero GitHub/`apt-get` calls, applies SELinux `restorecon` on RHEL/Rocky/Alma/CentOS/Fedora, and drops the obsolete mandatory `wireguard-tools` apt requirement.

### Fixed & Improved — Precision MTU Selection & Faster, More Accurate Connection Test
- **Exact Wire Overheads & Live MTU Discovery (`pkg/catalog`, `pkg/tunnel/mtu*.go`, `pkg/cli`, `pkg/webpanel`):**
  - Fixed underestimated wire overheads for `game-udp` (`48 → 57`), `game-fec` (`56 → 65` including 4B XOR parity header), and `game-dup` (`52 → 59`) to eliminate `DF=1` `EMSGSIZE` packet drops at full MTU.
  - Aligned TCP-stream carriers (`stealth-tcp`, `stealth-ws`, `frp+`, TURBO/HYPER BBR carriers) to fit cleanly inside 1 TCP MSS segment.
  - Added `DetectUnderlayMTU` (reads real cloud NIC MTU like `1450`) and fast Linux `DF=1` ICMP `ProbePathMTU` (with RFC 1191 Next-Hop MTU support), exposed via CLI wizard/Edit and Web Panel `GET /api/mtu` + **Detect optimal MTU** button.
- **Connection Test v2.1.1 (`pkg/conntest`):**
  - **Independent Direct & Reverse Tests:** Layer-4 (`direct+<t>` vs `<t>`), `stealth-tcp` vs `rev+stealth-tcp`, `stealth-ws` vs `rev+stealth-ws`, and UDP-Crypt/Gaming rows now run completely separate real tests (Iran actually dials Kharej for `direct+<L4>` and Direct `stealth-tcp`).
  - **Iran-Side Method Filter Sync:** When Kharej selects specific methods (`--only` / Web Panel checkboxes), `ctlPing` sends the selected list so Iran's live board and probe loop test **only** the selected methods instead of probing everything.
  - **50% More Echo Probes & ~2× Faster Total Runtime:** Raised `Probes` from `10` to **`15`** for sharper RTT, jitter, and packet-loss accuracy while running `PathMTU` in parallel with Phase 1, exiting echo wait early, and tightening L4/carrier measurement & polling windows.
- **Pooled KCP (`udp`) Bidirectional Stability (`pkg/l4/kcpconn.go`, `pkg/l4/transport.go`, `pkg/pathctl`):**
  - Prevented idle pooled `udp` sessions from ramping `pathctl` send windows to full ceiling before traffic begins, capped per-stream pooled `udp` windows and write chunks (`16 KiB`), and kept KCP `WriteDelay` off so heavy outbound bursts never starve incoming packets or reverse ACKs (~8× fewer UDP socket drops under load).

## [2.1.0]

### Added — Adaptive & 3-Tier Performance Profiles (`AUTO` / `ECO` / `TURBO` / `HYPER`)
- **Universal Per-Tunnel Performance Profiles (`pkg/catalog`, `pkg/tunnel`, `pkg/agent`, `pkg/l4`, `cmd/meshgate-engine`, `scripts/meshgate-kernel.sh`):**
  - Replaced standalone `turbo+` protocol entries with a unified Performance Profile selectable on **every tunnel** at creation time (CLI wizard & Web Panel) and changeable anytime via `meshgate set-profile <name> <auto|eco|turbo|hyper>`, CLI Edit menu, or Web Panel Edit modal.
  - **`AUTO` (Adaptive — First in List / Recommended):** Runs in `ECO` during low-traffic periods (`< 5 Mbps`), automatically boosts both Iran & Kharej servers to `TURBO` under sustained load (`>= 15 Mbps` for 15s) or `HYPER` (`>= 120 Mbps` on 4+ CPU / 3.5+ GiB RAM hosts), and smoothly demotes back after 60s of quiet traffic with a 90s anti-flap cooldown. Live active tier (`AUTO → ECO` / `AUTO → TURBO` / `AUTO → HYPER`) is displayed in real time in CLI (`meshgate status`), Web Panel cards, and Telegram Bot (`/status` and tunnel detail view).
  - **`ECO` (Standard):** Lowest CPU/RAM footprint (`L4 Pool: 8`, `Conns: 2/1`, `smux: 16 MiB / 4 MiB`, `KCP window: 2048`, `revCarrier: 4 streams / 128 KiB bufio / 1024 queue`, `UDP buf: 4 MiB`, `txqueuelen: 4000`; Direct core L3 runs raw kernel encapsulation).
  - **`TURBO` (High Speed):** Balanced resource usage & higher throughput (`L4 Pool: 16`, `Conns: 4/2`, `smux: 64 MiB / 16 MiB`, `KCP window: 4096`, `revCarrier: 8 streams / 256 KiB bufio / 2048 queue`, `UDP buf: 16 MiB`, `txqueuelen: 10000`; Direct core L3 auto-enables 8-stream BBR TCP carrier).
  - **`HYPER` (Ultra Speed):** Maximum resources & peak throughput (`L4 Pool: 32`, `Conns: 8/4`, `smux: 128 MiB / 32 MiB`, `KCP window: 8192`, `revCarrier: 16 streams / 512 KiB bufio / 4096 queue`, `UDP buf: 32 MiB`, `txqueuelen: 20000`, Linux `SO_BUSY_POLL=50` on TCP/KCP/carrier sockets; Direct core L3 auto-enables 16-stream BBR TCP carrier).
  - **Seamless Backward Compatibility:** Existing tunnels from v2.0.x automatically default to `ECO` (and legacy `Carrier: true` Direct tunnels default to `TURBO`) with zero breakage.

### Added — New Stealth Transports (`stealth-tcp`, `stealth-ws`) & One-Line Peer Setup
- **`stealth-tcp` & `stealth-ws` (`FamilyStealth`, Direct & Reverse):**
  - `stealth-tcp`: Multi-stream AES-256-GCM encrypted Layer-3 TUN tunnel framed in TLS 1.3-shaped application-data records (`0x17 0x03 0x03`), with flow-pinned 5-tuple hashing, BBR pacing, and profile-scaled stream pools.
  - `stealth-ws`: Multi-stream AES-256-GCM encrypted Layer-3 TUN tunnel over WebSocket with secret-derived URL path (`SHA-256`, constant-time verification, `404 Not Found` on unauthorized probes), optional custom `Host` / SNI, `1 MiB` WebSocket read-limit & `8 KiB` header-cap hardening, and clean `sync.Once` shutdown.
- **One-Line GitHub Install & Auto-Connect (`install.sh`, `pkg/catalog`, `pkg/cli`, `cmd/meshgate`, `pkg/webpanel`):**
  - Added `--apply-link 'ctunnel://...'` (and `MESHGATE_APPLY_LINK`) to `install.sh` with strict regex & length validation (`^ctunnel://[A-Za-z0-9_-]{1,8192}$`), automatically running `meshgate apply-link` right after installation and skipping the interactive menu.
  - Added `catalog.OneLineInstallCommand()` and displayed the copy-pasteable one-liner alongside the raw `ctunnel://` link in CLI (`showLink`, `meshgate link <name>`) and Web Panel (`#dlg-link` with dedicated **Copy install command** button).
  - Improved `meshgate apply-link` output to print accurate port/peer details and performance profile for both Layer-4 and Layer-3 tunnels.

### Changed & Optimized — Gaming Engine, Protocol Lineup & Legacy Gating
- **DTLS 1.3 Promoted to Gaming as `game-dtls` (`pkg/catalog`, `pkg/dpi`, `cmd/meshgate-engine`):**
  - Renamed `dtls-1.3` to `game-dtls` and moved it into `FamilyGaming` alongside `game-udp`, `game-fec`, `game-dup`, and `game-kcp`.
  - Automatic migration (`LoadStore` & `DecodeSetupLink`) upgrades existing `dtls-1.3` tunnels and backup methods transparently while keeping 100% identical wire framing and key derivation (`"udp-crypt-framer|dtls-1.3"`).
  - Enabled full Gaming QoS (`DSCP EF`, `SO_PRIORITY=6`, `IP_PMTUDISC_DO`, `SO_BUSY_POLL=50`) on `game-dtls` and zero-allocation `WriteToUDPAddrPort` writes in `udpcrypt.go`.
- **Gaming Engine Optimizations (`cmd/meshgate-engine`, `pkg/l4`):**
  - Fixed `game-fec` multi-worker XOR group collision by pinning `game-fec` to `worker=1` (matching `rudp-fec`) so 0-RTT parity reconstruction stays lossless under load.
  - Enabled `IP_PMTUDISC_DO` and `SO_BUSY_POLL=50` (on `HYPER`) for `game-kcp` sockets.
- **Scoped `frp+` & Curated Active Protocol Lineup (`pkg/catalog`, `pkg/tunnel`, `pkg/conntest`, `pkg/cli`, `pkg/webpanel`):**
  - Scoped `frp+` reverse/carrier support strictly to core IPv4 L3 methods (`xgre`, `xgre-ip`, `6to4`, `ipip`, `gre`).
  - Kept all essential L4 transports (`tcp`, `tcpmux`, `pck`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `udpmux`) active.
  - Marked 23 deprecated/weak legacy methods (`Legacy: true`): blocked from new tunnel creation and removed from Connection Test, while keeping all existing legacy tunnels 100% manageable, editable, startable, stoppable, and deletable (tagged `[LEGACY]` in CLI & Web Panel).
- **Connection Test Layer-4 Stability (`pkg/conntest/layer4.go`):**
  - Configured Connection Test L4 probes to run with `ProfileTurbo` and tuned `ProfileEco` KCP burst/interval parameters so `udp` / `udpmux` benchmarks pass reliably without burst stalls.

### Fixed & Improved — Telegram Bot 100% Premium Custom Emojis (`pkg/notify`)
- **Complete Premium Coverage Across Messages, Alerts, Captions & Inline Buttons:**
  - Fixed `ensureEmojiPack` stopping early after 12 resolved icons; now scans all fallback packs (`RestrictedEmoji`, `AnimatedEmojies`, `EmojiIcons`, `TelegramEmoji`, `IconsEmoji`) with deterministic animated-first priority, semantic synonym fallback (`iconAliases`), and pack-wide universal fallback so all 50 UI icon keys resolve to real `custom_emoji_id`s.
  - Added `upgradeHTML`, `upgradeButtons`, and `upgradeView` across every outgoing bot message, callback edit, async alert (`up`, `down`, `back`, `Failover`, `QuotaAlert`), daily/manual traffic report, `SendTest`, and backup document caption (`SendDocument` now also strips custom emojis and retries cleanly if rejected by Telegram).
  - Assigned semantic icon keys to every inline keyboard button (including Auto-Backup interval presets and Daily Report hour pickers) so 100% of buttons display animated `icon_custom_emoji_id` when Premium is active, while gracefully falling back to standard Unicode emojis for non-Premium accounts.
  - Fixed `observeUserPremium` so manually forced `PremiumEmoji: "on"` still loads the emoji pack even when update `From` metadata is absent.

## [2.0.1]

### Fixed — Layer-4 TCP & Direct/Reverse TCP Tunnel Reliability
- **Silent / Blackholed Pooled TCP Connections (`pkg/l4/tcp_linux.go`, `pkg/l4/peek_linux.go`, `cmd/meshgate-engine/revcarrier.go`):**
  - Enabled Linux `TCP_USER_TIMEOUT` (`20s`) and tighter TCP keepalive (`Idle: 10s, Interval: 3s, Count: 3`) on all Layer-4 TCP carrier sockets and 8-stream TCP carrier streams (`frp+*` / `turbo+*`), eliminating ~15-minute blackholed TCP zombies when intermediate firewalls/NATs drop idle flows silently without FIN/RST.
  - Enhanced `socketClosed()` on Linux with `TCP_INFO` state and unacked-retransmit detection so half-open or stalled pooled sockets are evicted immediately before ever being handed to a user connection.
- **Keepalive Pool Starvation (`pkg/l4/server.go`):**
  - Fixed `keepPool` draining the entire connection pool (`takeAll`) and pinging sequentially with a 5s timeout per dead socket — which could leave the pool empty and drop incoming user traffic with `"no connection from the Kharej server"`.
  - Pings now run concurrently in bounded halves (`pingPoolOnce`, `2s` per-socket write deadline) while keeping at least half of the pool available to incoming users at all times and preserving `Links` counts during sweeps.
- **Reverse TCP Idle Connection Storm (`pkg/l4/client.go`):**
  - Fixed `runPool` comparing total `Links` (idle + busy) against `poolWant`, which multiplied idle Reverse TCP connections from 16 to 64 within 6 seconds with zero traffic (causing reconnect bursts to hit `maxPendingPerIP` and trigger ISP/firewall rate limits).
  - Idle and busy stream counts are now tracked separately; temporary burst workers spawn only when active traffic drains the idle pool and exit automatically once the pool recovers.
- **Direct L4 (`direct+tcp`) Connection Runaway, Socket Leak & Silent Dial Errors (`pkg/l4/server.go`, `pkg/l4/client.go`):**
  - Replaced polling refill in `dialDirect` with slot-bounded event-driven refill so idle Direct pools stay steady at `Pool` (16) without doubling on startup or growing every 20s ping cycle, closed rejected sockets when the pool is full, and added rate-limited error logging for dial, handshake, and forwarding failures.
- **Kharej Backend Local Address Fallback (`pkg/l4/client.go`, `cmd/meshgate-engine/l4.go`):**
  - Services listening on `[::1]` (IPv6 loopback) or the Kharej server's local interface IP (instead of `127.0.0.1`) previously failed silently with `ECONNREFUSED` and zero traffic. Kharej now falls back across `127.0.0.1`, `[::1]`, and verified local-interface addresses on this host (never external IPs), with rate-limited error logs when a backend port is unreachable.
- **Live TCP Traffic Counters, Slow-Stream Idle Timeout & Half-Close Deadlines (`pkg/l4/l4.go`):**
  - Fixed swapped `SetReadDeadline(halfCloseIdle)` targets in `pipe()` so half-closed streams time out the still-reading peer in 30s instead of lingering for 10 minutes.
  - Lowered `copyChunk` from `1 MiB` to `64 KiB` (matching Linux's default pipe buffer for zero-copy `splice`), ensuring active connections under 1 MiB report live RX/TX traffic immediately and refresh idle deadlines smoothly.
- **Rolling Upgrade Compatibility with v1.x Peers (`pkg/l4/client.go`, `pkg/l4/peerauth.go`):**
  - Fixed `dialAndHandshake` falling back only to `CT4\x02` when talking to an unupgraded v1.x server that only accepts `CT4\x01`, while preserving strict `CT4\x03` downgrade protection whenever pinned or configured strict.
- **NAT VPS Setup Links, Port Conflicts, Health Diagnostics & PCK Fallback (`pkg/webpanel`, `pkg/cli`, `pkg/tunnel`, `pkg/health`, `pkg/pck`):**
  - On 1:1 NAT VPSes with RFC1918 interface IPs, Layer-4 / Reverse / Carrier tunnel creation now prefers the server's public IPv4 for `ctunnel://` setup links so peers do not dial private addresses.
  - Fixed `exclusivePort` in `pkg/tunnel/config.go` to catch Direct Layer-4 port collisions; fixed `deploy.go`/`linktest.go`/`index.html` Direct L4 detection for `game-kcp`; fixed CLI `applyAndReport` and `pkg/health` output for Layer-4 TCP/Direct tunnels (including warning when an Iran L4 tunnel has no forwarded ports); fixed `pkg/pck/pckconn_linux.go` `openTx` fallback to raw IP socket when `txFile.SyscallConn()` fails.

## [2.0.0]

### Security
- **Go 1.26.10 Toolchain & Zero Reachable CVEs:** Releases are built with Go 1.26.10 (pinned in `go.mod`) and updated `golang.org/x/net` (`v0.62.0`), `x/crypto`, and `x/sys`. Earlier `v1.1.x` releases used Go 1.22 where `govulncheck` reported 37 reachable standard-library vulnerabilities (`net/http`, `crypto/tls`, `crypto/x509`, `net/url`); `govulncheck` now reports **0 reachable vulnerabilities**.
- **Layer-4 Handshake Flood Protection:** The Iran end of a Layer-4 tunnel caps unauthenticated in-flight handshakes at **64 per source IP** and **1024 globally**, immediately closing excess flood connections before file descriptors or goroutines can be exhausted, and drops idle WebSocket keep-alive connections after **60 seconds**.
- **Web Panel TOTP 2FA, IP/CIDR Allowlist & Browser Isolation Headers:**
  - Optional **RFC 6238 TOTP Two-Factor Authentication** (`pkg/webpanel/totp.go`) compatible with Authenticator apps.
  - Optional **IP / CIDR Allowlist** restricting Web Panel access to trusted IPv4/IPv6 ranges.
  - Sends strict `Content-Security-Policy` (`media-src 'self'`), `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Permissions-Policy` headers, and rate-limits failed login attempts per `/64` IPv6 prefix.
- **Cryptographic Telegram Web Panel Authentication (`pkg/notify/webapp_auth.go`):**
  - **HTTPS Mini App (`web_app`):** Verifies Telegram's signed `initData` using `HMAC-SHA256("WebAppData", botToken)`, checks `auth_date` freshness, and confirms numeric `user.id` belongs to a configured admin (`401 Unauthorized` otherwise).
  - **Default HTTP 1-Tap Login (`#tgToken`):** Issues 30-minute `HMAC-SHA256("CTunnelPanelLoginV1", botToken)` signed tokens bound to the admin's numeric Telegram User ID and removes `#tgToken` from browser history via `history.replaceState` upon sign-in.
- **Atomic Private Config Writes & Constant-Time Auth:** `telegram.json`, `telegram-state.json`, `panel.json`, and `state.json` are written atomically through `0600` temporary files; connection-test and peer handshake secrets are compared in constant time; self-update strictly validates `owner/repo`.

### Added — 21 New Transports (28 → 49 Methods Across 6 Families) & 3 Operating Modes
- **Three Tunnel Operating Modes (CLI & Web Panel):**
  1. **Reverse Mode (`1`):** Kharej dials in and Iran only listens (zero outbound connections from Iran to foreign IPs).
  2. **Direct Mode (`2`):** Iran dials Kharej directly for lowest latency.
  3. **8× BBR Turbo Direct Mode (`3`):** 8 parallel BBR-paced TCP carrier streams for maximum throughput over throttled routes.
- **9 Layer-4 Direct & Reverse Transports (`pkg/l4`, `FamilyReverseL4`):**
  - `tcp` — Pooled TCP connections (16-connection warm pool, zero-copy kernel `splice`, isolated stream per user connection so TCP never runs inside TCP).
  - `tcpmux` — Multiplexed `smux` v2 streams over 4 TCP connections (`16 MiB` stream window, `64 KiB` frames).
  - `pck` — Multiplexed `smux` over KCP inside hand-built raw-socket TCP segments (`pkg/pck`, classic BPF filter, no kernel TCP state on either side, AES-encrypted, automatic iptables RST suppression and cleanup).
  - `ws` — WebSocket transport (1 connection per user flow, optional custom `Host` / SNI).
  - `wsmux` — Multiplexed `smux` streams over WebSockets.
  - `wss` — WebSocket inside TLS (auto-generated or custom TLS certificate, optional `Host` / SNI).
  - `wssmux` — Multiplexed `smux` streams over TLS WebSockets.
  - `udp` — Pooled KCP sessions over UDP (AES-encrypted, explicit frame FIN signaling for immediate half-close/close propagation).
  - `udpmux` — Multiplexed `smux` streams over KCP-over-UDP sessions (AES-encrypted).
  - Supports both TCP and UDP port forwarding, manual or `ctunnel://` link setup on Kharej, and automatic Layer-4 Failover to a backup Layer-4 method.
- **4 Dedicated Gaming Protocols (`FamilyGaming`, Direct & Reverse):**
  - `game-udp` — Ultra-low-overhead encrypted UDP with `DSCP EF` (`0x2e`) and `SO_PRIORITY 6` QoS prioritization, `IP_MTU_DISCOVER=DO`, and zero head-of-line blocking for lowest possible ping and jitter.
  - `game-fec` — Gaming UDP with **0-RTT XOR Forward Error Correction** (1 parity packet per 2 data packets) reconstructing lost packets immediately without retransmission wait.
  - `game-dup` — Gaming UDP with dual-send redundancy for small latency-critical game packets (`<= 320 B`) to survive bursty loss.
  - `game-kcp` — Low-latency Layer-4 gaming port-forwarder using a tuned `5 ms` nodelay KCP loop (`NoDelay(1, 5, 2, 1)`) for TCP and UDP game ports.
  - Dedicated **Gaming** category in CLI and Web Panel with Direct and Reverse subcategories and per-protocol descriptions.
- **2 Stealth Layer-3 Transports (`FamilyStealth`, Direct & Reverse):**
  - `faketcp` — AES-256-GCM Layer-3 tunnel encapsulated in TLS records inside hand-built raw-socket TCP segments (`pck` carrier): middleboxes see one consistent TCP TLS connection while packets travel at UDP speed with no inner retransmission.
  - `icmp` — AES-256-GCM Layer-3 tunnel inside ICMP Echo Request/Reply (`ping`) with a secret-derived identifier and automatic kernel echo-reply suppression rule.
- **3 New UDP-Crypt Protocol Look-Alikes (`FamilyUDPCrypt`, Direct & Reverse):**
  - `stun-turn` — WebRTC TURN ChannelData header framing + AES-256-GCM (automatically selects UDP port `3478` when free).
  - `gtp-u` — 3GPP mobile core GTP-U G-PDU header framing + AES-256-GCM (automatically selects UDP port `2152` when free).
  - `esp-udp` — IPsec NAT-T ESP-in-UDP header framing + AES-256-GCM (automatically selects UDP port `4500` when free).
- **3 New High-Speed Kernel L3 Carriers (`FamilyKernelL3`):**
  - `bareudp` — Linux 5.7+ kernel BareUDP device encapsulating IPv4 directly in UDP with zero tunnel header overhead (automatically selects UDP port `6635` when free, locked to peer IP via iptables).
  - `xgre` — eXtended multi-lane keyed GRE with `ignore-df`, optional FOU UDP wrapping, ECMP lanes, and MikroTik RouterOS 7 compatibility.
  - `xgre-ip` — IPIP encapsulated inside a multi-lane keyed `xGRE` carrier.

### Added — Telegram Bot v2, Multi-Admin, Iran Tunnel Relay & Passwordless Web Panel
- **Bot Works on Both Kharej and Iran Servers (`pkg/tgrelay`):**
  - Iran servers where `api.telegram.org` is filtered automatically relay all Bot API requests, file uploads/downloads, and sponsor asset fetches through active Kharej tunnels (via L3 tunnel peer proxy or L4 reserved control stream `0xFFFF`).
- **Bot API 10.1+ Native Rich Tables & Live `/start` Network Health Probe:**
  - Uses `sendRichMessage` and `editMessageText` (`rich_message.html`) to render native Telegram `<table border="1">` tables (with automatic fallback to `<pre>` Unicode box-drawing tables).
  - `/start` runs a concurrent live network health test (`probeAllHealth`) across all tunnels and displays a focused table of tunnel status (`UP`/`DOWN`/`QUOTA`/`OFF`), live ping (`RTT ms`), packet loss / stability grade, and overall network health score.
- **Bot API 9.4+ Semantic Colored Inline Buttons (`style`):**
  - Buttons are color-coded by function: `primary` (blue: Web Panel, Traffic Report, Add Quota, Restart, Backup, Admins), `success` (green: Tunnels, Healthy tunnels, Start / Override Start, Send Backup, Add Admin, Active toggles), `danger` (red: Down/Quota-stopped tunnels, Stop, Reset Usage, Restart All, Overwrite Restore, Remove Admin, Cancel), and neutral default.
- **Dedicated `⚙️ Manage` Submenu:**
  - Keeps `/start` uncluttered by grouping administrative features under `Manage`: Backup & Restore, Admins, Alerts, Server Resources, Premium Animated Emojis, Language switch (`FA`/`EN`), and Restart All Tunnels.
- **Telegram Premium Animated Custom Emojis (`pkg/notify/emoji.go`):**
  - Automatically detects `User.is_premium` on the bot owner's Telegram account, dynamically resolves animated `.tgs` custom emoji IDs via `getStickerSet` (`RestrictedEmoji` by default, or any custom `t.me/addemoji/<pack>` set inside `Manage → Premium Emojis`), and renders `<tg-emoji>` in messages and `icon_custom_emoji_id` on buttons, with transparent fallback to standard Unicode emojis.
- **Multi-Admin Support:**
  - Configure up to 32 numeric Telegram User IDs via the bot (`Manage → Admins → Add Admin` interactive prompt or `/addadmin` / `/deladmin`), CLI (`Manage → Telegram alerts`), Web Panel, or `telegram.json`, with lockout prevention refusing removal of the last remaining admin.
- **Direct Passwordless Web Panel Button on `/start`:**
  - Shows a clickable `🌐 Open Web Panel` button on `/start` by default over plain HTTP (auto-detecting server IP, port, and private base path with a 30-minute signed `#tgToken` auto-login link), and automatically upgrades to a native Telegram Mini App (`web_app`) button when HTTPS or a public `MiniAppURL` is configured.
- **Expanded Traffic Report (`📊 Traffic Report` & Daily Report):**
  - Native table showing per-tunnel RX, TX, `Δ` delta since last report, Quota usage percentage, archived traffic from deleted tunnels, **Server Total Consumed Volume (`Σ`)**, and **configured Bot Admins**.

### Added — Backup, Restore & Scheduled Auto-Backup with Persistent Traffic
- **`ctunnel-backup/2` Persistent Traffic Accounting (`pkg/tunnel/backup.go`):**
  - Stores every tunnel's cumulative RX/TX bytes (`TrafficSeedRx`, `TrafficSeedTx` + live kernel interface / L4 counters) and server-wide `ArchivedRx`/`ArchivedTx` inside both `state.json` and every backup archive.
  - When a backup is restored or migrated to a new server, each tunnel's recorded traffic is restored and included in total cumulative server traffic (`TotalTrafficAll`).
- **Manual Backup, Safe/Overwrite Restore & Auto-Backup (`pkg/notify/backup.go`):**
  - Download a full JSON backup or upload a backup file directly in the Telegram bot (`Manage → Backup & Restore`), Web Panel, or CLI.
  - Two restore modes: **Safe Restore** (keeps existing tunnels with matching names) and **Overwrite Restore** (replaces matching tunnels).
  - Configurable **Auto-Backup** schedule in the bot (`Off`, `6h`, `12h`, `24h`, `48h`, `7d`, or `1–720h`) automatically delivering backup archives to all admins.

### Added — Per-Tunnel Traffic Quotas & Bandwidth Rate Limits
- **Configurable on Creation & Edit (CLI & Web Panel):**
  - Each tunnel can optionally set a **Traffic Quota (`GB`)**, a **Bandwidth Rate Limit (`Mbps`)**, **both**, or **Unlimited**.
  - Bandwidth limits are enforced via Linux `tc` on L3/L2 tunnel interfaces and a thread-safe token-bucket rate limiter (`pkg/l4/ratelimit.go`) on Layer-4 streams.
- **Automatic Quota Stop & 3 Recovery Actions (`pkg/tunnel/quota.go`):**
  - The agent continuously tracks cumulative RX+TX against `QuotaGB`. Upon exhaustion, it automatically stops the tunnel, marks `QuotaStopped=true`, and sends an interactive Telegram alert to all admins.
  - Stopped tunnels stay disabled until an admin triggers one of three recovery actions (available in Telegram Bot, Web Panel, and CLI):
    1. **Manual Start (Override Quota):** Sets `QuotaOverride=true` and starts the tunnel so it runs without being auto-stopped again.
    2. **Reset Usage:** Resets the tunnel's cumulative traffic counter to `0` and resumes normal quota enforcement.
    3. **Interactive Add Quota (`➕ افزودن حجم`):** Prompts the admin for how many GB to add (supporting both English `25.5` and Persian `۵۰` digits), increases `QuotaGB`, and automatically resumes the tunnel.

### Added — Web Panel v2, Connection Test v2, In-Place Peer IP & Multi-Format Sponsor Space
- **In-Place Change Peer IP (`pkg/tunnel/peer.go`):**
  - Change any tunnel's remote server IP in place from CLI (`Manage → Change Peer IP`) or Web Panel (Manage tab & tunnel card) without deleting or recreating the tunnel; validates IP conflicts, updates config, and restarts the service cleanly.
- **Active Data Probe (`pkg/tunnel/probe.go`) & Real ICMP Ping Cards:**
  - Before declaring an idle tunnel disconnected or triggering failover, the agent sends an active verification probe through the tunnel (L4 stream echo, TCP echo, or ICMP ping) so idle tunnels never cause false-down alerts.
  - Tunnel status cards in the Web Panel measure and display genuine ICMP echo RTT, jitter, and packet loss.
- **Connection Test v2 (`pkg/conntest`):**
  - Benchmarks real Layer-4 tunnels (`pkg/conntest/layer4.go`), `icmp` tunnel-sized echoes (`pkg/conntest/icmp.go`), `faketcp`, `rev+`, and `frp+` carriers alongside all L3/L2/UDP-Crypt methods.
  - Supports selective fast runs: `meshgate conntest -new` (only methods new in v2.0), `-only udp,udpmux,icmp,game-udp` (any comma-separated list), and binary-search `DF=1` Path MTU discovery (`pkg/conntest/pmtu_search.go`).
  - Web Panel Connection Test features an Ookla-style animated sweep arc dial gauge with unified `Ping → Upload → Download` telemetry.
- **Web Panel UX, Live SSE Telemetry & Self-Update (`pkg/webpanel`):**
  - Light, Dark, and Auto themes; live Server-Sent Events (SSE) bandwidth and latency console; CSS-only skeleton shimmer loading states for cards, tables, and sponsor media; crisp button action spinners; and runtime HTML/CSS/JS minification (`pkg/webpanel/minify.go`).
  - **One-Click Self-Update (`pkg/webpanel/selfupdate.go`):** Runs `install.sh` inside a dedicated transient systemd unit so the update survives panel restarts and streams live progress logs.
  - **Smart Host IP Discovery (`pkg/hostip`):** Offers only usable local interface/public IPv4 & IPv6 addresses when creating tunnels.
- **Multi-Format Sponsor Space (`pkg/sponsor`, `pkg/notify/sponsor.go`):**
  - Supports images, animated GIFs, and videos: `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.mp4`, `.webm`, `.mov` validated by magic bytes / ISOBMFF `ftyp` brands.
  - Case-insensitive `sponser*`/`sponsor*` file discovery across server-local `<storeDir>/sponsor/custom/`, `assets/`, remote manifest/GitHub repository, and embedded binary defaults (`default.png` + `136 KiB` fast-start looping `default_promo.mp4`).
  - Non-repeating random rotation on every Web Panel load (plus live `↻` switcher, `ETag` / `304 Not Modified` caching, and automatic `?prefer=image` fallback if `<video>` playback fails).
  - Weekly Friday `12:00 Asia/Tehran` Telegram push (`sendPhoto` / `sendAnimation` / `sendVideo`) with sanitized Telegram HTML captions from `spontext.txt`, inline CTA button from `sponlink.txt`, cached `file_id` reuse, and same-Friday asset pinning across retries.

### Changed — Engine & Kernel Performance Optimizations (Up to 2.5× Faster)
- **Zero-Copy Kernel TCP `splice`:** Layer-4 `tcp` transport splices payload bytes directly between sockets in the Linux kernel instead of copying through userspace buffers.
- **Batched 10 ms KCP ACKs & 4096 Flight Window:** KCP flushes ACKs once per `10 ms` tick instead of one packet per segment, and `pck` scales its in-flight window from `1024 → 4096` segments — accelerating `udp`, `udpmux`, and `pck` by **1.6× to 2.5×** between namespaces, **~25%** at `50 ms` RTT, and **10–20%** at `150 ms` RTT with identical latency.
- **16 MiB `smux` v2 Stream Window & 64 KiB Frames:** Per-stream mux flow window quadrupled (`4 MiB → 16 MiB`) with `64 KiB` frames for high-bandwidth long-RTT paths.
- **Vectorized Batch Socket I/O (`sendmmsg` / `recvmmsg`):** Batched packet transmission and reception in `pkg/pck/pckbatch_linux.go`, `pkg/l4/udpbatch.go`, and `cmd/meshgate-engine/carrier_linux.go`.
- **UDP GSO/GRO, TUN Segmentation Offload & Multi-CPU Decapsulation:** Kernel helper and engine enable UDP Generic Segmentation/Receive Offload, TUN GSO/GRO, RPS multi-CPU tunnel decapsulation steering, and expanded `netdev_budget` / socket buffers.
- **Adaptive Path Controller (`pkg/pathctl`) & Userspace TCP MSS Clamping (`pkg/tcpmss`):** Real-time RTT/loss tracking dynamically adjusts FEC parity ratios, while userspace SYN MSS clamping prevents inner TCP fragmentation.
- **Kernel-Verified `TCP_INFO` Speedtest (`pkg/speedtest/acked_linux.go`):** Measures live throughput via Linux `TCP_INFO` `Bytes_acked` over a 1-second rolling window with peer-confirmed upload accounting.
- **Categorized 4-Step CLI Menu (`pkg/cli/categories.go`):** Terminal setup guides users through Mode → Family → Group → Method with clear descriptions instead of a flat list.

### Fixed
- **Idle Tunnel False-Down Prevention:** Idle tunnels with zero user traffic are probed actively via `pkg/tunnel/probe.go` before being reported down or triggering failover.
- **Busy Layer-4 Pool Health:** A Layer-4 tunnel whose pooled connections are all actively carrying user streams now counts busy connections as healthy links on both Iran and Kharej servers.
- **Connection Test Port Collisions:** When UDP `7712`, TCP `7711`, or Layer-4 `7714` is occupied by another process, Connection Test automatically moves to the next free port and displays the active ports.
- **Point-to-Point Default Route Guard (`pkg/pck/pckroute_linux.go`):** `pck` and `faketcp` skip point-to-point tunnel interfaces (`wg*`, `tun*`, `ct-*`) when resolving the underlay egress interface, and clean up `pck` iptables rules before engine exit.
- **Plain-HTTP Web Panel Clipboard Copy:** Copy buttons inside Web Panel dialogs include a reliable HTTP fallback and explicit failure notice when `navigator.clipboard` is unavailable over plain HTTP.
- **Sponsor Sync Resilience:** Fixed HTTP `304` handling so `spontext.txt` and `sponlink.txt` still refresh when media returns `304`, prevented legacy default overwrites on upgrade, stopped GitHub API `403`/`429` directory listings from wiping cached remote pools, and preserved embedded defaults on `404`.

## [1.1.2]

### Fixed
- Copy buttons in the panel's dialogs (setup link, update command, live log) copied nothing when the panel was opened over plain HTTP, while saying the text was copied. They copy again, and a copy that fails says so.

## [1.1.1]

### Fixed
- The sponsor banner never appeared: the image was lazy-loaded inside a hidden section, so the browser never fetched it. The banner now sits at the top of the panel, under the header, on every tab.
- The address buttons in Create tunnel and Test link no longer list tunnel devices (`ct-*`), point-to-point links or container bridges. The public address is shown once, marked when it is also set on the server, and an address behind NAT carries a warning.
- When every IPv4 service fails, the panel waits a minute before asking again instead of stalling each request for up to 6 seconds.

## [1.1.0]

### Added
- Sponsor banner in the web panel. The image is `assets/sponsor.png` in the GitHub repository, read again from GitHub on every login, and the section stays hidden if GitHub cannot be reached.
- The Create tunnel and Test link forms offer this server's public IPv4 and its own addresses as buttons. Nothing is filled in silently; the user picks the address a tunnel uses.

### Changed
- The public IPv4 comes from IPv4-only services (api4.ipify.org, ipv4.icanhazip.com, v4.ident.me, ifconfig.me), tried in order with a 3-second limit each and kept for 10 minutes. The server no longer reads its public address from the network interfaces.
- An empty "This server IP" still uses the address the engine binds to, so tunnels behind NAT keep starting as before.
- The panel certificate also lists the public and local addresses of the server.

## [1.0.0]

### Added
- Automatic failover. A tunnel can have a backup method; the new `meshgate-agent` service on both servers switches both ends to it when the tunnel stops answering for 45 seconds, and tries the primary again every hour. The two ends agree through the clock, without talking to each other. Needs roughly correct time on both servers (NTP), as UDP-Crypt already does.
- Tunnel benchmark (Manage): download, upload, ping, jitter and loss of every running tunnel, measured through the tunnel, fastest marked. The other server answers on TCP 7719 of its tunnel IP (`meshgate-agent`).
- Auto restart in the panel, with a 24-hour dial and a countdown, as in BackPack. Same schedule as the terminal menu's Auto Refresh.
- Built-in proxy card in the panel: turn the SOCKS5/HTTP proxy on or off, set the port and login, and see the forward to make on the Iran server.
- Colour themes: Ocean, Emerald, Violet, Amber, Rose and Red next to Mono, each light and dark.
- armv7 (32-bit ARM) servers: release binaries and building from source.
- The health check dials the Kharej end of every forwarded port through the tunnel, and says when nothing listens there or a forward is written the wrong way round.

### Changed
- Much faster UDP-Crypt. The TUN device now uses segmentation and receive offload: the kernel hands the engine TCP data in blocks of up to 64 KiB, which are cut into packets before encryption and merged again after decryption, so the device costs one system call per block instead of one per packet. Packets also move through the UDP socket in batches (`sendmmsg` / `recvmmsg`, UDP GSO and GRO) with an 8 MiB socket buffer. Between two network namespaces on 2 CPUs (dtls-1.3, MTU 1400, iperf3): one flow 1630 to 4470 Mbps, four flows 2185 to 4898 Mbps, compared with 0.4. Nothing changes on the wire, so 1.0 and 0.4 servers still work together; both servers need 1.0 for the full speed.
- Kernel tunnels: RPS is set on the network card that reaches the other server when the card has no mask of its own, so a one-queue VPS card no longer decapsulates every tunnel packet on one CPU. Optimize raises `net.core.netdev_budget` and the UDP socket minimums, and sets `net.ipv4.tcp_slow_start_after_idle = 0`, so the reverse carrier's TCP streams keep their speed after a pause.

### Fixed
- The connection test stopped with "the iran responder does not answer on UDP" when that UDP port was closed or filtered on the Iran server. It now marks the UDP and IP-protocol methods as skipped with the reason and still tests the TCP (frp+) methods.
- The built-in proxy could not be reached through a tunnel. A forwarded port arrives at the Kharej server's tunnel IP, but the proxy listened only on 127.0.0.1, so the connection was refused. It now also listens on the local tunnel IP of every tunnel on the server (added or removed tunnels are picked up within 5 seconds), and still never on a public address.
- SOCKS5 UDP through the built-in proxy did not work through a forwarded port: the relay sat on a port the forward does not carry. It now uses the proxy's own port, so forward the same port on both ends (for example `10800=10800`).
- The Built-in Proxy menu says which side of a forward is which: `443=<proxy port>` means Iran port 443 reaches the proxy.

### Upgrade note
- Update both servers to use failover and the benchmark: the agent runs only on 1.0 or newer.

[1.0.0]: https://github.com/CIAUB/C-Tunnel/compare/v0.4.1...v1.0.0

## [0.4.1] - 2026-11-02

### Fixed
- README panel screenshots show the 0.4 panel (desktop, mobile and settings) instead of the 0.2.1 ones.

## [0.4.0] - 2026-11-02

### Added
- Web panel rebuilt after BackPack's current panel: server strip with processor, memory, disk, swap, download and upload meters and their recent history; a dock with Overview, Connection test, Tunnels and Manage; light, dark and automatic appearance.
- Hash routes for every screen (`#/tunnels`, `#/t/<name>/logs`, `#/t/<name>/edit`, `#/health`, `#/settings`…). Dialogs open over their section and closing one returns there.
- Tunnel cards with state colour, live rate, traffic history and Start/Stop, Restart, Live log, Setup link, Edit and Delete.
- Live log per tunnel (`GET /api/tunnels/{name}/logs`): journal lines coloured by level, filter, line count, follow, copy.
- Start and stop a tunnel (`POST /api/tunnels/{name}/start`, `/stop`). A stopped tunnel stays stopped after a reboot.
- Health check in the panel (`GET /api/health`), the same checks as the CLI. They moved to `pkg/health`.
- Backup and restore (`GET /api/backup`, `POST /api/backup/restore`): every tunnel in one JSON file; restore creates and starts the tunnels a server does not have and leaves the others alone.
- Restart all (`POST /api/restart-all`), update check from Manage, random padding field for UDP-Crypt methods in the tunnel form.
- `GET /api/session`, so the page finds out it is signed out without an error in the browser console.
- Traffic totals survive restarts, edits and reboots. `meshgate-kernel down` folds the interface counters into `/etc/meshgate/traffic/<name>` before the interface is deleted, and the panel checkpoints them every minute, so a power cut loses at most a minute. Deleting a tunnel deletes its total.
- New tunnels are named after their end and port: `ir-24001` on Iran, `kh-24001` on Kharej (the tunnel's port, or the first forwarded port for a portless kernel tunnel; `ir-t3` when there is none or the name is taken). A setup link from `ir-24001` builds `kh-24001` on the other server. Names may be up to 10 characters. Existing tunnels keep their names.
- Chart history is sampled by the panel service in the background every 4 seconds, so the charts are already filled when the panel is opened.
- The panel reads every tunnel's state with one `systemctl` call per refresh instead of one per tunnel, and the health check tests tunnels side by side.
- `cmd/meshgate-local`: runs the panel on a desktop with simulated tunnels, for trying the UI (`go run ./cmd/meshgate-local`).

### Fixed
- Restarting a tunnel named `all` restarted every tunnel on the server.
- Copy buttons failed on a plain-HTTP panel, where the browser clipboard API is not available.
- Busy buttons replaced their label and icon with "Working…" and lost the icon afterwards.
- Delete used the browser's native confirm box; Stop, Delete, Restart all and Restore now ask in the panel.
- The tunnel form offered GRE lanes and tunnel ID for every method; they now show only for methods that use them.
- The header could push the page wider than a phone screen when an update was available.

### Upgrade note
- Traffic totals start counting from this version; what tunnels carried before the update is not in them.

[0.4.0]: https://github.com/CIAUB/C-Tunnel/compare/v0.3.0...v0.4.0

## [0.3.0] - 2026-11-01

### Fixed
- Reverse carrier: each TCP stream now has its own keys and replay window, derived from a random stream ID in the handshake. With one shared window, a stream stalled by a TCP retransmit fell behind the other streams and its whole backlog was dropped as replays once traffic passed about 8,000 packets in the stall, which collapsed throughput on lossy links. A recorded connection is still refused, because its handshake is checked against the carrier-wide window.

### Upgrade note
- Update the Iran server before the Kharej servers. A new Iran server still accepts old Kharej servers; an old Iran server cannot read traffic from a new Kharej server.

[0.3.0]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.7...v0.3.0

## [0.2.7] - 2026-10-30

### Added
- Real-time telemetry backend in `pkg/webpanel/telemetry.go`: per-tunnel and aggregate RX/TX rates computed from live tunnel counters, with a 60-sample sliding history, counter-reset handling, and pruning when a tunnel disappears.
- Segmented workspace shell: `Overview` and `Tunnels` are ARIA tabs with `aria-selected`/`aria-controls`, while `Connection Test` and `Settings` open their existing consoles from the same navigation bar.
- Overview telemetry strip: active tunnels (`UP / TOTAL`), aggregate download and upload rates, cumulative data, host IP, and load average.
- Aggregate dual-series RX/TX SVG area chart plus inline per-tunnel sparklines that update their existing DOM nodes in place on every poll, so hover and focus state survive refreshes.
- Instant filter pills (`All`, `Iran`, `Kharej`, `Direct`, `Reverse`, `Up`, `Down`) and a search field matching name, IP, method and port, with an explicit empty state when nothing matches.
- Server-side GitHub release checker at `GET /api/version`: 4-second timeout, 30-minute in-memory cache, 64 KiB response cap, and a silent `update_available: false` fallback on networks without GitHub access. When a newer tag exists the panel shows an update pill and a modal with the release link and the install command.

### Changed
- Tunnel cards keep their existing Edit modal (`PUT /api/tunnels/{name}`) and Copy link action, now inside the Tunnels workspace behind the filters.
- Panel surfaces use frosted translucent cards with 1px specular borders, tabular-numeral telemetry, and system UI/monospace fonts only. No external fonts, CDNs or bundled assets, so the panel still renders on isolated networks.

### Security
- `GET /api/version` is authenticated, calls one fixed GitHub URL, and only returns a release link that starts with `https://github.com/`.
- Telemetry history is mutex-guarded and bounded to 60 samples per tunnel; the inline CSP hashes stay generated from the LF-normalized style and script blocks.

[0.2.7]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.6...v0.2.7

## [0.2.6] - 2026-10-30

### Added
- Two-mode Connection Test: Iran listener with a generated `ctunnel-test://` link, live status, one-click copy, open UDP/TCP ports and a 15-minute self-closing lifecycle; Kharej async live tester with method table, Path MTU, and Best Direct / Best Reverse deployment.
- Tunnel Edit modal backed by `PUT /api/tunnels/{name}`, plus a quick Copy Setup Link action on every tunnel card.
- Operations-grade dark panel: tabular-nums telemetry, role/family badges, status badges, responsive benchmark tables, and clear loading/error states.

### Security
- Bounded login-limiter eviction, an 8 KiB setup-link cap, HSTS on HTTPS, and ownership/TTL bounds for test listeners and async test jobs.

[0.2.6]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.5...v0.2.6

## [0.2.5] - 2026-10-30

### Fixed
- Stop an existing tunnel before replacing its env file, so old xfrm, L2TP, FOU and route state is torn down with the old config.
- Keep tunnel state and env when teardown fails; deletion no longer loses the only record of leftover interfaces and iptables rules.
- Fail `meshgate-kernel down` when an iptables rule cannot be removed, and delete FOU/GUE receive ports during teardown.
- Fail tunnel startup when port forwards are configured but iptables is unavailable.
- Verify old systemd units are inactive before starting, restarting or deleting a tunnel.

[0.2.5]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.4...v0.2.5

## [0.2.4] - 2026-10-30

### Fixed
- Normalize inline CSP hashes for CRLF checkouts so the web panel is not blocked on Windows builds.
- Fix the duplicate import field ID and keep tunnel action buttons attached across status refreshes.
- Retry atomic file replacement on Windows and serialize env reads and writes.
- Reject FOU and duplicate forward-port collisions; trim IP fields before writing env files.
- Invalidate sessions on logout and fall back to an interface IPv4 address when no default route exists.

### Changed
- Automated panel screenshot commits use the `CIAUB` identity instead of `github-actions[bot]`.
- Repository checkout enforces LF line endings except for `.bat` files.

[0.2.4]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.3...v0.2.4

## [0.2.3] - 2026-10-28

### Hotfix - 2026-10-29
- Isolate panel session cookies by HTTP/HTTPS, host, port and base path so legacy Secure cookies cannot block HTTP login.
- Wait for any pre-login overview request before loading the authenticated dashboard; show dashboard-loading failures instead of silently returning to login.
- Open the menu automatically after installation in a terminal, releasing the install lock and cleaning temporary files first. Set `MESHGATE_NO_MENU=1` for automation.
- Rebuild the existing v0.2.3 release assets and tag after validation; no new version is introduced.

### Fixed
- A version appended to the documented `sudo bash -c "$(curl ...)" v0.2.1` command is now recognized, including Bash's special `$0` handling. Script arguments also work, with or without the leading `v`.
- Explicit version arguments take precedence over `MESHGATE_VERSION`; invalid tags or extra arguments fail before installation.

### Changed
- No version selects GitHub's latest stable release, excluding draft and pre-release entries. All assets remain pinned to one resolved tag and verified against SHA256SUMS.
- Release titles contain only the tag/version.

[0.2.3]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.2...v0.2.3

## [0.2.2] - 2026-10-28

### Changed
- The initial web panel port is now **6969** instead of 8443. New installations and stores without a configured panel port use this default.
- Updated the panel URL examples in the English, Persian and Russian documentation.
- Existing saved panel ports are preserved; change an existing installation through the terminal Web Panel menu if needed.

[0.2.2]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.1...v0.2.2

## [0.2.1] - 2026-10-28

### Added
- Persisted, random panel base paths with editable routing and custom domain settings.
- Validated custom TLS certificate/key paths and PEM uploads; automatic HTTPS with graceful listener reload.
- Measured per-method testing and session-bound, expiring, idempotent **Deploy Best Tunnel**.
- Desktop/mobile Chromium interaction checks and real DIRECT/REVERSE GRE integration tests.

### Changed
- Rebuilt the web panel with a restrained dark design, compact telemetry, accessible forms, keyboard navigation, loading states and toast feedback.
- Initial panel startup now uses **HTTP**. Open the exact random URL printed by the CLI; configure a domain and valid certificate pair in **Panel settings** for HTTPS.
- Added reproducible panel screenshots using synthetic data.

### Fixed
- Settings menu clipping and overlap with telemetry cards.
- Create validation hidden inside advanced fields, missing failure feedback and duplicate creation after failed startup.
- Reverse GRE idle-read stalls by attaching the TUN device before registering its descriptor with Go's network poller.
- Cross-origin mutation handling, strict JSON validation, session expiration, session invalidation after panel address/transport changes, and CSP without unsafe-inline scripts.

### Upgrade notes
- Update both endpoints to 0.2.1, then restart the panel and the affected tunnel services.
- Existing panel URLs change to a persisted random base path. Obtain the current URL and login code from the terminal Web Panel menu.
- Certificate uploads containing a private key require HTTPS or a loopback connection; over HTTP, configure existing certificate paths on the server.
- Deployment creates the local endpoint and returns a setup link for the peer. Carrier-shape tests do not prove kernel tunnel connectivity.
- No kernel throughput improvement is claimed without measurements on the deployed route.

### Validation
Go tests, vet, race checks, ShellCheck, Python automation tests, Chromium desktop/mobile flows, and isolated real-kernel GRE tests passed for the implementation. The GRE job verifies both directions after idle and reproduces the 0.2.0 regression before checking the fix.

[0.2.1]: https://github.com/CIAUB/C-Tunnel/compare/v0.2.0...v0.2.1
