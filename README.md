<p align="center"><b>English</b> · <a href="README_FA.md">فارسی</a></p>

<p align="center">
  <a href="https://github.com/Homiiix/meshgate/releases/latest"><img src="https://img.shields.io/github/v/release/Homiiix/meshgate?color=b91c1c&label=release" alt="Release"></a>
  <a href="https://github.com/Homiiix/meshgate/actions/workflows/ci.yml"><img src="https://github.com/Homiiix/meshgate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&logoColor=white" alt="Linux">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
</p>

> **MeshGate is a fork of [C-Tunnel](https://github.com/CIAUB/C-Tunnel) by CIAUB.**
> Based on C-Tunnel by CIAUB — https://github.com/CIAUB/C-Tunnel
>
> It keeps C-Tunnel's wire format and `ctunnel://` setup links, so a MeshGate
> peer can pair with an upstream C-Tunnel peer. The name, binaries, config
> paths and systemd units are its own, so it installs alongside an upstream
> install without collisions.

# MeshGate

Tunnels between an **Iran** server and one or more **Kharej** (abroad) servers,
managed from **one web dashboard**:

- **Testing** builds the methods you choose between two servers, sends real
  traffic through each, removes it again, and recommends the best one (with a
  backup).
- **Tunnels** creates, edits and removes tunnels: kernel tunnels (GRE, GRETAP,
  IPIP, VXLAN, GENEVE, WireGuard, …), encrypted transports (TCP, WS/WSS, QUIC,
  KCP, ICMP, fake-TCP, …) and pinned add-ons (rathole, frp, gost, chisel,
  hysteria2, xray, …). Several GRE tunnels can share the same servers.
- **Groups** put several tunnels behind one port with failover.
- **Live** shows bandwidth, ping, loss and server load with graphs.
- The dashboard needs no internet on the Iran side: servers install and update
  from the dashboard itself.

## Install

You need two Linux servers with systemd and root access (Ubuntu or Debian
recommended).

### 1. The main server (runs the dashboard; usually Kharej)

```bash
curl -fsSL https://raw.githubusercontent.com/Homiiix/meshgate/main/install.sh | sudo bash
```

The installer asks three short questions:

1. **What is this server?** Choose `1` (the main server).
2. **Free certificate?** `Y` gets a Let's Encrypt certificate for the server's
   IP, so the browser opens the dashboard without a warning. TCP port 80 must
   be reachable from the internet. It renews itself.
3. **Username and password** for the dashboard (Enter on the password makes
   one for you).

It ends with a box like this:

```
╭──────────────────────────────────────────────────────────────╮
│ MeshGate 2.3.0 is ready.                                     │
│                                                              │
│ Dashboard:  https://203.0.113.10:8443                        │
│ Username:   admin                                            │
│ Password:   ••••••••••••                                     │
│                                                              │
│ Next steps:                                                  │
│  1. Open the dashboard and sign in.                          │
│  2. Click "Add server" and run that line on your Iran server.│
│  3. Testing finds the best tunnel; Tunnels creates it.       │
╰──────────────────────────────────────────────────────────────╯
```

Open **TCP 8443** (dashboard and server connections) in the firewall.

### 2. Every other server (e.g. Iran)

In the dashboard click **Add server**. It shows one line; run it on the other
server:

```bash
curl -fsSk --pinnedpubkey 'sha256//…' https://<dashboard-ip>:8443/install/<code> | sudo bash
```

The server installs your dashboard's MeshGate version **from GitHub**, checks
it, installs it and appears online. If GitHub is blocked on that server, it
downloads MeshGate from your dashboard instead, so it only needs a route to
the dashboard. The line works once for 1 hour. Running a new line on a server
that is already added updates it.

### 3. Create a tunnel

1. **Testing** → choose the Iran and the Kharej server, the methods (All, a
   preset, or Custom), **Quick** or **Deep**, and how many to set up at once →
   **Start test**. The default is the shortlist, Quick, and Auto concurrency;
   the page shows an estimate before you start. Methods that do not answer
   within 15 seconds are skipped. The test needs this version on the hub and
   both servers; an older server, including one on 2.10.1, is refused with
   `meshgate-hub server update -all`. Presets, timings and how speed is
   measured: [docs/testing.md](docs/testing.md).
2. **Tunnels** → **New tunnel** → choose the servers, the method (or use the
   recommendation), and the ports to forward.
3. Use **Edit** to change servers, ports or the method later, and **Test** to
   re-check a tunnel. An edit that fails restores the previous tunnel; Edit,
   Redeploy and changing the backup method are refused while one of the
   tunnel's servers is offline.

## Day to day

| Task | How |
|---|---|
| Move the hub to another server | **Overview → Move this hub to another server**: one command on the new server moves the hub and every server · [Move, backup and rollback](docs/hub-move.md) |
| Change the dashboard login | `sudo meshgate-hub passwd` (or in `sudo meshgate` → Dashboard login) |
| See what runs on a server | `sudo meshgate` → Status |
| Update | Hub first: run the install line again on the main server (or `meshgate-hub update`). Then the other servers: `meshgate-hub server update -all`, or a new **Add server** line |
| Logs | `sudo meshgate` → Logs, or `journalctl -u meshgate-hub -u meshgate-node` |
| Uninstall | `sudo meshgate` → Uninstall |

## Command line

Everything the dashboard does also works from the command line on the main
server (as root). `sudo meshgate-hub menu` asks step by step (also option 6 in
`sudo meshgate`). For a guided setup, choose **3 · Tunnels → c · Create a tunnel**.
Menus show descriptions for each choice, and accept a number or a name; `0`
goes back. Pick a purpose or type a method name, or enter `best` to use a completed
test for those two servers in that direction. In the method list, `/text`
searches, `e` toggles encrypted methods, and `?` at the parent prompt lists
every method. At Backup, `?` lists only compatible choices. Review the settings
before confirming. The commands below work in scripts.

```bash
meshgate-hub methods -goal ports -encrypted       # built-in encrypted port forwards
meshgate-hub methods -presets                    # groups that test -preset takes
meshgate-hub methods -search wireguard -v        # search names and descriptions
meshgate-hub status                              # servers, tunnels, running test
meshgate-hub server add                          # line for a new server
meshgate-hub test -iran tehran -kharej frankfurt # shortlist, Quick, Auto (Ctrl-C only stops watching)
meshgate-hub test -iran tehran -kharej frankfurt -preset ports -concurrency 4
meshgate-hub test -iran tehran -kharej frankfurt -methods gre,ipip -mode deep
meshgate-hub test status                         # the running test, or the last one
meshgate-hub test watch                          # follow a running test
meshgate-hub test stop                           # stop; what is being tested is removed first
meshgate-hub tunnel create web -iran tehran -kharej frankfurt -method best -ports 443
meshgate-hub server ip tehran                     # the IPs that tunnels can choose
meshgate-hub tunnel create web2 -iran tehran -kharej frankfurt -iran-ip 203.0.113.8 -method best -ports 443
meshgate-hub tunnel edit web2 -port-ip 203.0.113.9   # users connect to this IP, the tunnel keeps its own
meshgate-hub tunnels                             # state, latency, speed
meshgate-hub tunnel test web                     # probe and measure again
meshgate-hub live -watch                         # traffic and server load
meshgate-hub server update -all                  # every server to the hub's version
meshgate-hub help                                # every command
```

`test` takes one of `-methods`, `-preset` or `-all` (default: the shortlist),
`-mode quick|deep` (default quick) and `-concurrency auto|1|2|3|4` (default
auto; speed is always measured one method at a time). A custom list or a
preset other than shortlist and all is reported as a partial test. Details and
measured times: [docs/testing.md](docs/testing.md).

**Servers with several IPs.** Each tunnel can be kept to one IP of the Iran
server (`-iran-ip`) and one of the Kharej server (`-kharej-ip`); its forwarded
ports are then open on that Iran IP only, so two tunnels can both serve 443.
In the dashboard, the tunnel form shows the choice when a server has more than
one public IP. Behind a NAT, add the public IP under **Servers → IPs**. Add-ons,
WireGuard, GENEVE and IPv6 methods cannot be kept to an IP.

Users can also connect to another IP than the one the tunnel uses: **Users
connect to** in the form, or `-port-ip`. That suits an IP that works inside Iran
but does not reach the Kharej server. It works with every method except add-ons.

Servers, tunnels and groups are found by name, id or a unique beginning of
either. `-json` prints machine-readable output and `-yes` skips the confirmation
questions; changes wait until both servers have applied them (`-no-wait`
returns at once). Tab completion is installed in `/etc/bash_completion.d`.

### Install without questions

```bash
# main server
curl -fsSL https://raw.githubusercontent.com/Homiiix/meshgate/main/install.sh | sudo bash -s -- --hub --public-cert --user admin
# another server, with a token from "Add server"
curl -fsSL https://raw.githubusercontent.com/Homiiix/meshgate/main/install.sh | sudo bash -s -- --join 'mgjoin1.…'
```

### Offline

Download `meshgate-offline-amd64.tar.gz` (or arm64/armv7) from
[Releases](https://github.com/Homiiix/meshgate/releases), copy it to the server and run:

```bash
tar xzf meshgate-offline-amd64.tar.gz
sudo bash meshgate-offline/install.sh          # asks what this server is
sudo bash meshgate-offline/install.sh --hub    # main server, no question about the role
```

## Ports

| Port | Where | What |
|---|---|---|
| TCP 8443 | main server | dashboard, and the connection every server keeps to it |
| TCP 80 | main server | only for the free certificate (a few seconds every 3 days) |
| per tunnel | both servers | the tunnel itself; the dashboard shows which |

## Security

- Servers connect to the dashboard over TLS pinned to the dashboard's own
  certificate, and each server signs in with its own key.
- The dashboard login is rate limited; sessions expire.
- Add-on programs are pinned to known SHA-256 hashes.
- Report security problems privately: see [SECURITY.md](SECURITY.md).

## Without a dashboard

The older stand-alone mode (set up both ends in a terminal menu and connect them
with a `ctunnel://` setup link) still works: `sudo meshgate classic`.
See [docs/STANDALONE.md](docs/STANDALONE.md).

## Building

```bash
go test ./...
bash scripts/build-release.sh 2.3.0      # binaries, SHA256SUMS and offline bundles in dist/
```

More: [ARCHITECTURE](docs/ARCHITECTURE.md) · [GROUPS](docs/GROUPS.md) ·
[TESTING](docs/testing.md) · [CHANGELOG](CHANGELOG.md) ·
[CONTRIBUTING](CONTRIBUTING.md)

## Credits

MeshGate is a **fork** of C-Tunnel and contains code from BackPack. The add-ons
are **not** forks: they are the authors' own unmodified programs, downloaded
when a tunnel needs them.

| Project | Author | Licence | In MeshGate |
|---|---|---|---|
| [C-Tunnel](https://github.com/CIAUB/C-Tunnel) | CIAUB | AGPL-3.0 | MeshGate is a fork of it |
| [BackPack](https://github.com/AminMGMT/BackPack) | Amin Mohammadi (AminMGMT) | AGPL-3.0 | ported code, and an add-on |
| [Backhaul](https://github.com/Musixal/Backhaul) | Musixal | AGPL-3.0 | add-on |
| [frp](https://github.com/fatedier/frp) | fatedier | Apache-2.0 | add-on |
| [rathole](https://github.com/rathole-org/rathole) | rapiz1 and contributors | Apache-2.0 | add-on |
| [chisel](https://github.com/jpillora/chisel) | Jaime Pillora | MIT | add-on |
| [gost](https://github.com/go-gost/gost) | ginuerzh | MIT | add-on |
| [Hysteria 2](https://github.com/apernet/hysteria) | Toby and apernet | MIT | add-on |
| [pingtunnel](https://github.com/esrrhs/pingtunnel) | zhao xin (esrrhs) | MIT | add-on |
| [udp2raw](https://github.com/wangyu-/udp2raw) | Yu Wang (wangyu-) | MIT | add-on |
| [paqet](https://github.com/hanselime/paqet) | hanselime | MIT | add-on |
| [Xray-core](https://github.com/XTLS/Xray-core) | XTLS (Project X) | MPL-2.0 | add-on |
| [WaterWall](https://github.com/radkesvat/WaterWall) | radkesvat | MPL-2.0 | add-on |

Versions, conditions and the Go modules: [Credits and licences](docs/THIRD-PARTY.md).

## License

MeshGate is free software under [AGPL-3.0](LICENSE). See [NOTICE](NOTICE) for the attribution and trademark terms.

The Manage menu (tunnels, status, health check, exit health, metrics, auto refresh, built-in proxy, file locations) is taken from BackPack:
**Based on BackPack by Amin Mohammadi (AminMGMT)** — https://github.com/AminMGMT/BackPack

Based on C-Tunnel by CIAUB

https://github.com/CIAUB/C-Tunnel
