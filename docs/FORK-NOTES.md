# Fork notes

Working notes for this fork: how the codebase is put together, what the fork
changed, and what is missing. Written after a full read of upstream v2.2.0
(264 commits, 27 tags).

## Provenance and licence obligations

MeshGate is a fork of [C-Tunnel](https://github.com/CIAUB/C-Tunnel) by CIAUB,
AGPL-3.0 **plus Section 7 additional terms**. The terms bind this fork:

1. **Attribution is unalterable.** `Based on C-Tunnel by CIAUB` and
   `https://github.com/CIAUB/C-Tunnel` must stay visible in `NOTICE` and in the
   README of every distribution. See both files — the block is preserved
   verbatim, with the fork's own copyright added alongside.
2. **The name is not licensed.** "C-Tunnel", the name and the logo belong to
   CIAUB. A modified version must carry a different name and branding. Hence
   `MeshGate`, its own binaries, config paths and systemd units.
3. **BackPack's line stays too:** `Based on BackPack by Amin Mohammadi
   (AminMGMT)` — `pkg/cli/manage.go`, `pkg/cli/health.go`, `pkg/socks`,
   `pkg/localproxy`, `pkg/schedule` and `pkg/netscore` are ported from BackPack,
   as is `pkg/pck` and the `pkg/l4` reverse engine.
4. **AGPL §13:** running a modified version as a network service obliges you to
   offer its complete corresponding source to those users.

## What the fork renamed, and what it deliberately kept

Renamed (local identity — installs alongside upstream with no collisions):

| Before | After |
|---|---|
| Go module `ctunnel` | `meshgate` |
| `ctunnel`, `ctunnel-engine`, `ctunnel-local` | `meshgate`, `meshgate-engine`, `meshgate-local` |
| `/etc/ctunnel`, `/var/log/ctunnel-update.log` | `/etc/meshgate`, `/var/log/meshgate-update.log` |
| `/usr/local/lib/ctunnel/ctunnel-kernel` | `/usr/local/lib/meshgate/meshgate-kernel` |
| `ctunnel@`, `ctunnel-engine@`, `ctunnel-panel`, `ctunnel-agent`, `ctunnel-proxy`, `ctunnel-watchdog@` | `meshgate@`, … |
| `CTUNNEL_*` env vars | `MESHGATE_*` |

**Kept on purpose — these are wire identifiers, not branding.** Changing any of
them would break pairing with an upstream peer or make upstream backups
unreadable:

- `ctunnel://` setup links and `ctunnel-test://` connection-test links
- key-derivation labels `ctunnel-v1|…`, `ctunnel-secret|…`, `ctunnel/l4-auth/…`
- backup format ids `ctunnel-backup/1`, `ctunnel-backup/2`
- the packet format itself (see below)

The practical result: a MeshGate peer can pair with an upstream C-Tunnel peer,
and `ctunnel-backup/2` files restore into MeshGate.

## Repository identity

Everything that points at GitHub derives from **one** value,
`version.RepoSlug` (`pkg/version/version.go`), which defaults to the
placeholder `OWNER/meshgate`:

- `catalog.DefaultGitHubRepo` — release checks
- `catalog.DefaultInstallScriptURL` — the one-line installer
- `webpanel.releaseAPIURL()` — update check
- `webpanel` self-update script
- `sponsor.ManifestURL`, `sponsor.AssetsAPIURL` — sponsor assets
- `version.RepoURL`, `version.Telegram` — UI links

Repoint the fork at release time:

```sh
go build -ldflags "-X meshgate/pkg/version.RepoSlug=you/meshgate" ./cmd/meshgate
# and/or set MESHGATE_REPO=you/meshgate for install.sh
```

The placeholder default matters: an unconfigured build 404s on the update check
instead of silently installing upstream C-Tunnel binaries over this one.

## How the system fits together

Three processes per server, all driven by `/etc/meshgate/state.json`:

- **`meshgate`** — CLI and HTTP(S) panel. Never carries traffic. Validates a
  config via `tunnel.Normalize`, writes `/etc/meshgate/tunnels/NAME.env`, and
  drives systemd.
- **`meshgate@NAME`** — kernel side, `oneshot` + `RemainAfterExit`, runs
  `meshgate-kernel up NAME`: `ip link`, iptables port-forwards tagged
  `meshgate:NAME`, xfrm IPsec, tc. Serves the 23 kernel L2/L3 methods.
- **`meshgate-engine@NAME`** — userspace data plane, one process per tunnel,
  selected in `cmd/meshgate-engine/main.go`:
  - `runL4` — Layer-4 port forwarding and `NoInterface` transports
  - `runReverseCarrier` — stealth streams / Reverse / Carrier
  - `runRawBridge` — EoIP, EtherIP
  - `runUDPCrypt` — everything encrypted over UDP/ICMP/raw TCP

Key packages (LOC at v2.2.0): `pkg/l4` 8.9k, `pkg/webpanel` 7.1k, `pkg/notify`
6.9k, `cmd/meshgate-engine` 6.0k, `pkg/tunnel` 5.9k, `pkg/pck` 4.5k,
`pkg/conntest` 4.3k, `pkg/cli` 3.8k, `pkg/streamtls` 1.9k, `pkg/sponsor` 1.7k,
`pkg/speedtest` 1.7k, `pkg/agent` 1.6k, `pkg/socks` 1.6k, `pkg/localproxy` 1.5k,
`pkg/dpi` 1.3k, `pkg/catalog` 0.97k, `pkg/health` 0.58k.

### The one invariant

Each tunnel gets an index `N` (1–250) and from it everything else is allocated:
`10.77.N.0/30`, `fd77:N::/64` carrier addresses, UDP port `24000+N` (or
`51820+N` for WireGuard), VNI, GRE key, L2TP/EoIP IDs. `tunnel.Normalize` rejects
a second tunnel that would reuse a subnet, an exclusive port or a forwarded
port. This is what lets one Iran server fan out to unlimited Kharej servers.

Port forwards are iptables rules tagged `meshgate:NAME`, so
`meshgate-kernel down NAME` removes exactly its own and stopping one tunnel never
disturbs another.

### UDP-Crypt packet format

```
[protocol header][8B obfuscated seq][AES-256-GCM(padLen | padding | IP packet)][16B tag]
```

AES-256-GCM, separate key per direction, WireGuard-style 128-word anti-replay
bitmap (~2000 packets), padding length derived from a splitmix64 PRNG keyed by
the sequence number so it costs nothing per byte. `Seal` is allocation-free up
to 9 KiB via a `sync.Pool` scratch buffer. Sequence numbers start from
`time.Now().UnixNano()`, which is why both servers need roughly correct clocks.

The 28 "methods" mostly differ in **header costume only** — `pkg/dpi/framing.go`
(319 lines) prepends bytes that make a packet look like DTLS 1.3, QUIC, SRTP,
TURN ChannelData, GTP-U, ESP-in-UDP, DNS, NTP, OpenVPN or RTP. Upstream is
explicit that these are look-alikes, not protocol implementations: a filter
that follows the whole exchange can tell them apart. Worth remembering before
"adding a method" — a new costume is cheap, real protocol conformance is not.

### Layer-4 transports

`pkg/l4` exposes a two-method interface — `listener{ Accept() (net.Conn, error);
Close() error }` — plus package functions `listen(cfg)` and `dial(cfg)` that
return a `net.Conn`. A new L4 transport plugs in there and nowhere else; the
forwarding, pooling and accounting above that line are transport-agnostic.

Authentication is `CT4\x03`: a mutual HMAC challenge-response bound to the
transport name, so the shared token never travels on the wire, and a
per-connection session key that seals every `[kind, port]` target header before
the peer dials it (`PEER_CT4_V3` pinning on disk). That closes a real hole in
naive designs — an on-path attacker cannot inject a forward to an arbitrary
target port, and cannot downgrade a future connection to the unsealed legacy
header.

## Building and testing

Upstream pins `go 1.26.0` / `toolchain go1.26.10`.

```sh
go build ./...
go vet ./...
go test ./...                 # 24 packages
python3 tests/test_automation.py   # 27 installer/automation tests
```

Note: `pkg/tunnel`'s probe tests bind an `AF_UNIX` socket and will fail with
`bind: invalid argument` if `TMPDIR` is longer than ~90 characters — a unix
socket path limit, not a code defect. Use a short `TMPDIR`:

```sh
TMPDIR=/tmp go test ./...
```

Run it without touching the host network:

```sh
go run ./cmd/meshgate-local     # simulated tunnels; http://127.0.0.1:6969/<path>, code ctunnel-test
./meshgate-engine -selftest     # framing + crypto round-trip
```

## Known gaps (roadmap candidates)

Verified absent from the tree, not merely undocumented. Ranked roughly by
value-per-risk. Deeper detail in [SUBSYSTEMS.md](SUBSYSTEMS.md).

**Redundant groups — shipped**

Multi-location redundancy is implemented: see [GROUPS.md](GROUPS.md) for the
model, the policies, the three-signal health design, measured failover and
recovery times, and the limitations stated plainly.

**Operational safety — small, high value, low risk**

1. **Health has no fixes, only advice.** `pkg/health` returns a `Fix` *string*
   and nothing executes it; every failure is a manual copy-paste. The common
   cases (Optimize, enable the agent, restart a unit, chmod a binary) are all
   safe to automate behind a confirmation.
2. **Updates cannot be rolled back.** A failed `try-restart` leaves the new
   binary installed with no previous-version snapshot. Kernel tunnels
   (`meshgate@*`) are never restarted at all after an update.
3. **Releases are unsigned.** Trust is HTTPS + `SHA256SUMS` from the same
   release, so a compromised repo account produces checksums that verify. Sigstore
   or minisign would close this.
4. **First-connection downgrade.** The legacy `CT4\x01/02` handshake is accepted
   until a pin exists, so a hostile path can force the unsealed target header on
   the very first connection. Defaulting new tunnels to strict auth is a one-line
   policy change with real security value.

**Platform reach**

5. **No container story.** No `Dockerfile`, no compose. Root + systemd + Linux
   only, which rules out most PaaS and NAS deployments.
6. **No multi-hop.** A Kharej server must be reachable from Iran directly.

**Observability and automation**

7. **No metrics.** Telemetry is SSE to the panel plus the Telegram bot. No
   `/metrics`, no Prometheus, no webhook alerting — nothing an ops stack can
   scrape or alert on.
8. **No automation API.** Management is the session+CSRF web UI or the
   interactive CLI. No token-authenticated REST surface, and the CSRF token is a
   single process-wide value rather than per-session.

**Multi-tenancy and reach**

9. **Single-server panel.** `state.json` is per box; ten Kharej servers means ten
   logins and no aggregate view.
10. **Traffic is per tunnel, not per forward.** `pkg/tunnel/traffic.go` reads
    interface counters, so a single service on a shared tunnel cannot be metered
    or capped.
11. **No downstream client configs.** Nothing emits sing-box / v2ray / WireGuard
    peer configs or subscription links; it is server-to-server only.


## Releasing

`pkg/version/version.go` holds `Version`; CI reads the tag. Set `RepoSlug`
first, then tag.

```sh
bash scripts/build-release.sh 0.1.0    # assets + SHA256SUMS in dist/
```
