# Subsystems

Technical detail behind [FORK-NOTES.md](FORK-NOTES.md). Use it to place a change
before reading the source.

Entries under **Verified** were re-checked against the tree. The rest comes from
a read-only survey of v2.2.0 and should be re-confirmed before you depend on it.

## Layer-4 transports (`pkg/l4`)

`listen(cfg)` and `dial(cfg)` return a `net.Conn`; everything above that line —
forwarding, pooling, accounting — is transport-agnostic. That is the whole
extension surface. `catalog.MethodSpec.SupportsNoInterface()` decides whether a
method may run through the port-forward engine with no TUN device.

| Transport | Carrier | Mux | Per-flow framing |
|---|---|---|---|
| `tcp` | TCP | no | 1 carrier per flow; raw bytes |
| `tcpmux` | TCP | smux v2 | 8B smux header → sealed target header |
| `pck` | hand-built TCP segs (AF_PACKET) | KCP → smux | raw socket, root |
| `ws` / `wsmux` | WebSocket | no / smux | one binary msg per Write, empty = FIN |
| `wss` / `wssmux` | TLS → WebSocket | no / smux | as above |
| `udp` | KCP over UDP | no | one KCP session per flow |
| `udpmux` | KCP over UDP | smux | smux streams |
| `quic-datagram` | QUIC (TLS 1.3 pinned) | native QUIC streams + DATAGRAM | streams for TCP, DATAGRAM for UDP |

Pool sizing by profile: non-mux `Pool` 8/16/32, mux `Conns` 2/4/8, KCP window
1024 when pooled vs 2048/4096/8192 when muxed, smux buffers 16/64/128 MiB.

Two framing details worth knowing because they are easy to break:

- **`wsConn` turns an empty binary message into `CloseWrite`.** That is how
  WebSockets get TCP-style half-close.
- **`kcpConn` length-prefixes every write with a 2-byte big-endian length**, where
  `0x0000` means FIN and `0xFFFF` is an application keepalive. The keepalive
  doubles as NAT keepalive and is what `pooledAlive` uses to age out dead
  entries after 45 s.

### CT4v3 authentication

Every carrier, before any payload, runs a mutual HMAC exchange bound to the
transport name:

```
client → 44B: 4B magic "CT4\x03" | 16B cnonce | 8B runID | 16B HMAC
server → 32B: 16B snonce | 16B HMAC
client → 16B: confirm HMAC
```

Key = `HMAC-SHA256(token, "ctunnel/l4-auth/v3")`. Session key =
`HMAC(key, "k"|transport|cnonce|snonce|runID)`. The token itself never goes on
the wire. The transport string is `tcp`, or `tcp/proxy-v2` when
`SendRealClientIP` is set.

After auth, the Iran side writes a **sealed target header** — 27 bytes,
`[kind u8][port u16][nonce 8][HMAC 16]` — so the Kharej side cannot be tricked
into dialing an attacker-chosen port. Legacy peers can only send the bare 3-byte
header and can never carry an address block.

**Verified risk:** the legacy `CT4\x01`/`CT4\x02` handshakes are accepted unless
`StrictAuth`, a persisted pin, or `SendRealClientIP` is set. A first connection
over a hostile path can therefore be downgraded to the unsealed header *before*
the pin exists. If you build on this, consider making strict auth the default
for new tunnels.

## Web panel (`pkg/webpanel`)

One embedded `index.html` (347 KB, ~5.9k lines, vanilla JS, no CDN), four
hash-routed views — Overview, Connection test, Tunnels, Manage — plus dialogs
and a Ctrl-K palette.

Auth is a **stateless HMAC cookie**, not a session table:
`expiry.HMAC(sessionKey, auth|generation|code|expiry)`, where `sessionKey` is 32
random bytes per process. Consequences worth knowing: any panel restart logs
everyone out, and changing the panel code invalidates all browsers at once.

Layers, in order: `securityHeaders` → fail-closed on invalid `panel.json` → IP
allowlist (stealth 404) → optional Host/domain match → base-path prefix →
for non-GET, `Origin` must match and `Content-Type` must be `application/json`.
Then login rate limiting (5 failures / 5 min per IPv4 or IPv6 /64), optional
TOTP (RFC 6238), and a CSRF token required on every write.

> **Verified quirk:** the CSRF token is a single process-wide value returned by
> `GET /api/overview`, not per-session. It is still constant-time compared, and
> the `Origin` check does the real work, but it means the token is not a
> per-browser secret. Don't treat it as one if you extend the API.

Telemetry is **pull**, not push: the SPA re-fetches `/api/overview` every 4 s,
and the panel samples rates itself regardless of open browsers, keeping a
60-sample ring per tunnel. The only SSE endpoint is the connection-test job
stream.

## CLI / panel / bot parity

The three surfaces do not overlap. Real gaps:

| Capability | Only in |
|---|---|
| Uninstall | CLI (`menu 8`) |
| Panel port, new login code, panel start/stop | CLI |
| TOTP enrolment, IP allowlist, session timeout, custom domain/TLS | **panel only** |
| Benchmark through the tunnels to the peer agent | **panel only** |
| Backup method / backup port per tunnel | **panel only** (create + PUT) |
| Premium emoji mode and emoji pack | **bot only** (callback buttons) |
| Change GitHub repository | CLI |
| Exit-health peer ranking, interface counters (errors/drops) | CLI |
| Per-tunnel plain Start (panel only offers StartManual w/ quota override) | CLI |

Three of these are cheap wins in a fork: exposing the panel's own port and login
code from the panel, exposing TOTP/allowlist from the CLI, and adding a
`--fix` path to health.

## Provisioning

`install.sh` is distro-agnostic in the good sense: it never detects a distro, it
just requires systemd + bash and installs static binaries. It auto-installs
dependencies with `apt-get` only, so RHEL-family hosts need `iproute2`/`iptables`
pre-installed.

Trust model: **HTTPS + `SHA256SUMS` from the same release. No GPG, no minisign,
no pinned key.** A compromised repo or release account yields checksums that
verify perfectly. If you publish a fork, signing releases is worth more than any
individual feature.

Update semantics are asymmetric and this bites:

- `meshgate-engine@*` → `try-restart`; `meshgate-panel` and proxy → `try-restart`;
  agent → `enable --restart`.
- **`meshgate@*` (kernel tunnels) is never restarted.** A tunnel whose kernel
  setup only breaks under the new helper stays up-but-wrong until someone
  restarts it by hand.
- There is **no rollback**. A failed `try-restart` reports the stage and leaves
  the new binary installed.

`scripts/meshgate-kernel.sh` subcommands: `up <name>`, `down <name>`,
`optimize`, `doctor`. `up` short-circuits for zero-interface kinds (the engine
owns the socket), and otherwise tears down then rebuilds. Port forwards are
iptables rules tagged `meshgate:<name>`; `fw_clear` deletes by parsing
`iptables -S` and rewriting `-A` to `-D` — no nftables path, and no IPv6
notrack/MSS/forward rules.

Traffic survives restarts and reboots because `down` folds interface counters
into `/etc/meshgate/traffic/<name>` keyed by `bootid:ifindex`, adding only the
delta when the key matches.

## Health and connection test

`health.Run()` is shared by the CLI and the panel. Groups: system, web panel,
agent, built-in proxy, then per-tunnel (state, L4 peer verification, env file,
secret length, MTU vs kernel, 3-packet ping through the tunnel, port bound,
firewall guidance, failover state, forwarded-port reachability).

**Verified:** `Fix` is a display string only. Nothing executes it — the only
`exec.Command` calls in `pkg/health` are probes (`modprobe -n`, `systemctl
is-active`). So every failure costs the operator a manual copy-paste. Turning
the common ones into actual actions is a self-contained, high-value feature.

The connection test sends **synthetic headers** shaped like each protocol rather
than running real tunnels (only the L4 rows start real `l4.Run` tunnels), so a
method can pass the test and still fail `meshgate-kernel up` on that host. Speed
figures are 850 ms one-shot per direction with no repetition or median — good for
ranking reachability, not for capacity claims.

## Verified defects and hazards

| Finding | Where |
|---|---|
| `maxInFlightDials` declared, never used (references are comments only) | `pkg/l4/server.go:36` |
| `wss` without StreamTLS/StreamEdge dials with `InsecureSkipVerify: true` — encryption without peer identity; the token is the only authentication | `pkg/l4/transport.go:302` |
| Update never restarts kernel tunnels | `install.sh:405-433` |
| Health fixes are advisory text only | `pkg/health/health.go:49` |
| No `TODO`/`FIXME`/`XXX` anywhere in the Go tree (0 hits) | — |
