# Redundant groups

A group is one public port served by several tunnel members at different
locations, with automatic switchover. It is the multi-location layer: ordinary
tunnels fail over between *methods* and *IP pairs* for one peer; a group fails
over between *peers*.

```
user ──▶ [group :443] ──▶ member A  127.0.0.1:30001 ──▶ tunnel A ──▶ Kharej-A (x-ui)
                      ──▶ member B  127.0.0.1:30002 ──▶ tunnel B ──▶ Kharej-B
                      ──▶ member C  ...
```

## The two layers

1. **Member tunnels** are ordinary Layer-4 tunnels. When a tunnel joins a group,
   it stops listening on every interface and forwards its loopback port to the
   member's target instead (`ForwardHost=127.0.0.1`). Nothing can reach a member
   directly, so the group is the only public entry — users cannot bypass it and
   the per-member ports are not exposed.
2. **The group** owns the public port and steers each new connection or datagram
   flow to one member.

This works in **both directions**: the group runs on whichever server owns the
public port. Classic setups put it on the Iran server; the reverse case (users
connect to the Kharej side) puts the same group there.

## Usage

```sh
# Two locations behind one port, one active at a time.
meshgate group add edge --port 443 -m kh1:443 -m kh2:443

# Session affinity: each client keeps the same exit.
meshgate group add edge --port 443 --policy sticky -m kh1:443 -m kh2:443

# Spread load 3:1 across two locations.
meshgate group add edge --port 443 --policy balance -m kh1:443:3 -m kh2:443:1

meshgate group list
meshgate group status edge      # live member health from the agent
meshgate group remove edge      # restores the member tunnels
```

`--proxy` enables a PROXY v2 header so the Xray panel on the far side logs the
real client address instead of the group's loopback. Enable `proxy_protocol` on
the inbound there, or the connection will fail.

`meshgate group serve` runs the supervisor in the foreground for debugging. Its
`--debug-ignore-link` flag is for a workstation without running tunnels; never
use it in production, where it makes a dead location look healthy.

## Policies

| Policy | Behaviour | Use when |
|---|---|---|
| `failover` (default) | one active exit, moves only when it fails | stable egress IP, per-user state |
| `balance` | smooth weighted round-robin over healthy members | spreading load across locations |
| `sticky` | each client pinned to one member, re-pinned only on failure | TLS session continuity |

## Health: three signals

A member is healthy only when all applicable signals agree.

1. **`LinkProbe`** — `tunnel.L4Links(name) > 0`: does the tunnel hold an
   authenticated peer? This is the only signal that says the *Kharej server* is
   really reachable. Without it a group infers.
2. **Connect probe** (active) — connects to the member's loopback forward and
   waits briefly for a hang-up. Catches a target that stopped accepting while
   the tunnel is still up: the server-is-fine-but-Xray-crashed case. Runs
   concurrently across members. It is also the only way to notice a *standby*
   died, since a standby carries no traffic.
3. **Bytes carried** — a session that returns no bytes from the member is a
   failure. This is the data-path signal, and it is what makes failover work
   under load: a member whose peer is gone still accepts locally and then
   closes, so judging health by a successful dial made every dead session look
   successful and erased the probe's failures.

Demotion needs 2 consecutive failures; recovery needs 3 consecutive successes;
a cooldown after recovery stops flapping. The cooldown deliberately gates
recovery only — a member that comes back and dies again is demoted at once.

Measured on a live two-location setup with a 1 s probe: **detection in 3 s,
traffic on the survivor, recovery in 8 s, then traffic back on the primary.**

## Limitations, stated plainly

- **A connection on the failed location is lost.** There is no transparent
  mid-session retry: once the client's first bytes are consumed, replaying them
  on another member corrupts a TLS or Xray handshake. The loss demotes the dead
  member, and the client's next connection lands on a healthy one. Protocols
  that reconnect handle this invisibly; long-lived single connections do not.
- **UDP health comes from the probe, not from datagrams.** UDP packets arrive
  from unauthenticated clients; letting two stray packets demote a member moved
  all TCP traffic. The trade-off is that a UDP-only failure is noticed by the
  probe rather than instantly.
- **PROXY v2 is TCP only.** The UDP path has no per-flow header.
- **Kernel (L3) methods cannot join a group.** They have no engine listener to
  bind; groups are for Layer-4 and zero-interface transports.
- **Group ports never reuse a tunnel port.** Converting an existing tunnel into
  a member is fine — its own forward is rewritten — but a *different* tunnel
  already listening on that port is refused.

## Files

| Path | Purpose |
|---|---|
| `/etc/meshgate/state.json` | `groups` array alongside `tunnels` |
| `/run/meshgate/group-NAME.json` | published live status for the CLI and the panel |
| `pkg/group` | selection engine, relay, probe, PROXY v2 |
| `pkg/tunnel/group.go` | validation, member rewrite, supervisor |
| `pkg/cli/groups.go` | the `group` commands |
