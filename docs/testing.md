# Testing: find the best method

Testing builds a real temporary tunnel for each method you choose between an
Iran server and a Kharej server, sends traffic through it, measures the result
and removes the tunnel. It then ranks the working methods and recommends one,
with a backup. Your own tunnels are not touched.

Run it from the dashboard's **Testing** page, or from the main server's
command line:

```bash
meshgate-hub test -iran SERVER -kharej SERVER
meshgate-hub test -h                                 # every option
meshgate-hub methods -presets                        # the presets and their methods
```

By default a test runs the **shortlist** of methods, in **Quick** mode, with
**Auto** concurrency. The estimate shown before you start is a rough figure,
not a deadline.

## Choosing methods

Give one of these:

| Option | What it tests |
|---|---|
| nothing | the shortlist, 36 methods (the default) |
| `-preset NAME` | one preset from the table below |
| `-methods a,b,c` | exactly the methods you list |
| `-all` | every method a test can try, 79 |

Use only one of `-methods`, `-preset` and `-all` in one command. On the
dashboard the same choices are **All**, **Preset** and **Custom** (with
search).

An unknown method or preset is refused before anything starts, and the error
lists the valid names. The same happens for a method that exists but cannot
be tested over IPv4.

### Presets

Every preset holds only methods a test can try on an IPv4 path.

| Preset | Methods | What it contains |
|---|---:|---|
| `shortlist` | 36 | the methods that most often work; the default test |
| `all` | 79 | every method a test can try |
| `kernel` | 18 | kernel tunnels only: `6to4`, `6to4-gre`, `ipip`, `gre`, `wireguard`, `xfrm-ipsec`, `vti`, `fou-gre`, `gue-ipip`, `ecmp-lanes`, `bareudp`, `xgre`, `xgre-ip`, `gretap`, `vxlan`, `geneve`, `erspan`, `l2tpv3` |
| `encrypted` | 31 | built-in methods that encrypt, with no add-ons |
| `udp` | 27 | methods whose outer transport is UDP |
| `ports` | 11 | built-in port forwarding: `tcp`, `tcpmux`, `pck`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `udpmux`, `quic-datagram`, `game-kcp` |
| `addons` | 30 | third-party programs: `frp`, `rathole`, `chisel`, `gost`, `hysteria2`, `backpack*`, `xray`, `pingtunnel`, `paqet`, `udp2raw`, `waterwall`, `backhaul*` |

The exact list of each preset on your hub: `meshgate-hub methods -presets`, or
the Preset menu on the dashboard.

A test of `shortlist` or `all` is a full test. Any other choice is a
**partial test**; see below.

## Quick and Deep

| | Quick (default) | Deep |
|---|---|---|
| Streams per direction | 8 | 4, 8, 16 or 32, searched |
| Ramp discarded | 200 ms | 3 s |
| Measured window | 500 ms | 20 s per direction |
| Extra time while the rate settles | up to 3.8 s | none |
| Latency probes per server | 1 | 10 |
| Best methods measured again | no | up to 3 |

**Quick** compares methods with a short sample. Each direction runs for 0.7 s
at least: 200 ms of ramp is thrown away, then 500 ms are sampled. If the rate
is not steady yet (the last 500 ms vary by under 5% and are not a dip), the
window is moved 100 ms later and sampled again, up to 3.8 s more. If it never
settles, the second half of the whole time counts. A direction therefore
takes 0.7 to 4.5 s. Quick has a single latency probe, not a full sweep.

**Deep** is for a careful answer. For each direction it tries 4, 8, 16 and 32
streams for 2 s each (the first 500 ms of each are dropped) and stops when the
next count gains under 10%. It then opens fresh streams, drops 3 s of ramp and
measures for 20 s. After all methods, up to three of the best are set up and
measured again. Their row shows the mean of the two measurements for each
direction and the higher peak. A row whose rate changed by more than 20%
between the two measurements is marked "unstable".

### How long a test takes

These times were measured in an isolated test network on one host (real hub,
nodes and tunnel engines; see [Limits](#limits-of-the-measurement)). They are
not a promise for your servers. Your own estimate, for your servers and
selection, is shown before you start.

| Test | Time |
|---|---:|
| Quick, 2 methods, concurrency 2 | 5.1 s from the command line; 4.6 s in the browser check |
| Quick, 8 methods, concurrency 4, unshaped path | 22.9 s (v2.10.0: 51.2 s) |
| Quick, 8 methods, concurrency 4, 2 Gbit/s path | 20.5 s (v2.10.0: 56.8 s) |
| Quick, 8 methods, concurrency 4, 2 Gbit/s with about 80 ms RTT | 34.9 s (v2.10.0: 81.1 s) |
| Quick, `ports` preset (11 methods), concurrency 4 | 49.7 s in the foreground command |
| Deep, 1 method, measured twice | 113 to 114 s; the estimate shown was 148 s |
| Deep, 2 methods | estimate 296 s at concurrency 1, 276 s at concurrency 2 |

The v2.10.0 figures are the old test of the same eight methods. An older hub
running its own default test took 317.5 s for 37 methods (25 measured).

The estimate assumes every method works. Add-on methods that are downloaded
for the first time add time, and the note "First-time add-on downloads may
vary (30 s allowed per method)" appears when one is selected.

## Concurrency

`-concurrency auto|1|2|3|4` (default `auto`), or the dashboard's
**Concurrency** selector, is how many methods are set up at once. Speed is
always measured one method at a time (see the next section).

With `auto` the hub picks the lower of what the two servers can do:

- by CPU cores: 1–2 cores → 1, 3–4 → 2, 5–7 → 3, 8 or more → 4;
- by available memory: under 1 GiB → 1, under 2 GiB → 2, under 3 GiB → 3,
  3 GiB or more → 4;
- a server that does not report its size gives 1.

The result is also capped at the number of selected methods.

An explicit 1 to 4 overrides Auto. Two things can lower it further:

- Methods that would collide on the wire are never set up together. A method
  that conflicts with another one being tested waits for it. For example,
  `xfrm-ipsec` conflicts with every GRE method; `vxlan` and `geneve` use fixed
  UDP ports and conflict with methods using the same one; `udp2raw`,
  `waterwall` and the `backhaul-ipx-*` methods run alone.
- Explicit port mappings (not a single base port) need concurrency 1. The test
  then says so in a note.

Hardware and methods permitting, concurrency lowers the total time. With eight
methods on a 2 Gbit/s path, concurrency 4 was about 11% faster than
concurrency 1 (median hub time 20.47 s against 23.06 s; a repeat gave 17.66 s
against 19.96 s). It was faster on the median, not on every run. Four methods
were set up or probed at once, no speed test overlapped another, and rates
were within 0.4% of concurrency 1 for every method except UDP upload (see
[Limits](#limits-of-the-measurement)).

## Why speed is measured one method at a time

A speed test uses the whole path. Two speed tests at once would share the
bandwidth and both would read lower than the path can carry. So the hub takes
the path for one measurement at a time: while a speed test runs, no test
tunnel is set up, probed or removed; setup, probe and removal of other methods
run in parallel around it.

Your own tunnels are not stopped during a test. For a clean result, keep both
servers otherwise quiet while the test runs.

## Sustained and peak

The speed test counts only bytes the receiver confirmed, in both directions,
one after the other. Every 100 ms it takes a sample of the rate.

- **Sustained** is the mean of the window after dropping the lowest 10% and
  the highest 10% of the samples. It is the number that counts: methods are
  ranked by the lower of the upload and download sustained rates. A method
  below 300 Mbps in its slower direction is marked `slow`.
- **Peak** is the best second of the window (or the whole window if it is
  shorter). It shows what the path reached for a moment. It can be lower than
  the sustained rate when a path has regular short stalls.
- Peak comes from the timed window of this version. A result saved by an older
  version shows `–` for it.

The ramp is discarded before either number is taken.

## "Limited by test host"

A row can say `limited by test host: Iran: core pinned`, or the same for
Kharej, with `CPU saturated` or `NIC near link speed`. It means a server
itself may have held the speed down, so the method may be faster than
measured. The recommendation repeats this in its reasons.

The flag is evidence, not a guess. The same signal must appear in two
consecutive one-second samples of the same server:

- total CPU at 90% or more (`CPU saturated`);
- the busiest core at 95% or more (`core pinned`);
- the underlay network card at 90% of its link speed or more
  (`NIC near link speed`).

A speed curve that stops rising when streams are added is **not** evidence:
that means the path is the limit, and such a method is not flagged.

What to do: look at what else is using that server (tunnels, updates, backups,
another test) and run the test again on a quiet server. If the server stays at
its limit, it needs more cores or a faster network card. The flag does not
change the measured numbers.

## Partial test

A test is a **partial test** when you chose something other than the shortlist
or all methods: a `-methods` list, or one of the `kernel`, `encrypted`, `udp`,
`ports` and `addons` presets. The command says "partial test" in its plan line
and summary, and the dashboard shows it on the Results and Recommendation
headings. The recommendation adds "partial test: only selected methods were
compared".

It means the recommendation was chosen among the methods you selected. A
method outside the selection may be better. Shortlist and all are full tests.

## Ports used during a test

- `-ports` (default `40080`, dashboard **Base test port**) is the port each
  test tunnel forwards from Iran to Kharej. With concurrency above 1, each
  method being set up takes the next free port from there (40080, 40081, …),
  skipping ports already forwarded by a tunnel on either server or by a group
  on the Iran server. If a server refuses a port, the method tries the next
  free one. `-ports none` forwards no port.
- Each test tunnel also has its own carrier port, chosen as for any tunnel.
  Usually that is 24000 + index for UDP carriers, 3080 + index for built-in
  port forwards and 51820 + index for WireGuard. Some methods use their
  protocol's fixed port: `vxlan` 4789, `geneve` 6081, `fou-gre` 5555,
  `gue-ipip` 5556, `bareudp` 6635, `stun-turn` 3478, `gtp-u` 2152 and
  `esp-udp` 4500. ICMP methods use no port.
- Test tunnels are named `tr-` and five hex digits and are removed after each
  method. Their ports are free again once the tunnel is gone.

## Stopping a test

- Ctrl-C in `meshgate-hub test` stops watching only. The test goes on in the
  hub. Follow it again with `meshgate-hub test watch`, or stop it with
  `meshgate-hub test stop`.
- `-detach` starts the test and returns at once.
- `meshgate-hub test stop` (dashboard **Stop**) stops the test. No new method
  starts, and what is being tested is removed first, so the test can take a
  moment to end.
- A test also cleans up after itself when it ends normally, when a method
  fails, when the hub stops, and when a server reconnects after a drop. If a
  server cannot be reached, its side cannot be removed until it reconnects;
  the hub then removes it. A test tunnel left by an interrupted test is
  removed before the next test starts. If it still cannot be removed, methods
  that conflict with it are left out and the note names the tunnel and its
  server; the rest of the test runs. If a test cannot remove the tunnel of a
  method it just tried, the test stops and names it.

## Older servers

A test needs the hub, the Iran server and the Kharej server to run a MeshGate
that can make and remove test tunnels safely. The hub asks each server; the
version number alone is not enough.

- **New hub, either server older (including 2.10.1):** the test is refused
  before anything is created. The command names the server and says: `the
  MeshGate there is too old to make and remove test tunnels safely; update
  your servers with: meshgate-hub server update -all`. The servers stay
  connected and their tunnels keep working. `server update -all` includes a
  server that cannot test, even when its version number matches the hub's.
- **Older hub, new servers:** the old test still runs: a fixed 100 MiB transfer
  per direction. It has no presets, modes or concurrency. A newer
  `meshgate-hub` command stops with `the running hub is older than this
  command; restart it (systemctl restart meshgate-hub)` if you pass `-preset`,
  `-mode` or `-concurrency`.
- A server that reconnects in the middle of a test as an older version stops
  the test; what was set up is still removed.

## Limits of the measurement

- The measured times and rates in this guide come from an **isolated test
  network**: one machine, two network namespaces joined by a virtual link,
  with the real hub, node and tunnel engines, 2 Gbit/s and about 80 ms shaping
  for some runs. No physical network card, no WAN, no deployed servers, no
  external add-on downloads. Figures on your links will differ. Do not treat
  them as a rating of your servers.
- The test measures the path between those two servers, through a temporary
  tunnel of the method, one direction at a time, for the timed window only.
  It does not predict long-term behaviour, many clients or a different time
  of day.
- Shared links, other traffic and CPU load change the result. Run tests on
  otherwise idle servers and one at a time.
- UDP upload varies between runs: up to about 20% in the measurements (+20.4%
  in one batch, −3.0% and −2.2% in two others). The cause is the UDP
  transport's own congestion control, not the test. Treat a small UDP upload
  difference between runs as noise.
- The sustained and peak numbers describe only the timed window. A host-limit
  flag is evidence that a server may have held the rate down; it is not a
  correction, and the measured number is what was measured.
- A method that did not come up has a failure row, not a zero speed.
- How this was checked, and the full measured tables, are in
  [the acceptance report](qa/testing-upgrade.md).
