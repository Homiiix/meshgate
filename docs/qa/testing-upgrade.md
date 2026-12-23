# MeshGate testing upgrade: independent acceptance

Candidate `2461858e5403290005f610aca8aedba9ebaf6237` (round 2, fresh binaries); baseline `ae11a2c78acdbc94dc9359af72ee96c46fbfe89e`. Measurements used real hub and node binaries, backed by real tunnel engines and a private unit runner in Linux PID, mount and network namespaces. No deployed servers or host tunnel state were used. This is a same-host veth benchmark, not a physical NIC or WAN speed rating.

Round 1 (`7699267`) passed 7 of 10 criteria. Quick exceeded half the baseline unshaped (55.538070%) and at 2 Gbit/s (50.205801%); the median UDP download changed +24.0144% between C=1 and C=4; normal PCK teardown left three IPv4 rules. Backend follow-up `t_239f9b73` produced the round 2 candidate.

**Final acceptance: 9 PASS, 1 PASS-with-exception.** Round 2 originally passed 9 of 10 criteria: Quick timing and PCK cleanup passed, but the backend's same-candidate UDP upload result (+20.3976%) missed the original ±10% target. The client decision on `t_5292f1de` (option A from `t_e8f0a190`) exempts only UDP upload from that rate rule. All other method/direction comparisons and the concurrency behavior remain binding. The verdict uses the existing round 2 measurements; no benchmark was rerun for this decision.

## Acceptance verdict

`accept` below refers to `tests/netns/trial-accept.sh`. The commands in the table are local-only.

| # | Verdict | Check and observation |
|---|---|---|
| 1 | PASS | `meshgate-hub test -methods gre,ipip -mode quick -concurrency 2` (`accept cleanup`), exit 0. Only `ipip` and `gre` appeared. CLI: `2 of 2 methods worked (partial test).` CLI wall: 5.124895 s. |
| 2 | PASS | `accept browser` validated all 7 API lists against the contract: shortlist 36, all 79, kernel 18, encrypted 31, udp 27, ports 11, addons 30. `accept ports` ran `test -preset ports -concurrency 4`: 11 expected rows, 11/11 measured, 49.658208 s CLI wall. Invalid method and preset each exited 1, listed valid names and did not start a job (`accept cleanup`). |
| 3 | PASS | `node tests/hub-browser.mjs`; `accept browser`: authenticated real page, All/Preset/Custom and search, Quick/Deep, C=1/C=2, and real HTTP 202. The two-row Quick trial took 4.597354978 s against 12 s shown, reported a partial test, and had zero page errors. The two-method Deep estimate changed from 296 s at C=1 to 276 s at C=2. |
| 4 | PASS | `accept matched-reference`, `accept performance`, `accept limits`. Unshaped GRE exceeded 1 Gbit/s in all six directions; all 12 shaped measurements were within ±15% of matched `iperf3` (worst absolute deviation 12.4436%). Only the single-core case reported a host limit. |
| 5 | PASS | `accept performance`: Quick reached 44.721094% unshaped, 36.008952% at 2 Gbit/s and 43.054372% at ≈80 ms against ≤50%. `accept limits` logged four complete 20.000000000 s Deep steady windows; path-limited trial 114.253457483 s vs 148 s estimated. |
| 6 | PASS-with-exception | `accept performance` and the interleaved `concurrency` repeat: eight methods, up to 4 concurrent setup/probe intervals, zero throughput overlaps, and faster median C=4 hub time (20.466947742 vs 23.060378560 s; repeat 17.662218420 vs 19.959379496 s). Every non-exempt direction stayed within ±10%. UDP upload is exempt; backend `t_239f9b73` measured +20.3976%. |
| 7 | PASS | `accept cleanup` and `accept ports`: nine runs, each with 18/18 before/after comparisons and exit 0. All six D16 scenarios kept owner traffic flowing; the full ports preset and both PCK-only runs restored IPv4 firewall rules. |
| 8 | PASS | `TestAutoConcurrency` passed in the uncached focused command below. `accept cleanup` with 4 methods and no concurrency flag chose 4 on 20 available logical CPUs with >3 GiB available memory. |
| 9 | PASS | `accept legacy`: 3/3 new-hub combinations refused with CLI exit 1 and HTTP 409 on all 3 admission routes; update-all selected only the old nodes without a bundle. Old hub + new nodes completed the default trial, 37 rows / 25 measured in 317.505223111 s, and 8/8 in the explicit selection. |
| 10 | PASS | `gofmt -l .` (empty), `go build ./...`, `go vet ./...`, `TMPDIR=/tmp go test ./...`, `python3 -m unittest discover -s tests` (36 OK), `shellcheck install.sh scripts/*.sh tests/netns/trial-*.sh`, `node tests/hub-browser.mjs`, `node tests/panel-browser.mjs`: all exit 0. `tests/netns/kernel-matrix.sh` under `trial-kernel.sh`: 47/47 PASS, exit 0. |

## Reproduction

Run from the project root on a Linux host prepared as in [the baseline](baseline-v2.10.0.md). Install `iperf3` and `curl` for the acceptance harness; use the configured Playwright and Chromium paths for the browser checks. Run timing batches serially on otherwise idle hardware. Private logs are not deliverables: they can contain sandbox configuration and test-only keys.

```bash
export PATH=$PATH:/usr/local/go/bin
qa=$(mktemp -d "${MESHGATE_QA_SCRATCH:-$HOME}/meshgate-upgrade.XXXXXX")
mkdir -p "$qa"/{new,old/bin,runs}
git archive ae11a2c | tar -x -C "$qa/old"
for binary in meshgate meshgate-hub meshgate-engine; do
  go build -o "$qa/new/$binary" "./cmd/$binary" || exit
  (cd "$qa/old" && go build -o "bin/$binary" "./cmd/$binary") || exit
done
python3 tests/netns/trial-window-overlay.py "$qa"
go build -overlay "$qa/window-overlay.json" -o "$qa/new/meshgate-logged" ./cmd/meshgate
accept() { bash tests/netns/trial-accept.sh "$qa" "$@"; }
accept performance
accept matched-reference
accept browser
accept cleanup
accept ports
accept legacy
QA_CPU=0 accept limits  # replace 0 if outside this host's allowed affinity mask
python3 tests/netns/trial-accept-report.py "$qa" performance
python3 tests/netns/trial-accept-report.py "$qa" flow
# One independent three-run-per-setting concurrency repeat, retaining both batches.
repeat="$qa/concurrency-repeat"
mkdir "$repeat"
ln -s "$qa/new" "$repeat/new"
bash tests/netns/trial-accept.sh "$repeat" concurrency
python3 tests/netns/trial-accept-report.py "$repeat" performance
```

## Quick vs v2.10.0

Same eight methods (`gre,vxlan,geneve,wireguard,ipip,tcp,ws,udp`), same shaping, new Quick at explicit concurrency 4 against the old serial trial. All nine new trials completed 8/8 methods. The ratio is median hub time (start to finish, including setup and cleanup, not enrollment) over the recorded baseline median. A displayed ratio just above 50% is still a miss.

| Profile | Baseline hub seconds (3 runs) | New hub seconds (3 runs) | Old → new median, seconds | New / old | ≤50% |
|---|---|---|---|---:|---|
| Unshaped | 51.247239743, 54.823384344, 50.662950986 | 23.244380846, 19.909008141, 22.918326108 | 51.247239743 → 22.918326108 | 44.721094% | PASS |
| 2 Gbit/s | 57.275027793, 56.057254451, 56.838499320 | 18.806682724, 23.981331534, 20.466947742 | 56.838499320 → 20.466947742 | 36.008952% | PASS |
| 2 Gbit/s + ≈80 ms minimum RTT | 81.104384002, 81.013657163, 81.293472227 | 34.918982807, 34.123073851, 35.852920928 | 81.104384002 → 34.918982807 | 43.054372% | PASS |

## Concurrency at 2 Gbit/s

First round 2 batch, three runs per setting. C=1 hub totals: 21.774777703, 23.099085236, 23.060378560 s. C=4 hub totals are above. Foreground CLI wall: C=1 22.364861–23.412701 s, C=4 19.312563–24.366311 s. C=4 was faster on the median, not on every run. For every run, timestamped phase logs contain eight throughput intervals and **zero** intersections with any other setup, probe, throughput or cleanup interval. Simultaneous setup/probe peaked at one for every C=1 run and four for every C=4 run. The ±10% rate threshold compares the medians of the three runs in each method and direction independently, except for UDP upload, which is recorded but not scored.

| Method | C1 up/down Mbps | C4 up/down Mbps | C4 change up/down |
|---|---:|---:|---:|
| GRE | 1881.963 / 1880.505 | 1883.035 / 1881.139 | +0.0570% / +0.0338% |
| VXLAN | 1852.253 / 1846.312 | 1849.314 / 1846.629 | −0.1587% / +0.0172% |
| Geneve | 1851.343 / 1846.612 | 1845.721 / 1846.873 | −0.3037% / +0.0141% |
| WireGuard | 1832.892 / 1833.547 | 1830.504 / 1833.541 | −0.1303% / −0.0003% |
| IPIP | 1885.598 / 1886.513 | 1888.878 / 1886.716 | +0.1739% / +0.0107% |
| TCP | 1901.495 / 1902.384 | 1901.220 / 1902.641 | −0.0144% / +0.0135% |
| WS | 1900.873 / 1901.997 | 1902.692 / 1901.655 | +0.0957% / −0.0180% |
| UDP | 1847.573 / 1753.061 | 1792.299 / 1859.980 | −2.9917% / +6.0990% |

Because the initial QA batch disagreed with the backend's same-candidate failure, QA ran one additional batch, alternating C=1 and C=4, and retained both batches. All six repeat trials exited 0 with eight complete rows each. Hub medians were 19.959379496 s at C=1 and 17.662218420 s at C=4; CLI wall 20.358315–21.359075 s vs 18.303190–18.305388 s. Each run logged eight exclusive throughput intervals; setup/probe overlap again reached one at C=1 and four at C=4. In the repeat, the largest absolute rate change outside UDP was 0.1859% (TCP upload).

| Same-candidate batch | UDP C1 up/down Mbps | UDP C4 up/down Mbps | UDP change up/down | Within ±10%, up/down (before exception) |
|---|---:|---:|---:|---|
| QA initial | 1847.573 / 1753.061 | 1792.299 / 1859.980 | −2.9917% / +6.0990% | Yes / Yes |
| QA interleaved | 1869.678 / 1870.981 | 1828.701 / 1870.794 | −2.1917% / −0.0100% | Yes / Yes |
| Backend `t_239f9b73` | 1507.273 / 1873.112 | 1814.721 / 1870.635 | **+20.3976%** / −0.1322% | No / Yes |

**Known limitation: UDP upload repeatability.** QA's largest absolute UDP change was +6.0990% on **download**. QA's upload medians changed −2.9917% and −2.1917%, but individual uploads in the first C=4 batch ranged from 1394.610 to 1854.296 Mbps at the same setting. The backend measured +20.3976% on upload; the accepted diagnosis is variability in the UDP transport's own per-connection congestion control in `pkg/pathctl`, not in the test gate. The phase logs show no throughput overlaps. The exception changes the acceptance rule, not the transport, and UDP download still passed the original threshold in all three batches.

## Sampled resources

Maxima across three C=4 trials per profile in the first batch, 100 ms `/proc` samples from the hub process and the two `meshgate node run` processes. Each entry is **RSS KiB / OS threads / socket FDs**; the three maxima need not be simultaneous. These are sampled peaks, not the combined usage of shim, agent or engine child processes, and not a goroutine count.

| Profile | Hub | Iran node | Kharej node | Samples per run |
|---|---:|---:|---:|---:|
| Unshaped | 20,488 / 18 / 5 | 24,468 / 27 / 9 | 22,652 / 22 / 13 | 202–242 |
| 2 Gbit/s | 20,340 / 19 / 5 | 23,708 / 26 / 9 | 22,672 / 18 / 13 | 192–242 |
| 2 Gbit/s + ≈80 ms | 20,468 / 19 / 5 | 23,732 / 21 / 9 | 22,872 / 21 / 14 | 345–364 |
| 2 Gbit/s, interleaved repeat | 20,020 / 18 / 5 | 23,132 / 20 / 9 | 22,856 / 21 / 13 | 182 |

## Throughput and reference

Independent kernel GRE reference, `iperf3 -P 8 -t 5 -J` (`-R` for download), same underlay and stream count as Quick. Values are receiver-side; each cell shows Quick / iperf3 in Mbps (percent difference). All comparisons at both shaped profiles were within ±15%; all six unshaped Quick measurements exceeded 1 Gbit/s (94,890.815–99,485.066 Mbps). The criterion does not require the unshaped result to match a bulk iperf3 run.

| Profile | Run | Upload | Download |
|---|---:|---:|---:|
| 2 Gbit/s | 1 | 1882.148 / 1880.497 (+0.0878%) | 1880.940 / 1880.709 (+0.0123%) |
| 2 Gbit/s | 2 | 1884.953 / 1880.172 (+0.2543%) | 1881.351 / 1880.685 (+0.0354%) |
| 2 Gbit/s | 3 | 1883.035 / 1880.208 (+0.1503%) | 1881.139 / 1880.706 (+0.0230%) |
| 2 Gbit/s + ≈80 ms | 1 | 1853.651 / 1654.982 (+12.0043%) | 1870.162 / 1680.913 (+11.2587%) |
| 2 Gbit/s + ≈80 ms | 2 | 1847.934 / 1657.676 (+11.4773%) | 1868.903 / 1680.708 (+11.1974%) |
| 2 Gbit/s + ≈80 ms | 3 | 1868.928 / 1662.102 (+12.4436%) | 1868.746 / 1681.070 (+11.1641%) |

The delayed qdisc showed minimum RTT 80.066–80.217 ms in the matched reference; three-ping means were about 107 ms and maxima about 160 ms. The nominal 2 Gbit/s shaping is not a TCP payload rate. The baseline's four-stream GRE reference at this delay reached only 1108.454–1126.231 Mbps. That workload underfills the path relative to the eight-stream trial, so it is not the accuracy reference.

## Deep and host-limit controls

`QA_CPU=0 accept limits` ran two real Deep GRE trials with default ports and a single selected method (effective C=1); each tested GRE twice. The single-core case pinned the sandbox to one permitted CPU on the unshaped path. The path-only case used unpinned CPUs and 100 Mbit/s TBF on both ends.

| Control | Sustained up/down (Mbps) | Host-limit indication | Hub / foreground CLI / estimate (s) |
|---|---:|---|---:|
| Unshaped, pinned | 38,144.749 / 37,850.130 | `limited by test host: Iran: core pinned` | 113.003646828 / 113.799104 / 148 |
| 100 Mbit/s, unpinned | 94.057 / 94.029 | None (`host_limited` false or omitted) | 114.253457483 / 114.646147 / 148 |

For the path-only trial, a scratch Go overlay logged the measurement boundaries and observed final sample on the initiating node, without changing settings, measurement calculations, data or control flow. Logs report 20.000000000 s in all four windows (upload/download in both passes); each has 200 bins, a last sample at or beyond the actual end boundary, and zero lost streams. Receiver-confirmed bytes in execution order: 235,098,324; 235,067,274; 235,079,077; 235,055,201. The actual hub time of 114.253457483 s includes both passes, setup and cleanup; the displayed estimate is 148 s, not a deadline. Neither the Quick comparison nor the CPU-limit control used the overlay.

## PCK firewall regression check

Run `accept ports`. The 11-method ports preset and both standalone `test -methods pck -mode quick -concurrency 1` trials passed 18/18 snapshots and exited 0. Standalone PCK measured 691.705 / 1233.871 and 737.725 / 1212.755 Mbps (up/down). No `meshgate-pck-*` rules remained.

In round 1, all three cases completed the PCK measurement but failed `kharej leftovers iptables4` after the 15 s cleanup window. One TCP RST drop rule and two `NOTRACK` rules remained. A control entirely on `ae11a2c` had the same failure. The round 2 test checks the firewall state, not just the successful result row.

## D16 teardown and owner traffic

`accept cleanup` ran the six specified D16 cases with `gre,geneve,wireguard,ipip,tcp,ws`, C=4 and a 100 Mbit/s sandbox path. A separate hub-deployed VXLAN owner tunnel on the same pair carried an iperf3 stream during each case (1 Mbit/s pacing, 16 KiB writes). The harness waited for the owner's asynchronous bench and relay listeners before taking the baseline, and compared those sockets too. Every one-second receiver interval was positive, and a new two-second ownership transfer delivered 262,144 bytes after every case, matching the corresponding pretrial transfer.

| Case | Live trial pairs at intervention (or peak) | Node snapshots matched | Positive owner receive intervals |
|---|---:|---:|---:|
| Normal completion | 4 peak | 18/18 | 33/33 |
| `test stop` | 3 at stop | 18/18 | 8/8 |
| CLI Ctrl-C; hub finishes naturally | 3 at detach, peak 4 | 18/18 | 38/38 |
| Hub SIGTERM | 3 at SIGTERM | 18/18 | 8/8 |
| Kharej node killed and reconnected | 3 at kill | 18/18 | 28/28 |
| GRE probe blocked; five siblings complete | 4 at failed probe end | 18/18 | 28/28 |

All six round 2 scenario runs exited 0. The harness waits for owner readiness and uses smaller pacing blocks; it does not omit any listeners. These snapshots compare interfaces, routes, IPv4/IPv6 rules, XFRM state/policy, listeners, store and tunnel files on both nodes, before discarding namespaces. The earlier intentional-leak control (`trial-run.sh … --scenario leak`) exited 1 with exactly two differences (interface and IPv4 firewall).

## Compatibility matrix (revised criterion 9)

| Hub / Iran / Kharej | Real result |
|---|---|
| New / old / new | CLI exit 1 named only Iran. Estimate, job start and synchronous admin trial each gave HTTP 409. No job or units started; 18/18 snapshots matched. |
| New / new / old | CLI exit 1 named only Kharej. All three routes gave HTTP 409. No job or units started; 18/18 matched. |
| New / old / old | CLI exit 1 named both nodes. All three routes gave HTTP 409. No job or units started; 18/18 matched. |
| Old / new / new | Defaults completed normally: 37 rows and 25 positive two-way measurements. Hub 317.505223111 s / CLI 317.843406 s; 18/18 matched. Explicit 8-method subset 8/8 measured in 32.403572238 s. |

In each refused case, all nodes stayed enrolled, the message instructed `meshgate-hub server update -all`, and that command with `-no-wait` selected exactly the named old nodes and reported the sandbox had no update package. No installer ran. The old default trial's 12 unmeasured methods were 11 unavailable external add-ons and `xfrm-ipsec`, whose service start failed in the private trial fixture. The separate kernel matrix passed `xfrm-ipsec` with four ESP packets. The legacy default ran during the regression suites; its wall time is descriptive, not a performance comparison. Completing a trial is not a claim that every optional method reached the peer in this offline topology.

## Standard checks and limits

The focused uncached tests ran `TMPDIR=/tmp go test -count=1 -v -run 'Test(AutoConcurrency|HostLimit|WindowStats|TrialNeedsServersThatCanCleanUpSafely|OwnersTunnelsOnOlderServers|PCKDialerRemovesItsRulesBeforeRunReturns|PCKCleanupKeepsOtherRules|UDPDoesNotResendDelayedPackets)$' ./pkg/control ./pkg/speedtest ./pkg/hub ./pkg/l4`; all eight passed. The full Go command reported `ok meshgate/pkg/hub 259.060s`, `ok meshgate/pkg/l4 37.323s`, and `ok meshgate/pkg/speedtest 43.828s`. Python reported `Ran 36 tests in 8.189s` and `OK`. The hub browser suite printed `chromium 160.0.8195.19 Hub OK`; the panel replay exercised both English and Persian. The kernel matrix uses private `/run` and `/tmp` and refuses explicit host module loads:

```bash
go build -o "$qa/new/genpair" ./tests/netns/genpair
bash tests/netns/trial-kernel.sh "$qa/new/meshgate-engine" scripts/meshgate-kernel.sh "$qa/new/genpair"
```

No real servers, WAN measurements, real systemd restart behavior, deployment or installation of an update bundle, external add-on downloads, or non-Chromium browser engines were tested. The seven preset lists were validated, but only the `ports` preset was exercised in full on the new hub. QA did not independently test ordinary UDP tunnel latency under packet loss after the resend change in `2461858`; `t_239f9b73` reports that tradeoff separately. These throughput measurements compare this one host and qdisc; hardware suitability and rates on separate real servers remain unverified.
