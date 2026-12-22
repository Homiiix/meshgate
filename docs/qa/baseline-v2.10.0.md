# MeshGate v2.10.0: isolated trial baseline

The hub, nodes, agents, tunnel launcher, and tunnel engines were built from or taken from **`ae11a2c78acdbc94dc9359af72ee96c46fbfe89e`**. The baseline uses the production `meshgate-hub test` command, not the standalone connection test, a mock executor, or a synthetic transfer result. These are measurements of one machine running both endpoints; they are not claims about a deployed link.

| Profile | Hub totals, seconds | Median, seconds | 50% of median, seconds |
|---|---|---:|---:|
| Unshaped | 51.247240, 54.823384, 50.662951 | 51.247240 | 25.62 |
| 2 Gbit/s | 57.275028, 56.057254, 56.838499 | 56.838499 | 28.42 |
| 2 Gbit/s + 80 ms nominal RTT | 81.104384, 81.013657, 81.293472 | 81.104384 | 40.55 |

All 72 attempts completed both transfers; the nine trials left both nodes unchanged. Use the same eight methods and link profile when comparing Quick. The old UDP run alone took about 11 s in teardown on every profile; on the 2 Gbit/s profile, TCP, WS and UDP each spent about 4.1 s in the pre-speed probe window. Transfer windows aren't the whole Quick budget.

## Reproduce

Run as root on Linux with `CAP_NET_ADMIN` and `CAP_SYS_ADMIN`, util-linux (`unshare`, `nsenter`, `flock`), Python 3, Bash, iproute2 (`ip`, `ss`, `tc`), iptables/ip6tables, `ping`, `wg`, `/dev/net/tun`, and the corresponding kernel tunnel/qdisc support. `iperf3` is required for reference runs only. Make the working and output paths visible across the private mounts: use a directory under your home/scratch area, not under `/etc`, `/run`, `/tmp`, `/var`, `/usr/local/lib`, `/sys` or `/proc`.

```bash
# From the project root, with the project Go toolchain on PATH.
base=$(mktemp -d "${MESHGATE_QA_SCRATCH:-$HOME}/meshgate-base.XXXXXX")
git archive ae11a2c | tar -x -C "$base"
(
  cd "$base" || exit
  mkdir bin
  for binary in meshgate meshgate-hub meshgate-engine; do
    go build -o "bin/$binary" "./cmd/$binary" || exit
  done
)
mkdir "$base/runs"
trial() {
  bash tests/netns/trial-run.sh \
    --hub "$base/bin/meshgate-hub" --node "$base/bin/meshgate" \
    --engine "$base/bin/meshgate-engine" --assets "$base" \
    --out "$base/runs" "$@"
}
methods=gre,vxlan,geneve,wireguard,ipip,tcp,ws,udp
# Do not run these concurrently. Each trial starts a fresh hub and two nodes.
for profile in bare 2g 2g-80ms; do
  for rep in 1 2 3; do
    trial --profile "$profile" --methods "$methods" --timeout 420
  done
  for rep in 1 2 3; do
    trial --profile "$profile" --scenario reference
  done
done

shellcheck tests/netns/trial-*.sh
trial --scenario leak  # expected exit 1, exactly two leftover FAIL lines
for scenario in stop ctrl-c hub-term hub-kill node-restart; do
  trial --methods gre,ipip --scenario "$scenario" --timeout 60
done
trial --methods gre --scenario fail-method --timeout 60 -- -per 3
```

For cross-version tests change `--hub` independently from `--node`, `--engine`, and `--assets` (the node side needs its matching units and kernel helper). `--methods ''` uses the CLI's selection, e.g. `--methods '' -- -preset kernel`. Flags after `--` are passed through as separate arguments. `--cpus 0,1` pins the run to two allowed logical CPUs; use IDs from your actual affinity mask. Affinity limits Go's `runtime.NumCPU`, not the visible RAM or the host's `/proc/cpuinfo`.

### Isolation and interpretation

- The launcher creates private PID, network and mount namespaces before any network changes. It refuses direct execution outside the sandbox; each side gets a separate net/mount pair, private `/etc`, `/run`, `/tmp`, `/var`, `/usr/local/lib`, and a read-only sysfs mount showing the side's network devices. There is no default route, and the hub shares Iran's namespace. The veth uses documentation-only addresses.
- The shim reads the node version's actual unit `Exec*` lines, starts real agents and engines, and runs real tunnel up/down commands. It isn't a systemd emulator: no boot ordering, restart policy, watchdog timers, D-Bus or real journal service. It refuses explicit `modprobe`; kernel built-ins/already available features or normal kernel on-demand loading are required. No add-ons were benchmarked: this topology has no internet access.
- The harness compares interfaces, IPv4/IPv6 routes, IPv4/IPv6 iptables rules, XFRM state/policy, TCP/UDP listeners, node-store tunnels and tunnel env filenames before the test and after it settles. Inactive kernel fallback interfaces are ignored; rule counters, listener queues and route-expiry churn are excluded. The hub-signal scenarios exclude the shared namespace's hub management listener (`*:8443`), whose disappearance is intentional. The before/after diff is taken **before** the PID namespace is destroyed, so sandbox cleanup can't make a leaky run pass. Each check has a `PASS` or `FAIL` line; `FAIL` means nonzero exit. Raw logs are private and may contain ephemeral test material; don't publish the entire directory.
- `2g` uses 2 Gbit/s TBF on each veth egress (256 KiB burst, 100 ms queue limit). `2g-80ms` adds a 40 ms one-way netem delay on each side under TBF (`limit 20000`). Measure real TCP payload capacity rather than equating the configured rate with app-level Mbps. `iperf3` uses four TCP streams, five seconds per direction, reports receiver Mbps, and runs sequentially up and down (not simultaneous bidirectional). `gre` reference is an independent kernel GRE tunnel, not the MeshGate trial GRE or a patched benchmark.

**Machine:** Ubuntu 26.04.1 LTS, Linux `7.0.0-44-generic` x86_64; Intel Core i9-13900HK, 20 logical CPUs available, 30 GiB RAM. Benchmark runs used default CPU affinity, with no CPU or RAM isolation from other host workloads. Toolchain: Go 1.26.12, Python 3.14.9, Bash 5.3.9, iproute2 6.19.0, iptables 1.8.11 (nf_tables), wireguard-tools 1.0.20250521, iperf3 3.20, ShellCheck 0.11.0.

### Timing boundaries

- Use hub `finished - started` from `trial.json` for Criterion 5. This includes all methods, inter-method work, and cleanup, but not enrollment. `wall.json` separately measures the foreground CLI, including its polling delay. Per-method `seconds` is the hub's attempt duration, including teardown. Up/down are the reported MeshGate Mbps, not an estimate.
- The shim records wall-clock timestamps for unit starts/stops and real `ping` calls in `iran/events.tsv` and `kharej/events.tsv`. The phase columns below use first tunnel-unit start entry to last return (**setup**, excludes preceding hub/store work), last such return to `speed.at` (**probe window**, includes full checks/readiness gaps, not just ping runtime), `speed.at` to the first tunnel-unit stop entry (**speed window**, includes waiting for the speed responder/RPC, not just transfer), and first stop entry to last stop return (**teardown**). The unchanged baseline sets `speed.at` immediately before the speed RPC. These are observed intervals, not a reconstruction of upload/download timing; they need not sum to the hub attempt total. L4 reachability also uses real carrier/socket probes without separate ping timings.

`python3 tests/netns/trial-report.py --trials DIR1 … DIR9 --references DIR1 … DIR9` regenerates the tables from the selected run directories. Pass each group in profile order (`bare`, `2g`, `2g-80ms`), with each run in execution order within the profile. Rates are decimal Mbps; the displayed precision is formatting, not measurement accuracy.

## Measurements

### bare: MeshGate trial

**Run 1: hub 51.247240 s; CLI 52.417198 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 6.476143 | 17726.293394 | 17522.262488 | 0.821000 | 1.013954 | 2.987226 | 1.346537 | complete |
| vxlan | 3.648075 | 13709.824190 | 19099.021156 | 0.781815 | 1.030531 | 0.195407 | 1.333720 | complete |
| geneve | 3.639849 | 14593.900249 | 28899.239049 | 0.766145 | 1.018014 | 0.175554 | 1.365976 | complete |
| wireguard | 4.258018 | 2449.456362 | 2679.359266 | 0.819524 | 1.008751 | 0.732960 | 1.369510 | complete |
| ipip | 3.594328 | 12461.898568 | 18929.137240 | 0.796536 | 0.959337 | 0.193944 | 1.335180 | complete |
| tcp | 5.947085 | 14104.142467 | 12904.448359 | 0.423276 | 4.095239 | 0.191028 | 0.910259 | complete |
| ws | 6.042177 | 12086.979950 | 10555.170465 | 0.447879 | 4.090417 | 0.235088 | 0.940500 | complete |
| udp | 17.639709 | 683.145091 | 1713.681842 | 0.425587 | 4.129863 | 1.789883 | 10.956688 | complete |

**Run 2: hub 54.823384 s; CLI 56.408209 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 6.327308 | 18534.432604 | 20577.562514 | 0.748007 | 1.005844 | 2.998305 | 1.282895 | complete |
| vxlan | 4.122922 | 14487.981258 | 14816.427598 | 0.981556 | 1.043182 | 0.197840 | 1.566678 | complete |
| geneve | 4.006029 | 13969.127003 | 19654.765284 | 0.985981 | 1.052095 | 0.195149 | 1.453983 | complete |
| wireguard | 7.578543 | 2441.661518 | 2608.012632 | 0.812036 | 1.009791 | 3.958065 | 1.443896 | complete |
| ipip | 3.611873 | 15384.854273 | 33091.544520 | 0.781603 | 1.013051 | 0.185091 | 1.291248 | complete |
| tcp | 6.053036 | 13855.299408 | 12782.459509 | 0.445273 | 4.096377 | 0.186010 | 0.970085 | complete |
| ws | 6.109318 | 10256.872362 | 11037.507234 | 0.415796 | 4.103113 | 0.234720 | 1.001663 | complete |
| udp | 17.011893 | 1349.493482 | 2281.878115 | 0.466909 | 4.141249 | 1.063748 | 10.981447 | complete |

**Run 3: hub 50.662951 s; CLI 52.426889 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 6.478008 | 13418.873318 | 18213.148688 | 0.774611 | 1.006140 | 3.001416 | 1.368608 | complete |
| vxlan | 3.702422 | 16849.924785 | 23096.002410 | 0.804204 | 1.010240 | 0.176208 | 1.403901 | complete |
| geneve | 3.667142 | 14353.298224 | 18572.109327 | 0.763663 | 1.016201 | 0.197887 | 1.362840 | complete |
| wireguard | 4.020345 | 3884.612563 | 4528.630872 | 0.806286 | 0.973047 | 0.469887 | 1.460958 | complete |
| ipip | 3.571354 | 15574.029767 | 20827.587381 | 0.762783 | 1.014665 | 0.190427 | 1.299044 | complete |
| tcp | 6.034683 | 15286.767068 | 14473.025901 | 0.422565 | 4.095102 | 0.217622 | 0.940193 | complete |
| ws | 6.017356 | 10492.391014 | 11245.637612 | 0.443266 | 4.088593 | 0.228865 | 0.935045 | complete |
| udp | 17.168805 | 1010.839059 | 1912.248382 | 0.428137 | 4.113863 | 1.334501 | 10.936192 | complete |

Median hub total: **51.247240 s**.

### 2g: MeshGate trial

**Run 1: hub 57.275028 s; CLI 58.463685 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 7.222205 | 1849.816030 | 1868.006057 | 0.751268 | 0.996769 | 3.791530 | 1.348489 | complete |
| vxlan | 4.458701 | 1819.259593 | 1836.085595 | 0.798110 | 1.010917 | 0.995311 | 1.346583 | complete |
| geneve | 4.596869 | 1817.929187 | 1836.868712 | 0.840633 | 1.003689 | 1.004093 | 1.422322 | complete |
| wireguard | 4.753660 | 1773.641736 | 1827.187715 | 0.781908 | 1.010101 | 1.000600 | 1.563907 | complete |
| ipip | 4.847429 | 1857.947455 | 1875.109896 | 0.978429 | 1.060917 | 0.990286 | 1.479606 | complete |
| tcp | 7.016118 | 1855.204945 | 1883.740142 | 0.570264 | 4.116823 | 0.987273 | 0.989534 | complete |
| ws | 6.862588 | 1871.843218 | 1899.118758 | 0.446522 | 4.100128 | 0.981531 | 0.978465 | complete |
| udp | 17.514789 | 804.748571 | 1716.548189 | 0.423073 | 4.113937 | 1.619084 | 10.990825 | complete |

**Run 2: hub 56.057254 s; CLI 56.413557 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 7.177710 | 1843.827414 | 1869.779810 | 1.034874 | 1.048932 | 3.390544 | 1.370595 | complete |
| vxlan | 4.451675 | 1809.290170 | 1836.590670 | 0.785770 | 1.015853 | 1.005700 | 1.337686 | complete |
| geneve | 4.488808 | 1818.258819 | 1835.454337 | 0.815716 | 1.014652 | 1.005472 | 1.313356 | complete |
| wireguard | 4.661965 | 1773.392991 | 1823.904774 | 0.835710 | 0.995113 | 1.005037 | 1.485535 | complete |
| ipip | 4.413209 | 1843.658376 | 1876.181849 | 0.767819 | 1.005023 | 0.985741 | 1.300372 | complete |
| tcp | 6.904743 | 1870.489845 | 1892.131955 | 0.440336 | 4.108791 | 0.982065 | 1.017411 | complete |
| ws | 6.758524 | 1874.758754 | 1885.298894 | 0.407247 | 4.105871 | 0.981160 | 0.928391 | complete |
| udp | 17.197778 | 1138.594143 | 1723.216220 | 0.429929 | 4.121508 | 1.288984 | 10.989295 | complete |

**Run 3: hub 56.838499 s; CLI 58.421661 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 7.235624 | 1851.867690 | 1869.583088 | 0.759782 | 1.020470 | 3.794031 | 1.358099 | complete |
| vxlan | 4.468577 | 1811.200292 | 1836.710045 | 0.767733 | 1.013022 | 1.002251 | 1.349320 | complete |
| geneve | 4.513537 | 1818.566868 | 1837.090095 | 0.798328 | 1.018552 | 1.001371 | 1.351126 | complete |
| wireguard | 4.536746 | 1764.172053 | 1821.666288 | 0.809374 | 1.002460 | 1.007235 | 1.389132 | complete |
| ipip | 4.554270 | 1856.908143 | 1873.780545 | 0.814899 | 1.015466 | 0.986815 | 1.399707 | complete |
| tcp | 6.882961 | 1872.545622 | 1897.456455 | 0.452678 | 4.089190 | 0.980413 | 1.006935 | complete |
| ws | 6.857605 | 1873.650940 | 1887.496864 | 0.461040 | 4.110592 | 0.977855 | 0.945674 | complete |
| udp | 17.787382 | 712.837341 | 1716.918251 | 0.464167 | 4.118889 | 1.739979 | 11.057838 | complete |

Median hub total: **56.838499 s**.

### 2g-80ms: MeshGate trial

**Run 1: hub 81.104384 s; CLI 82.593773 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 9.392959 | 661.863450 | 660.605027 | 0.751942 | 1.456664 | 5.341989 | 1.395810 | complete |
| vxlan | 7.662418 | 668.983497 | 658.332990 | 0.888332 | 1.543578 | 3.392824 | 1.373389 | complete |
| geneve | 7.637405 | 657.743570 | 661.851842 | 0.869261 | 1.542921 | 3.415372 | 1.357752 | complete |
| wireguard | 7.765726 | 666.759909 | 657.388341 | 0.862198 | 1.463871 | 3.419169 | 1.568314 | complete |
| ipip | 7.547704 | 658.574143 | 662.087164 | 0.826624 | 1.458248 | 3.431770 | 1.381047 | complete |
| tcp | 9.951820 | 666.333574 | 665.409608 | 0.481516 | 4.783609 | 3.155070 | 1.063324 | complete |
| ws | 10.005623 | 682.263851 | 692.209115 | 0.499795 | 4.867126 | 3.106418 | 1.030800 | complete |
| udp | 21.056991 | 416.439985 | 450.956697 | 0.479978 | 4.718964 | 4.300724 | 11.071013 | complete |

**Run 2: hub 81.013657 s; CLI 82.642246 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 9.520003 | 652.940790 | 660.507438 | 0.801074 | 1.465309 | 5.353890 | 1.453264 | complete |
| vxlan | 7.588732 | 664.208476 | 659.900566 | 0.832533 | 1.537649 | 3.430698 | 1.342498 | complete |
| geneve | 7.597598 | 667.100483 | 656.361981 | 0.825877 | 1.539007 | 3.415794 | 1.365725 | complete |
| wireguard | 7.767527 | 659.399574 | 657.026359 | 0.848078 | 1.462800 | 3.412340 | 1.586427 | complete |
| ipip | 7.537533 | 656.698549 | 661.094799 | 0.821163 | 1.471343 | 3.414180 | 1.366013 | complete |
| tcp | 9.964604 | 667.192339 | 667.514343 | 0.487308 | 4.796934 | 3.154036 | 1.042189 | complete |
| ws | 9.911956 | 674.166727 | 690.819371 | 0.489063 | 4.867951 | 3.103219 | 0.982297 | complete |
| udp | 21.040474 | 419.251093 | 448.420118 | 0.493158 | 4.726442 | 4.307375 | 11.011775 | complete |

**Run 3: hub 81.293472 s; CLI 82.605159 s.**

| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| gre | 9.539678 | 663.296140 | 659.882613 | 0.827134 | 1.460376 | 5.342581 | 1.422604 | complete |
| vxlan | 7.669744 | 663.047965 | 659.716938 | 0.863371 | 1.544658 | 3.416221 | 1.378897 | complete |
| geneve | 7.697155 | 657.732339 | 660.837378 | 0.848919 | 1.531858 | 3.411976 | 1.466150 | complete |
| wireguard | 7.773053 | 660.305382 | 657.094234 | 0.891896 | 1.464773 | 3.428173 | 1.545745 | complete |
| ipip | 7.474718 | 669.720490 | 660.023245 | 0.796469 | 1.464350 | 3.394756 | 1.362026 | complete |
| tcp | 9.922436 | 671.330903 | 664.814348 | 0.488487 | 4.778329 | 3.144619 | 1.015903 | complete |
| ws | 10.009699 | 674.146413 | 693.569023 | 0.498700 | 4.878875 | 3.098381 | 1.033997 | complete |
| udp | 21.122563 | 416.544869 | 451.198945 | 0.522333 | 4.727138 | 4.296245 | 11.076693 | complete |

Median hub total: **81.104384 s**.

### bare: iperf3 reference

| Run | RTT min / avg / max ms | veth up Mbps | veth down Mbps | GRE up Mbps | GRE down Mbps |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.065 / 0.079 / 0.090 | 282410.096 | 272813.193 | 214261.695 | 206946.980 |
| 2 | 0.072 / 0.078 / 0.082 | 284425.394 | 285848.474 | 204584.639 | 207999.845 |
| 3 | 0.063 / 0.083 / 0.095 | 276281.700 | 280582.380 | 212526.988 | 212561.251 |

### 2g: iperf3 reference

| Run | RTT min / avg / max ms | veth up Mbps | veth down Mbps | GRE up Mbps | GRE down Mbps |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.041 / 0.066 / 0.102 | 1912.805 | 1912.840 | 1881.104 | 1880.924 |
| 2 | 0.042 / 0.067 / 0.081 | 1912.592 | 1912.680 | 1881.013 | 1880.912 |
| 3 | 0.056 / 0.070 / 0.080 | 1912.643 | 1912.767 | 1881.055 | 1881.131 |

### 2g-80ms: iperf3 reference

| Run | RTT min / avg / max ms | veth up Mbps | veth down Mbps | GRE up Mbps | GRE down Mbps |
|---:|---:|---:|---:|---:|---:|
| 1 | 80.275 / 107.060 / 160.339 | 1071.770 | 1099.768 | 1108.752 | 1125.923 |
| 2 | 80.466 / 107.085 / 160.232 | 1089.989 | 1104.797 | 1110.309 | 1126.231 |
| 3 | 80.253 / 107.146 / 160.639 | 1086.000 | 1103.380 | 1108.454 | 1123.832 |

The bare results are same-host kernel/veth rates, not physical line ratings. The 2 Gbit/s profile carried about 1.91 Gbit/s TCP payload on the veth and 1.88 Gbit/s through GRE. The delayed profile kept the same TBF setting, but its measured payload reference was 1.07–1.13 Gbit/s, not 2 Gbit/s; use that measured reference when comparing at delay. Its three-ping samples include an approximately 160 ms maximum; the minimum was about 80 ms, and the legacy tunnel probes also measured about 80 ms.

## Harness validation on v2.10.0

| Check | Observed result |
|---|---|
| Normal runs and iperf3 runs | All nine trials and nine reference runs returned 0; all before/after snapshots matched. |
| `test stop` | `PASS trial stopped before normal completion: context canceled`; snapshots matched, exit 0. |
| CLI Ctrl-C | `PASS Ctrl-C stops watching but not the trial`; both methods finished in the hub and snapshots matched, exit 0. |
| Hub SIGTERM | `PASS hub-term`; hub exited normally and both nodes cleaned up, exit 0. |
| Hub SIGKILL | Signal delivered; **cleanup failed** on the unmodified baseline. Both nodes retained GRE interfaces, routes, IPv4 rules, listeners and store/env entries after the 15 s cleanup window. Harness exit 1. The hook does not restart the hub or paper over the leak by removing anything before inspection. |
| Kharej node killed/restarted | `PASS node killed and restarted`; the hub observed the disconnect/reconnect, the trial ended and both node snapshots matched, exit 0. |
| Failing method | Dropping GRE (IP protocol 47) in Kharej before the trial caused a real peer probe failure; both nodes removed trial state and the deliberate fixture rule was unchanged, exit 0. |
| Deliberate leak | `FAIL iran leftovers interfaces` (dummy `trial-leak`) and `FAIL kharej leftovers iptables4` (TCP port 65432 fixture rule); other categories passed, exit 1. |
| Isolation guard and affinity | Direct invocation outside the launcher returned 1 before configuration. `--cpus 0,1` reported `PASS CPU affinity: 0,1` and completed a GRE trial. The host's MeshGate configuration/helper paths did not exist before or after. |
| Static checks | `shellcheck tests/netns/trial-*.sh`, `bash -n` for all three shell files and Python compilation exited 0. The published tables matched the report regenerated from 72 method rows and 36 iperf3 receiver measurements. |

The legacy SIGKILL result is a reproducible baseline finding, not evidence that graceful shutdown fails. Mixed-version product behavior belongs to downstream QA; this report used old hub and old nodes only. No add-ons, real WAN links, or separate per-direction ramp/steady windows were measured.
