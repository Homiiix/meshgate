# Hub Testing contract — trial2

Baseline ae11a2c; names marked **new** below are specifications, not claims about existing code. Go standard library and existing packages only. This changes the real pair trials in `pkg/hub/trial.go`, not standalone conntest, panel tests, ordinary speed checks or version numbers.

## Selection and HTTP (card 4 → cards 5 and 6)

Use the same normalizer before `Hub.Trial`, `StartTrial`, the guarded admin `POST /trial` (before NDJSON headers), and estimate. Resolve distinct endpoints as today. Trim and lowercase selection tokens, deduplicate methods in first-seen order; nonempty methods win over legacy scope; do not combine methods with preset, or preset with nonempty scope. Empty/nil methods retain legacy default; reject a blank element. Scope accepts empty, shortlist or all. Empty selection defaults to shortlist, empty mode to quick, concurrency 0 to Auto; reject other modes than quick/deep or integers outside 0–4. Validate before taking the trial slot or changing state. On validation failure HTTP 400 `{"error":"..."}`, CLI nonzero with the same text; busy start remains 409. No new unauthenticated path: register `POST /api/trial/estimate` through `auth` exactly like start; same decode, body limits and CSRF/session rules, no job or mutation. CLI calls this same HTTP endpoint, not a local formula. Old hub 404 on estimate: legacy default start may proceed without estimate, never silently ignore new options.

Exact error templates (Go `%q` for offending normalized token, `%s` = all names joined by `, ` in trial_methods order):

- `unknown method %q; valid methods: %s`
- `method %q is known but not testable on an IPv4 trial; valid methods: %s`
- `unknown preset %q; valid presets: shortlist, all, kernel, encrypted, udp, ports, addons` (also for invalid legacy scope, listing only shortlist, all there).

Use catalog membership before filtering for the second error. `allTrialMethods()` in `pkg/hub/trialjob.go:29–37` is authoritative: catalog order, not Legacy, IPv6Underlay, TakesSNI or `tunnel.IPv6Only`. Intersect **every** preset with it. Correction: the old shortlist includes `backhaul-anytls` but `pkg/catalog/catalog.go:237` sets TakesSNI. Keep shortlist as default, in `DefaultTrialMethods` order, **36 eligible of 37**, not an exception to validation. Return the filtered list under `trial_shortlist` too. `all` is the full 79. `kernel` = !Userspace and FamilyKernelL3 or FamilyKernelL2 (both require !Userspace); `encrypted` = !Addon() and AdviceFor(name).Encrypted, not a guess about VTI. `ports` = L4() and !Addon(); `addons` = Addon(). `udp` = default outer UDP: FamilyUDPCrypt, FamilyGaming, plus wireguard, fou-gre, gue-ipip, bareudp, vxlan, geneve, udp, udpmux, quic-datagram, hysteria2, backpack-kcp, backhaul-ipx-udp. Not optional FOU, plain l2tpv3, TCP-encapsulated UDP, raw TCP KCP or udp2raw. Put this predicate in Go, never infer from title or JS.

### New fields and structs

Notation `GoName type:json_name` (suffix `?` = omitempty); unlisted existing fields/tags unchanged. Arrays in new responses are non-null, tolerate missing/null on old snapshots. State adds `trial_presets` map[string][]string and `trial_methods` []string, join names to existing `methods` by name for title/family, fall back to name. `trial` may be null. The complete lists below are also the normative preset fixtures.

- `TrialRequest` adds `Preset string:preset?`, `Mode string:mode?`, `Concurrency int:concurrency?`. Keep `Iran string:iran`, `Kharej string:kharej`, `Methods []string:methods`, `Scope string:scope?`, `Ports []string:ports?`, `PerTry int:per_try_seconds?`. UI sends preset (including `all`) or methods, not both; default ports `["40080"]`. CLI `-all` still maps to scope all.
- `TrialEstimate` = `Count int:count`, `Concurrency int:concurrency`, `Seconds int:seconds`, `Notes []string:notes`. `TrialView` adds `Selection string:selection` (preset key or `custom`), `Mode string:mode`, `Concurrency int:concurrency` (effective), `Partial bool:partial`, `EstimateSeconds int:estimate_seconds`, `Notes []string:notes`, `Active []TrialActive:active`. `TrialActive` = `Method string:method`, `Phase string:phase`, `UpMbps float64:up_mbps`, `DownMbps float64:down_mbps`. Order by slot. `Current` = first active method else omitted. No fabricated queued row. On old snapshots use current if active missing.
- `TrialResult` adds `JitterMs *float64:jitter_ms?`, `MTU int:mtu?`, `Confirmed bool:confirmed?`, `Unstable bool:unstable?`. Embed as today in ResultView; `Speed *SpeedCheck:speed?`. Jitter nil = unavailable; 0 valid. MTU in bytes; omit unknown. `SpeedCheck` and `control.SpeedResult` share the rate fields below. Preserve SpeedCheck's `Complete bool:complete`, `Measured bool:measured`, `Slow bool:slow`, `Error string:error?`, `At time.Time:at`.
- Partial iff selection is neither shortlist nor all (custom always partial). Include `partial test` in report and append `partial test: only selected methods were compared` to recommendation why when present. Keep `RankTrial` using sustained min, never peak, no rounding before comparison; SlowMbps=300 remains a threshold. Add `limited by test host: <reason>` to why for affected picks. Display Mbps, Gbps at >=1000 Mbps; missing peak/streams means unavailable, not zero. Preserve saved last_trials and render old rates without inventing sustained windows.

### GET /api/state (complete Testing keys; merge with existing unrelated state)

```json
{
  "trial": {
    "running":true,"iran":"ir1","kharej":"kh1","total":3,"current":"gre","results":[],
    "started":"2026-01-02T03:04:05Z","finished":"0001-01-01T00:00:00Z",
    "mode":"quick","selection":"custom","concurrency":3,"partial":true,"estimate_seconds":21,"notes":[],
    "active":[
      {"method":"gre","phase":"speed","up_mbps":1850.5,"down_mbps":1302.6},
      {"method":"ipip","phase":"waiting","up_mbps":0,"down_mbps":0},
      {"method":"tcp","phase":"waiting","up_mbps":0,"down_mbps":0}
    ]
  },
  "trial_presets":{
    "shortlist":["gre","gretap","vxlan","geneve","xfrm-ipsec","wireguard","ipip","eoip","tcp","tcpmux","ws","wss","udp","game-kcp","faketcp","icmp","quic-v1","stealth-tcp","rathole","frp","gost","chisel","hysteria2","backpack","xray","pingtunnel","paqet","udp2raw","waterwall","backhaul","backhaul-tcpmux","backhaul-wss","backhaul-wssmux","backhaul-xtcpmux","backhaul-xwsmux","backhaul-tun"],
    "all":["6to4","6to4-gre","ipip","gre","wireguard","xfrm-ipsec","vti","fou-gre","gue-ipip","ecmp-lanes","bareudp","xgre","xgre-ip","eoip","gretap","vxlan","geneve","erspan","l2tpv3","etherip","quic-v1","srtp-direct","wg-stealth","rudp-fec","dnscrypt-udp","ntp-direct","openvpn-dco","stun-turn","gtp-u","esp-udp","faketcp","icmp","stealth-tcp","stealth-ws","tcp","tcpmux","pck","ws","wsmux","wss","wssmux","udp","udpmux","quic-datagram","game-udp","game-fec","game-dup","game-kcp","frp","rathole","chisel","gost","hysteria2","backpack","backpack-kcp","backpack-pck","backpack-wss","backpack-icmp","xray","pingtunnel","paqet","udp2raw","waterwall","backhaul","backhaul-tcpmux","backhaul-ws","backhaul-wss","backhaul-wsmux","backhaul-wssmux","backhaul-xtcpmux","backhaul-xwsmux","backhaul-tun","backhaul-ipx-icmp","backhaul-ipx-ipip","backhaul-ipx-udp","backhaul-ipx-tcp","backhaul-ipx-gre","backhaul-ipx-bip","game-dtls"],
    "kernel":["6to4","6to4-gre","ipip","gre","wireguard","xfrm-ipsec","vti","fou-gre","gue-ipip","ecmp-lanes","bareudp","xgre","xgre-ip","gretap","vxlan","geneve","erspan","l2tpv3"],
    "encrypted":["wireguard","xfrm-ipsec","quic-v1","srtp-direct","wg-stealth","rudp-fec","dnscrypt-udp","ntp-direct","openvpn-dco","stun-turn","gtp-u","esp-udp","faketcp","icmp","stealth-tcp","stealth-ws","tcp","tcpmux","pck","ws","wsmux","wss","wssmux","udp","udpmux","quic-datagram","game-udp","game-fec","game-dup","game-kcp","game-dtls"],
    "udp":["wireguard","fou-gre","gue-ipip","bareudp","vxlan","geneve","quic-v1","srtp-direct","wg-stealth","rudp-fec","dnscrypt-udp","ntp-direct","openvpn-dco","stun-turn","gtp-u","esp-udp","udp","udpmux","quic-datagram","game-udp","game-fec","game-dup","game-kcp","hysteria2","backpack-kcp","backhaul-ipx-udp","game-dtls"],
    "ports":["tcp","tcpmux","pck","ws","wsmux","wss","wssmux","udp","udpmux","quic-datagram","game-kcp"],
    "addons":["frp","rathole","chisel","gost","hysteria2","backpack","backpack-kcp","backpack-pck","backpack-wss","backpack-icmp","xray","pingtunnel","paqet","udp2raw","waterwall","backhaul","backhaul-tcpmux","backhaul-ws","backhaul-wss","backhaul-wsmux","backhaul-wssmux","backhaul-xtcpmux","backhaul-xwsmux","backhaul-tun","backhaul-ipx-icmp","backhaul-ipx-ipip","backhaul-ipx-udp","backhaul-ipx-tcp","backhaul-ipx-gre","backhaul-ipx-bip"]
  },
  "trial_methods":["6to4","6to4-gre","ipip","gre","wireguard","xfrm-ipsec","vti","fou-gre","gue-ipip","ecmp-lanes","bareudp","xgre","xgre-ip","eoip","gretap","vxlan","geneve","erspan","l2tpv3","etherip","quic-v1","srtp-direct","wg-stealth","rudp-fec","dnscrypt-udp","ntp-direct","openvpn-dco","stun-turn","gtp-u","esp-udp","faketcp","icmp","stealth-tcp","stealth-ws","tcp","tcpmux","pck","ws","wsmux","wss","wssmux","udp","udpmux","quic-datagram","game-udp","game-fec","game-dup","game-kcp","frp","rathole","chisel","gost","hysteria2","backpack","backpack-kcp","backpack-pck","backpack-wss","backpack-icmp","xray","pingtunnel","paqet","udp2raw","waterwall","backhaul","backhaul-tcpmux","backhaul-ws","backhaul-wss","backhaul-wsmux","backhaul-wssmux","backhaul-xtcpmux","backhaul-xwsmux","backhaul-tun","backhaul-ipx-icmp","backhaul-ipx-ipip","backhaul-ipx-udp","backhaul-ipx-tcp","backhaul-ipx-gre","backhaul-ipx-bip","game-dtls"]
}
```

### POST /api/trial → 202 `{"ok":true}`

```json
{"iran":"ir1","kharej":"kh1","methods":["gre","ipip","tcp"],"ports":["40080"],"mode":"quick","concurrency":3}
```

### POST /api/trial/estimate → 200

```json
{"iran":"ir1","kharej":"kh1","methods":["gre","ipip","tcp"],"ports":["40080"],"mode":"quick","concurrency":3}
```

```json
{"count":3,"concurrency":3,"seconds":21,"notes":[]}
```

Example completed `results` entry (illustrative rates):

```json
{"method":"gre","family":"L3-Direct","ok":true,"rtt_ms":2.1,"jitter_ms":0.3,"loss_pct":0,"seconds":7.4,"advice":{"pros":["Low CPU use"],"cons":["No encryption"],"encrypted":false},"speed":{"up_mbps":1810,"down_mbps":1720,"up_peak_mbps":1960,"down_peak_mbps":1900,"up_streams":8,"down_streams":8,"host_limited":true,"host_limit_reason":"Kharej: CPU saturated","complete":true,"measured":true,"slow":false,"at":"2026-01-02T03:04:12Z"}}
```

## Signed node contract (card 3 → card 4)

Use existing `control.Envelope` verification, node binding, replay guard, expiry and typed JSON report; do not add arbitrary destinations, commands or unauthenticated listeners. New fields in `pkg/control/messages.go`, `metrics.go`, action constant in `control.go`:

- `SpeedPayload` retains `Name string:name`, `Bytes int64:bytes`, `Seconds int:seconds` (hub always supplies 100 MiB, 25); add `Plan *SpeedPlan:plan?`. `SpeedPlan` = `RampMS int:ramp_ms`, `WindowMS int:window_ms`, `StageMS int:stage_ms`, `Streams []int:streams`, plus `LegacyResponder bool:legacy_responder?` set by hub iff Kharej lacks trial2. This flag lets Iran apply the direction-specific mixed-version limits below without separate up/down plans; Iran knows add-on status from its local configuration. No plan means exactly `MeasureBytes` as before. Validate legacy size even with a plan, but bytes is not a timed test quota.
- Shared fields directly on SpeedResult and SpeedCheck: **existing** `UpMbps float64:up_mbps`, `DownMbps float64:down_mbps` now carry sustained on planned calls (no duplicate aliases); add `UpPeakMbps float64:up_peak_mbps?`, `DownPeakMbps float64:down_peak_mbps?`, `UpStreams int:up_streams?`, `DownStreams int:down_streams?`, `HostLimited bool:host_limited?`, `HostLimitReason string:host_limit_reason?`. Zero peak with streams present means zero. SpeedResult retains `UpBytes int64:up_bytes`, `DownBytes int64:down_bytes` (steady confirmed deltas), `Complete bool:complete` (both full windows with data), `Measured bool:measured` (at least one measurable direction, including open-but-stalled zero), `Detail string:detail?` (direction-specific failure). Unreachable is not a zero-rate measurement. Never speed-test a UDPOnly add-on through TCP; return unmeasured with reason.
- `ActTest` accepts new `TestPayload` = `Name string:name`, `Mode string:mode?`; old `NamePayload` remains valid. `TestResult` adds `JitterMs *float64:jitter_ms?`, `MTU int:mtu?`. Empty mode preserves current Test. `HostMetrics` adds `Caps []string:caps?` including `trial2`, `MemAvailable uint64:mem_available?` bytes from MemAvailable. Fetch latest signed ActMetrics on both (bounded parallel refresh on missing/stale >15s, invalidate on new session); missing capability is legacy, never infer from version.
- New `ActSpeedLive = "speed-live"` read-only `NamePayload` (local tunnel name) → `SpeedLiveResult` = `Running bool:running`, `UpMbps float64:up_mbps`, `DownMbps float64:down_mbps`, `Load HostLoad:load`. `HostLoad` = `CPUPct float64:cpu_pct`, `CorePct float64:core_pct`, `NICPct float64:nic_pct`. Sample local load even when not initiating speed. Iran maintains synchronized per-name latest sample, retaining last upload during download; clear on exit. Poll both capable ends immediately and every second while speed runs, short deadlines, no overlapping polls per side, stop/join before publishing final, ignore errors and stale job/slot/name. Only Iran feeds active rates. Do not send live requests to old nodes.

### File boundaries and new signatures

- Card 3 owns **new** `pkg/control/trial.go`: `TrialMode(mode string) (TrialSettings, error)` returning a fresh `TrialSettings{Plan SpeedPlan; ProbeCount int; Confirm int}` (internal Go settings, not JSON); `ValidateSpeedPlan(p SpeedPlan) error`; `HostLimit(iran, kharej []HostLoad) (bool, string)`. One source of mode numbers, imported by node and hub, no hub import in node. `pkg/sysinfo/sysinfo.go` provides local counters to node; `pkg/node/metrics.go` publishes caps.
- Card 3: **new** `pkg/speedtest/window.go`: `MeasureWindow(ctx context.Context, dial Dial, dir byte, p control.SpeedPlan, live func(float64)) (WindowResult, error)`; `WindowResult{Mbps, PeakMbps float64; Bytes int64; Streams int; Complete bool}`. Reuse handshake/ACK code in `pkg/speedtest/speedtest.go`, keep `bytes.go` legacy behavior. `pkg/tunnel/speed.go` keeps `SpeedDial(tc catalog.TunnelConfig) (speedtest.Dial, error)`; `pkg/tunnel/probe.go` adds `TrialPing(ctx context.Context, tc catalog.TunnelConfig, count int) PingResult`. `pkg/node/node.go`, `exec.go`, `speed.go`, `addonprobe.go` handle dispatch, locks, measurement and responder lifecycle. Keep Executor and Speed signature; optional typed interfaces `TrialTest(context.Context, control.TestPayload) (control.TestResult, error)` and `SpeedLive(context.Context, control.NamePayload) (control.SpeedLiveResult, error)` on *TunnelExecutor; fall back to Test for existing fakes, unsupported live returns explicit error.
- Card 4: **new** `pkg/catalog/trial.go`: `TrialUDP(m MethodSpec) bool`; **new** `pkg/hub/trialplan.go`: `trialPresets() map[string][]string`, `autoConcurrency(a,b control.HostMetrics) int`, `func (h *Hub) EstimateTrial(req TrialRequest) (TrialEstimate,error)` sharing plan resolution with execution. `pkg/hub/http.go`, `admin.go`, `trial.go`, `trialjob.go`, `hub.go`, `speed.go` own routes, scheduler, snapshots, reconciliation and `func (h *Hub) measureTrialSpeed(ctx context.Context, p Pair, plan *control.SpeedPlan, live func(control.SpeedLiveResult)) *SpeedCheck`. Keep existing public start/status/stop and synchronous Trial signatures. Only control types and signed actions cross the card boundary.

## Measurement and time

| Mode | Streams per direction | Search per candidate | Ramp | Steady | Probe count per end | Confirm |
|---|---|---|---|---|---|---|
| quick | 8 | none | 500 ms | 1500 ms | 1 | none |
| deep | 4,8,16,32 | 2000 ms | 3000 ms | 20000 ms | 10 | top 3 |

Start values; tune Quick against same-selection QA baseline only in TrialMode, update fixtures if changed. Deep steady never below 15 s. Preserve real peer verification, Kharej first for add-on echo, failure window PerTry (nonpositive →15 s), independent of install. Quick uses a short verified exchange, no full ping sweep; Deep reports RTT, loss, jitter (mean absolute consecutive successful RTT differences, nil below two successes) and attempts `tunnel.ProbePathMTU` on inner peer addresses when routable, not underlay MTU mislabeled as tunnel MTU. No IP on interface-less streams: omit MTU. Use Iran values. Bound and join probes on cancellation.

1. Reject invalid plans, never silently clamp: 1–4 strictly increasing stream counts in 1..32; integer milliseconds multiples of 100, ramp 0..3000, window 500..20000, stage 0 for singleton else 1000..2000. Check scalar bounds before arithmetic, before dialing. One planned speed per node; reject concurrent speed as busy. Keep readiness wait <=12 s; node whole action <=115 s inside 2 min speedCallLimit. For each stage and final window dial concurrently under a common 3 s handshake budget; start together, hard close by 27 s from batch start including handshake, and on cancellation. No extra first-byte wait. Close/join all before advancing; maximum 32 open, not 4+8+16+32. Fits 30 s/64 responder, including turnover. On failed handshake close batch, no silent use of requested stream count for fewer connections.
2. Upload then download independently. For multi-count plans use fresh connections per candidate, discard first 500 ms of each stage, compare confirmed mean over remainder. Accept next if >=1.10 × previous; stop on smaller gain and use previous count, including ties at zero (positive beats zero). Run fresh final batch at selected count. Singleton skips search. Reuse CT-SPEED/1 and windowed download tag. Count upload by validated cumulative peer application ACK deltas only (never socket writes or local TCP ACKs); download by local payload reads only. Ignore handshake bytes. No local proxy shortcuts.
3. Sample aggregate monotonic byte deltas every 100 ms using actual elapsed seconds, Mbps = 8 × bytes / seconds / 1e6. Reset baseline at ramp end. Keep stalls, no synthetic zeros for delayed scheduling (apportion a delayed delta over spanned bins by elapsed overlap). Live shows latest bin. Sustained = sort steady bins, drop floor(n/10) at each end, arithmetic mean of remainder. Peak = largest contiguous 10-bin mean in original order, entire window if shorter. No search/ramp in either. Early EOF/cancel is incomplete, not a shorter successful test. No rate ceiling.
4. Cap aggregate unconfirmed payload at 64 MiB per planned transfer. Divide equally by N, round down to whole 32 KiB blocks, grow from at most 128 KiB per stream with ACKs to that share; reuse fixed blocks, no unbounded write queues. For download on upgraded responders put an opt-in marker `TR2` plus one byte N immediately after the window tag in the existing random block; validate N before using it, clamp share to legacy per-stream maximum. No changed ACK or header length. Old responders ignore marker and retain their own 32 MiB/stream allowance: for mixed-version download limit N to 2 to honor total (truncate counts to min(N,2), deduplicate, singleton stage=0). Old upload receiver needs no change. TCP only: request read/write buffers of min(8 MiB,64 MiB/N) per socket best effort, preserve BBR, no global sysctl or shrinking larger autotuned windows. OS buffers are separately kernel-limited, not application allocations. Add-on exception: `pkg/node/addonprobe.go:37` caps old echo at 16; raise upgraded TCP echo bound to 64 with lifetime and stop intact, mixed-version upload search max 16. For upgraded trial add-ons, tie echo lifetime to tunnel removal/session end with a bounded safety expiry covering queued speeds. For legacy Kharej (C=1), the existing 3 min echo covers one speed. Never renew a lease via read-only speed-live.

**Host evidence.** Sample once per second, prime counter baseline at speed start. Iran samples locally (including between hub polls) and sets SpeedResult via HostLimit; hub merges with HostLimit on both live series, OR flags, retain reason. Kharej needs no measurement RPC beyond signed speed-live. Use `/proc/stat` deltas for aggregate busy excluding idle+iowait and busiest individual core; for the physical underlay interface matching the tunnel local address use max(rx,tx) byte delta × 8 / elapsed / positive known link bps × 100. No sum of tunnel/loopback devices. Unknown speed, reset, invalid or first delta = unavailable (zero), not evidence. Require two consecutive valid intervals on the same host and signal (reset on gap): CPU >=90%, busiest core >=95%, NIC >=90%. Pure HostLimit priority Iran then Kharej, CPU then core then NIC; return `Iran: CPU saturated`, `Iran: core pinned` or `Iran: NIC near link speed` (replace Iran with Kharej), else false and empty. Never infer from plateau, Mbps, load average or missing data. Evidence indicates possible host limitation, not a correction factor.

**Deep second pass.** After first-pass cleanup, rank successful measured methods; redeploy up to three in rank order with same settings and fresh names. Merge by method, no extra totals/rows: arithmetic mean per sustained direction, larger peak per direction, streams from repeat, mean RTT/loss and available jitter, conservative lower known MTU, OR host evidence, sum seconds, recompute Slow and ranking. Confirmed only for two complete measurements; unstable if either direction changes by >20% of first (zero to positive counts). Failed repeat retains first with note, not confirmed; propagate cleanup failure. Live view may show first pass until replaced; for synchronous emit/NDJSON hold Deep results until final so emit exactly once. Quick emits on completion.

**Estimate, not deadline.** Effective C = min(count, requested or Auto), then apply compatibility and explicit port constraints. Auto per host: cores <=2/3–4/5–7/8+ → 1/2/3/4, capped by available bytes <1/<2/<3/>=3 GiB → 1/2/3/4; missing input →1. Take lower host. Explicit 1–4 overrides Auto. For each pass with S successes, F probe failures and A first-time add-on candidates, seconds = `2*(S+F) + ceil((P*S + W*F)/C) + S*B + 30*A`. P=3 quick or 10 deep seconds for healthy probes, W=PerTry default 15, 2 s serialized install/removal allowance. B = both directions' sum of (ramp + window + stage × candidate count) in seconds after compatibility limits, 4 quick or up to 62 deep, legacy budget 50. Sum per-method B for mixed plans. Round total up. Preflight assumes all succeed, A counts selected add-ons once each (no cache oracle), Deep adds min(3,count) successes without downloads, C capped per pass. With known failures replace their success terms, confirm only eligible successes. Include note `First-time add-on downloads may vary (30 s allowed per method).` if A>0. Conflicts, readiness, early search stop and downloads change elapsed time; don't divide exclusive work by C.

## Admission and synchronization

One hub trial via existing beginTrial/endTrial including move/shutdown guards. Coordinator scans pending in selection order for first compatible row, atomically reserves slot, ports and all conflict keys through removal. Never wait for a class holding the gate. N fixed slots; queued rows not active. `setup` → `probe` under shared RWMutex → release read lock → `waiting` → writer lock → `speed` → unlock → shared `cleanup` → emit/free. Failed/canceled workers go straight to cleanup. Mark waiting also while blocked to enter gate; only mark a working phase after acquisition. Never upgrade in place. Writer preference drains readers, no setup/probe/removal during speed, including recovery sweeps. No parallel throughput. Gate covers trial traffic, not unrelated production traffic. Suppress optional monitor probes of trial pairs. Log timestamp, slot, method, pass, phase start/end inside admission boundaries; no secrets. Serialize emit, deep-copy slices under tmu, no network/lock waits under snapshot locks. Check cancellation after acquisition and join all workers before clearing running.

**Locks.** `pkg/hub/hub.go:629–772` keeps pairMu through testWithin. Acquire both nodeMu sorted as now, but scope them to teardown, both subnet queries, allocation, create/import including fallback, rollback and recording both names; release before probe on every path. Start trialInstallBudget (3 min) after lock wait. Thus new allocations see both committed stores, unrelated probes overlap, same-pair edits/removes cannot interleave. Keep normal Deploy group reapplication after deploy, group/member locking, revisions and rollback unchanged. Do not release between subnet query and import. At Hub.Call queue all node-serialized actions on a per-node context-aware token **before** signing, writing or starting OpTimeout; release on report/disconnect, never hold while calling another node. Keep caller cancellation, start cleanup execution budget after queue admission; allow trial create/import up to remaining install budget instead of 90s, unchanged MaxTTL for receipt. Queue waits cannot expire an already sent op. If abandoned after send, track pending completion or fence node before reuse, not a blind retry.

`pkg/node/node.go:370–380`: replace session-only exMu for mutations with a serial lane shared across reconnects for that executor (including create/import/remove, start/stop, groups, subnets and other previously serialized actions). Preserve verified arrival order, drop canceled queued work; keep metricsMu independent. Test, Speed, Status and speed-live bypass exMu. Initialize store once before parallel reads (`catalog.LoadStore` can write on missing file/code); use independent atomic-file snapshots, never shared mutable slices. Synchronize echo registry and live maps, cancel and join same-name probes/speed before remove; guard against late responder creation. No new group mutation path. Hub's probe timeout alone doesn't cancel remote I/O: bound trial probe by remaining window via optional `TestPayload.TimeoutMS int:timeout_ms?` (1..60000, absent existing timeout); on stop drain in-flight work before other speeds or remove via same-name cancellation fence. No session goroutine may write a stale store after reconnect.

**Ports and classes.** Default client base 40080. Assign first free ascending from base per slot, both listen and loopback target, skip existing pair forwards, reservations and node listeners; retry next on actual bind/forward collision after full cleanup, no wrap beyond 65535. Keep explicit no ports (`-ports none`), and preserve explicit mappings/multiple ports unchanged at C=1 with note `Explicit port mappings require concurrency 1.` No silent redirection of user targets. Check actual tunnel ports and ranges against existing resources on both hosts as well as table keys; fail safely on incompatible production pair, never remove it. Index i uses 3080+i for L4/add-ons, 24000+i for other dynamic defaults, 51820+i for WireGuard. Avoid allocating adjacent indices into multiport spans. Reserve fixed ports even when wellKnownPort can fall back. Keep AUTO kernel and HYPER userspace, not reverse or optional FOU variants.

Conflict table: **79 unique methods**, exactly allTrialMethods(). Shared key means never coexist on these endpoints; `free` means only dynamic reservations, not one shared key. `alone` excludes all, conservative for peer-wide raw rules and port spans. Unknown future method fails closed (alone). Checked against `scripts/meshgate-kernel.sh:195–245,305–319,341–514`, `pkg/tunnel/config.go:399–409,657–674,788–800`, `pkg/addon/backhaul.go`, `rawnet.go`, `backpack.go`, `udp2raw.go`, `waterwall.go` in that package. VTI shares ESP cleanup with xfrm; include nested GRE/IPIP conservatively. SIT itself excluded. For existing production pairs, alone means check actual intersecting resources, not stop all production.

| Class keys | Methods | Reason |
|---|---|---|
| C:sit | 6to4 | protocol 41 |
| C:sit,gre | 6to4-gre | SIT plus GRE |
| C:gre | gre ecmp-lanes xgre eoip gretap erspan | raw GRE and lanes |
| C:gre,ipip | xgre-ip | nested IPIP |
| C:gre,esp | xfrm-ipsec | policy covers all GRE |
| C:esp | vti | ESP marks/policy cleanup |
| C:gre,u5555 | fou-gre | FOU |
| C:ipip | ipip | protocol 4 |
| C:ipip,u5556 | gue-ipip | GUE |
| C:u4789 | vxlan | fixed |
| C:u6081 | geneve | fixed |
| C:u6635 | bareudp | preferred |
| C:u3478 | stun-turn | preferred |
| C:u2152 | gtp-u | preferred |
| C:u4500 | esp-udp | preferred |
| C:l2tp | l2tpv3 | IP 115 |
| C:ether | etherip | IP 97 |
| C:icmp | icmp backpack-icmp pingtunnel | echo |
| C:rawtcp | faketcp pck backpack-pck paqet | raw TCP / RST rules |
| C:alone,rawtcp | udp2raw | one port per forward |
| C:alone | waterwall | two ports per forward |
| C:alone,icmp | backhaul-ipx-icmp | peer RST rules |
| C:alone,ipip | backhaul-ipx-ipip | peer RST rules |
| C:alone,gre | backhaul-ipx-gre | peer RST rules |
| C:alone | backhaul-ipx-udp backhaul-ipx-tcp backhaul-ipx-bip | peer RST rules |
| C:free | wireguard quic-v1 srtp-direct wg-stealth rudp-fec dnscrypt-udp ntp-direct openvpn-dco stealth-tcp stealth-ws | indexed |
| C:free | tcp tcpmux ws wsmux wss wssmux udp udpmux quic-datagram game-udp game-fec game-dup game-kcp game-dtls | indexed |
| C:free | frp rathole chisel gost hysteria2 backpack backpack-kcp backpack-wss xray | indexed |
| C:free | backhaul backhaul-tcpmux backhaul-ws backhaul-wss backhaul-wsmux backhaul-wssmux backhaul-xtcpmux backhaul-xwsmux backhaul-tun | indexed |

## Cleanup is part of the job

Persist the unique `tr-` + five hex name, pair ID and both node IDs before first create. Record returned local names incrementally. Never lose original names to startup rename (`pkg/hub/hub.go:249–257`) or retirement: preserve as durable pending cleanup with per-side pending flags before renaming, or retain reserved pair itself until both acknowledge. Reserve legacy `trial` and seven-hex forms too; dashboard matcher mirrors isTrialPairName. Do not sweep arbitrary `trial-old` names; require existing interrupted/failed-test marker and stored tunnel identities.

- Defer cleanup immediately after reservation. Success, failed start/probe/speed, timeout, lost create reply: independent bounded background contexts, real idempotent `remove-test` (`ActRemoveTest`) for the returned or intended name on **both** ends even with no recorded success; the server checks method and test ID, keeps a tunnel that is not the test's, and counts a missing one as removed. Retry transient errors as in removeTrialPair. Stop matching add-on TCP/UDP echo and accepted sockets by ownership/key now, not after 3 min. Verify service teardown, refresh listeners and status; never use ForceRemovePair as evidence. Ordinary failure emits and continues. Unresolved cleanup marks leftover, retains durable intent and quarantines conflicting resources; stop new admissions if unsafe, drain every sibling independently.
- `test stop` cancels admissions and work, not cleanup; CLI Ctrl-C only detaches, natural run cleans normally. SIGTERM: Close cancels via trialStop, waits trialWG with node connections still usable (existing 90 s grace); preserve all outstanding records on timeout. No successful completion before cleanup acknowledgment or explicit leftover report.
- Crash with multiple pairs: on startup enumerate **all**, not just legacy fixed name. On each authenticated reconnect asynchronously reconcile that side even without a new trial or the other server; retry pending failures with bounded backoff while connected. Fence pre-disconnect mutations first. Node death during service operation: remove persisted tunnel and associated runtime state after return. Pending record survives another crash; only forget after both sides verified absent. A permanently absent node cannot be cleaned remotely. Sweep untracked reserved names via ActStatus on reconnect and preflight, serialized with admission/cleanup and recheck ownership under lock before delete. Exclude live workers and all unrelated tracked pairs; never run global clearOldTrials per worker. Reconcile known names even if status incomplete. Keep failed items visible. Legacy nodes may retain timed echo until expiry; verify eventual absence rather than promising instant remote cleanup.

## Compatibility

**Superseded in round 4 (client decision, overrides D13 and criterion 9 for a new hub with old nodes).** A hub runs tests only between servers that both advertise, in `HostMetrics.Caps`, `trial2`, `remove-test` (`ActRemoveTest`: removes a tunnel only if it still is the test's) and `fresh-import` (`ImportPayload.Fresh`: never replaces a tunnel). `trial2` alone, a version string, or no answer is not enough. Estimate, `POST /api/trial`, the admin `POST /trial`, `Trial` and `StartTrial` refuse before anything is created, with HTTP 409:

`NAMES: the MeshGate there is too old to make and remove test tunnels safely; update your servers with: meshgate-hub server update -all`

- The answer holds for one session. Create and import are sent only while both servers are in the sessions in which they said so, checked when it is the operation's turn. A server that comes back older stops the test.
- A test tunnel is never removed by name (`ActRemove`), not in rollback, cancel, reconnect, restart, nor when the owner deletes, edits or deploys a leftover. On a server without `remove-test` it stays recorded with its identity and is retried after the update; a tunnel that replaced it is left alone.
- Old servers stay connected, their other tunnels work as before, and both update-all commands include a server that lacks these capabilities although it has the hub's version string (`cannot_test` in the node view).

| Hub / Iran / Kharej | Behavior |
|---|---|
| new / either or both old | refused, see above |
| old / new / either | existing NamePayload and nil plan → unchanged fixed-size transfer; ignores additive metrics |

`SpeedPlan.LegacyResponder` and the node's limits for it remain only for hubs from before this change.

## Verification map (proposed tests, not baseline symbols)

Write a failing behavioral case first per change, then implement and rerun. Unit tests establish invariants; elapsed time, teardown and compatibility require real integration evidence too.

| Acceptance | Tests and external proof |
|---|---|
| 1 | TestTrialSelectionPartial: `-methods gre,ipip -mode quick -concurrency 2`, only two unique results, why/CLI partial, matching NDJSON. |
| 2 | TestTrialPresets and TestTrialValidation: compare fixtures to catalog, SNI/IPv6/unknown, duplicate, scope and conflict errors before mutation. Replace bogus-as-result inputs in `pkg/hub/lasttrial_test.go` and `pkg/hub/trialjob_test.go` with valid injected failures; D4 now rejects bogus. |
| 3 | TestTrialEstimateHTTP: auth/400/202/409, estimate no start, fixtures; `tests/hub-browser.mjs` verifies pickers, debounce, active rows, saved results, badges and mobile. |
| 4 | TestWindowStats, TestWindowACKs, TestStreamSearch, TestPlanBounds, TestHostLimit: ramp, spike, stall, short window, 10% boundary, aggregate flight, reconnect and missing counters, both hosts, flat negative. Loopback and netns >1 Gbps; tc 2 Gbps ±15%. |
| 5 | TestTrialModesEstimate, TestDeepConfirm: failed-window/download terms, 20 s steady each, three repeats, >20% vs equality, failed confirmation. Time identical selections against ae11a2c (Quick target at most about half). |
| 6 | TestTrialGate, TestConflictCoverage, TestNodeQueue: all keys, skipped ports, canceled writer, slow create with short injected timeout, concurrent unrelated reads, normal deploy/edit/group races. Log >=8 methods at C=1/4; prove overlap, exclusive speeds, faster total and rates within ~10%. |
| 7 | TestTrialDrain and TestTrialReconcile: four active, one leak, late create, crash/restart, offline return after end, protect production. Netns compare links/routes/firewall/xfrm/listeners with baseline for each cleanup case including stop, Ctrl-C and SIGTERM. |
| 8 | TestAutoConcurrency: injected cores 1,2,3,4,5,6,7,8+, RAM just below/at each boundary, weaker side, missing metrics. |
| 9 | TestTrialCompatibility and TestLegacySpeed: matrix, signed live replay rejection, old responder, old last_trials; run defaults against ae11a2c binaries both ways. |
| 10 | Check gofmt, `go build ./... && go vet ./... && TMPDIR=/tmp go test ./...`, race tests for hub/node/control/speedtest, existing Python, shellcheck, netns and both browser suites. No dependencies or version bump. Namespace rates validate measurement, not customer links. |
