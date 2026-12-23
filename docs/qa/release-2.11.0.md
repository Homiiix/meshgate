# MeshGate 2.11.0 release QA

**Local QA gate passed.** The Round 1 GRE fixture blocker is cleared. UDP upload remains the only exception to the concurrency rate comparison.

Round 2 candidate: `9684c998ff4c6c0596557ffebbf3c30ba0c51310`. Round 1 tested the product and documentation at `3b7e70ada8d0fe74a1c832ef6e45f6fd6f3aabd4`. The merge is `0a702413e1f04a66fd3ed4ad6608ccbdd78a2aeb`, with `56c48b9` as its second parent. All tests are local; no deployment, tag or push took place. The version and changelog heading were changed only in scratch clones.

Round 1 blocked release because the exact CI GRE fixture refused a fresh namespace before running either engine. Round 2 retested the independently reviewed GRE fix. The only changes after the Round 1 report commit `50e2666` are `tests/integration-gre.sh` and `tests/test_gre_fixture.py`; the product, trial harness used for the final Round 1 scenarios, release scripts and changelog are unchanged. The trial, edit and version-matrix evidence below is from Round 1. No timing batch was repeated or discarded for the fixture-only fix.

## Release gate

| Card check | Verdict | Evidence |
|---|---|---|
| 1. Ancestry, formatting, build, vet, Go, race | PASS | Both ancestry checks returned 0; no unmerged entries or tracked conflict markers; `gofmt -l .` empty. Build, vet, full Go suite and both race suites returned 0 on both rounds; Round 2 Go results used the Go cache. Round 1 hub race took 361.265 s; CI's L4 race took 50.454 s. |
| 2. Browser, Python, shell, kernel and GRE | PASS | Round 1 exact GRE exits 1/1 (failure); Round 2 exact old/current exits 42/0 (expected). Chromium replays and both ShellCheck versions succeeded. Python: `Ran 40 tests in 7.403s`, `OK`. Kernel matrix 47/47; both IPsec subtests passed in 13.87 s. |
| 3. Earlier testing-upgrade criteria | PASS with known UDP upload exception | All 43 Round 1 acceptance-harness cases (including 2.10.1 compatibility) exited 0; no timed batch was repeated. Criterion 6 has the UDP upload exception. Criterion 10 uses the Round 2 standard suites. |
| 4. Compatibility with 2.10.1 | PASS | Both mixed cases and both-old refused with the exact update hint. The 2.10.1 hub with both new nodes completed its default trial: 25 measured of 37 rows in 328.238 s, 18/18 node snapshots. |
| 5. Safe edit and owner tunnel behavior | PASS | All five final netns scenarios exited 0; old tunnel restored and carried traffic, including during an active test and after hub SIGTERM. Offline edit/redeploy/backup refused unchanged. Local owner `trial` survived. |
| 6. Scratch release dry run | PASS | Round 2 `go test ./...` returned 0 as UID 65534, affinity exactly `0-3`; `pkg/hub` 304.509 s (Round 1: 303.483 s). ShellCheck 0.9.0 returned 0. Release build cross-compiled nine binaries, produced six offline archives, and passed the generated checksum manifest. The 30 extracted release-note lines matched the full Unreleased body byte for byte; the built hub reported `meshgate-hub 2.11.0`. |
| 7. Commit-history secret/IP scan | PASS | No sensitive findings in the 23 commits and 26,097 patch-stream lines at the Round 2 candidate. The post-report-commit scan is recorded in the QA handoff. |

The merge and fixture-only follow-up were independently approved in `t_56ed439e` and `t_98539e2b`. The release documentation review is `t_c70a481d`. QA rechecked that the changelog from the 2.10.1 heading to EOF is byte-identical to `origin/main`.

## Reproduction

Run from the repository root; use the browser and namespace prerequisites from [the testing-upgrade report](testing-upgrade.md#reproduction). Use the same short temporary directory for Go's Unix-socket tests. Logs and node state from these tests stay private.

```sh
git merge-base --is-ancestor 56c48b9 HEAD
git merge-base --is-ancestor origin/main HEAD
git log --merges --format='%h %p' origin/main..HEAD
git grep -lE '^(<<<<<<< |>>>>>>> |\|\|\|\|\|\|\| |=======$)'
git diff --check origin/main...HEAD
gofmt -l .
go build ./...
go vet ./...
TMPDIR=/tmp go test ./...
TMPDIR=/tmp go test -race ./pkg/speedtest ./pkg/node ./pkg/control ./pkg/hub
TMPDIR=/tmp go test -race ./cmd/meshgate-engine ./pkg/l4 ./pkg/localproxy ./pkg/socks ./pkg/tunnel ./pkg/webpanel
node tests/hub-browser.mjs
node tests/panel-browser.mjs
python3 -m unittest discover -s tests
shellcheck install.sh scripts/*.sh tests/netns/trial-*.sh
```

The local kernel matrix used `bash tests/netns/trial-kernel.sh "$qa/new/meshgate-engine" scripts/meshgate-kernel.sh "$qa/new/genpair"`. For the IPsec test, compile the hub test binary and use the fresh PID/network/mount sandbox and private runtime/configuration described in `pkg/hub/ipsec_netns_test.go`; run with `MESHGATE_TEST_NETNS=1` and `-test.run '^TestKernelIPsecSurvivesTestCleanup$'`.

GRE used the 60 s timeout, empty environment and fresh PID/mount/network namespace from `.github/workflows/ci.yml` (as root, so no `sudo` wrapper). The legacy build used CI's `dbd4864` fallback, because the clone does not have the `v0.2.0` tag. Run this for both the legacy and current engine:

```sh
timeout 60 unshare --mount --net --pid --fork --mount-proc env -i \
  PATH=/usr/sbin:/usr/bin:/sbin:/bin MESHGATE_TEST_NETNS=1 \
  bash tests/integration-gre.sh "$engine" "$PWD/scripts/meshgate-kernel.sh"
```

Round 1: the fixture refused the extra down VTI fallbacks (1/1); attempting to remove them inside the namespace also returned 1/1. A scratch-only allowlist control gave 42/0. Round 2: the repository fixture accepts only the two exact additional fallback names, and only while down. The exact CI test now reports direct GRE success in both directions for both builds, the expected legacy reverse failure after idle (42), and current reverse success in both directions after idle (0). No runner result is claimed for GitHub Actions.

## Testing-upgrade re-acceptance

Rebuilt `meshgate`, `meshgate-hub` and `meshgate-engine` from the tested head and from each legacy ref used by the compatibility fixture. The timed baseline is the three-run v2.10.0 record in [the baseline report](baseline-v2.10.0.md), not a newly selected baseline. The Quick comparison uses the same eight methods and three profiles. Timing and staged phase summaries come from `trial-accept-report.py`; addresses and tokens remain in the private logs.

```sh
for batch in performance matched-reference browser cleanup ports legacy limits; do
  QA_CPU=0 bash tests/netns/trial-accept.sh "$qa" "$batch"
done
python3 tests/netns/trial-accept-report.py "$qa" performance
python3 tests/netns/trial-accept-report.py "$qa" flow
```

| Earlier criterion | Verdict | Observation |
|---|---|---|
| 1. Exact custom selection | PASS | `gre,ipip`, Quick C=2: 2 covered, no extra rows, partial test, 4.101 s hub / 5.074 s CLI. |
| 2. Presets and bad input | PASS | Browser checked all 7 preset lists; `ports` measured 11/11 in 49.683 s hub time. Invalid method and preset each exited 1, listed valid names and started no job. |
| 3. Real dashboard controls | PASS | Live Chromium exercised the method picker, mode, concurrency and estimate; 2 real result rows in 4.071 s against 12 s estimated. |
| 4. No 1 Gbit/s ceiling; shaped accuracy | PASS | Unshaped GRE: 93,995.810–98,767.398 Mbit/s over six directions. All 12 shaped comparisons were within ±15% of matched receiver-side `iperf3` (worst absolute deviation 11.9563%). Only the single-core Deep control flagged a host limit. |
| 5. Quick time; Deep steady windows | PASS | Median Quick times 41.875%, 31.482%, 42.554% of the same-selection v2.10.0 baselines; all four instrumented Deep windows were 20.000 s. |
| 6. Concurrency and rate stability | PASS with known UDP upload exception | Setup/probe peaked at four vs one; zero throughput overlaps. C=4 median 17.894 s vs C=1 median 22.328 s; largest scored drift 0.3594%. UDP upload changed −14.6771% and UDP download changed −0.0571%. |
| 7. Cleanup | PASS | All six D16 scenarios returned 0 and matched 18/18 node snapshots each. Continuous owner receive intervals, respectively: normal 38/38, stop 3/3, Ctrl-C 38/38, hub SIGTERM 8/8, node reconnect 33/33, failed GRE 28/28. Ports preset and both standalone PCK trials also returned 0 and matched node state. |
| 8. Auto concurrency | PASS | Uncached `TestAutoConcurrency` passed; real trial chose C=4 and completed 4 rows in 7.693 s. |
| 9. Legacy interoperability and refusal | PASS | Both legacy refs refused exactly the old nodes in all three pairings and completed the reverse default trial with new nodes. See the matrix below. |
| 10. Standard regression suites | PASS | Round 1's test-only GRE blocker was retested on Round 2; exact old/current exits 42/0. All other standard suites passed. |

### Quick timing, matched accuracy and concurrency

One batch of 12 Quick trials and one batch of six reference runs; all exited 0. No timed reruns. Hub time includes setup and teardown; the baseline is the v2.10.0 median for `gre,vxlan,geneve,wireguard,ipip,tcp,ws,udp`.

| Profile | C=4 hub seconds (3 runs) | Baseline → new median, s | New / baseline | Max. GRE difference vs matched reference |
|---|---|---|---:|---:|
| Unshaped | 21.460, 25.237, 17.648 | 51.247 → 21.460 | 41.8754% | Not scored |
| 2 Gbit/s | 21.146, 17.894, 17.492 | 56.838 → 17.894 | 31.4818% | 0.1750% |
| 2 Gbit/s + ≈80 ms RTT | 34.926, 34.513, 34.143 | 81.104 → 34.513 | 42.5536% | 11.9563% |

The matched reference used eight streams, both directions, receiver-side `iperf3` on the same qdisc profile. At 2 Gbit/s without delay the reference delivered 1,880.367–1,880.685 Mbit/s; with delay it delivered 1,655.665–1,682.634 Mbit/s. Nominal shaping rate is not TCP payload rate.

C=1 hub runs at 2 Gbit/s were 21.818, 26.709 and 22.328 s. All C=1/C=4 runs logged eight throughput intervals and none overlapped setup, probe, teardown or another throughput interval. Median rates per direction were independently compared. UDP upload fell from 1,924.511 to 1,642.049 Mbit/s (−14.6771%, exempt); UDP download went from 1,870.644 to 1,869.577 Mbit/s (−0.0571%, scored). The largest scored change was Geneve upload (+0.3594%).

Sampled maxima across the nine C=4 trials: hub 19,544 KiB RSS / 17 threads / 5 socket FDs; initiating node 23,472 KiB / 28 / 10; receiving node 22,708 KiB / 22 / 13. These are individual process peaks, not concurrent sums or measurements of child processes.

### Deep control

The path-limited GRE trial logged four receiver-confirmed steady windows of 20.000 s (both directions on both passes), 200 bins each, with a final sample covering the full window and zero lost streams. The path-only control measured 94.033/94.045 Mbit/s up/down and did not report a host limit. The single-core control measured 37,884.659/37,645.477 Mbit/s and reported a pinned core. Hub times were 114.296 and 112.983 s, respectively, against a 148 s estimate. The window logging used a scratch overlay only in the path-only control; no measured values or plan settings were changed.

### Compatibility matrix

`trial-accept.sh "$qa" legacy` uses the v2.10.0 binaries from `ae11a2c`. Repeat the batch with an independent scratch directory with `old/bin` instead populated from `56c48b9` (v2.10.1). On refusal the three local admission routes must give HTTP 409 with the update command; the CLI must exit 1 without setup or cleanup mutations. The reverse pairing must complete the old hub's default trial with actual successful rows.

| Old ref | New hub with old Iran / old Kharej / both old | Old hub with both new nodes |
|---|---|---|
| v2.10.0 (`ae11a2c`) | All three refused: CLI exit 1, all three routes HTTP 409, update hint present, 18/18 snapshots for each pairing. | Default finished in 327.613 s hub / 328.295 s CLI, 25 of 37 measured; explicit selection 8/8. |
| v2.10.1 (`56c48b9`) | All three refused: CLI exit 1, all three routes HTTP 409, update hint present, 18/18 snapshots for each pairing. | Default finished in 328.238 s hub / 328.888 s CLI, 25 of 37 measured; explicit selection 8/8. |

Every refusal named the old side(s) and told the user to run `meshgate-hub server update -all`. The sandbox update command selected only those nodes and did not install anything. Both default trials restored 18/18 node snapshots. The 12 unmeasured methods were 11 offline add-ons and `xfrm-ipsec`, whose service did not start in this fixture; the separate kernel matrix and opt-in owner-IPsec cleanup passed.

### Edit recovery

Use `tests/netns/trial-edit.py` with the same binary arguments as `trial-run.py`, inside a fresh PID, mount and network namespace and with `TRIAL_ORIGINAL_NET` and `TRIAL_ORIGINAL_MNT` set to the parent namespace IDs. The five case arguments are `restore`, `overlap`, `offline`, `owner-name` and `sigterm`. All used the 100 Mbit/s sandbox. Only the candidate GRE transport was blocked at the receiving peer; the old owner VXLAN was not blocked. After the failed edit, the old settings/deployment were visible and the fresh 2 s receiver transfer delivered 262,144 bytes, both without a test and with a Deep TCP test still running. Offline edits/redeploy/backup changes refused with HTTP 400/409/400; the pair stayed unchanged, 18/18 node snapshots matched, and a fresh transfer delivered 262,144 bytes. For SIGTERM, the test waited for the candidate GRE interface to be up during the edit before signalling the hub; hub exit was 0, VXLAN carried 262,144 bytes before restart and again afterward, and the recovered hub showed the old deployment.

For `owner-name`, the hub correctly refused the first attempt to create `trial` through its reserved-name API. The actual owner case therefore installed a locally created VXLAN pair with that name on the two nodes (no registration or test identity at the hub). To generate the fixture, copy `tests/netns/genpair/main.go` to scratch, replace its one `Name: "t1"` literal with `Name: "trial"`, build the copied file, and run it with `-method vxlan -ports 41080 -dir "$qa/local-owner"`. Set `TRIAL_OWNER_PAIR="$qa/local-owner"` for the edit harness. Both measured methods finished, 18/18 snapshots and 18/18 positive owner receive intervals matched the expectation, and the fresh transfer delivered 262,144 bytes. Adding a local tunnel through the reserved-name hub API is not the scenario tested.

### Scratch release dry run

Clone the candidate into scratch space. There only, set `pkg/version/version.go` to `2.11.0` and rename `## [Unreleased]` to `## [2.11.0]`. Run `taskset -c 0-3 go test ./...` as non-root, using a writable Go cache and `TMPDIR=/tmp`. Run Ubuntu 24.04's ShellCheck 0.9.0 on `install.sh scripts/*.sh`, then:

```sh
bash scripts/build-release.sh 2.11.0
awk -v version=2.11.0 '
  $0 == "## [" version "]" { selected = 1; next }
  selected && /^## \[/ { exit }
  selected { print }
  END { if (!selected) exit 1 }
' CHANGELOG.md > release-notes.md
test -s release-notes.md
wc -l < release-notes.md
dist/meshgate-hub-linux-amd64 version
(cd dist && sha256sum --quiet -c SHA256SUMS)
```

The built hub implements the `version` subcommand, not `--version`. Checksums verified with exit 0. The release-note heading selected the complete entry and stopped before the unchanged previous release.

### Commit history scan

```sh
git log -p --full-history --diff-merges=first-parent --format=fuller origin/main..HEAD
```

The patch stream was checked for IPv4/IPv6 literals (parsed as addresses), hostnames/URLs, personal paths, e-mail addresses, recognized credential prefixes, private-key delimiters and key/token assignments, including commit messages and metadata. Round 1's final scan covered 22 commits and 26,026 lines. The Round 2 candidate scan covered all 23 commits and 26,097 lines. Address candidates were documentation, private or loopback fixtures. E-mail candidates were reserved author identities; hostname candidates were public source references, local fixtures or code identifiers. The one path-shaped value was a generic test-binary path, not a workstation path. Credential-shaped candidates were test data, identifiers, hashes or dynamic assignments. The fixture follow-up added only code-identifier candidates and a commit hash. Candidate lines were reviewed privately; this is a text scan, not proof no secret exists. No matched values are pasted here.

## Limits

Netns uses one host and controlled virtual interfaces. It does not characterize physical NICs, WAN paths, server owners' real traffic or real systemd restart behavior. Throughput concurrency 6 exempts **only UDP upload** from the ±10% rate comparison. UDP download, the other methods, and overlap/exclusivity still count. External add-ons can be unavailable in the offline compatibility topology; default completion is not a claim that every optional transport carried traffic.
