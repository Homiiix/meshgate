#!/usr/bin/env bash
# Run one acceptance batch serially on otherwise idle hardware. See the QA report.
set -euo pipefail
here=$(dirname -- "$(realpath -- "$0")")
qa=${1:?pass scratch directory containing new/, old/bin/ and runs/}
batch=${2:?pass reference, matched-reference, performance, concurrency, cleanup, ports, legacy, browser or limits}
mkdir -p "$qa/runs"
failed=0
trial() {
    local label=$1 rc=0; shift
    bash "$here/trial-run.sh" --hub "$qa/new/meshgate-hub" --node "$qa/new/meshgate" \
        --engine "$qa/new/meshgate-engine" --out "$qa/runs" --timeout 120 "$@" \
        >"$qa/$label.log" 2>&1 || rc=$?
    printf '%s exit=%d\n' "$label" "$rc" | tee -a "$qa/status-$batch.tsv"
    if ((rc != 0)); then failed=1; fi
}
case $batch in
    reference)
        for profile in 2g 2g-80ms bare; do
            for rep in 1 2 3; do trial "ref-$profile-$rep" --scenario reference --profile "$profile"; done
        done
        ;;
    matched-reference)
        for profile in 2g 2g-80ms; do
            for rep in 1 2 3; do
                trial "matched-$profile-$rep" --scenario reference --profile "$profile" \
                    --reference-streams 8 --reference-gre-only
            done
        done
        ;;
    performance)
        for profile in bare 2g 2g-80ms; do
            for rep in 1 2 3; do
                trial "quick-$profile-$rep" --profile "$profile" --resources -- -mode quick -concurrency 4
            done
        done
        for rep in 1 2 3; do trial "serial-2g-$rep" --profile 2g -- -mode quick -concurrency 1; done
        ;;
    concurrency)
        # A fresh evidence directory preserves the original performance batch.
        # Alternate settings to reduce drift from testing one setting first.
        for rep in 1 2 3; do
            trial "serial-2g-$rep" --profile 2g -- -mode quick -concurrency 1
            trial "quick-2g-$rep" --profile 2g --resources -- -mode quick -concurrency 4
        done
        ;;
    cleanup)
        trial exact --methods gre,ipip -- -mode quick -concurrency 2
        trial validation --scenario validate
        trial auto --methods gre,ipip,tcp,ws -- -mode quick
        for case in normal stop ctrl-c hub-term node-restart fail-method; do
            trial "cleanup-$case" --scenario "$case" --owner --min-live 3 --profile 100m \
                --methods gre,geneve,wireguard,ipip,tcp,ws -- -mode quick -concurrency 4 -per 3
        done
        ;;
    ports)
        trial preset-ports --methods '' --profile 2g -- -preset ports -concurrency 4
        for rep in 1 2; do
            trial "pck-only-$rep" --methods pck --profile 2g -- -mode quick -concurrency 1
        done
        ;;
    legacy)
        trial old-iran --scenario refuse --methods '' --node "$qa/old/bin/meshgate" --kharej-node "$qa/new/meshgate"
        trial old-kharej --scenario refuse --methods '' --kharej-node "$qa/old/bin/meshgate"
        trial old-both --scenario refuse --methods '' --node "$qa/old/bin/meshgate" --kharej-node "$qa/old/bin/meshgate"
        trial old-hub-eight --hub "$qa/old/bin/meshgate-hub"
        trial old-hub --hub "$qa/old/bin/meshgate-hub" --methods '' --allow-method-failures --timeout 600
        ;;
    browser)
        trial live-browser --profile 2g --browser "$here/trial-browser.mjs" --timeout 300
        ;;
    limits)
        trial cpu-limit --cpus "${QA_CPU:?choose one allowed logical CPU}" --methods gre --timeout 180 -- -mode deep
        trial path-limit --profile 100m --methods gre --timeout 180 --node "$qa/new/meshgate-logged" \
            --kharej-node "$qa/new/meshgate" -- -mode deep
        ;;
    *) printf 'unknown batch: %s\n' "$batch" >&2; exit 2 ;;
esac
exit "$failed"
