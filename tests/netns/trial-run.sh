#!/usr/bin/env bash
# Launch the trial only in namespaces created by this invocation.
set -euo pipefail
here=$(dirname -- "$(realpath -- "$0")")
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    exec python3 "$here/trial-run.py" "$@"
fi
[[ $(id -u) == 0 ]] || { echo 'FAIL isolation: root required' >&2; exit 1; }
export TRIAL_ORIGINAL_NET TRIAL_ORIGINAL_MNT
TRIAL_ORIGINAL_NET=$(readlink /proc/self/ns/net)
TRIAL_ORIGINAL_MNT=$(readlink /proc/self/ns/mnt)
# No named namespaces, host bind targets, or host process cleanup.
exec unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private -- \
    python3 "$here/trial-run.py" "$@"
