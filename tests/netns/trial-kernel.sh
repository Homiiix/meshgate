#!/usr/bin/env bash
# Kernel matrix with private runtime and no explicit host module loads.
set -euo pipefail
here=$(dirname -- "$(realpath -- "$0")")
if [[ ${MESHGATE_MATRIX_PRIVATE:-} != 1 ]]; then
    export ORIGINAL_NET ORIGINAL_MNT
    ORIGINAL_NET=$(readlink /proc/self/ns/net)
    ORIGINAL_MNT=$(readlink /proc/self/ns/mnt)
    exec unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private -- \
        env MESHGATE_MATRIX_PRIVATE=1 bash "$here/trial-kernel.sh" "$@"
fi
[[ $$ == 1 && $(readlink /proc/self/ns/net) != "${ORIGINAL_NET:?}" && \
    $(readlink /proc/self/ns/mnt) != "${ORIGINAL_MNT:?}" ]]
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs -o mode=1777 tmpfs /tmp
mkdir /run/qa-bin
ln -s /usr/bin/false /run/qa-bin/modprobe
export PATH="/run/qa-bin:$PATH" TMPDIR=/tmp MESHGATE_TEST_NETNS=1
exec bash "$here/kernel-matrix.sh" "$@"
