#!/usr/bin/env bash
# Runs only in the per-side network and mount namespaces. Keep the namespaces
# alive until the outer PID namespace exits.
set -euo pipefail
[[ $(id -u) == 0 && $(readlink /proc/self/ns/net) != "$TRIAL_PARENT_NET" && \
   $(readlink /proc/self/ns/mnt) != "$TRIAL_PARENT_MNT" && \
   $(readlink /proc/self/ns/net) != "$TRIAL_ORIGINAL_NET" && \
   $(readlink /proc/self/ns/mnt) != "$TRIAL_ORIGINAL_MNT" ]] || exit 1
logs=$1 helper=$2 shim=$3
iptables_bins=()
for name in iptables ip6tables; do iptables_bins+=("$(realpath "$(command -v "$name")")"); done
for dir in /etc /run /tmp /var /usr/local/lib; do
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs "$dir"
done
chmod 1777 /tmp
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
mkdir -p /etc/meshgate /etc/meshgate-hub /usr/local/lib/meshgate /run/trial/bin /run/trial/units /var/tmp
chmod 1777 /var/tmp
printf 'root:x:0:0:root:/run:/bin/bash\n' > /etc/passwd
printf 'root:x:0:\n' > /etc/group
printf '127.0.0.1 localhost\n::1 localhost\n' > /etc/hosts
printf 'hosts: files\n' > /etc/nsswitch.conf
install -m 755 "$helper" /usr/local/lib/meshgate/meshgate-kernel
for name in systemctl journalctl modprobe ping; do ln -s "$shim" "/run/trial/bin/$name"; done
ln -s "${iptables_bins[0]}" /run/trial/bin/iptables
ln -s "${iptables_bins[1]}" /run/trial/bin/ip6tables
# Pin the shim to this exact private mount/net pair, not just an env marker.
readlink /proc/self/ns/net >/run/trial/net
readlink /proc/self/ns/mnt >/run/trial/mnt
printf 'ready\n' > "$logs/ready"
exec sleep infinity
