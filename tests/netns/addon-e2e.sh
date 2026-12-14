#!/usr/bin/env bash
# End-to-end test of an add-on tunnel with the real pinned binaries.
# A user on the Iran side connects to Iran:2053; the traffic must reach an echo
# service on Kharej at 127.0.0.1:8443 (TCP, and UDP where the tool supports it).
#
#   bash tests/netns/addon-e2e.sh ENGINE GENPAIR METHOD [tcp|tcp+udp]
#
# Phase 1 (host, needs internet): build the pair and prefetch the binaries.
# Phase 2 (fresh network namespace, no internet): run both sides and probe.
set -uo pipefail
engine="$(realpath "${1:?engine}")" genpair="$(realpath "${2:?genpair}")" method="${3:?method}" protos="${4:-tcp+udp}"
self="$(realpath "$0")"

if [[ "${MG_ADDON_INNER:-}" != 1 ]]; then
    [[ "$(id -u)" == 0 ]] || { echo 'root required' >&2; exit 1; }
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    sni=()
    [[ "$method" == *reality* ]] && sni=(-sni decoy.meshgate.test)
    "$genpair" -method "$method" -dir "$work" -ports "2053=8443" "${sni[@]}" -prefetch >/dev/null || exit 1
    # Network sysctls are per-namespace, but fs.*, vm.* and kernel.* are not:
    # a tool that tunes those changes the host. Snapshot before and after.
    host_sysctls() { sysctl -a 2>/dev/null | grep -E '^(fs|vm|kernel)\.' | grep -vE 'random|fs\.quota|_count|inode-|dentry-|file-nr|ns_last_pid|stat_interval|nr_|perf_event|sched_|numa|pty\.nr|uptime'; sysctl net.ipv4.tcp_congestion_control vm.nr_hugepages vm.nr_overcommit_hugepages; }
    before="$(host_sysctls)"
    MG_ADDON_INNER=1 MG_WORK="$work" MESHGATE_TEST_NETNS=1 \
        unshare --net --mount --propagation private bash "$self" "$engine" "$genpair" "$method" "$protos"
    rc=$?
    if ! diff <(echo "$before") <(host_sysctls) >"$work/sysctl.diff"; then
        echo "FAIL $method: changed host-wide kernel settings:"; cat "$work/sysctl.diff"; rc=1
    else
        echo "PASS $method: host-wide kernel settings unchanged"
    fi
    exit $rc
fi

[[ "${MESHGATE_TEST_NETNS:-}" == 1 ]] || exit 1
while IFS= read -r line; do
    name="${line#*: }"; name="${name%%:*}"; name="${name%%@*}"
    [[ "$name" == lo || "$name" =~ ^(gre0|gretap0|erspan0|ip6tnl0|ip6gre0|tunl0|sit0|ip_vti0|ip6_vti0|ip6erspan0)$ ]] ||
        { echo "refusing a namespace with external interface $name" >&2; exit 1; }
done < <(ip -o link show)
work="$MG_WORK"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; ip netns del iran 2>/dev/null; ip netns del kharej 2>/dev/null; }
trap cleanup EXIT
mkdir -p /run/netns && mount -t tmpfs -o size=1m tmpfs /run/netns
ip netns add iran; ip netns add kharej
ip link add veth-iran type veth peer name veth-kharej
ip link set veth-iran netns iran; ip link set veth-kharej netns kharej
ip -n iran addr add 192.0.2.1/30 dev veth-iran; ip -n kharej addr add 192.0.2.2/30 dev veth-kharej
for ns in iran kharej; do ip -n "$ns" link set lo up; done
ip -n iran link set veth-iran up; ip -n kharej link set veth-kharej up

# REALITY borrows a real TLS 1.3 site's handshake. With no internet here, serve
# a decoy site in the Iran namespace and resolve its name through a private
# /etc/hosts (this mount namespace only).
if [[ "$method" == *reality* ]]; then
    printf '127.0.0.1 localhost\n127.0.0.1 decoy.meshgate.test\n' >"$work/hosts"
    mount --bind "$work/hosts" /etc/hosts
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=decoy.meshgate.test \
        -addext subjectAltName=DNS:decoy.meshgate.test -keyout "$work/decoy.key" -out "$work/decoy.crt" 2>/dev/null
    ip netns exec iran python3 - "$work/decoy.crt" "$work/decoy.key" <<'PY' &
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["h2", "http/1.1"]); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 443)); s.listen(64)
def serve(c):
    try:
        t = ctx.wrap_socket(c, server_side=True); t.recv(1024); t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    except Exception:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
    pids+=("$!")
fi

# Echo service on Kharej (TCP and UDP on 127.0.0.1:8443).
ip netns exec kharej python3 - <<'PY' &
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 8443)); s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: (c.sendall(b"echo:" + c.recv(1024)), c.close()), daemon=True).start()
def udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 8443))
    while True:
        d, a = u.recvfrom(2048); u.sendto(b"echo:" + d, a)
threading.Thread(target=udp, daemon=True).start()
tcp()
PY
pids+=("$!")

for ns in iran kharej; do
    ip netns exec "$ns" "$engine" -config "$work/$ns/tunnels/t1.env" >"$work/$ns.log" 2>&1 &
    pids+=("$!")
done

probe() { # proto
    ip netns exec iran python3 - "$1" <<'PY'
import socket, sys
p = sys.argv[1]
try:
    if p == "tcp":
        s = socket.create_connection(("192.0.2.1", 2053), timeout=2); s.sendall(b"hello"); r = s.recv(64)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
        s.sendto(b"hello", ("192.0.2.1", 2053)); r, _ = s.recvfrom(64)
    sys.exit(0 if r == b"echo:hello" else 1)
except Exception:
    sys.exit(1)
PY
}

rc=0
for proto in ${protos//+/ }; do
    ok=0
    for _ in $(seq 1 30); do
        if probe "$proto"; then ok=1; break; fi
        sleep 1
    done
    if [[ $ok == 1 ]]; then
        echo "PASS $method $proto: Iran:2053 -> Kharej 127.0.0.1:8443"
    else
        echo "FAIL $method $proto"; rc=1
        for ns in iran kharej; do echo "--- $ns log"; tail -n 15 "$work/$ns.log"; done
    fi
done

# Raw-packet tools: the firewall exemption must exist while the tunnel runs
# and be removed when the engine is stopped (SIGTERM, as systemd does).
if [[ "$method" == paqet || "$method" == udp2raw ]]; then
    for ns in iran kharej; do
        if ip netns exec "$ns" nft list table inet meshgate_raw_t1 >/dev/null 2>&1; then
            echo "PASS $method $ns: raw-port nftables table present while running"
        else
            echo "FAIL $method $ns: no raw-port nftables table while running"; rc=1
        fi
    done
    n=${#pids[@]}
    for p in "${pids[@]:n-2}"; do kill -TERM "$p" 2>/dev/null; done
    for p in "${pids[@]:n-2}"; do
        wait "$p"; st=$?
        if [[ $st == 0 ]]; then echo "PASS $method: engine exited 0 on SIGTERM"; else echo "FAIL $method: engine exited $st on SIGTERM"; rc=1; fi
    done
    for ns in iran kharej; do
        if ip netns exec "$ns" nft list table inet meshgate_raw_t1 >/dev/null 2>&1; then
            echo "FAIL $method $ns: nftables table left behind after stop"; rc=1
        else
            echo "PASS $method $ns: nftables table removed on stop"
        fi
    done
fi
exit $rc
