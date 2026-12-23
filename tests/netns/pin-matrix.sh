#!/usr/bin/env bash
# Tunnels kept to chosen IPs, on the wire. Both servers have two addresses on
# one link; every method that can be pinned gets a tunnel between the SECOND
# ones, with a forwarded port. Checked per method:
#   - a user reaches the port on the chosen Iran address, not on the other one;
#   - every IPv4 packet between the servers goes between the chosen addresses.
#
# Isolation: refuses to run unless inside a fresh network namespace. Run as:
#   unshare --net --mount --propagation private \
#     env MESHGATE_TEST_NETNS=1 bash tests/netns/pin-matrix.sh ENGINE HELPER GENPAIR [genpair options --] [methods...]
# Prints one "PASS|FAIL <method>" line per method and exits non-zero on any FAIL.
set -uo pipefail
[[ "${MESHGATE_TEST_NETNS:-}" == 1 && "$(id -u)" == 0 ]] || { echo 'isolated root test only' >&2; exit 1; }
while IFS= read -r line; do
    name="${line#*: }"; name="${name%%:*}"; name="${name%%@*}"
    case "$name" in
        lo) ;;
        gre0|gretap0|erspan0|ip6tnl0|ip6gre0|tunl0|sit0|ip_vti0|ip6_vti0|ip6erspan0) [[ "$line" != *"<UP,"* && "$line" != *",UP,"* ]] || exit 1 ;;
        *) echo "refusing a namespace with external interface $name" >&2; exit 1 ;;
    esac
done < <(ip -o link show)

engine="$(realpath "${1:?engine binary required}")"
helper="$(realpath "${2:?kernel helper required}")"
genpair="$(realpath "${3:?genpair binary required}")"
shift 3
options=()
if [[ " $* " == *" -- "* ]]; then
    while [[ "$1" != -- ]]; do options+=("$1"); shift; done
    shift
fi
methods=("$@")
[[ ${#methods[@]} -gt 0 ]] || mapfile -t methods < <("$genpair" -list-pin)

# With genpair's -port-ip 192.0.2.1 users connect to the FIRST Iran address and
# the tunnel still runs between the second ones.
open=192.0.2.11 closed=192.0.2.1
[[ " ${options[*]} " != *" -port-ip 192.0.2.1 "* ]] || { open=192.0.2.1 closed=192.0.2.11; }

root="$(mktemp -d)"
pids=()
mkdir -p /run/netns
mount -t tmpfs -o size=1m tmpfs /run/netns
for ns in iran kharej user; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add name veth-iran type veth peer name veth-kharej
ip link add name veth-in type veth peer name veth-user
ip link set veth-iran netns iran; ip link set veth-in netns iran
ip link set veth-kharej netns kharej; ip link set veth-user netns user
ip -n iran addr add 192.0.2.1/24 dev veth-iran; ip -n iran addr add 192.0.2.11/24 dev veth-iran
ip -n kharej addr add 192.0.2.2/24 dev veth-kharej; ip -n kharej addr add 192.0.2.12/24 dev veth-kharej
ip -n iran addr add 198.51.100.1/24 dev veth-in; ip -n user addr add 198.51.100.2/24 dev veth-user
ip -n iran link set veth-iran up; ip -n iran link set veth-in up
ip -n kharej link set veth-kharej up; ip -n user link set veth-user up
ip -n user route add default via 198.51.100.1
# No TIME_WAIT: the next method gets the same tunnel port, and pck needs it free.
for ns in iran kharej; do ip netns exec "$ns" sysctl -qw net.ipv4.tcp_max_tw_buckets=0; done

cat >"$root/service.py" <<'EOF'
import socket, threading
s = socket.create_server(("0.0.0.0", 8443))
def one(c):
    with c:
        while (b := c.recv(65536)): c.sendall(b)
while True:
    threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
EOF
cat >"$root/user.py" <<'EOF'
import os, socket, sys, time
addr, tries = sys.argv[1], int(sys.argv[2])
data, why = os.urandom(200000), ""
for i in range(tries):
    try:
        with socket.create_connection((addr, 443), timeout=2) as c:
            c.settimeout(5); c.sendall(data); got = b""
            while len(got) < len(data):
                b = c.recv(65536)
                if not b: break
                got += b
            if got == data: sys.exit(0)
            why = f"{len(got)} of {len(data)} bytes back"
    except OSError as e: why = str(e)
    time.sleep(1)
sys.exit(why)
EOF
cat >"$root/seen.py" <<'EOF'
import struct, sys
d = open(sys.argv[1], "rb").read(); at, pairs = 24, {}
while at + 16 <= len(d):
    n = struct.unpack_from("<I", d, at + 8)[0]; p = d[at + 16:at + 16 + n]; at += 16 + n
    if p[12:14] == b"\x08\x00":
        k = tuple(".".join(map(str, p[i:i + 4])) for i in (26, 30)); pairs[k] = pairs.get(k, 0) + 1
want = {("192.0.2.11", "192.0.2.12"), ("192.0.2.12", "192.0.2.11")}
wrong = {k: v for k, v in pairs.items() if k not in want}
if wrong: sys.exit("other addresses on the wire: " + ", ".join(f"{a}>{b} x{n}" for (a, b), n in wrong.items()))
if set(pairs) != want: sys.exit(f"seen only {pairs}")
print(sum(pairs.values()), "packets")
EOF
ip netns exec kharej python3 "$root/service.py" & service=$!

stop() {
    local pid
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    pids=()
}
cleanup() { stop; kill "$service" 2>/dev/null; for ns in iran kharej user; do ip netns del "$ns" 2>/dev/null; done; rm -rf -- "$root"; }
trap cleanup EXIT

fails=0
for m in "${methods[@]}"; do
    work="$root/$m" ok=1 detail=""
    if ! vars="$("$genpair" -pin -method "$m" -dir "$work" -iran 192.0.2.11 -kharej 192.0.2.12 -ports "443=8443" "${options[@]}" 2>&1)"; then
        echo "FAIL $m (config: $vars)"; fails=$((fails+1)); continue
    fi
    eval "$vars"
    ip netns exec kharej tcpdump -i veth-kharej -U -s 64 -w "$work/wire.pcap" ip >/dev/null 2>&1 & pids+=("$!")
    sleep 0.5
    for ns in iran kharej; do
        if ! out="$(ip netns exec "$ns" env CT_DIR="$work/$ns" bash "$helper" up t1 2>&1)"; then
            ok=0 detail="up $ns: $(tail -n2 <<<"$out" | tr '\n' ' ')"
        fi
    done
    if [[ $ok == 1 && $ENGINE == 1 ]]; then
        for ns in iran kharej; do
            ip netns exec "$ns" "$engine" -config "$work/$ns/tunnels/t1.env" >"$work/$ns.engine.log" 2>&1 &
            pids+=("$!")
        done
        sleep 2
    fi
    if [[ $ok == 1 ]]; then
        if ! out="$(ip netns exec user python3 "$root/user.py" "$open" 8 2>&1)"; then
            ok=0 detail="port on the chosen address: $out"
            [[ $ENGINE == 1 ]] && detail+=" (engine: $(tail -n1 "$work/iran.engine.log"))"
        elif ip netns exec user python3 "$root/user.py" "$closed" 1 >/dev/null 2>&1; then
            ok=0 detail="the port is open on the other address too"
        fi
    fi
    stop
    for ns in iran kharej; do ip netns exec "$ns" env CT_DIR="$work/$ns" bash "$helper" down t1 >/dev/null 2>&1; done
    if out="$(python3 "$root/seen.py" "$work/wire.pcap" 2>&1)"; then detail+="${detail:+; }$out"; else ok=0 detail+="${detail:+; }$out"; fi
    if [[ -n "$(ip netns exec iran iptables -t nat -S | grep -- '-A')" ]]; then ok=0 detail+="; port rules left behind"; fi
    if [[ $ok == 1 ]]; then echo "PASS $m ($detail)"; else echo "FAIL $m ($detail)"; fails=$((fails+1)); fi
done
exit $((fails > 0))
