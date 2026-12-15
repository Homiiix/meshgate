#!/usr/bin/env bash
# Two GRE tunnels between the same two servers. An existing keyless GRE (like
# an owner's own tunnel) joins 192.0.2.1 <-> 192.0.2.2; a MeshGate GRE/GRETAP
# made through the production Save -> link -> Import path with GREKeyed must
# come up next to it, and both must carry traffic.
#
#   unshare --net --mount --propagation private \
#     env MESHGATE_TEST_NETNS=1 bash tests/netns/gre-coexist.sh HELPER GENPAIR
set -uo pipefail
[[ "${MESHGATE_TEST_NETNS:-}" == 1 && "$(id -u)" == 0 ]] || { echo 'isolated root test only' >&2; exit 1; }
while IFS= read -r line; do
    name="${line#*: }"; name="${name%%:*}"; name="${name%%@*}"
    case "$name" in lo|gre0|gretap0|erspan0|ip6tnl0|ip6gre0|tunl0|sit0|ip_vti0|ip6_vti0|ip6erspan0) ;;
        *) echo "refusing a namespace with external interface $name" >&2; exit 1 ;; esac
done < <(ip -o link show)
helper="$(realpath "${1:?helper}")" genpair="$(realpath "${2:?genpair}")"
root="$(mktemp -d)"
mkdir -p /run/netns && mount -t tmpfs -o size=1m tmpfs /run/netns
ip netns add iran; ip netns add kharej
ip link add veth-iran type veth peer name veth-kharej
ip link set veth-iran netns iran; ip link set veth-kharej netns kharej
ip -n iran addr add 192.0.2.1/30 dev veth-iran; ip -n kharej addr add 192.0.2.2/30 dev veth-kharej
ip -n iran link set veth-iran up; ip -n kharej link set veth-kharej up
cleanup() { ip netns del iran 2>/dev/null; ip netns del kharej 2>/dev/null; rm -rf -- "$root"; }
trap cleanup EXIT

# The owner's existing keyless GRE.
ip -n iran link add own type gre local 192.0.2.1 remote 192.0.2.2 ttl 255
ip -n kharej link add own type gre local 192.0.2.2 remote 192.0.2.1 ttl 255
ip -n iran addr add 10.99.0.1/30 dev own; ip -n kharej addr add 10.99.0.2/30 dev own
ip -n iran link set own up; ip -n kharej link set own up
ip -n iran link add owntap type gretap local 192.0.2.1 remote 192.0.2.2 ttl 255
ip -n kharej link add owntap type gretap local 192.0.2.2 remote 192.0.2.1 ttl 255

pingok() { for i in 1 2 3 4 5; do ip netns exec iran ping -q -c 2 -W 1 "$1" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
fails=0
for m in gre gretap fou-gre; do
    work="$root/$m"
    # Unkeyed first: must fail with the kernel's File exists (proves the clash is real).
    if vars="$("$genpair" -method "$m" -dir "$work-plain" 2>&1)"; then
        if ip netns exec iran env CT_DIR="$work-plain/iran" bash "$helper" up t1 >"$root/plain.log" 2>&1; then
            echo "NOTE $m: keyless second tunnel came up (no clash for this kind)"
        else
            grep -q "File exists" "$root/plain.log" && echo "ok   $m: keyless second tunnel refused by the kernel (File exists)"
        fi
        ip netns exec iran env CT_DIR="$work-plain/iran" bash "$helper" down t1 >/dev/null 2>&1
    fi
    vars="$("$genpair" -method "$m" -dir "$work" -gre-keyed 2>&1)" || { echo "FAIL $m config: $vars"; fails=$((fails+1)); continue; }
    eval "$vars"
    key_i="$(grep -h '^GRE_KEY=' "$work/iran/tunnels/t1.env")" key_k="$(grep -h '^GRE_KEY=' "$work/kharej/tunnels/t1.env")"
    ok=1 detail="iran $key_i, kharej $key_k"
    [[ "$key_i" == "$key_k" && "$key_i" != "GRE_KEY=\"0\"" && -n "$key_i" ]] || { ok=0; detail+="; keys differ or zero"; }
    for ns in iran kharej; do
        out="$(ip netns exec "$ns" env CT_DIR="$work/$ns" bash "$helper" up t1 2>&1)" || { ok=0; detail+="; up $ns: $(tail -n1 <<<"$out")"; }
    done
    if [[ $ok == 1 ]]; then
        pingok "$KHAREJ_TUN" && detail+="; new tunnel carries traffic" || { ok=0; detail+="; no traffic on the new tunnel"; }
        pingok 10.99.0.2 && detail+="; existing GRE still carries traffic" || { ok=0; detail+="; existing GRE broke"; }
    fi
    for ns in iran kharej; do ip netns exec "$ns" env CT_DIR="$work/$ns" bash "$helper" down t1 >/dev/null 2>&1; done
    ip -n iran link show own >/dev/null 2>&1 || { ok=0; detail+="; teardown removed the existing GRE"; }
    if [[ $ok == 1 ]]; then echo "PASS $m ($detail)"; else echo "FAIL $m ($detail)"; fails=$((fails+1)); fi
done
pingok 10.99.0.2 && echo "PASS existing GRE works after all teardowns" || { echo "FAIL existing GRE after teardowns"; fails=$((fails+1)); }
exit $((fails > 0))
