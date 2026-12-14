#!/usr/bin/env bash
# Kernel/engine tunnel matrix. For every method: build a real pair with the
# production Save -> setup link -> Import path, bring both sides up with the
# real kernel helper (and meshgate-engine where the method needs it), and ping
# across the tunnel in both directions.
#
# Isolation: refuses to run unless inside a fresh network namespace. Run as:
#   unshare --net --mount --propagation private \
#     env MESHGATE_TEST_NETNS=1 bash tests/netns/kernel-matrix.sh ENGINE HELPER GENPAIR [methods...]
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
methods=("$@")
[[ ${#methods[@]} -gt 0 ]] || mapfile -t methods < <("$genpair" -list)

root="$(mktemp -d)"
pids=()
mkdir -p /run/netns
mount -t tmpfs -o size=1m tmpfs /run/netns
ip netns add iran
ip netns add kharej
ip link add name veth-iran type veth peer name veth-kharej
ip link set veth-iran netns iran
ip link set veth-kharej netns kharej
ip -n iran addr add 192.0.2.1/30 dev veth-iran
ip -n kharej addr add 192.0.2.2/30 dev veth-kharej
ip -n iran -6 addr add 2001:db8::1/64 dev veth-iran nodad
ip -n kharej -6 addr add 2001:db8::2/64 dev veth-kharej nodad
for ns in iran kharej; do ip -n "$ns" link set lo up; done
ip -n iran link set veth-iran up
ip -n kharej link set veth-kharej up

stop_engines() {
    local pid
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    pids=()
}
cleanup() { stop_engines; ip netns del iran 2>/dev/null; ip netns del kharej 2>/dev/null; rm -rf -- "$root"; }
trap cleanup EXIT

v6underlay() { case "$1" in ip6gre|ip6gretap|ipip6|ip6ip6|ip6erspan|vti6|vxlan6|geneve6) return 0 ;; esac; return 1; }

ping_both() { # family addr-iran addr-kharej
    local fam="$1" a="$2" b="$3" i
    for i in 1 2 3 4 5 6; do
        if ip netns exec iran ping "$fam" -q -c 2 -W 1 "$b" >/dev/null 2>&1 &&
           ip netns exec kharej ping "$fam" -q -c 2 -W 1 "$a" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

fails=0
for m in "${methods[@]}"; do
    work="$root/$m"
    a=192.0.2.1 b=192.0.2.2
    if v6underlay "$m"; then a=2001:db8::1 b=2001:db8::2; fi
    if ! vars="$("$genpair" -method "$m" -dir "$work" -iran "$a" -kharej "$b" 2>&1)"; then
        echo "FAIL $m (config: $vars)"; fails=$((fails+1)); continue
    fi
    eval "$vars"
    ok=1 detail=""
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
        if [[ -n "$IRAN_TUN" ]] && ping_both -4 "$IRAN_TUN" "$KHAREJ_TUN"; then
            detail="ipv4 inside"
        elif [[ -n "$IRAN_TUN6" ]] && ping_both -6 "$IRAN_TUN6" "$KHAREJ_TUN6"; then
            detail="ipv6 inside"
        else
            ok=0 detail="no traffic across the tunnel"
            [[ $ENGINE == 1 ]] && detail+=" (engine: $(tail -n1 "$work/iran.engine.log" 2>/dev/null))"
        fi
    fi
    if [[ $ok == 1 ]]; then
        case "$m" in xfrm-ipsec|vti|vti6)
            # Traffic must actually go through ESP, not around it.
            esp="$(ip -n iran -s xfrm state | grep -A1 'lifetime current' | grep -o '[0-9]*(packets)' | tr -d '(packets)' | sort -n | tail -n1)"
            if [[ -z "$esp" || "$esp" -eq 0 ]]; then ok=0 detail="ping worked but no packets went through ESP"; else detail+=", ${esp} ESP packets"; fi
        esac
    fi
    stop_engines
    for ns in iran kharej; do ip netns exec "$ns" env CT_DIR="$work/$ns" bash "$helper" down t1 >/dev/null 2>&1; done
    # Teardown must leave nothing behind: no device, no xfrm state or policy.
    for ns in iran kharej; do
        if ip -n "$ns" link show ct-t1 >/dev/null 2>&1 || [[ -n "$(ip -n "$ns" xfrm state)$(ip -n "$ns" xfrm policy)" ]]; then
            ok=0 detail+="; teardown left state behind in $ns"
        fi
    done
    if [[ $ok == 1 ]]; then echo "PASS $m ($detail)"; else echo "FAIL $m ($detail)"; fails=$((fails+1)); fi
done
exit $((fails > 0))
