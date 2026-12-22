#!/usr/bin/env bash
# Minimal, private systemd unit runner; never forwards to the host manager.
set -euo pipefail
[[ -n ${TRIAL_LOGS:-} && -r /run/trial/net && -r /run/trial/mnt && \
   $(readlink /proc/self/ns/net) == "$(</run/trial/net)" && \
   $(readlink /proc/self/ns/mnt) == "$(</run/trial/mnt)" && \
   $(readlink /proc/self/ns/net) != "$TRIAL_ORIGINAL_NET" && \
   $(readlink /proc/self/ns/mnt) != "$TRIAL_ORIGINAL_MNT" ]] || exit 1

trace() { printf '%s\t%s\t%s\n' "$EPOCHREALTIME" "$1" "$2" >> "$TRIAL_LOGS/events.tsv"; }
case ${0##*/} in
    modprobe) exit 1 ;; # do not explicitly load host-global kernel modules
    ping)
        trace ping.begin "$*"
        rc=0; /usr/bin/ping "$@" || rc=$?
        trace ping.end "$rc $*"
        exit "$rc"
        ;;
    journalctl)
        [[ ${1:-} == -u && ${2:-} =~ ^[a-zA-Z0-9@_.-]+[.]service$ ]] || exit 1
        tail -n 40 "$TRIAL_LOGS/$2.log"
        exit
        ;;
esac

verb=$1; shift
units=(); now=0; quiet=0; value=0; fields=()
while (($#)); do
    case $1 in
        --now) now=1 ;;
        --quiet|-q) quiet=1 ;;
        --value) value=1 ;;
        --property=*) IFS=, read -ra fields <<< "${1#*=}" ;;
        -p) fields+=("$2"); shift ;;
        --) ;;
        meshgate-agent|meshgate-node|*.service) units+=("${1%.service}.service") ;;
        *) echo "unsupported trial systemctl argument: $1" >&2; exit 1 ;;
    esac
    shift
done
[[ $verb != daemon-reload ]] || exit 0
((${#units[@]} > 0)) || exit 1

alive() {
    local stat
    [[ -r /proc/$1/stat ]] || return 1
    stat=$(</proc/"$1"/stat) || return 1
    [[ -n "$stat" && ${stat##*) } != Z\ * ]]
}
active() {
    [[ -f $meta/active ]] || return 1
    [[ ! -f $meta/pid ]] || alive "$(<"$meta/pid")"
}
unit_exec() {
    local line
    local -a words
    if ! line=$(grep -m1 "^$1=" "$template"); then
        if [[ $1 == ExecStart || ! -r $template ]]; then
            echo "missing $1 in $template" >&2
            return 1
        fi
        return 0
    fi
    line=${line#*=}; line=${line//%i/$instance}
    read -ra words <<< "$line"
    case ${words[0]} in
        /usr/local/bin/meshgate) words[0]=$TRIAL_NODE ;;
        /usr/local/bin/meshgate-engine) words[0]=$TRIAL_ENGINE ;;
        /usr/local/lib/meshgate/meshgate-kernel) ;;
        *) echo "unsupported unit command: ${words[0]}" >&2; return 1 ;;
    esac
    if [[ $2 == background ]]; then
        "${words[@]}" </dev/null >> "$log" 2>&1 9>&- &
        printf '%s\n' "$!" > "$meta/pid"
    else
        "${words[@]}" >> "$log" 2>&1 9>&-
    fi
}
start_unit() {
    active && return 0
    trace unit.start.begin "$unit"
    printf '\n%s start %s\n' "$EPOCHREALTIME" "$unit" >> "$log"
    unit_exec ExecStartPre foreground || { tail -n 12 "$log" >&2; return 1; }
    unit_exec ExecStart "$kind" || { tail -n 12 "$log" >&2; return 1; }
    printf '%s\n' "$EPOCHREALTIME" > "$meta/active"
    trace unit.start.end "$unit"
}
stop_unit() {
    [[ -f $meta/active ]] || return 0
    local pid i
    trace unit.stop.begin "$unit"
    if [[ -f $meta/pid ]]; then
        pid=$(<"$meta/pid")
        if alive "$pid"; then
            kill -TERM "$pid"
            for ((i=0; i<300; i++)); do alive "$pid" || break; sleep .1; done
            if alive "$pid"; then kill -KILL "$pid"; fi
        fi
    fi
    unit_exec ExecStop foreground || { tail -n 12 "$log" >&2; return 1; }
    unit_exec ExecStopPost foreground || { tail -n 12 "$log" >&2; return 1; }
    rm -f -- "$meta/active" "$meta/pid"
    trace unit.stop.end "$unit"
}

rc=0
for unit in "${units[@]}"; do
    instance=; kind=background
    if [[ $unit =~ ^(meshgate|meshgate-engine)@([a-zA-Z0-9_-]+)[.]service$ ]]; then
        base=${BASH_REMATCH[1]}; instance=${BASH_REMATCH[2]}
        template=$TRIAL_UNITS/$base@.service
        if [[ $base == meshgate ]]; then kind=foreground; fi
    elif [[ $unit == meshgate-agent.service || $unit == meshgate-node.service ]]; then
        template=$TRIAL_UNITS/$unit
    else
        echo "unsupported trial unit: $unit" >&2; exit 1
    fi
    meta=/run/trial/units/$unit; log=$TRIAL_LOGS/$unit.log
    mkdir -p -- "$meta"
    # Subsequent foreground or background unit payloads do not inherit this lock.
    exec 9>"$meta/lock"; flock 9
    case $verb in
        start) start_unit || rc=1 ;;
        stop) stop_unit || rc=1 ;;
        restart) if ! stop_unit || ! start_unit; then rc=1; fi ;;
        enable) touch "$meta/enabled"; if ((now)); then start_unit || rc=1; fi ;;
        disable) rm -f -- "$meta/enabled"; if ((now)); then stop_unit || rc=1; fi ;;
        reset-failed) ;;
        is-enabled) if [[ -f $meta/enabled ]]; then echo enabled; else echo disabled; rc=1; fi ;;
        is-active)
            if active; then state=active; else state=inactive; rc=3; fi
            if ((!quiet)); then echo "$state"; fi
            ;;
        show)
            if active; then state=active; else state=inactive; fi
            for field in "${fields[@]}"; do
                case $field in
                    Id) output=$unit ;;
                    ActiveState) output=$state ;;
                    InvocationID) output=; if [[ -f $meta/active ]]; then output=$(<"$meta/active"); fi ;;
                    ActiveEnterTimestamp) output= ;;
                    ActiveEnterTimestampMonotonic) output=0 ;;
                    *) rc=1; continue ;;
                esac
                if ((!value)); then printf '%s=' "$field"; fi
                printf '%s\n' "$output"
            done
            echo
            ;;
        *) echo "unsupported trial systemctl verb: $verb" >&2; exit 1 ;;
    esac
    exec 9>&-
done
exit "$rc"
