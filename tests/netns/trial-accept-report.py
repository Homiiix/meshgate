#!/usr/bin/env python3
"""Summarize private trial evidence without printing addresses or keys."""
from datetime import datetime
from decimal import Decimal
from itertools import combinations
import json
from pathlib import Path
import re
from statistics import median
import sys

ROOT = Path(sys.argv[1])
BASE = {'bare': Decimal('51.247239743'), '2g': Decimal('56.838499320'),
        '2g-80ms': Decimal('81.104384002')}
DIRS = ('up', 'down')
PHASE = re.compile(r'trial: at=(\S+) slot=(\d+) pass=(\d+) method=(\S+) phase=(\S+) event=(start|end)')
WINDOW = re.compile(r'QA steady dir=(\S+) begin=(\S+) end=(\S+) last_sample=(\S+) bins=(\d+) bytes=(\d+) lost=(\d+)')


def load(p):
    return json.loads(p.read_text(), parse_float=Decimal)


def run(label):
    log = ROOT / (label + '.log')
    if log.exists():
        m = re.search(r'^LOG (.+)$', log.read_text(), re.M)
        if m and (p := Path(m[1])).is_dir():
            return p


def stamp(s):
    whole, frac = s.rstrip('Z').split('.')
    assert s.endswith('Z'), s
    return Decimal(int(datetime.fromisoformat(whole + '+00:00').timestamp())) + Decimal('0.' + frac)


def phases(p):
    starts, intervals = {}, []
    for t, slot, trial_pass, method, phase, event in PHASE.findall((p / 'hub.log').read_text()):
        key = (slot, trial_pass, method, phase)
        if event == 'start':
            assert key not in starts, key
            starts[key] = stamp(t)
        else:
            intervals.append((starts.pop(key), stamp(t), key))
    assert not starts, starts
    speed = [item for item in intervals if item[2][-1] == 'speed']
    overlaps = sum(min(a[1], b[1]) > max(a[0], b[0]) for a, b in combinations(intervals, 2)
                   if a[2][-1] == 'speed' or b[2][-1] == 'speed')
    work = [i for i in intervals if i[2][-1] in {'setup', 'probe'}]
    simultaneous = max(sum(a <= t < b for a, b, _ in work) for t, _, _ in work)
    return len(speed), overlaps, simultaneous


def trial(p):
    view = load(p / 'trial.json')
    return (view, stamp(view['finished']) - stamp(view['started']),
            {row['method']: row.get('speed', {}) for row in view['results']})


def group(labels):
    out = []
    for label in labels:
        p = run(label)
        if not p or not (p / 'trial.json').exists():
            print('not ready:', label)
            continue
        view, elapsed, rates = trial(p)
        cli = load(p / 'wall.json')['cli_seconds'] if (p / 'wall.json').exists() else '-'
        print(label, f"hub={elapsed} cli={cli} estimate={view.get('estimate_seconds')} "
                     f"C={view.get('concurrency')} rows={len(rates)} error={view.get('error', '')}")
        if PHASE.search((p / 'hub.log').read_text()):
            print('  speed intervals, speed overlaps, concurrent setup/probe:', phases(p))
        if (p / 'resources.json').exists():
            print('  resources', (p / 'resources.json').read_text().strip())
        out.append((elapsed, rates))
    return out


def performance():
    groups = {}
    for profile, base in BASE.items():
        data = group(f'quick-{profile}-{i}' for i in range(1, 4))
        groups[profile] = data
        if len(data) == 3:
            med = median(row[0] for row in data)
            print(f'{profile}: median {med:.9f}s / {base:.9f}s = {med/base*100:.6f}%')
        for i, (_, rates) in enumerate(data, 1):
            for label, streams in (('ref', 4), ('matched', 8)):
                p = run(f'{label}-{profile}-{i}')
                if not p or not (p / 'iperf-gre-down.json').exists():
                    continue
                pairs = []
                for d in DIRS:
                    ref = load(p / f'iperf-gre-{d}.json')['end']['sum_received']['bits_per_second'] / 1_000_000
                    actual = rates['gre'][d + '_mbps']
                    pairs.append(f'{d}: {actual:.3f}/{ref:.3f} ({(actual/ref-1)*100:+.4f}%)')
                rtt = (p / 'underlay-ping.txt').read_text().strip().splitlines()[-1].split(' = ')[-1]
                print(f'  GRE {i} Mbps; P={streams}, reference RTT {rtt}:', ', '.join(pairs))
    serial = group(f'serial-2g-{i}' for i in range(1, 4))
    parallel = groups['2g']
    if len(serial) == len(parallel) == 3:
        for method in serial[0][1]:
            for d in DIRS:
                a, b = [median(rates[method][d + '_mbps'] for _, rates in batch) for batch in (serial, parallel)]
                print(f'{method} {d}: C1 {a:.3f} C4 {b:.3f} change {(b/a-1)*100:+.4f}%')


def flow():
    group(['exact', 'auto', 'live-browser', 'preset-ports', 'old-hub', 'old-hub-eight', 'cpu-limit', 'path-limit'])
    for label in ('live-browser', 'cpu-limit', 'path-limit'):
        p = run(label)
        if p and (p / 'trial.json').exists():
            view, _, rates = trial(p)
            for method, speed in rates.items():
                print(label, method, {k: speed.get(k, False) for k in ('up_mbps', 'down_mbps', 'host_limited', 'host_limit_reason')})
            for d, begin, end, sample, bins, size, lost in WINDOW.findall((p / 'iran/node.log').read_text()):
                print(f'{label} {d} steady={stamp(end)-stamp(begin)}s covered={stamp(sample)>=stamp(end)} '
                      f'bins={bins} bytes={size} lost={lost}')
    for label in ('normal', 'stop', 'ctrl-c', 'hub-term', 'node-restart', 'fail-method'):
        log = ROOT / f'cleanup-{label}.log'
        if not log.exists():
            continue
        data = log.read_text()
        n = len(re.findall(r'^PASS \S+ leftovers ', data, re.M))
        evidence = re.findall(r'^(?:PASS|FAIL) (?:live tunnel pairs|peak simultaneous live trial pairs|owner stream).*$',
                              data, re.M)
        print(f'{label} snapshot matches={n}/18', '; '.join(evidence))
        if label == 'fail-method' and (p := run(f'cleanup-{label}')) and (p / 'trial.json').exists():
            [failed_at] = [stamp(t) for t, _, _, m, phase, event in PHASE.findall((p / 'hub.log').read_text())
                           if m == 'gre' and phase == 'probe' and event == 'end']
            live = []
            for side in ('iran', 'kharej'):
                names = set()
                for t, event, unit in re.findall(r'^([\d.]+)\t(unit\.(?:start\.end|stop\.begin))\t'
                                                r'meshgate(?:-engine)?@(tr-[^.]+)\.service$',
                                                (p / side / 'events.tsv').read_text(), re.M):
                    if Decimal(t) <= failed_at:
                        (names.add if event == 'unit.start.end' else names.discard)(unit)
                live.append(names)
            print('  pair units live at failed GRE probe end:', len(live[0] & live[1]))


if __name__ == '__main__':
    {'performance': performance, 'flow': flow}[sys.argv[2]]()
