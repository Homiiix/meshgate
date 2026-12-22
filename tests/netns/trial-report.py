#!/usr/bin/env python3
"""Summarize serial baseline logs into Markdown without exposing test identities."""
import argparse
from datetime import datetime
from decimal import Decimal
from itertools import groupby
import json
from pathlib import Path
import re
from statistics import median


def timestamp(iso):
    seconds, fraction = iso.removesuffix("Z").split(".") if "." in iso else (iso.removesuffix("Z"), "0")
    return Decimal(int(datetime.fromisoformat(seconds + "+00:00").timestamp())) + Decimal("0." + fraction)


def phases(run, rows):
    pattern = re.compile(r"meshgate(?:-engine)?@([\w-]+)\.service$")
    events = {}
    for side in ("iran", "kharej"):
        for line in (run / side / "events.tsv").read_text().splitlines():
            at, event, unit = line.split("\t", 2)
            if (m := pattern.fullmatch(unit)) and event.startswith("unit."):
                events.setdefault(m[1], {}).setdefault(event, []).append(Decimal(at))
    order = sorted(events.values(), key=lambda e: min(e["unit.start.begin"]))
    if len(order) != len(rows):
        raise ValueError(f"cannot align serial attempts and unit events in {run.name}")
    for e, row in zip(order, rows):
        start = min(e["unit.start.begin"])
        ready = max(e["unit.start.end"])
        stop = min(e["unit.stop.begin"])
        done = max(e["unit.stop.end"])
        speed = row.get("speed", {}).get("at")
        if speed is None:
            yield start, ready, None, stop, done
        else:
            at = timestamp(speed)
            if not start <= ready <= at <= stop <= done:
                raise ValueError(f"out-of-order phases in {run.name}: {row['method']}")
            yield start, ready, at, stop, done


def show(dirs, mode):
    seen = set()
    for profile, group in groupby(dirs, key=lambda d: d.name.rsplit(f"-{mode}-", 1)[0].removeprefix("trial-")):
        group = list(group)
        if profile in seen or profile not in {"bare", "2g", "2g-80ms"} or len(group) != 3:
            raise ValueError(f"{profile}: expected exactly one consecutive group of 3 {mode} runs")
        seen.add(profile)
        print(f"\n### {profile}: {'MeshGate trial' if mode == 'normal' else 'iperf3 reference'}\n")
        if mode == "reference":
            print("| Run | RTT min / avg / max ms | veth up Mbps | veth down Mbps | GRE up Mbps | GRE down Mbps |\n|---:|---:|---:|---:|---:|---:|")
            for i, d in enumerate(group, 1):
                values = [json.loads((d / f"iperf-{link}-{direction}.json").read_text())["end"]["sum_received"]["bits_per_second"] / 1e6
                          for link in ("veth", "gre") for direction in ("up", "down")]
                ping = " / ".join((d / "underlay-ping.txt").read_text().splitlines()[-1].split(" = ")[1].split("/")[:3])
                print(f"| {i} | {ping} | " + " | ".join(f"{v:.3f}" for v in values) + " |")
            continue
        totals = []
        for i, d in enumerate(group, 1):
            trial = json.loads((d / "trial.json").read_text())
            rows = trial["results"]
            if [r["method"] for r in rows] != "gre vxlan geneve wireguard ipip tcp ws udp".split():
                raise ValueError(f"unexpected selection in {d.name}")
            dt = timestamp(trial["finished"]) - timestamp(trial["started"])
            totals.append(dt)
            wall = json.loads((d / "wall.json").read_text())["cli_seconds"]
            print(f"\n**Run {i}: hub {dt:.6f} s; CLI {wall:.6f} s.**\n")
            print("| Method | Attempt s | Up Mbps | Down Mbps | Setup s | Probe window s | Speed window s | Teardown s | Status |")
            print("|---|---:|---:|---:|---:|---:|---:|---:|---|")
            for r, (begin, ready, speed_at, stop, done) in zip(rows, phases(d, rows), strict=True):
                s = r.get("speed") or {}
                state = "FAIL" if not r["ok"] or r.get("leftover") else ("complete" if s.get("complete") else "incomplete")
                numbers = [r["seconds"], s.get("up_mbps"), s.get("down_mbps"), ready - begin,
                           speed_at - ready if speed_at else None, stop - speed_at if speed_at else None, done - stop]
                print(f"| {r['method']} | " + " | ".join(f"{n:.6f}" if n is not None else "—" for n in numbers) + f" | {state} |")
        print(f"\nMedian hub total: **{median(totals):.6f} s**.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trials", nargs="+", type=Path, default=[], help="3 per profile, in run order")
    p.add_argument("--references", nargs="+", type=Path, default=[], help="3 per profile, in run order")
    a = p.parse_args()
    if not (a.trials or a.references):
        p.error("provide --trials and/or --references")
    show(a.trials, "normal")
    show(a.references, "reference")


if __name__ == "__main__":
    main()
