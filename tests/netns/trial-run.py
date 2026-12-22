#!/usr/bin/env python3
"""Functional QA with real binaries and disposable Linux namespaces."""
import argparse
import difflib
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import tempfile
import time

HERE = Path(__file__).resolve().parent
IP = {"iran": "192.0.2.1", "kharej": "192.0.2.2"}
HUB_PORT = "8443"
FALLBACKS = {"gre0", "gretap0", "erspan0", "ip6tnl0", "ip6gre0", "tunl0", "sit0",
             "ip_vti0", "ip6_vti0", "ip6erspan0"}
CATEGORIES = ("interfaces", "routes", "iptables4", "iptables6", "xfrm-state",
              "xfrm-policy", "listeners", "store", "tunnel-files")
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hub", type=Path, required=True)
    p.add_argument("--node", type=Path, required=True)
    p.add_argument("--engine", type=Path, required=True)
    p.add_argument("--assets", type=Path, default=HERE.parent.parent,
                   help="source tree for node's systemd units and kernel helper")
    p.add_argument("--out", type=Path, required=True, help="existing directory for private run logs")
    p.add_argument("--profile", choices=("bare", "2g", "2g-80ms"), default="bare")
    p.add_argument("--methods", default="gre,vxlan,geneve,wireguard,ipip,tcp,ws,udp",
                   help="comma-separated; empty leaves selection to the CLI")
    p.add_argument("--cpus", help="comma-separated Linux logical CPU IDs; limits affinity")
    p.add_argument("--timeout", type=int, default=900, help="trial timeout in seconds")
    p.add_argument("--scenario", choices=("normal", "stop", "ctrl-c", "hub-term", "hub-kill",
                                         "node-restart", "fail-method", "leak", "reference"), default="normal")
    p.add_argument("flags", nargs=argparse.REMAINDER, help="extra test arguments, after --")
    a = p.parse_args()
    if a.flags[:1] == ["--"]:
        a.flags.pop(0)
    if a.timeout <= 0:
        p.error("--timeout must be positive")
    if a.scenario == "fail-method" and a.methods != "gre":
        p.error("--scenario fail-method requires --methods gre")
    for key in ("hub", "node", "engine", "assets", "out"):
        path = getattr(a, key).resolve(strict=True)
        if any(path.is_relative_to(base) for base in ("/etc", "/run", "/tmp", "/var", "/usr/local/lib", "/sys", "/proc")):
            p.error(f"--{key} must remain visible after sandbox mounts: {path}")
        setattr(a, key, path)
    return a


def run(cmd, **kw):
    r = sp.run(cmd, text=True, capture_output=True, timeout=kw.pop("timeout", 35), **kw)
    if r.returncode:
        raise RuntimeError(f"{Path(cmd[0]).name}: exit {r.returncode}: {r.stderr.strip()[:500]}")
    return r.stdout


def links():
    return json.loads(run(["ip", "-j", "link", "show"]))


def ns(kind):
    return os.readlink(f"/proc/self/ns/{kind}")


def isolated():
    if os.getuid() != 0 or os.getpid() != 1 or any(
            not os.environ.get(f"TRIAL_ORIGINAL_{kind.upper()}") or
            ns(kind) == os.environ[f"TRIAL_ORIGINAL_{kind.upper()}"] for kind in ("net", "mnt")):
        raise RuntimeError("refusing to run outside a fresh PID, network and mount namespace")
    if any(link["ifname"] not in FALLBACKS | {"lo"} or "UP" in link["flags"] for link in links()):
        raise RuntimeError("unexpected interface in fresh namespace")


def eventually(fn, seconds, description, interval=0.15):
    until = time.monotonic() + seconds
    while True:
        result = fn()
        if result:
            return result
        if time.monotonic() >= until:
            raise RuntimeError(f"timed out: {description}")
        time.sleep(interval)


class Trial:
    def __init__(self, a):
        self.a = a
        self.logs = Path(tempfile.mkdtemp(prefix=f"trial-{a.profile}-{a.scenario}-", dir=a.out))
        self.keepers = {}
        self.failed = False
        self.env = {"PATH": PATH, "LC_ALL": "C", "HOME": "/run", "TMPDIR": "/tmp",
                    "TRIAL_PARENT_NET": ns("net"), "TRIAL_PARENT_MNT": ns("mnt"),
                    **{k: os.environ[k] for k in ("TRIAL_ORIGINAL_NET", "TRIAL_ORIGINAL_MNT")}}
        print(f"LOG {self.logs}", flush=True)

    def check(self, ok, label, detail=""):
        self.failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'} {label}{': ' + detail if detail else ''}", flush=True)

    def side(self, side, *cmd):
        return ["nsenter", "-t", str(self.keepers[side].pid), "-m", "-n", "--", "env",
                f"PATH=/run/trial/bin:{PATH}", f"TRIAL_LOGS={self.logs / side}",
                f"TRIAL_NODE={self.a.node}", f"TRIAL_ENGINE={self.a.engine}",
                f"TRIAL_UNITS={self.a.assets / 'systemd'}", "MESHGATE_STORE=/etc/meshgate",
                "MESHGATE_HUB_DIR=/etc/meshgate-hub", "CT_DIR=/etc/meshgate", *cmd]

    def call(self, side, *cmd, **kw):
        return run(self.side(side, *cmd), env=self.env, **kw)

    def spawn(self, cmd, log, *, split=False):
        with (self.logs / log).open("w") as fd:
            if split:
                with (self.logs / (log + ".err")).open("w") as err:
                    return sp.Popen(cmd, stdin=sp.DEVNULL, stdout=fd, stderr=err, env=self.env,
                                    start_new_session=True)
            return sp.Popen(cmd, stdin=sp.DEVNULL, stdout=fd, stderr=sp.STDOUT, env=self.env,
                            start_new_session=True)

    def network(self):
        if self.a.cpus:
            requested = {int(cpu) for cpu in self.a.cpus.split(",")}
            os.sched_setaffinity(0, requested)
            visible = os.sched_getaffinity(0)
            self.check(visible == requested, "CPU affinity", ",".join(map(str, sorted(visible))))
        for side in IP:
            logs = self.logs / side
            logs.mkdir()
            self.keepers[side] = self.spawn(
                ["unshare", "--net", "--mount", "--propagation", "private", "--", "bash",
                 HERE / "trial-side.sh", logs, self.a.assets / "scripts/meshgate-kernel.sh",
                 HERE / "trial-systemctl.sh"], f"{side}/namespace.log")
            def ready():
                if self.keepers[side].poll() is not None:
                    raise RuntimeError(f"{side} namespace exited; see namespace.log")
                return (logs / "ready").exists()
            eventually(ready, 10, f"{side} namespace")
        for kind in ("net", "mnt"):
            scopes = {os.readlink(f"/proc/{p.pid}/ns/{kind}") for p in self.keepers.values()}
            if len(scopes | {ns(kind), self.env[f"TRIAL_ORIGINAL_{kind.upper()}"]}) != 4:
                raise RuntimeError(f"inadequate {kind} isolation")
        run(["ip", "link", "add", "side-i", "type", "veth", "peer", "name", "side-k"])
        for (side, address), dev in zip(IP.items(), ("side-i", "side-k")):
            run(["ip", "link", "set", dev, "netns", str(self.keepers[side].pid)])
            self.call(side, "ip", "link", "set", dev, "name", "underlay")
            self.call(side, "ip", "addr", "add", address + "/30", "dev", "underlay")
            self.call(side, "ip", "link", "set", "lo", "up")
            self.call(side, "ip", "link", "set", "underlay", "up")
            if self.a.profile != "bare":
                self.call(side, "tc", "qdisc", "add", "dev", "underlay", "root", "handle", "1:",
                          "tbf", "rate", "2gbit", "burst", "256kb", "latency", "100ms")
                if self.a.profile == "2g-80ms":
                    self.call(side, "tc", "qdisc", "add", "dev", "underlay", "parent", "1:1",
                              "handle", "10:", "netem", "limit", "20000", "delay", "40ms")
            (self.logs / side / "tc.txt").write_text(self.call(side, "tc", "-s", "qdisc", "show"))
        ping = self.call("iran", "ping", "-n", "-q", "-c", "3", "-W", "2", IP["kharej"])
        (self.logs / "underlay-ping.txt").write_text(ping)
        self.check(True, "isolated nodes and underlay", ping.strip().splitlines()[-1])

    def start_hub(self, log="hub.log"):
        hub = self.spawn(self.side("iran", self.a.hub, "-listen", ":" + HUB_PORT, "-public", IP["iran"],
                                   "-public-cert=false"), log)
        def ready():
            if hub.poll() is not None:
                raise RuntimeError(f"hub exited, see {log}")
            return self.cli_json("servers", "-json") is not None
        eventually(ready, 15, "hub admin socket")
        return hub

    def cli(self, *cmd, **kw):
        return self.call("iran", self.a.hub, *cmd, **kw)

    def cli_json(self, *cmd):
        r = sp.run(self.side("iran", self.a.hub, *cmd), env=self.env, capture_output=True,
                   text=True, timeout=8)
        if r.returncode == 0:
            obj = json.loads(r.stdout)
            return [] if cmd[0] == "servers" and obj is None else obj
        return None

    def node(self, side, suffix=""):
        return self.spawn(self.side(side, self.a.node, "node", "run"), f"{side}/node{suffix}.log")

    def online(self):
        def ready():
            nodes = self.cli_json("servers", "-json") or []
            return {n["name"] for n in nodes if n["online"]} == set(IP)
        eventually(ready, 40, "both nodes online")

    def enroll(self):
        nodes = {}
        for side, address in IP.items():
            token = self.cli("join", "-raw").strip()
            self.call(side, self.a.node, "node", "join", token, "-name", side, "-ip", address, "-no-service")
            self.call(side, "systemctl", "start", "meshgate-agent.service")
            nodes[side] = self.node(side)
        self.online()
        self.check(True, "real hub and two enrolled nodes online")
        return nodes

    def snapshot(self):
        snapshots = {}
        for side in IP:
            def cmd(*argv):
                return self.call(side, *argv)
            interface = []
            for link in json.loads(cmd("ip", "-j", "link", "show")):
                if link["ifname"] not in FALLBACKS or "UP" in link["flags"]:
                    interface.append([link["ifname"], link["mtu"], sorted(link["flags"])])
            routes = []
            for family in ("-4", "-6"):
                for route in json.loads(cmd("ip", family, "-j", "route", "show", "table", "all")):
                    route.pop("expires", None)
                    routes.append(json.dumps(route, sort_keys=True))
            firewall = []
            for ipt in ("iptables", "ip6tables"):
                firewall.append([table + " " + rule for table in ("filter", "nat", "mangle", "raw", "security")
                                 for rule in cmd(ipt, "-w", "5", "-t", table, "-S").splitlines()])
            # Strip queue depths and the intentionally stopped hub's own
            # management listener, not either node's service or tunnel ports.
            listeners = []
            for line in cmd("ss", "-H", "-lntu").splitlines():
                cols = line.split()
                if (self.a.scenario in {"hub-term", "hub-kill"} and side == "iran"
                        and cols[0] == "tcp" and cols[4] == "*:" + HUB_PORT):
                    continue
                listeners.append(" ".join(cols[:2] + cols[4:6]))
            files = cmd("find", "/etc/meshgate", "-maxdepth", "1", "-type", "f", "-printf", "%f\\n").splitlines()
            store = []
            if "state.json" in files:
                store = json.loads(cmd("cat", "/etc/meshgate/state.json")).get("tunnels") or []
            if sp.run(self.side(side, "test", "-d", "/etc/meshgate/tunnels"), env=self.env).returncode == 0:
                tunnel_files = cmd("find", "/etc/meshgate/tunnels", "-maxdepth", "1", "-name", "*.env",
                                   "-printf", "%f\\n").splitlines()
            else:
                tunnel_files = []
            snapshots[side] = dict(zip(CATEGORIES, (
                sorted(interface), sorted(routes), *firewall, cmd("ip", "xfrm", "state").splitlines(),
                cmd("ip", "xfrm", "policy").splitlines(), sorted(listeners), store, sorted(tunnel_files))))
        return snapshots

    def leftovers(self, before, settle=15):
        deadline = time.monotonic() + settle
        while True:
            after = self.snapshot()
            if before == after or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        for label, snap in (("before", before), ("after", after)):
            (self.logs / f"{label}.json").write_text(json.dumps(snap, indent=2) + "\n")
        for side in IP:
            for field in CATEGORIES:
                a = before[side][field]; b = after[side][field]
                self.check(a == b, f"{side} leftovers {field}", "" if a == b else "see before.json / after.json")
                if a != b and field not in {"xfrm-state", "store"}:  # raw snapshots may contain test-only keys
                    for line in difflib.unified_diff([str(x) for x in a], [str(x) for x in b], n=1):
                        print(line)

    def status(self):
        return self.cli_json("test", "status", "-json") or {}

    def test(self, hub, nodes):
        scenario = self.a.scenario
        flags = ["-methods", self.a.methods] if self.a.methods else []
        started = time.monotonic()
        cli = self.spawn(self.side("iran", self.a.hub, "test", "-iran", "iran", "-kharej", "kharej",
                                   *flags, *self.a.flags), "cli.log", split=True)
        if scenario not in {"normal", "fail-method"}:
            # Trigger only after real tunnel units have started on both sides.
            def active():
                if cli.poll() is not None:
                    raise RuntimeError("CLI exited before fault trigger; see cli.log")
                return all(any(f"unit.start.end\t{prefix}@" in (self.logs / side / "events.tsv").read_text()
                               for prefix in ("meshgate", "meshgate-engine")) for side in IP)
            eventually(active, min(30, self.a.timeout), "both trial unit starts", 0.05)
            if scenario == "stop":
                self.check(self.status().get("running") is True, "trial active before stop")
                self.cli("test", "stop")
            elif scenario == "ctrl-c":
                cli.send_signal(signal.SIGINT)
                cli.wait(timeout=10)
                self.check(cli.returncode == 0 and "Stopped watching" in (self.logs / "cli.log").read_text()
                           and self.status().get("running") is True, "Ctrl-C stops watching but not the trial")
            elif scenario in {"hub-term", "hub-kill"}:
                hub.send_signal(signal.SIGTERM if scenario == "hub-term" else signal.SIGKILL)
                hub.wait(timeout=40)
                self.check(hub.returncode == (0 if scenario == "hub-term" else -signal.SIGKILL), scenario)
            elif scenario == "node-restart":
                victim = nodes["kharej"]
                victim.kill()
                victim.wait(timeout=10)
                eventually(lambda: any(n["name"] == "kharej" and not n["online"]
                                       for n in self.cli_json("servers", "-json") or []),
                           15, "hub observes Kharej disconnect")
                replacement = self.node("kharej", "-restarted")
                self.online()
                self.check(victim.returncode == -signal.SIGKILL and replacement.poll() is None,
                           "node killed and restarted")
        cli.wait(timeout=self.a.timeout)
        cli_elapsed = time.monotonic() - started
        if scenario not in {"hub-term", "hub-kill"}:
            final = eventually(lambda: (v := self.status()) and not v["running"] and v,
                               self.a.timeout, "trial result")
            (self.logs / "trial.json").write_text(json.dumps(final, indent=2) + "\n")
            if scenario in {"normal", "ctrl-c"}:
                self.check(cli.returncode == 0 and not final.get("error"), "trial completed", final.get("error", ""))
                rows = final.get("results") or []
                expected = self.a.methods.split(",") if self.a.methods else None
                found = [row["method"] for row in rows]
                self.check(sorted(found) == sorted(expected) if expected is not None else bool(rows),
                           "trial result coverage", ",".join(found))
                for row in rows:
                    speed = row.get("speed") or {}
                    self.check(row["ok"] and not row.get("leftover") and speed.get("measured") is True
                               and speed.get("up_mbps", 0) > 0 and speed.get("down_mbps", 0) > 0,
                               f"method {row['method']}",
                               f"{row['seconds']:.6f}s, {speed.get('up_mbps', '-')} / {speed.get('down_mbps', '-')} Mbps; "
                               + (row.get("error") or speed.get("error") or ""))
            elif scenario == "fail-method":
                rows = final.get("results") or []
                ok = len(rows) == 1 and rows[0]["method"] == "gre" and not rows[0]["ok"] and not rows[0].get("leftover")
                self.check(ok, "blocked GRE fails the probe", rows[0].get("error", "") if rows else "no results")
            elif scenario == "stop":
                rows = final.get("results") or []
                finished_normally = len(rows) == final["total"] and all(
                    row["ok"] and (row.get("speed") or {}).get("measured") for row in rows)
                self.check(not finished_normally, "trial stopped before normal completion", final.get("error", ""))
            else:
                self.check(True, "trial ended after intervention", final.get("error", ""))
        (self.logs / "wall.json").write_text(json.dumps({"cli_seconds": cli_elapsed}) + "\n")
        print(f"TIME CLI {cli_elapsed:.6f}s", flush=True)

    def reference(self):
        for mode, target in (("veth", IP["kharej"]), ("gre", "198.51.100.2")):
            if mode == "gre":
                for side, peer, addr in (("iran", "kharej", "198.51.100.1"),
                                         ("kharej", "iran", "198.51.100.2")):
                    self.call(side, "ip", "tunnel", "add", "refgre", "mode", "gre", "local", IP[side], "remote", IP[peer])
                    self.call(side, "ip", "addr", "add", addr + "/30", "dev", "refgre")
                    self.call(side, "ip", "link", "set", "refgre", "up")
            server = self.spawn(self.side("kharej", "iperf3", "-s", "-B", target), f"iperf-{mode}-server.log")
            eventually(lambda: ":5201 " in self.call("kharej", "ss", "-H", "-ltn"), 5, "iperf3 listener")
            for direction, flags in (("up", []), ("down", ["-R"])):
                output = self.call("iran", "iperf3", "-c", target, "-P", "4", "-t", "5", "-J", *flags)
                (self.logs / f"iperf-{mode}-{direction}.json").write_text(output)
                rate = json.loads(output)["end"]["sum_received"]["bits_per_second"] / 1e6
                self.check(rate > 0, f"iperf3 {mode} {direction}", f"{rate:.2f} Mbps receiver")
            server.terminate()
            server.wait(timeout=5)
            if mode == "gre":
                for side in IP:
                    self.call(side, "ip", "link", "delete", "refgre")


def main():
    a = args()
    isolated()
    t = Trial(a)
    t.network()
    if a.scenario in {"leak", "reference"}:
        before = t.snapshot()
        if a.scenario == "leak":
            t.call("iran", "ip", "link", "add", "trial-leak", "type", "dummy")
            t.call("kharej", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "65432", "-j", "DROP")
        else:
            t.reference()
    else:
        hub = t.start_hub()
        nodes = t.enroll()
        if a.scenario == "fail-method":
            # GRE is IP protocol 47. The private /etc has no /etc/protocols.
            t.call("kharej", "iptables", "-I", "INPUT", "-p", "47", "-j", "DROP")
        before = t.snapshot()
        try:
            t.test(hub, nodes)
        finally:
            t.leftovers(before)
        return int(t.failed)
    t.leftovers(before, settle=0)
    return int(t.failed)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, sp.TimeoutExpired) as exc:
        print(f"FAIL harness: {exc}", flush=True)
        raise SystemExit(1) from None
