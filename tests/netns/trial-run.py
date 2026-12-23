#!/usr/bin/env python3
"""Functional QA with real binaries and disposable Linux namespaces."""
import argparse
import difflib
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import tempfile
import threading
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
    p.add_argument("--kharej-node", type=Path, help="override node binary on Kharej for compatibility checks")
    p.add_argument("--engine", type=Path, required=True)
    p.add_argument("--assets", type=Path, default=HERE.parent.parent,
                   help="source tree for node's systemd units and kernel helper")
    p.add_argument("--out", type=Path, required=True, help="existing directory for private run logs")
    p.add_argument("--profile", choices=("bare", "2g", "2g-80ms", "100m"), default="bare")
    p.add_argument("--methods", default="gre,vxlan,geneve,wireguard,ipip,tcp,ws,udp",
                   help="comma-separated; empty leaves selection to the CLI")
    p.add_argument("--cpus", help="comma-separated Linux logical CPU IDs; limits affinity")
    p.add_argument("--min-live", type=int, default=1, help="trial pairs with real units active before fault")
    p.add_argument("--resources", action="store_true", help="sample main process RSS, threads and socket FDs")
    p.add_argument("--owner", action="store_true", help="keep a real independent VXLAN path passing traffic")
    p.add_argument("--allow-method-failures", action="store_true", help="offline default shortlist may contain unavailable methods")
    p.add_argument("--reference-streams", type=int, default=4, help="iperf3 TCP stream count")
    p.add_argument("--reference-gre-only", action="store_true", help="skip plain veth reference")
    p.add_argument("--browser", type=Path, help="run this Playwright script instead of starting from CLI")
    p.add_argument("--timeout", type=int, default=900, help="trial timeout in seconds")
    p.add_argument("--scenario", choices=("normal", "stop", "ctrl-c", "hub-term", "hub-kill",
                                         "node-restart", "fail-method", "leak", "reference", "validate",
                                         "refuse"), default="normal")
    p.add_argument("flags", nargs=argparse.REMAINDER, help="extra test arguments, after --")
    a = p.parse_args()
    if a.flags[:1] == ["--"]:
        a.flags.pop(0)
    if a.timeout <= 0:
        p.error("--timeout must be positive")
    if a.scenario == "fail-method" and "gre" not in a.methods.split(","):
        p.error("--scenario fail-method requires gre in --methods")
    if a.min_live < 1:
        p.error("--min-live must be positive")
    for key in ("hub", "node", "kharej_node", "engine", "assets", "out", "browser"):
        if getattr(a, key) is None:
            continue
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
                f"TRIAL_NODE={self.node_binary(side)}", f"TRIAL_ENGINE={self.a.engine}",
                f"TRIAL_UNITS={self.a.assets / 'systemd'}", "MESHGATE_STORE=/etc/meshgate",
                "MESHGATE_HUB_DIR=/etc/meshgate-hub", "CT_DIR=/etc/meshgate", *cmd]

    def node_binary(self, side):
        return (self.a.kharej_node or self.a.node) if side == "kharej" else self.a.node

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
                          "tbf", "rate", "100mbit" if self.a.profile == "100m" else "2gbit",
                          "burst", "256kb", "latency", "100ms")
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
        return self.spawn(self.side(side, self.node_binary(side), "node", "run"), f"{side}/node{suffix}.log")

    def online(self):
        def ready():
            nodes = self.cli_json("servers", "-json") or []
            return {n["name"] for n in nodes if n["online"]} == set(IP)
        eventually(ready, 40, "both nodes online")

    def enroll(self):
        nodes = {}
        for side, address in IP.items():
            token = self.cli("join", "-raw").strip()
            self.call(side, self.node_binary(side), "node", "join", token, "-name", side, "-ip", address, "-no-service")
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

    def unit_events(self, side):
        for line in (self.logs / side / "events.tsv").read_text().splitlines():
            fields = line.split("\t", 2)
            if len(fields) != 3:
                continue  # in-progress append while waiting for the trigger
            stamp, event, unit = fields
            if not (unit.startswith(("meshgate@tr-", "meshgate-engine@tr-", "meshgate@trial", "meshgate-engine@trial"))
                    and unit.endswith(".service") and event in {"unit.start.end", "unit.stop.begin"}):
                continue
            name = unit.split("@", 1)[1][:-len(".service")]
            yield stamp, side, name, event == "unit.start.end"

    def live_pairs(self):
        active = {side: set() for side in IP}
        for _, side, name, started in sorted(e for side in IP for e in self.unit_events(side)):
            if started:
                active[side].add(name)
            else:
                active[side].discard(name)
            yield len(active["iran"] & active["kharej"])

    def sample_resources(self, stop, processes):
        peaks = {name: {"rss_kib": 0, "threads": 0, "socket_fds": 0} for name in processes}
        samples = 0
        while not stop.is_set():
            for name, process in processes.items():
                proc = Path(f"/proc/{process.pid}")
                try:
                    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
                    sockets = 0
                    for fd in (proc / "fd").iterdir():
                        try:
                            sockets += os.readlink(fd).startswith("socket:[")
                        except FileNotFoundError:
                            pass
                    for key, value in (("rss_kib", int(status.get("VmRSS", "0").split()[0])),
                                       ("threads", int(status["Threads"])), ("socket_fds", sockets)):
                        peaks[name][key] = max(peaks[name][key], value)
                except (FileNotFoundError, ProcessLookupError):
                    continue
            samples += 1
            stop.wait(0.1)
        (self.logs / "resources.json").write_text(json.dumps({"samples": samples, "peaks": peaks}) + "\n")

    def validation(self):
        bad = (("-methods", "nonexistent-qa", "unknown method", "valid methods:"),
               ("-preset", "nonexistent-qa", "unknown preset", "valid presets:"))
        for flag, value, error, valid in bad:
            proc = sp.run(self.side("iran", self.a.hub, "test", "-iran", "iran", "-kharej", "kharej",
                                    flag, value), env=self.env, capture_output=True, text=True, timeout=15)
            message = proc.stdout + proc.stderr
            self.check(proc.returncode == 1 and error in message and valid in message,
                       f"CLI {flag} {value}", f"exit={proc.returncode}; {message.strip()}")
        self.check(not self.status(), "invalid input did not start a job")

    def owner(self):
        self.cli("tunnel", "create", "qa-owner", "-iran", "iran", "-kharej", "kharej",
                 "-method", "vxlan", "-ports", "41080")
        return self.owner_flow()

    def owner_flow(self):
        [link] = json.loads(self.call("kharej", "ip", "-j", "link", "show", "type", "vxlan"))
        [interface] = json.loads(self.call("kharej", "ip", "-j", "-4", "addr", "show", "dev", link["ifname"]))
        [address] = interface["addr_info"]
        self.owner_peer = address["local"]
        self.spawn(self.side("kharej", "iperf3", "-s", "-B", self.owner_peer, "-p", "41080", "--forceflush"),
                   "owner-server.log")
        [iran] = json.loads(self.call("iran", "ip", "-j", "-4", "addr", "show", "dev", link["ifname"]))
        [local] = iran["addr_info"]
        # The private agent reconciles the owner bench and relay listeners
        # asynchronously. Baseline those real sockets, don't ignore them.
        def listeners(side, addr):
            return {line.split()[3].rsplit(":", 1)[1] for line in self.call(side, "ss", "-H", "-ltn").splitlines()
                    if line.split()[3].startswith(addr + ":")}
        eventually(lambda: "7719" in listeners("iran", local["local"])
                   and len(listeners("kharej", self.owner_peer)) >= 3, 10, "owner receiver and agent listeners")
        self.owner_transfer(2)
        self.owner_before = (self.logs / "owner-server.log").stat().st_size
        return self.spawn(self.side("iran", "iperf3", "-c", self.owner_peer, "-p", "41080",
                                    "-b", "1M", "-l", "16K", "-t", str(min(900, self.a.timeout + 30)), "-i", "1",
                                    "--forceflush"), "owner-flow.log")

    def owner_transfer(self, seconds):
        data = json.loads(self.call("iran", "iperf3", "-c", self.owner_peer, "-p", "41080", "-b", "1M",
                                    "-t", str(seconds), "-J"))
        moved = data["end"]["sum_received"]["bytes"]
        self.check(moved > 0, "owner tunnel receiver bytes", str(moved))

    def browser(self):
        cmd = self.side("iran", *(f"{name}={os.environ[name]}" for name in ("PLAYWRIGHT_PATH", "CHROMIUM_PATH")),
                        "node", self.a.browser, f"https://{IP['iran']}:{HUB_PORT}", self.logs)
        browser = self.spawn(cmd, "browser.log")
        browser.wait(timeout=self.a.timeout)
        print((self.logs / "browser.log").read_text(), end="", flush=True)
        self.check(browser.returncode == 0, "real Playwright dashboard")

    def refusal(self, cli):
        hint = "meshgate-hub server update -all"
        nodes = self.cli_json("servers", "-json")
        blocked = {n["name"] for n in nodes if n.get("cannot_test")}
        self.check(bool(blocked), "old servers are marked cannot_test", ",".join(sorted(blocked)))
        req = json.dumps({n["name"]: n["id"] for n in nodes})
        for path in ("/api/trial/estimate", "/api/trial", "/trial"):
            output = self.call("iran", "curl", "--silent", "--show-error", "--unix-socket", "/etc/meshgate-hub/admin.sock",
                               "-H", "Content-Type: application/json", "-d", req, "-w", "\n%{http_code}",
                               f"http://localhost{path}")
            body, code = output.rsplit("\n", 1)
            self.check(code == "409" and hint in body, f"legacy {path}", f"HTTP {code}")
        message = (self.logs / "cli.log.err").read_text()
        self.check(cli.returncode == 1 and hint in message and not self.status()
                   and not any(tuple(self.unit_events(side)) for side in IP),
                   "legacy request refused before setup", f"exit={cli.returncode}; {message.strip()}")
        # These sandbox hubs were built without an update bundle, so this
        # proves selection/reachability without ever running an installer.
        output = self.cli("server", "update", "-all", "-no-wait")
        targeted = {name for name in IP if f"{name}: this hub has no update package" in output}
        self.check(targeted == blocked and bool(targeted), "local update-all targeted only old nodes",
                   ",".join(sorted(targeted)))

    def test(self, hub, nodes):
        scenario = self.a.scenario
        flags = ["-methods", self.a.methods] if self.a.methods else []
        started = time.monotonic()
        cli = self.spawn(self.side("iran", self.a.hub, "test", "-iran", "iran", "-kharej", "kharej",
                                   *flags, *self.a.flags), "cli.log", split=True)
        if scenario not in {"normal", "fail-method", "refuse"}:
            # Trigger only after real tunnel units have started on both sides.
            def active():
                if cli.poll() is not None:
                    raise RuntimeError("CLI exited before fault trigger; see cli.log")
                live = list(self.live_pairs())
                return live[-1] if live and live[-1] >= self.a.min_live else None
            count = eventually(active, min(30, self.a.timeout), "live trial pairs on both nodes", 0.05)
            self.check(True, "live tunnel pairs before intervention", str(count))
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
        if scenario == "refuse":
            self.refusal(cli)
            return
        if scenario not in {"hub-term", "hub-kill"}:
            final = eventually(lambda: (v := self.status()) and not v["running"] and v,
                               self.a.timeout, "trial result")
            (self.logs / "trial.json").write_text(json.dumps(final, indent=2) + "\n")
            if scenario in {"normal", "ctrl-c"}:
                self.check(cli.returncode == 0 and not final.get("error"), "trial completed", final.get("error", ""))
                rows = final.get("results") or []
                expected = self.a.methods.split(",") if self.a.methods else None
                found = [row["method"] for row in rows]
                self.check(sorted(found) == sorted(expected) if expected is not None
                           else len(set(found)) == final["total"] == len(found) > 0,
                           "trial result coverage", ",".join(found))
                measured = 0
                for row in rows:
                    speed = row.get("speed") or {}
                    passed = (row["ok"] and speed.get("measured") is True
                              and speed.get("up_mbps", 0) > 0 and speed.get("down_mbps", 0) > 0)
                    measured += passed
                    detail = (f"{row['seconds']:.6f}s, {speed.get('up_mbps', '-')} / {speed.get('down_mbps', '-')} Mbps; "
                              + (row.get("error") or speed.get("error") or ""))
                    if self.a.allow_method_failures and not passed and not row.get("leftover"):
                        print(f"UNMEASURED method {row['method']}: {detail}", flush=True)
                    else:
                        self.check(not row.get("leftover") and passed, f"method {row['method']}", detail)
                if self.a.allow_method_failures:
                    self.check(measured > 0, "default trial completed with real transfers", f"{measured}/{len(rows)}")
            elif scenario == "fail-method":
                rows = {r["method"]: r for r in final.get("results") or []}
                gre = rows.get("gre", {})
                ok = sorted(rows) == sorted(self.a.methods.split(",")) and gre and not gre["ok"] and not any(
                    r.get("leftover") or (name != "gre" and not r["ok"]) for name, r in rows.items())
                self.check(ok, "blocked GRE fails while other methods complete", gre.get("error", ""))
            elif scenario == "stop":
                rows = final.get("results") or []
                finished_normally = len(rows) == final["total"] and all(
                    row["ok"] and (row.get("speed") or {}).get("measured") for row in rows)
                self.check(not finished_normally, "trial stopped before normal completion", final.get("error", ""))
            else:
                self.check(True, "trial ended after intervention", final.get("error", ""))
        (self.logs / "wall.json").write_text(json.dumps({"cli_seconds": cli_elapsed}) + "\n")
        if self.a.min_live > 1:
            peak = max(self.live_pairs(), default=0)
            self.check(peak >= self.a.min_live, "peak simultaneous live trial pairs", str(peak))
        print(f"TIME CLI {cli_elapsed:.6f}s", flush=True)

    def reference(self):
        profiles = [("gre", "198.51.100.2")]
        if not self.a.reference_gre_only:
            profiles.insert(0, ("veth", IP["kharej"]))
        for mode, target in profiles:
            if mode == "gre":
                for side, peer, addr in (("iran", "kharej", "198.51.100.1"),
                                         ("kharej", "iran", "198.51.100.2")):
                    self.call(side, "ip", "tunnel", "add", "refgre", "mode", "gre", "local", IP[side], "remote", IP[peer])
                    self.call(side, "ip", "addr", "add", addr + "/30", "dev", "refgre")
                    self.call(side, "ip", "link", "set", "refgre", "up")
            server = self.spawn(self.side("kharej", "iperf3", "-s", "-B", target), f"iperf-{mode}-server.log")
            eventually(lambda: ":5201 " in self.call("kharej", "ss", "-H", "-ltn"), 5, "iperf3 listener")
            for direction, flags in (("up", []), ("down", ["-R"])):
                output = self.call("iran", "iperf3", "-c", target, "-P", str(self.a.reference_streams),
                                   "-t", "5", "-J", *flags)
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
        owner = t.owner() if a.owner else None
        before = t.snapshot()
        stop = threading.Event()
        sampler = None
        if a.resources:
            sampler = threading.Thread(target=t.sample_resources, args=(stop, {"hub": hub, **nodes}))
            sampler.start()
        try:
            if a.scenario == "validate":
                t.validation()
            elif a.browser:
                t.browser()
            else:
                t.test(hub, nodes)
        finally:
            stop.set()
            if sampler:
                sampler.join()
            try:
                t.leftovers(before)
            finally:
                if owner:
                    with (t.logs / "owner-server.log").open("rb") as fd:
                        fd.seek(t.owner_before)
                        intervals = re.findall(rb"^\[\s*\d+\]\s+\d+\.\d+-\d+\.\d+\s+sec\s+([\d.]+)\s+\S*Bytes?\s+", fd.read(), re.M)
                    samples = sum(float(n) > 0 for n in intervals)
                    t.check(owner.poll() is None and samples == len(intervals) > 0, "owner stream survived trial",
                            f"{samples}/{len(intervals)} positive receiver intervals")
                    owner.terminate()
                    owner.wait(timeout=5)
                    t.owner_transfer(2)
        return int(t.failed)
    t.leftovers(before, settle=0)
    return int(t.failed)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, sp.TimeoutExpired) as exc:
        print(f"FAIL harness: {exc}", flush=True)
        raise SystemExit(1) from None
