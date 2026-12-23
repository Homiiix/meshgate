#!/usr/bin/env python3
"""Merged safe-edit regressions using real tunnel and owner traffic in netns."""
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("trial_run", Path(__file__).with_name("trial-run.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


class EditTrial(base.Trial):
    def api(self, method, path, body=None):
        data = [] if body is None else ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
        response = self.call("iran", "curl", "-sS", "--unix-socket", "/etc/meshgate-hub/admin.sock",
                             "-X", method, *data, "-w", "\n%{http_code}", f"http://localhost{path}", timeout=80)
        text, code = response.rsplit("\n", 1)
        return int(code), json.loads(text)

    def pair(self, name):
        code, state = self.api("GET", "/api/state")
        if code != 200:
            raise RuntimeError(f"hub state HTTP {code}")
        return next((p for p in (state["pairs"] or []) if p["name"] == name), {})

    def offline_or_owner_name(self, hub, nodes, case):
        if case == "owner-name":
            # Provisioned locally, not through the hub's reserved-name gate.
            fixture = Path(os.environ["TRIAL_OWNER_PAIR"])
            for side in base.IP:
                self.call(side, "install", "-m", "600", fixture / side / "state.json", "/etc/meshgate/state.json")
                self.call(side, "install", "-D", "-m", "600", fixture / side / "tunnels/trial.env",
                          "/etc/meshgate/tunnels/trial.env")
                self.call(side, self.node_binary(side), "up", "trial")
            flow = self.owner_flow()
            before = self.snapshot()
            self.check(not self.pair("trial"), "owner tunnel was not registered with hub")
            self.test(hub, nodes)
            self.check(not self.pair("trial"), "hub did not claim the owner's trial tunnel")
        else:
            flow = self.owner()
            before = self.snapshot()
            old = self.pair("qa-owner")
            path = "/api/pairs/" + old["id"]
            desired = {key: old[key] for key in ("name", "iran", "kharej", "ports")}
            desired["method"] = "gre"
            nodes["kharej"].terminate()
            nodes["kharej"].wait(timeout=10)
            base.eventually(lambda: any(n["name"] == "kharej" and not n["online"]
                                        for n in self.cli_json("servers", "-json") or []), 15, "offline node")
            for method, suffix, body in (("PUT", "", desired), ("POST", "/deploy", None),
                                          ("PUT", "/backup", {"backup_method": "geneve"})):
                code, response = self.api(method, path + suffix, body)
                self.check(code >= 400 and "offline" in response.get("error", ""),
                           f"{method} {suffix or 'edit'} refused offline", f"HTTP {code}")
                self.check(self.pair("qa-owner") == old, "offline refusal preserved owner pair")
        self.leftovers(before)
        self.check(flow.poll() is None, "owner stream still connected")
        if case == "owner-name":
            flow_log = (self.logs / "owner-server.log").read_bytes()[self.owner_before:]
            intervals = re.findall(rb"^\[\s*\d+\]\s+\d+\.\d+-\d+\.\d+\s+sec\s+([\d.]+)\s+\S*Bytes?\s+", flow_log, re.M)
            positive = sum(float(n) > 0 for n in intervals)
            self.check(positive == len(intervals) > 0, "owner receiver intervals", f"{positive}/{len(intervals)} positive")
        flow.terminate()
        flow.wait(timeout=5)
        self.owner_transfer(2)

    def restore_cases(self, hub, nodes, case):
        if case in {"offline", "owner-name"}:
            self.offline_or_owner_name(hub, nodes, case)
            return
        name = "qa-owner"
        flow = self.owner()
        old = self.pair(name)
        if not old.get("iran_tunnel") or not old.get("kharej_tunnel"):
            raise RuntimeError("initial owner tunnel not deployed on both nodes")
        path = "/api/pairs/" + old["id"]
        desired = {key: old[key] for key in ("name", "iran", "kharej", "ports")}
        desired["method"] = "gre"

        flow.terminate()
        flow.wait(timeout=5)
        # Deny only the candidate transport inside Kharej; VXLAN can still work.
        self.call("kharej", "iptables", "-I", "INPUT", "-p", "47", "-j", "DROP")
        if case == "overlap":
            cli = self.spawn(self.side("iran", self.a.hub, "test", "-iran", "iran", "-kharej", "kharej",
                                       "-methods", "tcp", "-mode", "deep", "-concurrency", "1"), "overlap.log")
            base.eventually(lambda: self.status().get("running") and any(self.live_pairs()),
                            30, "real tunnel deployed while a test is running")
        signal_time = case == "sigterm"
        code, _ = self.api("PUT", path + ("" if signal_time else "?wait=1"), desired)
        self.check(code == (202 if signal_time else 200), "edit accepted", f"HTTP {code}")
        if signal_time:
            base.eventually(lambda: self.pair(name).get("method") == "gre" and any(
                "UP" in link["flags"] for link in json.loads(self.call("kharej", "ip", "-j", "link", "show", "type", "gre"))),
                25, "active edit with candidate GRE interface", 0.05)
            hub.send_signal(signal.SIGTERM)
            hub.wait(timeout=105)
            self.check(hub.returncode == 0, "hub SIGTERM during edit", f"exit={hub.returncode}")
            # Verify working data plane before restarting the control plane.
            self.owner_transfer(2)
            self.start_hub("hub-restarted.log")
            self.online()
        restored = self.pair(name)
        self.check(all(restored.get(key) == old[key] for key in ("id", "name", "method", "ports"))
                   and restored.get("iran_tunnel") and restored.get("kharej_tunnel")
                   and "edit not applied" in restored.get("last_error", ""),
                   "failed edit restored old settings and deployment")
        if case == "overlap":
            self.check(self.status().get("running") is True, "edit restored while test still running")
            self.owner_transfer(2)
            self.check(self.status().get("running") is True, "restored tunnel carried traffic while test still running")
            self.cli("test", "stop")
            cli.wait(timeout=35)
            base.eventually(lambda: not self.status().get("running"), 30, "test stopped")
        self.owner_transfer(2)


if __name__ == "__main__":
    case = sys.argv.pop(1)
    if case not in {"restore", "overlap", "offline", "owner-name", "sigterm"}:
        raise SystemExit("unknown edit case")
    base.isolated()
    trial = EditTrial(base.args())
    trial.network()
    hub = trial.start_hub()
    trial.restore_cases(hub, trial.enroll(), case)
    raise SystemExit(int(trial.failed))
