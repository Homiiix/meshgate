package catalog

import (
	"strings"
	"testing"
)

func TestEveryActiveMethodHasAdvice(t *testing.T) {
	for _, m := range Methods {
		if m.Legacy {
			continue
		}
		if a := AdviceFor(m.Name); len(a.Pros)+len(a.Cons) == 0 {
			t.Errorf("%s: no advice", m.Name)
		}
	}
	for name := range methodAdvice {
		if _, ok := LookupMethod(name); !ok {
			t.Errorf("advice for unknown method %q", name)
		}
	}
	if !AdviceFor("wireguard").Encrypted || AdviceFor("gre").Encrypted {
		t.Error("encryption flags wrong")
	}
	if a := AdviceFor("backhaul"); a.Encrypted || len(a.Cons) == 0 || !strings.Contains(strings.Join(a.Cons, " "), "not encrypted") {
		t.Errorf("backhaul advice = %+v, want plaintext warning", a)
	}
	if !AdviceFor("backhaul-wssmux").Encrypted || !AdviceFor("backhaul-anytls").Encrypted || AdviceFor("backhaul-ws").Encrypted {
		t.Error("backhaul transport encryption flags wrong")
	}
}

func TestExplainFailure(t *testing.T) {
	r, a := ExplainFailure("wireguard", "saved on both servers but not started: wireguard-tools is not installed; run: apt-get update && apt-get install -y wireguard-tools")
	if !strings.Contains(r, "wireguard-tools") || !strings.HasSuffix(a, "install -y wireguard-tools") {
		t.Fatalf("%q / %q", r, a)
	}
	if r, _ := ExplainFailure("ipip", "tunnel is up but the end-to-end probe failed: peer not reachable"); !strings.Contains(r, "drops this packet type") {
		t.Fatalf("%q", r)
	}
	if r, a := ExplainFailure("gre", "weird"); r != "weird" || a != "" {
		t.Fatalf("%q %q", r, a)
	}
	// Not a failure of the path, whatever the text quotes.
	const skipped = `not tried: it could conflict with a tunnel on tehran, which did not list its tunnels: status on node timed out`
	if r, a := ExplainFailure("vti", skipped); r != skipped || !strings.Contains(a, "conflict") {
		t.Fatalf("%q %q", r, a)
	}
	// Whitespace before "is not installed" must not panic.
	if r, _ := ExplainFailure("wireguard", "   is not installed"); !strings.Contains(r, "package is missing") {
		t.Fatalf("%q", r)
	}
	if r, a := ExplainFailure("rathole", "no answer from the far end through port 40080 yet (tcp and udp)"); !strings.Contains(r, "did not get through") || a == "" {
		t.Fatalf("%q %q", r, a)
	}
	// Seen live: a second keyless GRE between the same servers.
	if r, _ := ExplainFailure("gre", "saved on both servers but not started: RTNETLINK answers: File exists (systemctl restart meshgate@trial.service: Job failed)"); !strings.Contains(r, "already runs between these two servers") {
		t.Fatalf("%q", r)
	}
	// Forge re-review A: text whose lowercase form is longer must not panic,
	// and a package name that is not one is never put into a command.
	_, _ = ExplainFailure("wireguard", strings.Repeat("Ⱥ", 20)+" is not installed")
	if _, a := ExplainFailure("wireguard", "x; rm -rf / is not installed"); strings.Contains(a, "rm") {
		t.Fatalf("%q", a)
	}
	// apt operand syntax: a trailing '-' would remove the package.
	if _, a := ExplainFailure("wireguard", "openssh-server- is not installed"); strings.Contains(a, "openssh-server-") {
		t.Fatalf("%q", a)
	}
	if _, a := ExplainFailure("wireguard", "wireguard-tools is not installed"); !strings.HasSuffix(a, "install -y wireguard-tools") {
		t.Fatalf("%q", a)
	}
	// A non-local target is not an occupied port.
	if r, _ := ExplainFailure("rathole", "target 192.0.2.9 is not local; the far end cannot be verified"); !strings.Contains(r, "another machine") {
		t.Fatalf("%q", r)
	}
}
