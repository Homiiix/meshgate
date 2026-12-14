package node

import (
	"errors"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
)

func TestStartFailureShowsTheReasonLoggedByThisAttempt(t *testing.T) {
	orig := journalTail
	t.Cleanup(func() { journalTail = orig })
	start := time.Now()
	after, before := start.Add(200*time.Millisecond), start.Add(-800*time.Millisecond)
	sysd := journalLine{At: after, Ident: "systemd", Msg: "meshgate@t.service: Failed with result 'exit-code'."}
	set := func(ls ...journalLine) { journalTail = func(string, time.Time) []journalLine { return ls } }
	tc := catalog.TunnelConfig{Name: "t", Method: "wireguard"}

	set(journalLine{At: after, Ident: "meshgate-kernel", Msg: "meshgate-kernel: error: wireguard-tools is not installed; run: apt-get install -y wireguard-tools"}, sysd)
	if got := startFailure(tc, errors.New("Job failed"), start); !strings.HasPrefix(got, "wireguard-tools is not installed") || !strings.Contains(got, "Job failed") {
		t.Fatalf("got %q", got)
	}

	// A line from an earlier attempt in the same second is not this failure.
	set(journalLine{At: before, Ident: "meshgate-kernel", Msg: "meshgate-kernel: error: address already in use"}, sysd)
	if got := startFailure(tc, errors.New("boom"), start); got != "boom" {
		t.Fatalf("earlier attempt's reason reported: %q", got)
	}

	// Other failure lines, and kernel refusals, still explain it.
	set(journalLine{At: after, Ident: "meshgate-engine", Msg: "listen tcp 0.0.0.0:443: bind: address already in use"}, sysd)
	if got := startFailure(tc, errors.New("boom"), start); !strings.Contains(got, "address already in use") {
		t.Fatalf("got %q", got)
	}
	set(journalLine{At: after, Ident: "meshgate-kernel", Msg: "RTNETLINK answers: File exists"}, sysd)
	if got := startFailure(tc, errors.New("boom"), start); !strings.Contains(got, "File exists") {
		t.Fatalf("got %q", got)
	}

	// A third-party tool that prints its config is never quoted (secrets).
	set(journalLine{At: after, Ident: "xray", Msg: `Failed to start: {"id":"0b9e...uuid","privateKey":"SECRET"}`}, sysd)
	if got := startFailure(tc, errors.New("boom"), start); got != "boom" {
		t.Fatalf("add-on output quoted: %q", got)
	}
	// ...and structured text from our own programs is cut before the JSON.
	set(journalLine{At: after, Ident: "meshgate-engine", Msg: `error: bad config {"privateKey":"SECRET"}`}, sysd)
	if got := startFailure(tc, errors.New("boom"), start); strings.Contains(got, "SECRET") {
		t.Fatalf("config quoted: %q", got)
	}

	// Only systemd's own lines: keep the original error.
	set(journalLine{At: after, Ident: "systemd", Msg: "Failed to start meshgate@t.service - x."})
	if got := startFailure(tc, errors.New("boom"), start); got != "boom" {
		t.Fatalf("got %q", got)
	}

	// An add-on inherits the engine's log stream: only MeshGate's own add-on
	// messages are quoted for add-on tunnels.
	xr := catalog.TunnelConfig{Name: "t", Method: "xray"}
	set(journalLine{At: after, Ident: "meshgate-engine", Msg: "Failed to start: invalid user id 0b9e-uuid"}, sysd)
	if got := startFailure(xr, errors.New("boom"), start); got != "boom" {
		t.Fatalf("add-on's own output quoted: %q", got)
	}
	set(journalLine{At: after, Ident: "meshgate-engine", Msg: "error: add-on xray: no pinned build for linux/mips"}, sysd)
	if got := startFailure(xr, errors.New("boom"), start); !strings.Contains(got, "no pinned build") {
		t.Fatalf("got %q", got)
	}
}
