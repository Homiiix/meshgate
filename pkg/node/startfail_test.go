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
	var asked time.Time
	journalTail = func(_ string, since time.Time) string {
		asked = since
		return "Starting...\nmeshgate-kernel: error: wireguard-tools is not installed; run: apt-get install -y wireguard-tools\nmeshgate@t.service: Failed with result 'exit-code'.\n"
	}
	start := time.Now()
	got := startFailure(catalog.TunnelConfig{Name: "t", Method: "wireguard"}, errors.New("systemctl restart meshgate@t.service: Job failed"), start)
	if !strings.HasPrefix(got, "wireguard-tools is not installed") || !strings.Contains(got, "Job failed") {
		t.Fatalf("got %q", got)
	}
	if !asked.Equal(start) {
		t.Fatalf("journal not scoped to this attempt: since %v, want %v", asked, start)
	}

	// No "error:" line: other failure lines still explain it.
	journalTail = func(string, time.Time) string {
		return "listen tcp 0.0.0.0:443: bind: address already in use\nmeshgate-engine@t.service: Failed with result 'exit-code'.\n"
	}
	if got := startFailure(catalog.TunnelConfig{Name: "t", Method: "tcp"}, errors.New("boom"), start); !strings.Contains(got, "address already in use") {
		t.Fatalf("got %q", got)
	}

	// Kernel refusals (RTNETLINK) are reported as they are.
	journalTail = func(string, time.Time) string {
		return "RTNETLINK answers: File exists\nmeshgate@t.service: Failed with result 'exit-code'.\n"
	}
	if got := startFailure(catalog.TunnelConfig{Name: "t", Method: "gre"}, errors.New("boom"), start); !strings.Contains(got, "File exists") {
		t.Fatalf("got %q", got)
	}

	// Only systemd's own lines: keep the original error.
	journalTail = func(string, time.Time) string { return "Failed to start meshgate@t.service - x.\n" }
	if got := startFailure(catalog.TunnelConfig{Name: "t", Method: "gre"}, errors.New("boom"), start); got != "boom" {
		t.Fatalf("got %q", got)
	}
}
