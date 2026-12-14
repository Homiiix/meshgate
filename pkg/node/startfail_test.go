package node

import (
	"errors"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func TestStartFailureShowsTheLoggedReason(t *testing.T) {
	orig := journalTail
	t.Cleanup(func() { journalTail = orig })
	journalTail = func(string) string {
		return "Starting...\nmeshgate-kernel: error: wireguard-tools is not installed; run: apt-get install -y wireguard-tools\nmeshgate@t.service: Failed with result 'exit-code'.\n"
	}
	got := startFailure(catalog.TunnelConfig{Name: "t", Method: "wireguard"}, errors.New("systemctl restart meshgate@t.service: Job failed"))
	if !strings.HasPrefix(got, "wireguard-tools is not installed") || !strings.Contains(got, "Job failed") {
		t.Fatalf("got %q", got)
	}
	journalTail = func(string) string { return "nothing useful\n" }
	if got := startFailure(catalog.TunnelConfig{Name: "t", Method: "gre"}, errors.New("boom")); got != "boom" {
		t.Fatalf("got %q", got)
	}
}
