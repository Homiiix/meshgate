package addon

import (
	"strings"
	"testing"
	"time"
)

// When one process of a group exits, the others are stopped and the error
// surfaces at once, so systemd restarts the whole tunnel.
func TestSuperviseGroupStopsTheRestWhenOneExits(t *testing.T) {
	start := time.Now()
	err := superviseGroup("/bin/sh", [][]string{{"-c", "sleep 30"}, {"-c", "exit 3"}, {"-c", "sleep 30"}}, t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("err = %v, want the exit status of the failed process", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("group took %v to stop; the sleepers were not terminated", d)
	}
}

func TestPingtunnelRunsOneClientPerForwardAndProtocol(t *testing.T) {
	s := Side{Tunnel: "t", Role: "iran", Port: 1, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.2",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}, {443, 443}}}
	spec, _ := Lookup("pingtunnel")
	p, err := spec.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	if n := 1 + len(p.More); n != 4 || len(p.Files) != 4 {
		t.Fatalf("got %d processes and %d files, want 4 and 4", n, len(p.Files))
	}
	if !strings.Contains(string(p.Files["client-443-udp.json"]), `"udp":true`) {
		t.Fatalf("udp client config: %s", p.Files["client-443-udp.json"])
	}
}
