package node

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// The echo stands in for the far end; probing the same port directly is what
// the Iran side does through the add-on's forwarded port.
func TestAddonProbeEchoesTCPThenUDPAndRefusesRemoteTargets(t *testing.T) {
	p := freePort(t)
	tc := catalog.TunnelConfig{Name: "t", Role: "kharej", Method: "rathole", Ports: []string{strconv.Itoa(p)}}
	detail, err := kharejEcho(tc)
	if err != nil || !strings.Contains(detail, "tcp") {
		t.Fatalf("echo: %q %v", detail, err)
	}
	tc.Role = "iran"
	rtt, loss, d, ok := iranProbe(tc)
	if !ok || loss != 0 || rtt <= 0 || !strings.Contains(d, "tcp") {
		t.Fatalf("tcp probe: ok=%v rtt=%v loss=%v %q", ok, rtt, loss, d)
	}

	// UDP-only tools (udp2raw): no TCP answer, so the probe falls back to UDP.
	q := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(q))
	if err := startUDPEcho(addr); err != nil {
		t.Fatal(err)
	}
	tc.Ports = []string{strconv.Itoa(q)}
	if _, _, d, ok := iranProbe(tc); !ok || !strings.Contains(d, "udp") {
		t.Fatalf("udp probe: ok=%v %q", ok, d)
	}

	// Nothing answering: a clear failure, never a pass.
	tc.Ports = []string{strconv.Itoa(freePort(t))}
	if _, loss, _, ok := iranProbe(tc); ok || loss != 100 {
		t.Fatalf("dead port passed: ok=%v loss=%v", ok, loss)
	}

	// Never listen on a non-loopback target.
	tc = catalog.TunnelConfig{Name: "t", Role: "kharej", Method: "rathole", ForwardHost: "192.0.2.9", Ports: []string{"9"}}
	if d, err := kharejEcho(tc); err != nil || !strings.Contains(d, "not local") {
		t.Fatalf("remote target: %q %v", d, err)
	}
}
