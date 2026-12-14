package addon

// Reviewer probes for ca980c5 (WaterWall reverse).

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func waterwallNodes(t *testing.T, p Plan) []map[string]any {
	t.Helper()
	var cfg struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(p.Files["nodes.json"], &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Nodes) == 0 {
		t.Fatal("no nodes rendered")
	}
	return cfg.Nodes
}

// BUG (low): the reverse handshake declares reverse-secret-length 64 but the
// derived reverse-secret is 24 bytes -> 48 hex characters. Either WaterWall
// ignores the declared length (then the two should agree anyway) or it reads 64
// bytes and we are relying on whatever padding happens to follow — the passing
// e2e cannot tell those apart, and the asymmetry sits in a handshake field.
func TestReviewWaterwallReverseSecretLengthMatchesValue(t *testing.T) {
	spec, _ := Lookup("waterwall")
	for _, role := range []string{"iran", "kharej"} {
		s := Side{Tunnel: "t", Role: role, Port: 4000, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
			ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}}, Dir: t.TempDir()}
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range waterwallNodes(t, p) {
			st, _ := n["settings"].(map[string]any)
			if st == nil {
				continue
			}
			declared, okLen := st["reverse-secret-length"].(float64)
			val, okVal := st["reverse-secret"].(string)
			if !okLen || !okVal {
				continue
			}
			if float64(len(val)) != declared {
				t.Errorf("%s %v: reverse-secret-length=%v but reverse-secret is %d chars",
					role, n["name"], declared, len(val))
			}
		}
	}
}

// BUG (low): WaterWall reserves Port..Port+2n-1 for its reverse listeners, but
// nothing checks a forwarded port against that range — tunnel.Normalize only
// refuses a forward equal to the tunnel port. A forward on Port+1 therefore
// produces two TcpListener nodes on the same address and port in one process
// (the user-facing one and the UDP chain's reverse link listener), which cannot
// both bind.
func TestReviewWaterwallListenersDoNotCollide(t *testing.T) {
	spec, _ := Lookup("waterwall")
	s := Side{Tunnel: "t", Role: "iran", Port: 4000, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{4001, 8080}}, Dir: t.TempDir()}
	p, err := spec.Render(s)
	if err != nil {
		return // refusing a forward inside the reserved range is the fix
	}
	seen := map[string]string{}
	for _, n := range waterwallNodes(t, p) {
		typ, _ := n["type"].(string)
		if typ != "TcpListener" && typ != "UdpListener" {
			continue
		}
		st, _ := n["settings"].(map[string]any)
		port, _ := st["port"].(float64)
		key := fmt.Sprintf("%s/%g", typ[:3], port)
		name, _ := n["name"].(string)
		if prev, dup := seen[key]; dup {
			t.Fatalf("%s and %s both listen on %s port %g — the forward port %d is inside the range WaterWall reserves for its reverse links (%d..%d)",
				prev, name, typ[:3], port, 4001, s.Port, s.Port+2*len(s.Forwards)-1)
		}
		seen[key] = name
	}
}

// Control probe: the collision only shows up inside the reserved range; a
// forward outside it renders distinct listeners.
func TestReviewWaterwallOrdinaryForwardRendersClean(t *testing.T) {
	spec, _ := Lookup("waterwall")
	s := Side{Tunnel: "t", Role: "iran", Port: 4000, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}, {443, 443}}, Dir: t.TempDir()}
	p, err := spec.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, n := range waterwallNodes(t, p) {
		typ, _ := n["type"].(string)
		if typ != "TcpListener" && typ != "UdpListener" {
			continue
		}
		st, _ := n["settings"].(map[string]any)
		port, _ := st["port"].(float64)
		key := fmt.Sprintf("%s/%g", typ[:3], port)
		if prev, dup := seen[key]; dup {
			t.Fatalf("%s and %s collide on %s port %g", prev, n["name"], typ[:3], port)
		}
		seen[key] = n["name"].(string)
	}
	// No host tuning may be turned on: splice changes a system-wide fs limit.
	var core struct {
		Misc map[string]any `json:"misc"`
	}
	if err := json.Unmarshal(p.Files["core.json"], &core); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tcp-tune", "try-enabling-bbr", "splice"} {
		if core.Misc[k] != false {
			t.Errorf("misc.%s = %v, want false", k, core.Misc[k])
		}
	}
}

// Control probe: the encryption password must stay within WaterWall's 32-byte
// cap and the salt must be present, or the handshake silently differs per side.
func TestReviewWaterwallEncryptionMaterialWithinCaps(t *testing.T) {
	spec, _ := Lookup("waterwall")
	for _, role := range []string{"iran", "kharej"} {
		s := Side{Tunnel: "t", Role: role, Port: 4000, Secret: strings.Repeat("cd", 32), RemoteIP: "203.0.113.1",
			ForwardHost: "127.0.0.1", Forwards: []Forward{{2053, 8443}}, Dir: t.TempDir()}
		p, err := spec.Render(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range waterwallNodes(t, p) {
			st, _ := n["settings"].(map[string]any)
			if pw, ok := st["password"].(string); ok {
				if len(pw) > 32 {
					t.Errorf("%s %v: password %d chars exceeds WaterWall's 32", role, n["name"], len(pw))
				}
				if salt, _ := st["salt"].(string); salt == "" {
					t.Errorf("%s %v: password without salt", role, n["name"])
				}
			}
		}
	}
}
