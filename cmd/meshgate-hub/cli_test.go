package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
	"meshgate/pkg/tunnel"
)

// busyPort is held by some other program on every fake server.
const busyPort = "6666"

// fakeServer is a stand-in MeshGate server: tunnels exist in memory and pass
// every test while running.
type fakeServer struct {
	mu      sync.Mutex
	role    string
	running map[string]bool
	ips     []string // reported addresses; nil: only its main one
}

func (f *fakeServer) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if slices.Contains(tc.Ports, busyPort) {
		return control.TunnelResult{}, fmt.Errorf("port %s is already in use on this server", busyPort)
	}
	tc.Token = "tok"
	f.running[tc.Name] = true
	link, err := catalog.EncodeSetupLink(tc)
	return control.TunnelResult{Name: tc.Name, Link: link, Started: true, PortIP: tc.PortIP}, err
}

func (f *fakeServer) Import(p control.ImportPayload) (control.TunnelResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tc, err := catalog.DecodeSetupLink(p.Link)
	if err != nil {
		return control.TunnelResult{}, err
	}
	tc.Name = tunnel.SanitizeName(tunnel.MirrorName(tc.Name, "kharej"))
	f.running[tc.Name] = true
	return control.TunnelResult{Name: tc.Name, Started: true}, nil
}

func (f *fakeServer) set(n string, v bool) error {
	f.mu.Lock()
	f.running[n] = v
	f.mu.Unlock()
	return nil
}
func (f *fakeServer) Start(n string) error { return f.set(n, true) }
func (f *fakeServer) Stop(n string) error  { return f.set(n, false) }
func (f *fakeServer) Remove(n string) error {
	f.mu.Lock()
	delete(f.running, n)
	f.mu.Unlock()
	return nil
}

func (f *fakeServer) Status(name string) ([]control.TunnelStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []control.TunnelStatus
	for n, up := range f.running {
		if name == "" || n == name {
			out = append(out, control.TunnelStatus{Name: n, Up: up, LinkUp: up, Service: map[bool]string{true: "active", false: "inactive"}[up]})
		}
	}
	return out, nil
}

func (f *fakeServer) Test(ctx context.Context, name string) (control.TestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return control.TestResult{Name: name, OK: f.running[name], RTTms: 42}, nil
}

func (f *fakeServer) Addresses() (control.AddressesResult, error) {
	return control.AddressesResult{Local: f.ips, PortIP: true}, nil
}

func (f *fakeServer) RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error) {
	return control.RemoveTestResult{}, f.Remove(p.Name)
}

func (f *fakeServer) Metrics(context.Context, control.MetricsRequest) (control.NodeMetrics, error) {
	return control.NodeMetrics{Host: control.HostMetrics{Caps: []string{control.CapTrial2, control.CapRemoveTest, control.CapFreshImport}}}, nil
}

// oldServer has none of the optional actions but the update, which brings it
// back as a current server.
type oldServer struct {
	node.Executor
	update func()
}

func (o oldServer) Update(context.Context) error {
	time.AfterFunc(50*time.Millisecond, o.update) // the installer restarts the service
	return nil
}

// cliHub runs a hub with two joined fake servers and its admin socket; it
// returns the state directory the CLI talks to.
func cliHub(t *testing.T) string { return cliHubWith(t, "") }

// cliHubIPs is cliHub where both servers have a second address.
func cliHubIPs(t *testing.T) string {
	secondIP = map[string]string{"iran": "192.0.2.11", "kharej": "198.51.100.12"}
	defer func() { secondIP = nil }()
	dir := cliHub(t)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s, err := newClient(dir).state()
		if err == nil && len(s.Nodes[0].IPs) == 2 && len(s.Nodes[1].IPs) == 2 {
			return dir
		}
		if time.Now().After(end) {
			t.Fatalf("the hub never learned the IPs: %v", err)
		}
	}
}

var secondIP map[string]string // by role, while cliHubIPs starts the servers

// cliHubWith is cliHub where the named server is an oldServer.
func cliHubWith(t *testing.T, old string) string {
	t.Helper()
	cert, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	// A short directory: unix socket paths are limited to 108 bytes.
	dir, err := os.MkdirTemp("", "mgh")
	if err != nil {
		t.Fatal(err)
	}
	bundle := t.TempDir()
	for _, f := range []string{"install.sh", "SHA256SUMS", "meshgate-kernel.sh", "meshgate-linux-amd64"} {
		if err := os.WriteFile(filepath.Join(bundle, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: hex.EncodeToString(sum[:]), BundleDir: bundle})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ln, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	admin := &http.Server{Handler: h.AdminHandler()}
	go func() { _ = admin.Serve(ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); admin.Close(); h.Close(); srv.Close(); os.RemoveAll(dir) })
	for _, n := range []struct{ name, ip, role string }{{"tehran", "10.0.0.1", "iran"}, {"frankfurt", "10.0.0.2", "kharej"}} {
		tok, err := h.NewJoinToken(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		nd := t.TempDir()
		id, err := node.Join(ctx, tok, nd, n.name, n.ip)
		if err != nil {
			t.Fatal(err)
		}
		current := &fakeServer{role: n.role, running: map[string]bool{}, ips: []string{n.ip}}
		if ip := secondIP[n.role]; ip != "" {
			current.ips = append(current.ips, ip)
		}
		if n.name == old {
			octx, stop := context.WithCancel(ctx)
			go node.Run(octx, nd, oldServer{current, func() { stop(); go node.Run(ctx, nd, current) }})
		} else {
			go node.Run(ctx, nd, current)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			online := false
			for _, v := range h.Nodes() {
				online = online || (v.ID == id.Node && v.Online)
			}
			if online {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never came online", n.name)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return dir
}

var stdoutMu sync.Mutex

// mg runs one command line against the hub and returns its exit code and output.
func mg(t *testing.T, dir string, args ...string) (int, string) {
	t.Helper()
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	r, w, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	code := runCLI(dir, args[0], args[1:])
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return code, <-done
}

func want(t *testing.T, code int, out string, wantCode int, parts ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("exit %d, want %d; output:\n%s", code, wantCode, out)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("output lacks %q:\n%s", p, out)
		}
	}
}

func TestCLIChoosesIPs(t *testing.T) {
	dir := cliHubIPs(t)
	code, out := mg(t, dir, "server", "ip", "frankfurt")
	want(t, code, out, 0, "198.51.100.12", "reported")
	code, out = mg(t, dir, "server", "ip", "tehran", "add", "203.0.113.7=10.0.0.1", "second line")
	want(t, code, out, 0, "tunnels can now use 203.0.113.7")
	code, out = mg(t, dir, "server", "ip", "tehran")
	want(t, code, out, 0, "192.0.2.11", "203.0.113.7", "second line", "added")

	code, out = mg(t, dir, "tunnel", "create", "one", "-iran", "tehran", "-kharej", "frank", "-method", "gre", "-ports", "443", "-iran-ip", "192.0.2.11")
	want(t, code, out, 0, "tehran 192.0.2.11", "healthy")
	code, out = mg(t, dir, "tunnel", "create", "two", "-iran", "tehran", "-kharej", "frank", "-method", "tcp", "-ports", "443", "-iran-ip", "203.0.113.7", "-kharej-ip", "198.51.100.12")
	want(t, code, out, 0, "tehran 203.0.113.7", "frankfurt 198.51.100.12", "healthy")
	code, out = mg(t, dir, "server", "ip", "tehran", "remove", "203.0.113.7")
	want(t, code, out, 1, `used by tunnel "two"`)

	code, out = mg(t, dir, "tunnel", "edit", "two", "-iran-ip", "auto", "-kharej-ip", "auto", "-ports", "8443")
	want(t, code, out, 0, "healthy")
	if strings.Contains(out, "203.0.113.7") {
		t.Errorf("still kept to the IP:\n%s", out)
	}
	code, out = mg(t, dir, "server", "ip", "tehran", "remove", "203.0.113.7")
	want(t, code, out, 0, "removed")
	code, out = mg(t, dir, "tunnel", "create", "three", "-iran", "tehran", "-kharej", "frank", "-method", "wireguard", "-iran-ip", "192.0.2.11")
	want(t, code, out, 1, "cannot be kept to chosen IPs")
	// WireGuard itself stays automatic, only its ports are on one IP.
	code, out = mg(t, dir, "tunnel", "create", "wg", "-iran", "tehran", "-kharej", "frank", "-method", "wireguard", "-ports", "9443", "-port-ip", "192.0.2.11")
	want(t, code, out, 0, "users connect to 192.0.2.11", "healthy")
	code, out = mg(t, dir, "tunnel", "edit", "wg", "-port-ip", "192.0.2.11", "-ports", "none")
	want(t, code, out, 1, "no ports")
	code, out = mg(t, dir, "tunnel", "edit", "wg", "-port-ip", "auto")
	want(t, code, out, 0, "healthy")
	if strings.Contains(out, "users connect to") {
		t.Errorf("still on one IP:\n%s", out)
	}
}

func TestCLIManagesServersAndTunnels(t *testing.T) {
	dir := cliHub(t)

	code, out := mg(t, dir, "servers")
	want(t, code, out, 0, "tehran", "frankfurt", "online")

	code, out = mg(t, dir, "server", "rename", "teh", "tehran-1")
	want(t, code, out, 0, "Renamed tehran to tehran-1")

	code, out = mg(t, dir, "tunnel", "create", "web", "-iran", "tehran-1", "-kharej", "frank", "-method", "gre", "-ports", "443")
	want(t, code, out, 0, "Creating web", "healthy", "443")

	code, out = mg(t, dir, "tunnels")
	want(t, code, out, 0, "web", "gre", "tehran-1 → frankfurt", "healthy")

	code, out = mg(t, dir, "tunnel", "stop", "web")
	want(t, code, out, 0, "stopped")

	code, out = mg(t, dir, "tunnel", "start", "web")
	want(t, code, out, 0, "healthy")

	code, out = mg(t, dir, "tunnel", "edit", "web", "-ports", "443,8443", "-profile", "eco")
	want(t, code, out, 0, "443, 8443", "eco", "healthy")

	// An edit the server refuses is undone: the command fails and says so,
	// although the tunnel is healthy again.
	code, out = mg(t, dir, "tunnel", "edit", "web", "-ports", busyPort)
	want(t, code, out, 1, "443, 8443", "healthy", "previous settings are running again")

	code, out = mg(t, dir, "tunnel", "test", "web")
	want(t, code, out, 0, "works")

	code, out = mg(t, dir, "tunnel", "show", "web", "-json")
	var p pairInfo
	if code != 0 || json.Unmarshal([]byte(out), &p) != nil || p.Name != "web" || p.Profile != "eco" {
		t.Fatalf("show -json: exit %d %q", code, out)
	}

	code, out = mg(t, dir, "status")
	want(t, code, out, 0, "2 (2 online)", "1 healthy", "web")

	// Removing a server that a tunnel uses is refused with the hub's reason.
	code, out = mg(t, dir, "server", "remove", "frankfurt", "-yes")
	want(t, code, out, 1, "web")

	code, out = mg(t, dir, "tunnel", "remove", "web")
	want(t, code, out, 1, "add -yes") // no terminal: refuses without -yes

	code, out = mg(t, dir, "tunnel", "remove", "web", "-yes")
	want(t, code, out, 0, "Removed web")

	code, out = mg(t, dir, "tunnels")
	want(t, code, out, 0, "No tunnels yet")

	code, out = mg(t, dir, "tunnel", "show", "nope")
	want(t, code, out, 1, `no tunnel "nope"`)

	code, out = mg(t, dir, "tunnel", "create", "x")
	want(t, code, out, 2, "usage:")
}

func TestCLIFindsTheBestMethodAndUsesIt(t *testing.T) {
	dir := cliHub(t)

	code, out := mg(t, dir, "test", "-iran", "teh", "-kharej", "frank", "-methods", "gre,tcp")
	want(t, code, out, 0, "Testing 2 methods", "gre", "tcp", "2 of 2 methods worked", "Recommended:")

	code, out = mg(t, dir, "test", "results")
	want(t, code, out, 0, "tehran", "frankfurt", "Recommended:")

	code, out = mg(t, dir, "tunnel", "create", "best1", "-iran", "tehran", "-kharej", "frankfurt", "-method", "best", "-ports", "443")
	want(t, code, out, 0, "Best method from the last test", "healthy")

	code, out = mg(t, dir, "test", "status", "-json")
	var tv hub.TrialView
	if code != 0 || json.Unmarshal([]byte(out), &tv) != nil || len(tv.Results) != 2 || tv.Running {
		t.Fatalf("test status -json: exit %d %q", code, out)
	}

	// The old command name and flags still work.
	code, out = mg(t, dir, "trial", "-iran", "tehran", "-kharej", "frankfurt", "-methods", "gre")
	want(t, code, out, 0, "1 of 1 methods worked")
}

// The refusal names a command, and that command must help: also for a server
// that lacks what tests need but has the hub's version string.
func TestCLIRefusesATestOnAnOldServerUntilItIsUpdated(t *testing.T) {
	for _, old := range []string{"tehran", "frankfurt"} {
		t.Run(old, func(t *testing.T) {
			dir := cliHubWith(t, old)
			test := []string{"test", "-iran", "tehran", "-kharej", "frankfurt", "-methods", "gre"}
			for _, args := range [][]string{test, append(test[:len(test):len(test)], "-detach")} {
				code, out := mg(t, dir, args...)
				want(t, code, out, 1, old, "meshgate-hub server update -all")
			}
			code, out := mg(t, dir, "tunnels")
			want(t, code, out, 0, "No tunnels yet")
			code, out = mg(t, dir, "servers")
			want(t, code, out, 0, "tehran", "frankfurt")
			if strings.Contains(out, "offline") {
				t.Fatalf("a server was disconnected:\n%s", out)
			}

			code, out = mg(t, dir, "server", "update", "-all")
			want(t, code, out, 0, "Updating "+old, old+" now runs")
			if n := strings.Count(out, "Updating "); n != 1 {
				t.Fatalf("%d servers updated, want only %s:\n%s", n, old, out)
			}
			code, out = mg(t, dir, test...)
			want(t, code, out, 0, "1 of 1 methods worked")
			code, out = mg(t, dir, "server", "update", "-all")
			want(t, code, out, 0, "Every online server already runs")
		})
	}
}

func TestCLIHelpCompletionAndErrors(t *testing.T) {
	dir := cliHub(t)

	code, out := mg(t, dir, "help")
	want(t, code, out, 0, "tunnel create", "server update", "group create", "test results")

	code, out = mg(t, dir, "tunnel", "create", "-h")
	want(t, code, out, 0, "-method", "-backup")

	code, out = mg(t, dir, "__complete", "tunnel")
	want(t, code, out, 0, "create", "remove")

	code, out = mg(t, dir, "__complete", "tunnel", "create", "x", "-iran")
	want(t, code, out, 0, "tehran", "frankfurt")

	code, out = mg(t, dir, "__complete", "tunnel", "create", "x", "-method")
	want(t, code, out, 0, "best", "gre", "wireguard")

	code, out = mg(t, dir, "completion", "bash")
	want(t, code, out, 0, "complete -o default -F _meshgate_hub meshgate-hub")

	code, out = mg(t, dir, "help")
	want(t, code, out, 0, "update [-status]")

	code, out = mg(t, dir, "__complete", "update")
	want(t, code, out, 0, "-status", "-no-wait")

	code, out = mg(t, dir, "update", "-status")
	want(t, code, out, 0, "No hub update is running.")

	code, out = mg(t, dir, "methods")
	want(t, code, out, 0, "gre *", "wireguard")

	code, out = mg(t, dir, "server", "add", "-raw")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "mgjoin1.") {
		t.Fatalf("server add -raw: %d %q", code, out)
	}

	code, out = mg(t, dir, "live")
	want(t, code, out, 0, "SERVER", "tehran")

	code, out = mg(t, dir, "groups")
	want(t, code, out, 0, "No groups")

	code, out = mg(t, filepath.Join(dir, "missing"), "servers")
	want(t, code, out, 1, "hub is not running")
	_ = fmt.Sprint()
}
