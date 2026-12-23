package hub_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

// fakeExec records what the hub asked a node to do.
type fakeExec struct {
	mu        sync.Mutex
	role      string
	created   []catalog.TunnelConfig
	imported  []catalog.TunnelConfig
	sent      []string // Token as the hub sent it (before the node fills one)
	removed   []string
	removeErr error
	running   map[string]bool
	failNext  string
	outer     node.Executor // the type that embeds this one, see rig.join
}

func newExec(role string) *fakeExec { return &fakeExec{role: role, running: map[string]bool{}} }

func (f *fakeExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if tc.Name == "" {
		tc.Name = "t1"
	}
	f.sent = append(f.sent, tc.Token)
	if tc.Token == "" { // like a real node
		tc.Token = fmt.Sprintf("tok%d", len(f.sent))
	}
	f.created = append(f.created, tc)
	f.running[tc.Name] = true
	link, err := catalog.EncodeSetupLink(tc)
	return control.TunnelResult{Name: tc.Name, Link: link, Started: true, PortIP: tc.PortIP}, err
}

func (f *fakeExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tc, err := catalog.DecodeSetupLink(p.Link)
	if err != nil {
		return control.TunnelResult{}, err
	}
	if p.RemoteIP != "" {
		tc.RemoteIP = p.RemoteIP
	}
	if p.LocalIP != "" {
		tc.LocalIP = p.LocalIP
	}
	if f.role == "kharej" { // like tunnel.Import: the Kharej side mirrors "ir-" to "kh-"
		tc.Name = tunnel.SanitizeName(tunnel.MirrorName(tc.Name, "kharej"))
	}
	f.imported = append(f.imported, tc)
	f.running[tc.Name] = true
	return control.TunnelResult{Name: tc.Name, Started: true}, nil
}

func (f *fakeExec) Start(name string) error { f.set(name, true); return nil }
func (f *fakeExec) Stop(name string) error  { f.set(name, false); return nil }
func (f *fakeExec) Remove(name string) error {
	f.mu.Lock()
	f.removed = append(f.removed, name)
	err := f.removeErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	f.mu.Lock() // gone, like a real node's store: Status no longer lists it
	delete(f.running, name)
	f.mu.Unlock()
	return nil
}
func (f *fakeExec) set(n string, v bool) { f.mu.Lock(); f.running[n] = v; f.mu.Unlock() }

func (f *fakeExec) Status(name string) ([]control.TunnelStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []control.TunnelStatus
	for n, up := range f.running {
		if name == "" || n == name {
			out = append(out, control.TunnelStatus{Name: n, Method: f.configLocked(n).Method, Up: up, LinkUp: up, Service: map[bool]string{true: "active", false: "inactive"}[up]})
		}
	}
	return out, nil
}

// configLocked is what a tunnel was last created or imported with.
func (f *fakeExec) configLocked(name string) (tc catalog.TunnelConfig) {
	for _, c := range append(slices.Clone(f.created), f.imported...) {
		if c.Name == name {
			tc = c
		}
	}
	return tc
}

// removeTest decides like a real node (node.TunnelExecutor.RemoveTest) what
// becomes of a test tunnel: kept, refused or removed. local lists the other
// tunnels on the server.
func (f *fakeExec) removeTest(p control.RemoveTestPayload, local []control.TunnelStatus, remove func(string) error) (control.RemoveTestResult, error) {
	config := func(t control.TunnelStatus) catalog.TunnelConfig {
		return catalog.TunnelConfig{Name: t.Name, Method: t.Method, BackupMethod: t.BackupMethod, RemoteIP: t.Peers[0], RemoteAlternates: t.Peers[1:]}
	}
	f.mu.Lock()
	tc := f.configLocked(p.Name)
	running := f.running[p.Name]
	f.mu.Unlock()
	var all []catalog.TunnelConfig
	for _, t := range local {
		if len(t.Peers) == 0 {
			t.Peers = []string{""}
		}
		all = append(all, config(t))
		if t.Name == p.Name {
			tc, running = config(t), true
		}
	}
	switch {
	case !running:
		return control.RemoveTestResult{}, nil
	case p.Method != "" && p.Method != tc.Method || p.ID != "" && control.TestID(tc.Token) != p.ID:
		return control.RemoveTestResult{Kept: "it is another tunnel"}, nil
	}
	if other := tunnel.LosesIPsec(tc, all); other != "" {
		return control.RemoveTestResult{}, fmt.Errorf("removing %q would also remove the encryption of the tunnel %q", p.Name, other)
	}
	return control.RemoveTestResult{}, remove(p.Name)
}

func (f *fakeExec) bind(outer node.Executor) { f.outer = outer }

// RemoveTest and Metrics make every fake a current server. The ones that stand
// for an older server answer for themselves, or are an olderNode.
func (f *fakeExec) RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error) {
	remove := f.Remove
	if f.outer != nil {
		remove = f.outer.Remove
	}
	return f.removeTest(p, nil, remove)
}

func (f *fakeExec) Metrics(context.Context, control.MetricsRequest) (control.NodeMetrics, error) {
	return control.NodeMetrics{Host: control.HostMetrics{Caps: allCaps}}, nil
}

// allCaps is what a current server says it supports.
var allCaps = []string{"trial2", "remove-test", "fresh-import"}

// olderNode has none of the optional actions, metrics included.
type olderNode struct{ node.Executor }

func (f *fakeExec) Test(ctx context.Context, name string) (control.TestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return control.TestResult{Name: name, OK: f.running[name], RTTms: 42}, nil
}

type rig struct {
	t    *testing.T
	hub  *hub.Hub
	srv  *httptest.Server
	ctx  context.Context
	stop context.CancelFunc
}

func newRig(t *testing.T) *rig {
	t.Helper()
	cert, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	h, err := hub.New(hub.Options{Dir: t.TempDir(), CertSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.Close(); srv.Close() })
	return &rig{t: t, hub: h, srv: srv, ctx: ctx, stop: cancel}
}

// join enrolls a node and starts its control loop; returns the node id.
func (r *rig) join(name, publicIP string, ex node.Executor) string {
	r.t.Helper()
	if b, ok := ex.(interface{ bind(node.Executor) }); ok {
		b.bind(ex)
	}
	tok, err := r.hub.NewJoinToken(time.Minute)
	if err != nil {
		r.t.Fatal(err)
	}
	dir := r.t.TempDir()
	id, err := node.Join(r.ctx, tok, dir, name, publicIP)
	if err != nil {
		r.t.Fatalf("join %s: %v", name, err)
	}
	go node.Run(r.ctx, dir, ex)
	r.waitOnline(id)
	return id.Node
}

func (r *rig) waitOnline(id node.Identity) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range r.hub.Nodes() {
			if n.ID == id.Node && n.Online {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatalf("node %s never came online", id.Node)
}

func TestEnrollAndDeployPairEndToEnd(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newExec("iran"), newExec("kharej")
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", kharejEx)

	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: iran, Kharej: kharej, Method: "gre", Ports: []string{"443"}, Profile: "eco"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	p, err = r.hub.Deploy(ctx, p.ID)
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if p.State != hub.StateHealthy {
		t.Fatalf("pair state %q (%s), want healthy", p.State, p.LastError)
	}
	if len(iranEx.created) != 1 || len(kharejEx.imported) != 1 {
		t.Fatalf("created=%d imported=%d", len(iranEx.created), len(kharejEx.imported))
	}
	tc := iranEx.created[0]
	// The hub fills only what it knows; the node fills its own interface address.
	if tc.Role != "iran" || tc.Method != "gre" || tc.RemoteIP != "10.0.0.2" || tc.LocalIP != "" || strings.Join(tc.Ports, ",") != "443" || tc.Profile != "eco" {
		t.Fatalf("iran config wrong: %+v", tc)
	}
	// The Kharej side dials the Iran server's public address, not its (maybe NATed) interface IP.
	if kt := kharejEx.imported[0]; kt.RemoteIP != "10.0.0.1" || kt.Role != "kharej" {
		t.Fatalf("kharej config wrong: %+v", kt)
	}
	if p.IranTunnel == "" || p.KharejTunnel == "" {
		t.Fatalf("tunnel names not recorded: %+v", p)
	}
	// The pair survives a hub restart (state is persisted).
	again, err := hub.New(hub.Options{Dir: r.hub.Dir(), CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := again.Pair(p.ID); !ok || got.State != hub.StateHealthy {
		t.Fatalf("pair not persisted: %+v", got)
	}
}

func TestJoinTokenIsSingleUse(t *testing.T) {
	r := newRig(t)
	tok, _ := r.hub.NewJoinToken(time.Minute)
	if _, err := node.Join(r.ctx, tok, t.TempDir(), "a", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Join(r.ctx, tok, t.TempDir(), "b", "10.0.0.2"); err == nil {
		t.Fatal("join token accepted twice")
	}
}

func TestExpiredJoinTokenRejected(t *testing.T) {
	r := newRig(t)
	tok, _ := r.hub.NewJoinToken(-time.Second)
	if _, err := node.Join(r.ctx, tok, t.TempDir(), "a", "10.0.0.1"); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestNodeRefusesHubWithWrongCertificate(t *testing.T) {
	r := newRig(t)
	tok, _ := r.hub.NewJoinToken(time.Minute)
	j, _ := control.ParseJoinToken(tok)
	j.CertSHA256 = strings.Repeat("00", 32)
	bad, _ := j.Encode()
	if _, err := node.Join(r.ctx, bad, t.TempDir(), "a", "10.0.0.1"); err == nil {
		t.Fatal("node joined a hub whose certificate does not match the pin")
	}
}

func TestDeployFailsCleanlyWhenNodeOffline(t *testing.T) {
	r := newRig(t)
	iran := r.join("tehran", "10.0.0.1", newExec("iran"))
	tok, _ := r.hub.NewJoinToken(time.Minute)
	off, err := node.Join(r.ctx, tok, t.TempDir(), "offline", "10.0.0.9") // enrolled, never runs
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.hub.PutPair(hub.PairSpec{Name: "x", Iran: iran, Kharej: off.Node, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	p, err = r.hub.Deploy(ctx, p.ID)
	if err == nil || p.State != hub.StateFailed || !strings.Contains(p.LastError, "offline") {
		t.Fatalf("want offline failure, got err=%v pair=%+v", err, p)
	}
}

func TestPutPairValidation(t *testing.T) {
	r := newRig(t)
	a := r.join("a", "10.0.0.1", newExec("iran"))
	b := r.join("b", "10.0.0.2", newExec("kharej"))
	cases := []hub.PairSpec{
		{Name: "same", Iran: a, Kharej: a, Method: "gre"},
		{Name: "unknown-node", Iran: a, Kharej: "nope", Method: "gre"},
		{Name: "bad-method", Iran: a, Kharej: b, Method: "carrier-pigeon"},
		{Name: "", Iran: a, Kharej: b, Method: "gre"},
	}
	for _, c := range cases {
		if _, err := r.hub.PutPair(c); err == nil {
			t.Errorf("accepted invalid pair %+v", c)
		}
	}
}

func TestNodeReconnectsAfterHubRestart(t *testing.T) {
	r := newRig(t)
	ex := newExec("iran")
	id := r.join("a", "10.0.0.1", ex)
	addr := r.srv.Listener.Addr().String()
	cert := r.srv.TLS.Certificates[0]
	r.srv.CloseClientConnections()
	r.hub.Close() // what process exit does to the hijacked node sockets
	r.srv.Close()

	// Same state directory, same certificate, same address: a restarted hub.
	h2, err := hub.New(hub.Options{Dir: r.hub.Dir(), CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close() // its node handlers write hub.json; stop them before the temp dir goes
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("port reuse unavailable: %v", err)
	}
	srv2 := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h2.Handler()}, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}}
	srv2.StartTLS()
	defer srv2.Close()
	h2.SetPublicURL("wss://" + addr + "/v1/node")
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range h2.Nodes() {
			if n.ID == id && n.Online {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("node did not reconnect to the restarted hub")
}

func TestRemovePairTearsDownBothSides(t *testing.T) {
	r := newRig(t)
	ie, ke := newExec("iran"), newExec("kharej")
	a := r.join("a", "10.0.0.1", ie)
	b := r.join("b", "10.0.0.2", ke)
	p, _ := r.hub.PutPair(hub.PairSpec{Name: "w", Iran: a, Kharej: b, Method: "gre"})
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	p, err := r.hub.Deploy(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.hub.RemovePair(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if ie.running[p.IranTunnel] || ke.running[p.KharejTunnel] {
		t.Fatal("tunnels still running after remove")
	}
	if _, ok := r.hub.Pair(p.ID); ok {
		t.Fatal("pair still stored")
	}
}
