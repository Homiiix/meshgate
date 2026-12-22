package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/speedtest"
	"meshgate/pkg/tunnel"
)

// --- the session: what queues and what does not ---

// slowExec blocks in Create until released and records the order of changes.
type slowExec struct {
	mu      sync.Mutex
	log     []string
	started chan string
	release chan struct{}
}

func (f *slowExec) change(what string) {
	f.started <- what
	<-f.release
	f.mu.Lock()
	f.log = append(f.log, what)
	f.mu.Unlock()
}

func (f *slowExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	f.change("create " + tc.Name)
	return control.TunnelResult{Name: tc.Name}, nil
}
func (f *slowExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	f.change("import " + p.Name)
	return control.TunnelResult{Name: p.Name}, nil
}
func (f *slowExec) Start(string) error       { return nil }
func (f *slowExec) Stop(string) error        { return nil }
func (f *slowExec) Remove(name string) error { f.change("remove " + name); return nil }
func (f *slowExec) Status(string) ([]control.TunnelStatus, error) {
	return []control.TunnelStatus{}, nil
}
func (f *slowExec) Test(_ context.Context, name string) (control.TestResult, error) {
	return control.TestResult{Name: name, OK: true}, nil
}
func (f *slowExec) Speed(context.Context, control.SpeedPayload) (control.SpeedResult, error) {
	return control.SpeedResult{Measured: true}, nil
}
func (f *slowExec) SpeedLive(context.Context, control.NamePayload) (control.SpeedLiveResult, error) {
	return control.SpeedLiveResult{Running: true}, nil
}

// fakeHub is the hub end of the node channel.
type fakeHub struct {
	t     *testing.T
	key   ed25519.PrivateKey
	id    Identity
	conns chan *websocket.Conn
}

func newFakeHub(t *testing.T) *fakeHub {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
	h := &fakeHub{t: t, key: key, conns: make(chan *websocket.Conn, 4)}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		var hello control.Frame
		if c.WriteJSON(control.Frame{Type: control.FrameChallenge, Nonce: make([]byte, 32)}) != nil || c.ReadJSON(&hello) != nil ||
			c.WriteJSON(control.Frame{Type: control.FrameWelcome, Node: hello.Node}) != nil {
			c.Close()
			return
		}
		h.conns <- c
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	h.id = Identity{Node: "n1", Key: nodeKey, HubKey: pub, CertSHA256: hex.EncodeToString(sum[:]),
		Hub: "wss://" + srv.Listener.Addr().String() + "/v1/node"}
	return h
}

func (h *fakeHub) send(c *websocket.Conn, action string, payload any) string {
	h.t.Helper()
	op := control.Envelope{V: control.Version, Node: h.id.Node, OpID: control.NewID(), Action: action,
		Expires: time.Now().Add(time.Minute).UnixMilli(), Payload: control.MustJSON(payload)}
	control.Sign(h.key, &op)
	if err := c.WriteJSON(control.Frame{Type: control.FrameOp, Op: &op}); err != nil {
		h.t.Fatal(err)
	}
	return op.OpID
}

func (h *fakeHub) report(c *websocket.Conn) control.Report {
	h.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var f control.Frame
	if err := c.ReadJSON(&f); err != nil {
		h.t.Fatalf("no report: %v", err)
	}
	return *f.Report
}

func recv[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out: %s", what)
		panic("unreachable")
	}
}

func TestProbesDoNotQueueBehindADeployAndChangesKeepTheirOrder(t *testing.T) {
	h := newFakeHub(t)
	dir := t.TempDir()
	if err := saveIdentity(dir, h.id); err != nil {
		t.Fatal(err)
	}
	ex := &slowExec{started: make(chan string, 16), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = Run(ctx, dir, ex) }()
	defer func() { cancel(); recv(t, done, "node stops") }()

	c := recv(t, h.conns, "first session")
	h.send(c, control.ActCreate, control.CreatePayload{Tunnel: catalog.TunnelConfig{Name: "a"}})
	if got := recv(t, ex.started, "create"); got != "create a" {
		t.Fatal(got)
	}
	// More changes queue; the reads below are answered meanwhile.
	for _, n := range []string{"b", "c", "d"} {
		h.send(c, control.ActRemove, control.NamePayload{Name: n})
	}
	want := map[string]bool{}
	for _, action := range []string{control.ActTest, control.ActStatus, control.ActSpeed, control.ActSpeedLive} {
		want[h.send(c, action, control.NamePayload{Name: "x"})] = true
	}
	for len(want) > 0 {
		r := h.report(c)
		if !want[r.OpID] || !r.OK {
			t.Fatalf("unexpected answer while the deploy runs: %+v", r)
		}
		delete(want, r.OpID)
	}
	select {
	case s := <-ex.started:
		t.Fatalf("%q ran next to the deploy", s)
	default:
	}

	// The connection drops mid-deploy: queued work of the dead session is
	// dropped, and the new session's change waits for the running one.
	c.Close()
	c2 := recv(t, h.conns, "second session")
	h.send(c2, control.ActImport, control.ImportPayload{Name: "e"})
	h.send(c2, control.ActRemove, control.NamePayload{Name: "f"})
	select {
	case s := <-ex.started:
		t.Fatalf("%q ran next to the old session's deploy", s)
	case <-time.After(200 * time.Millisecond):
	}
	for range 3 {
		ex.release <- struct{}{}
	}
	for range 2 {
		if r := h.report(c2); !r.OK {
			t.Fatalf("%+v", r)
		}
	}
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if !reflect.DeepEqual(ex.log, []string{"create a", "import e", "remove f"}) {
		t.Fatalf("order: %v", ex.log)
	}
}

func TestExecuteTrialPayloads(t *testing.T) {
	run := func(ex Executor, action string, payload any) control.Report {
		return execute(context.Background(), ex, control.Envelope{OpID: "1", Action: action, Payload: control.MustJSON(payload)})
	}
	ex := &slowExec{}
	// An executor without trial probes falls back to its plain test.
	for _, p := range []any{control.NamePayload{Name: "a"}, control.TestPayload{Name: "a", Mode: "quick"}, control.TestPayload{Name: "a", TimeoutMS: 60000}} {
		var res control.TestResult
		if r := run(ex, control.ActTest, p); !r.OK || json.Unmarshal(r.Result, &res) != nil || res.Name != "a" || !res.OK {
			t.Errorf("%+v: %+v", p, r)
		}
	}
	for _, p := range []control.TestPayload{{Name: "a", Mode: "fast"}, {Name: "a", TimeoutMS: -1}, {Name: "a", TimeoutMS: 60001}} {
		if r := run(ex, control.ActTest, p); r.OK {
			t.Errorf("%+v accepted", p)
		}
	}
	type old struct{ Executor }
	if r := run(old{ex}, control.ActSpeedLive, control.NamePayload{Name: "a"}); r.OK || !strings.Contains(r.Error, "unsupported action") {
		t.Errorf("speed-live on an executor without it: %+v", r)
	}
}

// --- the real executor ---

// addonExec has one add-on tunnel "t" (kharej or iran role) in its store and a
// systemctl that reports it active until it is disabled.
func addonExec(t *testing.T, tc catalog.TunnelConfig) *TunnelExecutor {
	t.Helper()
	orig := tunnel.Run
	var stopped atomic.Bool
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "disable" {
			stopped.Store(true)
		}
		if name == "systemctl" && args[0] == "is-active" && stopped.Load() {
			return "inactive", errors.New("inactive")
		}
		return "active", nil
	}
	t.Cleanup(func() { tunnel.Run = orig })
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Tunnels = append(st.Tunnels, tc)
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	return &TunnelExecutor{StoreDir: dir}
}

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func stubWindow(t *testing.T, f func(ctx context.Context, dir byte, p control.SpeedPlan, live func(float64)) (speedtest.WindowResult, error)) {
	t.Helper()
	orig := speedWindow
	speedWindow = func(ctx context.Context, _ speedtest.Dial, dir byte, p control.SpeedPlan, live func(float64)) (speedtest.WindowResult, error) {
		return f(ctx, dir, p, live)
	}
	t.Cleanup(func() { speedWindow = orig })
}

func stubLoad(t *testing.T, every time.Duration, l control.HostLoad) {
	t.Helper()
	origMeter, origEvery := newLoadMeter, loadEvery
	newLoadMeter = func(string) func() control.HostLoad { return func() control.HostLoad { return l } }
	loadEvery = every
	t.Cleanup(func() { newLoadMeter, loadEvery = origMeter, origEvery })
}

var testPlan = control.SpeedPlan{RampMS: 500, WindowMS: 1000, StageMS: 1000, Streams: []int{4, 8, 32}}

func planned(p control.SpeedPlan) control.SpeedPayload {
	return control.SpeedPayload{Name: "t", Bytes: 100 << 20, Seconds: 25, Plan: &p}
}

func TestPlannedSpeed(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	_, i := pair(listen, target)
	tcpForwarder(t, listen, target, false)
	ex := addonExec(t, i)
	stubLoad(t, 10*time.Millisecond, control.HostLoad{CPUPct: 97})
	var plans []control.SpeedPlan
	stubWindow(t, func(_ context.Context, dir byte, p control.SpeedPlan, live func(float64)) (speedtest.WindowResult, error) {
		plans = append(plans, p)
		live(1500)
		time.Sleep(60 * time.Millisecond)
		res, err := ex.SpeedLive(context.Background(), control.NamePayload{Name: "t"})
		if err != nil || !res.Running || res.UpMbps != 1500 || (dir == 'D') != (res.DownMbps == 1500) {
			t.Errorf("live during %c: %+v %v", dir, res, err)
		}
		if _, err := ex.Speed(context.Background(), planned(testPlan)); err == nil || !strings.Contains(err.Error(), "another speed test") {
			t.Errorf("a second planned speed: %v", err)
		}
		if dir == 'U' {
			return speedtest.WindowResult{Mbps: 1800, PeakMbps: 1900, Bytes: 7, Streams: 8, Complete: true}, nil
		}
		return speedtest.WindowResult{Mbps: 1300, PeakMbps: 1400, Bytes: 5, Streams: 4, Complete: true}, nil
	})
	res, err := ex.Speed(context.Background(), planned(testPlan))
	want := control.SpeedResult{UpMbps: 1800, DownMbps: 1300, UpPeakMbps: 1900, DownPeakMbps: 1400, UpBytes: 7, DownBytes: 5,
		UpStreams: 8, DownStreams: 4, Complete: true, Measured: true, HostLimited: true, HostLimitReason: "Iran: CPU saturated"}
	if err != nil || res != want {
		t.Fatalf("result %+v %v\nwant   %+v", res, err, want)
	}
	if len(plans) != 2 || !reflect.DeepEqual(plans[0], testPlan) || !reflect.DeepEqual(plans[1], testPlan) {
		t.Fatalf("plans: %+v", plans)
	}
	if res, err := ex.SpeedLive(context.Background(), control.NamePayload{Name: "t"}); err != nil || res.Running || res.UpMbps != 0 {
		t.Errorf("live after the test: %+v %v", res, err)
	}

	// An old Kharej server: two download streams, 16 through an add-on.
	plans = nil
	legacy := testPlan
	legacy.LegacyResponder = true
	if _, err := ex.Speed(context.Background(), planned(legacy)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plans[0].Streams, []int{4, 8, 16}) || !slices.Equal(plans[1].Streams, []int{2}) {
		t.Errorf("limits for an old responder: %+v", plans)
	}
}

func TestPlannedSpeedOutcomes(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	_, i := pair(listen, target)
	tcpForwarder(t, listen, target, false)
	ex := addonExec(t, i)
	stubLoad(t, 10*time.Millisecond, control.HostLoad{CPUPct: 40, CorePct: 60}) // calm
	full := speedtest.WindowResult{Mbps: 900, PeakMbps: 950, Bytes: 9, Streams: 8, Complete: true}
	for _, c := range []struct {
		name               string
		down               speedtest.WindowResult
		err                error
		complete, measured bool
		detail             string
	}{
		{"complete", full, nil, true, true, ""},
		{"stalled", speedtest.WindowResult{Streams: 8}, speedtest.ErrNoData, false, true, "download: no data moved"},
		{"lost a stream", speedtest.WindowResult{Mbps: 5, Bytes: 9, Streams: 8}, speedtest.ErrStreamLost, false, true, "download: a speed test stream ended early"},
		{"refused", speedtest.WindowResult{}, errors.New("refused"), false, true, "download: refused"},
	} {
		stubWindow(t, func(_ context.Context, dir byte, _ control.SpeedPlan, _ func(float64)) (speedtest.WindowResult, error) {
			time.Sleep(30 * time.Millisecond)
			if dir == 'U' {
				return full, nil
			}
			return c.down, c.err
		})
		res, err := ex.Speed(context.Background(), planned(testPlan))
		// A flat stream curve on calm servers is the path's limit.
		if err != nil || res.Complete != c.complete || res.Measured != c.measured || res.Detail != c.detail || res.HostLimited || res.UpMbps != 900 {
			t.Errorf("%s: %+v %v", c.name, res, err)
		}
	}
	stubWindow(t, func(context.Context, byte, control.SpeedPlan, func(float64)) (speedtest.WindowResult, error) {
		return speedtest.WindowResult{}, errors.New("refused")
	})
	if res, _ := ex.Speed(context.Background(), planned(testPlan)); res.Measured {
		t.Errorf("unreachable counted as measured: %+v", res)
	}
	bad := testPlan
	bad.WindowMS = 60000
	if _, err := ex.Speed(context.Background(), planned(bad)); err == nil {
		t.Error("an out-of-range plan ran")
	}
	p := planned(testPlan)
	p.Bytes = 0
	if _, err := ex.Speed(context.Background(), p); err == nil {
		t.Error("a plan skipped the legacy size check")
	}

	udp := i
	udp.Method = "udp2raw"
	ex = addonExec(t, udp)
	if res, err := ex.Speed(context.Background(), planned(testPlan)); err != nil || res.Measured || !strings.Contains(res.Detail, "UDP") {
		t.Errorf("UDP-only add-on: %+v %v", res, err)
	}
}

// Without a plan the node does what v2.10.0 did: a fixed transfer of the
// requested size over 4 streams, and no new fields.
func TestLegacySpeed(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	_, i := pair(listen, target)
	tcpForwarder(t, listen, target, false)
	ex := addonExec(t, i)
	stubWindow(t, func(context.Context, byte, control.SpeedPlan, func(float64)) (speedtest.WindowResult, error) {
		t.Error("a legacy request used the timed measurement")
		return speedtest.WindowResult{}, nil
	})
	orig := speedMeasure
	t.Cleanup(func() { speedMeasure = orig })
	var dirs []byte
	speedMeasure = func(_ context.Context, _ speedtest.Dial, dir byte, total int64, streams int, limit time.Duration) (speedtest.Transfer, error) {
		dirs = append(dirs, dir)
		if total != 100<<20 || streams != 4 || limit != 25*time.Second {
			t.Errorf("legacy transfer: %d bytes, %d streams, %v", total, streams, limit)
		}
		return speedtest.Transfer{Mbps: 500, Bytes: total, Complete: true}, nil
	}
	r := execute(context.Background(), ex, control.Envelope{Action: control.ActSpeed, Payload: json.RawMessage(`{"name":"t","bytes":104857600,"seconds":25}`)})
	want := `{"up_mbps":500,"down_mbps":500,"up_bytes":104857600,"down_bytes":104857600,"complete":true,"measured":true}`
	if !r.OK || string(r.Result) != want || string(dirs) != "UD" {
		t.Errorf("legacy answer %s %s (%s)\nwant %s", r.Result, r.Error, dirs, want)
	}
}

// Remove ends the tunnel's running speed test and probes first, stops its
// responder at once and refuses new work for it.
func TestRemoveEndsWorkOnTheTunnel(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	k, i := pair(listen, target)
	tcpForwarder(t, listen, target, false)
	ex := addonExec(t, i)
	stubLoad(t, time.Second, control.HostLoad{})
	if _, ok, err := kharejEcho(k); err != nil || !ok {
		t.Fatal("responder")
	}
	began := make(chan struct{}, 2)
	var ended atomic.Bool
	stubWindow(t, func(ctx context.Context, _ byte, _ control.SpeedPlan, _ func(float64)) (speedtest.WindowResult, error) {
		began <- struct{}{}
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		ended.Store(true)
		return speedtest.WindowResult{}, ctx.Err()
	})
	done := make(chan control.SpeedResult, 1)
	go func() {
		res, _ := ex.Speed(context.Background(), planned(testPlan))
		done <- res
	}()
	recv(t, began, "speed test starts")
	if err := ex.Remove("t"); err != nil {
		t.Fatal(err)
	}
	if !ended.Load() {
		t.Error("the tunnel was removed under its running speed test")
	}
	if res := recv(t, done, "speed test ends"); res.Measured {
		t.Errorf("canceled speed: %+v", res)
	}
	if listening(target) {
		t.Error("the probe responder outlived its tunnel")
	}
	if _, err := ex.TrialTest(context.Background(), control.TestPayload{Name: "t", Mode: "quick"}); err == nil {
		t.Error("a removed tunnel was tested")
	}
	if err := ex.Remove("t"); err != nil {
		t.Errorf("removing it again: %v", err)
	}
	// Late work while a removal runs.
	release := ex.fence("t")
	if _, err := ex.Test(context.Background(), "t"); err == nil || !strings.Contains(err.Error(), "being removed") {
		t.Errorf("test during removal: %v", err)
	}
	release()
}

// lateExec's probe notices the end of its session late and only then starts
// its responder.
type lateExec struct {
	slowExec
	probing chan struct{}
	bound   atomic.Bool
	ended   chan bool // whether the responder was there to be stopped
}

func (e *lateExec) TrialTest(ctx context.Context, p control.TestPayload) (control.TestResult, error) {
	close(e.probing)
	<-ctx.Done()
	time.Sleep(200 * time.Millisecond)
	e.bound.Store(true)
	return control.TestResult{Name: p.Name}, nil
}

func (e *lateExec) EndSession() { e.ended <- e.bound.Load() }

func TestSessionEndsItsProbesBeforeTheirResponders(t *testing.T) {
	h := newFakeHub(t)
	dir := t.TempDir()
	if err := saveIdentity(dir, h.id); err != nil {
		t.Fatal(err)
	}
	ex := &lateExec{probing: make(chan struct{}), ended: make(chan bool, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = Run(ctx, dir, ex) }()
	defer func() { cancel(); recv(t, done, "node stops") }()
	c := recv(t, h.conns, "session")
	h.send(c, control.ActTest, control.TestPayload{Name: "x", Mode: "quick"})
	recv(t, ex.probing, "probe")
	c.Close()
	if !recv(t, ex.ended, "session end") {
		t.Error("the responders were stopped while a probe could still start one")
	}
}

// A probe that was held up until its session is over must not leave a
// responder behind.
func TestLateProbeStartsNoResponder(t *testing.T) {
	k, _ := pair(freePort(t), freePort(t))
	ex := addonExec(t, k)
	fs, err := forwardsOf(k)
	if err != nil {
		t.Fatal(err)
	}
	run := tunnel.Run
	asked, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	tunnel.Run = func(name string, args ...string) (string, error) {
		once.Do(func() { close(asked); <-answer })
		return run(name, args...)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = ex.TrialTest(ctx, control.TestPayload{Name: "t", Mode: "quick"})
	}()
	recv(t, asked, "probe asks for the service state")
	cancel()
	ex.EndSession()
	close(answer)
	recv(t, done, "probe ends")
	defer ex.EndSession()
	if listening(fs[0].Target) {
		t.Error("a probe of a finished session started a responder")
	}
}

// The hub needs the far end and the backup method to see which tunnels a test
// would disturb.
func TestStatusNamesPeersAndBackup(t *testing.T) {
	ex := addonExec(t, catalog.TunnelConfig{Name: "t", Role: "iran", Method: "gre", RemoteIP: "10.0.0.2",
		RemoteAlternates: []string{"10.0.0.3"}, BackupMethod: "xfrm-ipsec"})
	st, err := ex.Status("")
	if err != nil || len(st) != 1 || st[0].BackupMethod != "xfrm-ipsec" || !slices.Equal(st[0].Peers, []string{"10.0.0.2", "10.0.0.3"}) {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestTrialTestThroughAnAddon(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	k, i := pair(listen, target)
	kex := addonExec(t, k)
	if r, err := kex.TrialTest(context.Background(), control.TestPayload{Name: "t", Mode: "deep"}); err != nil || !r.OK {
		t.Fatalf("kharej: %+v %v", r, err)
	}
	iex := addonExec(t, i)
	// The tool comes up a moment after the probe starts.
	time.AfterFunc(300*time.Millisecond, func() { tcpForwarder(t, listen, target, false) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := iex.TrialTest(ctx, control.TestPayload{Name: "t", Mode: "deep"})
	if err != nil || !r.OK || r.JitterMs == nil || r.Loss != 0 || r.MTU != 0 {
		t.Fatalf("deep: %+v %v", r, err)
	}
	r, err = iex.TrialTest(ctx, control.TestPayload{Name: "t", Mode: "quick"})
	if err != nil || !r.OK || r.JitterMs != nil {
		t.Fatalf("quick has one round trip, so no jitter: %+v %v", r, err)
	}

	// 32 streams fit through the responder.
	var conns []net.Conn
	for range 32 {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	for n, c := range conns {
		if !probeRound(c, "tcp", probeKey(k), make([]byte, probeMsgLen), make([]byte, 512), 2*time.Second) {
			t.Fatalf("connection %d was refused", n+1)
		}
	}
	// A trial responder ends with the hub session.
	kex.EndSession()
	if listening(target) {
		t.Error("the trial responder outlived the session")
	}
	short, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if r, err := iex.TrialTest(short, control.TestPayload{Name: "t", Mode: "quick"}); err != nil || r.OK || r.Detail == "" || time.Since(start) > 2*time.Second {
		t.Errorf("dead tunnel: %+v %v after %v", r, err, time.Since(start))
	}
}

// The engine writes its link count every 2 s; its probe socket knows sooner
// that the peer answers.
func TestTrialTestLayer4DoesNotWaitForTheLinkCount(t *testing.T) {
	old := tunnel.L4Dir
	tunnel.L4Dir = t.TempDir()
	t.Cleanup(func() { tunnel.L4Dir = old })
	ex := addonExec(t, catalog.TunnelConfig{Name: "t", Role: "iran", Method: "tcp", RemoteIP: "203.0.113.9"})
	dir := filepath.Join(tunnel.L4Dir, tunnel.Dev("t"))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(`{"ok":true,"rtt_ms":7,"peer_verified":true}`))
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, err := ex.TrialTest(ctx, control.TestPayload{Name: "t", Mode: "quick"})
	if err != nil || !r.OK || r.RTTms != 7 || r.Loss != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	// The Kharej end must not ask its engine: that opens a carrier connection
	// the speed test's streams can get stuck on.
	ln.Close()
	ex = addonExec(t, catalog.TunnelConfig{Name: "t", Role: "kharej", Method: "udpmux", RemoteIP: "203.0.113.9"})
	if r, err := ex.TrialTest(ctx, control.TestPayload{Name: "t", Mode: "quick"}); err != nil || !r.OK {
		t.Fatalf("kharej: %+v %v", r, err)
	}
}

// Reads run next to store changes: a fresh store is created once, and every
// read sees a whole file.
func TestStoreReadsNextToChanges(t *testing.T) {
	orig := tunnel.Run
	tunnel.Run = func(string, ...string) (string, error) { return "inactive", errors.New("inactive") }
	t.Cleanup(func() { tunnel.Run = orig })
	ex := &TunnelExecutor{StoreDir: t.TempDir()}
	codes := make([]string, 16)
	var wg sync.WaitGroup
	for n := range codes {
		wg.Go(func() {
			st, err := ex.store()
			if err != nil {
				t.Error(err)
				return
			}
			codes[n] = st.PanelCode
		})
	}
	wg.Wait()
	for _, c := range codes {
		if c == "" || c != codes[0] {
			t.Fatalf("parallel first reads made several stores: %v", codes)
		}
	}
	stop := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := ex.Status(""); err != nil {
					t.Error(err)
				}
				_, _ = ex.Test(context.Background(), "t1")
				_, _ = ex.SpeedLive(context.Background(), control.NamePayload{Name: "t1"})
			}
		})
	}
	for n := 1; n <= 20; n++ {
		ex.mu.Lock()
		st, err := ex.store()
		if err == nil {
			err = st.Upsert(catalog.TunnelConfig{Name: "t" + strconv.Itoa(n), Role: "iran", Method: "gre", Index: n})
		}
		ex.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if st, _ := ex.store(); len(st.Tunnels) != 20 || st.PanelCode != codes[0] {
		t.Fatalf("lost a change: %d tunnels", len(st.Tunnels))
	}
}

func TestMetricsPublishTheTrialCapabilities(t *testing.T) {
	m, err := (&TunnelExecutor{StoreDir: t.TempDir()}).Metrics(context.Background(), control.MetricsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Host.Caps, []string{"trial2", "remove-test", "fresh-import"}) || m.Host.MemAvailable == 0 || m.Host.Cores == 0 {
		t.Fatalf("host metrics: %+v", m.Host)
	}
}

func TestSpeedLiveLoadNeedsAFreshInterval(t *testing.T) {
	listen, target := freePort(t), freePort(t)
	k, _ := pair(listen, target)
	ex := addonExec(t, k)
	stubLoad(t, time.Second, control.HostLoad{CPUPct: 97})
	live := func() control.HostLoad {
		r, err := ex.SpeedLive(context.Background(), control.NamePayload{Name: "t"})
		if err != nil || r.Running {
			t.Fatalf("%+v %v", r, err)
		}
		return r.Load
	}
	if l := live(); l != (control.HostLoad{}) {
		t.Errorf("first poll has no interval yet: %+v", l)
	}
	if l := live(); l != (control.HostLoad{}) {
		t.Errorf("a poll right after another one: %+v", l)
	}
	time.Sleep(250 * time.Millisecond)
	if l := live(); l.CPUPct != 97 {
		t.Errorf("load: %+v", l)
	}
	if _, err := ex.SpeedLive(context.Background(), control.NamePayload{Name: "nope"}); err == nil {
		t.Error("unknown tunnel answered")
	}
}
