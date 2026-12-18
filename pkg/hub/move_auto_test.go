package hub_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
	"meshgate/pkg/version"
)

// swap lets one listening address serve the throwaway check listener first
// and the restored hub later, as on the real new server.
type swap struct {
	mu sync.Mutex
	h  http.Handler
}

func (s *swap) set(h http.Handler) { s.mu.Lock(); s.h = h; s.mu.Unlock() }
func (s *swap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	h := s.h
	s.mu.Unlock()
	h.ServeHTTP(w, r)
}

type moveEnv struct {
	t      *testing.T
	a      *rig // the old hub
	dir    string
	cert   tls.Certificate
	pin    string
	target string // the new server's address
	sw     *swap
	bsrv   *httptest.Server
	bcert  atomic.Pointer[tls.Certificate] // what the new address presents
}

// newMoveEnv starts an old hub with a login and a software bundle, and a
// listening address for the new server that serves the given certificate.
func newMoveEnv(t *testing.T) *moveEnv {
	t.Helper()
	// Nodes report this build's version; the move needs nodes that follow it.
	if old := version.Version; old != "2.10.0" {
		version.Version = "2.10.0"
		t.Cleanup(func() { version.Version = old })
	}
	dir := t.TempDir()
	cert, pin, err := hub.LoadOrCreateCert(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	spki, err := hub.SPKIPin(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	bundle := t.TempDir()
	for name, body := range map[string]string{"install.sh": "#!/bin/sh\n", "SHA256SUMS": "x\n", "meshgate-kernel.sh": "k\n",
		"meshgate-linux-amd64": "bin", "meshgate-hub-linux-amd64": "hub"} {
		if err := os.WriteFile(filepath.Join(bundle, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: pin, SPKIPin: spki, BundleDir: bundle})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetPassword("test dashboard"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ctx, cancel := context.WithCancel(context.Background())
	stop := func() { cancel(); h.Close(); srv.Close() }
	t.Cleanup(stop)
	e := &moveEnv{t: t, a: &rig{t: t, hub: h, srv: srv, ctx: ctx, stop: stop}, dir: dir, cert: cert, pin: pin, sw: &swap{h: http.NotFoundHandler()}}
	e.bcert.Store(&cert)
	e.bsrv = httptest.NewUnstartedServer(e.sw)
	e.bsrv.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return e.bcert.Load(), nil }}
	e.bsrv.StartTLS()
	t.Cleanup(e.bsrv.Close)
	e.target = e.bsrv.Listener.Addr().String()
	return e
}

// call sends one move step to the old hub the way the script's curl does.
func (e *moveEnv) call(method, path, body string, hdr map[string]string) (int, http.Header, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.a.srv.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.a.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

var moveCode = regexp.MustCompile(`/move/([A-Za-z0-9_-]+) \| sudo bash$`)

// start issues a move command to the new address and returns its code.
func (e *moveEnv) start(force bool) string {
	e.t.Helper()
	v, err := e.a.hub.StartMove(e.target, force)
	if err != nil {
		e.t.Fatal(err)
	}
	m := moveCode.FindStringSubmatch(v.Command)
	if m == nil || !strings.HasPrefix(v.Command, "curl -fsSk --pinnedpubkey 'sha256//") {
		e.t.Fatalf("unexpected command %q", v.Command)
	}
	return m[1]
}

const checkTok = "00112233445566778899aabbccddeeff"

// checkSeen is what the new address serves for checkTok (its hash).
func checkSeen() string {
	sum := sha256.Sum256([]byte(checkTok))
	return hex.EncodeToString(sum[:])
}

// checkAndFreeze runs the reachability check and takes the snapshot.
func (e *moveEnv) checkAndFreeze(code string) (session string, backup []byte) {
	e.t.Helper()
	e.check(code)
	return e.freeze(code)
}

// check serves the token at the new address and asks the old hub to check.
func (e *moveEnv) check(code string) {
	e.t.Helper()
	e.sw.set(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/meshgate-move-check" {
			fmt.Fprint(w, checkSeen())
		}
	}))
	if st, _, body := e.call("POST", "/move/"+code+"/check", checkTok, nil); st != 200 {
		e.t.Fatalf("check: %d %s", st, body)
	}
}

func (e *moveEnv) freeze(code string) (session string, backup []byte) {
	e.t.Helper()
	st, hdr, body := e.call("POST", "/move/"+code+"/state", movePass+"\n", map[string]string{"X-Move-Check": checkTok})
	if st != 200 || !strings.HasPrefix(body, "MGB1") || hdr.Get("X-Move-Session") == "" {
		e.t.Fatalf("state: %d %.200s", st, body)
	}
	return hdr.Get("X-Move-Session"), []byte(body)
}

const movePass = "0123456789abcdef0123456789abcdef"

// restore starts the new hub from the snapshot behind the new address.
func (e *moveEnv) restore(backup []byte) *rig {
	e.t.Helper()
	file, dest := filepath.Join(e.t.TempDir(), "hub.mgb"), filepath.Join(e.t.TempDir(), "hub")
	if err := os.WriteFile(file, backup, 0o600); err != nil {
		e.t.Fatal(err)
	}
	if _, err := hub.ReadBackup(file, movePass, dest); err != nil {
		e.t.Fatal(err)
	}
	b, err := hub.New(hub.Options{Dir: dest, CertSHA256: e.pin})
	if err != nil {
		e.t.Fatal(err)
	}
	b.SetPublicURL("wss://" + e.target + "/v1/node")
	e.sw.set(b.Handler())
	ctx, cancel := context.WithCancel(context.Background())
	stop := func() { cancel(); b.Close() }
	e.t.Cleanup(stop)
	return &rig{t: e.t, hub: b, srv: e.bsrv, ctx: ctx, stop: stop}
}

// joinNode enrolls a node with the old hub; run starts its control loop.
func (e *moveEnv) joinNode(name string, run bool) (string, node.Identity) {
	e.t.Helper()
	tok, err := e.a.hub.NewJoinToken(time.Minute)
	if err != nil {
		e.t.Fatal(err)
	}
	dir := e.t.TempDir()
	id, err := node.Join(e.a.ctx, tok, dir, name, "192.0.2.1")
	if err != nil {
		e.t.Fatal(err)
	}
	if run {
		go node.Run(e.a.ctx, dir, newExec("iran"))
		e.a.waitOnline(id)
	}
	return dir, id
}

// oldNode is a 2.9.0 node: it does not know the repoint action or the
// moved frame. It records what the hub told it on each connection.
func (e *moveEnv) oldNode(id node.Identity) <-chan control.Frame {
	return e.fakeNode(id, "2.9.0", func(op *control.Envelope) string { return fmt.Sprintf("unsupported action %q", op.Action) })
}

// fakeNode says hello as software and answers every operation with the
// error fail returns (noAnswer: none at all).
func (e *moveEnv) fakeNode(id node.Identity, software string, fail func(*control.Envelope) string) <-chan control.Frame {
	e.t.Helper()
	got := make(chan control.Frame, 8)
	d := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	connect := func() {
		c, _, err := d.Dial("wss://"+e.a.srv.Listener.Addr().String()+"/v1/node", nil)
		if err != nil {
			return
		}
		defer c.Close()
		var ch control.Frame
		if c.ReadJSON(&ch) != nil {
			return
		}
		_ = c.WriteJSON(control.Frame{Type: control.FrameHello, Node: id.Node, Software: software, PublicIP: id.PublicIP,
			Sig: control.SignHello(id.Key, id.Node, id.PublicIP, ch.Nonce)})
		var w control.Frame
		if c.ReadJSON(&w) != nil {
			return
		}
		got <- w
		for {
			var f control.Frame
			if c.ReadJSON(&f) != nil {
				return
			}
			if f.Type == control.FrameOp && f.Op != nil {
				msg := fail(f.Op)
				if msg == noAnswer {
					continue
				}
				r := control.Report{OpID: f.Op.OpID, Node: id.Node, Error: msg}
				control.SignReport(id.Key, &r)
				_ = c.WriteJSON(control.Frame{Type: control.FrameReport, Report: &r})
			}
		}
	}
	go func() {
		for e.a.ctx.Err() == nil {
			connect()
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return got
}

func (r *rig) waitOnlineID(id string) {
	r.t.Helper()
	r.waitOnline(node.Identity{Node: id})
}

func TestOneLineMoveSwitchesEveryServer(t *testing.T) {
	e := newMoveEnv(t)
	tehranDir, tehran := e.joinNode("tehran", true)
	_, frankfurt := e.joinNode("frankfurt", true)
	sleeperDir, sleeper := e.joinNode("sleeper", false)
	_, old := e.joinNode("old-node", false)
	oldSaw := e.oldNode(old)
	if w := <-oldSaw; w.Type != control.FrameWelcome {
		t.Fatalf("old node: %+v", w)
	}
	e.a.waitOnline(old)

	if _, err := e.a.hub.StartMove(e.target, false); err == nil || !strings.Contains(err.Error(), "old-node (2.9.0)") {
		t.Fatal("a server that cannot follow must be named before the move", err)
	}
	code := e.start(true)
	if st, _, script := e.call("GET", "/move/"+code, "", nil); st != 200 || !strings.Contains(script, "CODE='"+code+"'") ||
		!strings.Contains(script, "TO='"+e.target+"'") || !strings.Contains(script, "--restore-hub") {
		t.Fatalf("script: %d %.300s", st, script)
	} else if out, err := exec.Command("bash", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("script syntax: %v %s", err, out)
	}
	session, backup := e.checkAndFreeze(code)

	// Paused: no changes, no new servers, while nodes stay connected.
	if _, err := e.a.hub.NewJoinToken(time.Minute); err == nil || !strings.Contains(err.Error(), "moving") {
		t.Fatal("join tokens must wait for the move", err)
	}
	c := e.a.client()
	if c.login("test dashboard") != 200 {
		t.Fatal("login must still work while moving")
	}
	if st, out := c.do("POST", "/api/join", nil, nil); st != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "paused") {
		t.Fatalf("dashboard change during the move: %d %v", st, out)
	}
	rec := httptest.NewRecorder()
	e.a.hub.AdminHandler().ServeHTTP(rec, httptest.NewRequest("POST", "/passwd", strings.NewReader(`{}`)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("admin socket change during the move: %d %s", rec.Code, rec.Body)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkTok}); st != http.StatusConflict {
		t.Fatal("the snapshot is handed out once", st)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/switch", "", nil); st != http.StatusForbidden {
		t.Fatal("switch needs the session from the snapshot", st)
	}

	b := e.restore(backup)
	st, _, out := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session})
	if st != 200 {
		t.Fatalf("switch: %d %s", st, out)
	}
	for _, want := range []string{"moved to https://" + e.target, "frankfurt", "tehran", "offline:     sleeper", "too old:     old-node", "node repoint " + e.target} {
		if !strings.Contains(out, want) {
			t.Errorf("switch report lacks %q:\n%s", want, out)
		}
	}
	if st, _, again := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session}); st != 200 || again != out {
		t.Fatalf("asking again must return the same result: %d %s", st, again)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/abort", "", map[string]string{"X-Move-Session": session}); st == 200 {
		t.Fatal("a finished move cannot be aborted")
	}
	b.waitOnline(tehran)
	b.waitOnline(frankfurt)
	got, err := node.LoadIdentity(tehranDir)
	tehran.Hub = "wss://" + e.target + "/v1/node"
	if err != nil || !reflect.DeepEqual(got, tehran) {
		t.Fatal("only the hub address may change", err)
	}
	if _, err := b.hub.Call(b.ctx, frankfurt.Node, "", control.ActStatus, control.NamePayload{}); err != nil {
		t.Fatal("the new hub commands the moved server", err)
	}

	// The old hub now only points the way.
	if m, ok := e.a.hub.MovedTo(); !ok || m.To != e.target {
		t.Fatal("old hub must record the move", m)
	}
	if st, out := c.do("GET", "/api/state", nil, nil); st != http.StatusGone || out["moved_to"] != "https://"+e.target {
		t.Fatalf("old dashboard after the move: %d %v", st, out)
	}
	if st, out := e.a.client().do("GET", "/api/state", nil, nil); st != http.StatusUnauthorized {
		t.Fatalf("the new address is for signed-in owners only: %d %v", st, out)
	}
	rec = httptest.NewRecorder()
	e.a.hub.AdminHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/api/state", nil))
	if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "https://"+e.target) {
		t.Fatalf("command line after the move: %d %s", rec.Code, rec.Body)
	}
	if st, _, out := e.call("GET", "/install/0123456789abcdef0123", "", nil); st != http.StatusGone || !strings.Contains(out, e.target) {
		t.Fatalf("add-server line after the move: %d %s", st, out)
	}
	go node.Run(e.a.ctx, sleeperDir, newExec("iran"))
	b.waitOnline(sleeper) // offline during the move: it follows on its next connect
	select {
	case w := <-oldSaw:
		if w.Type != control.FrameMoved || w.Hub != e.target || !strings.Contains(w.Error, "node repoint "+e.target) {
			t.Fatalf("old node was told %+v", w)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the old node was never told where the hub went")
	}
	again, err := hub.New(hub.Options{Dir: e.dir, CertSHA256: e.pin})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.MovedTo(); !ok {
		t.Fatal("a restarted old hub must still know it moved")
	}
	if _, err := again.NewJoinToken(time.Minute); err == nil {
		t.Fatal("a moved hub must not enroll servers")
	}
	// A retired hub never becomes a move target again (no ping-pong).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := node.Repoint(ctx, tehranDir, e.a.srv.Listener.Addr().String()); err == nil || !strings.Contains(err.Error(), "moved") {
		t.Fatal("repoint to the retired hub must be refused", err)
	}
}

func TestMoveCancelsWhenNoServerCanSwitch(t *testing.T) {
	e := newMoveEnv(t)
	dir, id := e.joinNode("tehran", true)
	before, _ := os.ReadFile(filepath.Join(dir, "node.json"))
	code := e.start(false)
	session, _ := e.checkAndFreeze(code)
	// Same certificate, but a hub that never had this server or key.
	other := t.TempDir()
	for _, f := range []string{"cert.pem", "key.pem"} {
		raw, _ := os.ReadFile(filepath.Join(e.dir, f))
		_ = os.WriteFile(filepath.Join(other, f), raw, 0o600)
	}
	x, err := hub.New(hub.Options{Dir: other, CertSHA256: e.pin})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Close)
	e.sw.set(x.Handler())
	st, _, out := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session})
	if st != http.StatusConflict || !strings.Contains(out, "no server could switch") || !strings.Contains(out, "tehran: ") {
		t.Fatalf("switch: %d %s", st, out)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "node.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("a failed switch changed the server")
	}
	if _, ok := e.a.hub.MovedTo(); ok {
		t.Fatal("a failed switch must not retire the old hub")
	}
	if _, err := e.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("the old hub must accept changes again", err)
	}
	if _, err := e.a.hub.Call(e.a.ctx, id.Node, "", control.ActStatus, control.NamePayload{}); err != nil {
		t.Fatal("the server must still be managed by the old hub", err)
	}
	if st, _, again := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session}); st != http.StatusConflict || again != out {
		t.Fatalf("asking again must return the same cancellation: %d %s", st, again)
	}
	if v, ok := e.a.hub.MoveStatus(); !ok || v.Phase != "cancelled" || !strings.Contains(v.Result, "no server could switch") {
		t.Fatalf("move -status must show the last result: %+v", v)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "moved.json")); !os.IsNotExist(err) {
		t.Fatal("a cancelled switch must remove its marker", err)
	}
}

// The old hub records the move before any server acts on it: a hub that
// stops mid-switch (crash, restart, reboot) must come back retired and send
// servers on, never take control back.
func TestMoveRecordedBeforeServersAct(t *testing.T) {
	defer hub.SetMoveSwitchTimeout(3 * time.Second)()
	e := newMoveEnv(t)
	dir, _ := e.joinNode("tehran", true)
	_, silent := e.joinNode("silent", false)
	saw := e.fakeNode(silent, "2.10.0", func(op *control.Envelope) string {
		if op.Action == control.ActRepoint {
			return noAnswer
		}
		return "unsupported action"
	})
	<-saw
	e.a.waitOnline(silent)
	code := e.start(true)
	session, backup := e.checkAndFreeze(code)
	e.restore(backup)
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest("POST", e.a.srv.URL+"/move/"+code+"/switch", nil)
		req.Header.Set("X-Move-Session", session)
		if resp, err := e.a.srv.Client().Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if got, _ := node.LoadIdentity(dir); strings.Contains(got.Hub, e.target) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tehran never moved")
		}
	}
	select {
	case <-done:
		t.Fatal("the switch should still wait for the silent server")
	default:
	}
	// The hub process dies now; a new one starts from the same directory.
	again, err := hub.New(hub.Options{Dir: e.dir, CertSHA256: e.pin})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if m, ok := again.MovedTo(); !ok || m.To != e.target {
		t.Fatal("a hub restarted mid-switch must come back retired")
	}
	<-done
}

const noAnswer = "<no answer>"

// The script's request for the switch dies (Ctrl-C, SSH drop, network blip)
// while servers are still moving. The switch must finish on its own and the
// old hub must retire, never take control back from servers that moved.
func TestMoveSwitchSurvivesLostRequest(t *testing.T) {
	e := newMoveEnv(t)
	dir, id := e.joinNode("tehran", true)
	code := e.start(false)
	session, backup := e.checkAndFreeze(code)
	b := e.restore(backup)
	bh := b.hub.Handler()
	e.sw.set(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/node" {
			time.Sleep(400 * time.Millisecond) // a slow path to the new server
		}
		bh.ServeHTTP(w, r)
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", e.a.srv.URL+"/move/"+code+"/switch", nil)
	req.Header.Set("X-Move-Session", session)
	if resp, err := e.a.srv.Client().Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("the client should have given up first")
	}
	st, _, out := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session})
	if st != 200 || !strings.Contains(out, "moved:       tehran") {
		t.Fatalf("asking again must return the switch's result: %d %s", st, out)
	}
	if _, ok := e.a.hub.MovedTo(); !ok {
		t.Fatal("the old hub must retire")
	}
	if _, err := e.a.hub.NewJoinToken(time.Minute); err == nil {
		t.Fatal("split control: the old hub accepts changes after its server moved")
	}
	if got, _ := node.LoadIdentity(dir); !strings.Contains(got.Hub, e.target) {
		t.Fatal("the server did not move", got.Hub)
	}
	b.waitOnline(id)
}

// A server that got the request but whose answer never came back may have
// moved: the old hub must not cancel and take control back.
func TestMoveFinishesWhenAnswersAreLost(t *testing.T) {
	defer hub.SetMoveSwitchTimeout(time.Second)()
	e := newMoveEnv(t)
	_, id := e.joinNode("silent", false)
	saw := e.fakeNode(id, "2.10.0", func(op *control.Envelope) string {
		if op.Action == control.ActRepoint {
			return noAnswer
		}
		return "unsupported action"
	})
	<-saw
	e.a.waitOnline(id)
	code := e.start(true) // it cannot answer the reach check either
	session, backup := e.checkAndFreeze(code)
	e.restore(backup)
	st, _, out := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session})
	if st != 200 || !strings.Contains(out, "unconfirmed: silent") {
		t.Fatalf("switch: %d %s", st, out)
	}
	if _, ok := e.a.hub.MovedTo(); !ok {
		t.Fatal("the old hub must retire when a server may have moved")
	}
}

// Every connected server that can follow must reach the new address before
// anything changes, unless the owner chose to move anyway.
func TestMoveCheckNamesServersThatCannotReach(t *testing.T) {
	e := newMoveEnv(t)
	_, id := e.joinNode("far-away", false)
	saw := e.fakeNode(id, "2.10.0", func(*control.Envelope) string { return "dial tcp: i/o timeout" })
	<-saw
	e.a.waitOnline(id)
	code := e.start(false)
	e.sw.set(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, checkSeen()) }))
	st, _, out := e.call("POST", "/move/"+code+"/check", checkTok, nil)
	if st != http.StatusConflict || !strings.Contains(out, "far-away (dial tcp: i/o timeout)") || !strings.Contains(out, "Move anyway") {
		t.Fatalf("check: %d %s", st, out)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkTok}); st != http.StatusForbidden {
		t.Fatal("no snapshot without a passed check", st)
	}
	if _, err := e.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("a failed check must not pause the hub", err)
	}
	code = e.start(true)
	st, _, out = e.call("POST", "/move/"+code+"/check", checkTok, nil)
	if st != 200 || !strings.Contains(out, "far-away") || !strings.Contains(out, "node repoint "+e.target) {
		t.Fatalf("forced check: %d %s", st, out)
	}
}

// The snapshot waits for changes that are still running, and a leaked code
// alone does not get it.
func TestMoveStateWaitsAndNeedsTheCheck(t *testing.T) {
	e := newMoveEnv(t)
	code := e.start(false)
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkTok}); st != http.StatusForbidden {
		t.Fatal("the code alone must not hand out the snapshot", st)
	}
	e.check(code)
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": "ffffffffffffffffffffffffffffffff"}); st != http.StatusForbidden {
		t.Fatal("a wrong check token must not hand out the snapshot", st)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkSeen()}); st != http.StatusForbidden {
		t.Fatal("what the new address serves (anyone can read it) must not hand out the snapshot", st)
	}
	defer hub.SetHubUpdateForTest(nil, func() bool { return true }, "")()
	if st, _, _ := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkTok}); st != http.StatusLocked {
		t.Fatal("no snapshot while the hub updates itself", st)
	}
	if _, err := e.a.hub.StartMove("198.51.100.9", false); err == nil || !strings.Contains(err.Error(), "updating itself") {
		t.Fatal("no new move while the hub updates itself", err)
	}
	hub.SetHubUpdateForTest(nil, func() bool { return false }, "")
	release := e.a.hub.HoldWork()
	st, _, out := e.call("POST", "/move/"+code+"/state", movePass, map[string]string{"X-Move-Check": checkTok})
	if st != http.StatusLocked || !strings.Contains(out, "still running") {
		t.Fatalf("state while a change runs: %d %s", st, out)
	}
	if err := e.a.hub.TryWork(); err != nil {
		t.Fatal("waiting must not pause the hub yet", err)
	}
	release()
	e.freeze(code)
	if err := e.a.hub.TryWork(); err == nil || !strings.Contains(err.Error(), "paused") {
		t.Fatal("no change (deploy, test, update) may start once the snapshot is out", err)
	}
}

func TestMoveRefusesAnotherHubAtTheAddress(t *testing.T) {
	e := newMoveEnv(t)
	dir, _ := e.joinNode("tehran", true)
	before, _ := os.ReadFile(filepath.Join(dir, "node.json"))
	code := e.start(false)
	session, _ := e.checkAndFreeze(code)
	e.sw.set(newRig(t).hub.Handler())
	other, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	e.bcert.Store(&other)
	st, _, out := e.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session})
	if st != http.StatusConflict || !strings.Contains(out, "not running this hub's copy") || strings.Contains(out, "tehran") {
		t.Fatalf("switch to a different certificate: %d %s", st, out)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "node.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("refused switch changed the server")
	}
	if _, err := e.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("the old hub must accept changes again", err)
	}
}

func TestMoveCheckAndPauseLimits(t *testing.T) {
	e := newMoveEnv(t)
	code := e.start(false)
	e.sw.set(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ffffffffffffffffffffffffffffffff") }))
	if st, _, out := e.call("POST", "/move/"+code+"/check", "00112233445566778899aabbccddeeff", nil); st != http.StatusConflict || !strings.Contains(out, "not this server") {
		t.Fatalf("another server at the address: %d %s", st, out)
	}
	if st, _, _ := e.call("POST", "/move/"+code+"/check", "not hex", nil); st != http.StatusBadRequest {
		t.Fatal("bad token", st)
	}
	e.bsrv.Close()
	if st, _, out := e.call("POST", "/move/"+code+"/check", "00112233445566778899aabbccddeeff", nil); st != http.StatusBadGateway || !strings.Contains(out, "Open TCP port 8443") {
		t.Fatalf("closed port: %d %s", st, out)
	}
	if _, err := e.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("a check must not pause the hub", err)
	}
	if st, _, out := e.call("GET", "/move/wrong-code-0123456789", "", nil); st != 200 || !strings.Contains(out, "exit 1") || !strings.Contains(out, "expired") {
		t.Fatalf("unknown code: the script itself must explain (curl -f hides error pages): %d %s", st, out)
	}

	defer hub.SetMoveFreezeLimit(100 * time.Millisecond)()
	f := newMoveEnv(t)
	code = f.start(false)
	session, _ := f.checkAndFreeze(code)
	if _, err := f.a.hub.NewJoinToken(time.Minute); err == nil {
		t.Fatal("paused")
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := f.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("an abandoned move must resume changes", err)
	}
	if st, _, out := f.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session}); st != http.StatusConflict || !strings.Contains(out, "Nothing moved") {
		t.Fatalf("an expired move must tell its script that nothing moved (so it stops its copy): %d %s", st, out)
	}

	g := newMoveEnv(t)
	code = g.start(false)
	session, _ = g.checkAndFreeze(code)
	if st, _, _ := g.call("POST", "/move/"+code+"/abort", "", map[string]string{"X-Move-Session": session}); st != 200 {
		t.Fatal("abort", st)
	}
	if _, err := g.a.hub.NewJoinToken(time.Minute); err != nil {
		t.Fatal("abort resumes changes", err)
	}
	if st, _, out := g.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session}); st != http.StatusConflict || !strings.Contains(out, "Nothing moved") {
		t.Fatalf("an aborted move cannot switch: %d %s", st, out)
	}

	// Cancelled in the dashboard while paused: the script learns it too.
	k := newMoveEnv(t)
	code = k.start(false)
	session, _ = k.checkAndFreeze(code)
	if err := k.a.hub.CancelMove(); err != nil {
		t.Fatal(err)
	}
	if st, _, out := k.call("POST", "/move/"+code+"/switch", "", map[string]string{"X-Move-Session": session}); st != http.StatusConflict || !strings.Contains(out, "cancelled on the old hub") {
		t.Fatalf("a cancelled move: %d %s", st, out)
	}
	if err := k.a.hub.TryWork(); err != nil {
		t.Fatal("cancel resumes changes", err)
	}
}

func TestNormalizeMoveTarget(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7:8443", " 203.0.113.7:9443 ": "203.0.113.7:9443", "https://hub.example.org/": "hub.example.org:8443",
		"hub.example.org:443": "hub.example.org:443", "2001:db8::1": "[2001:db8::1]:8443", "[2001:db8::1]:8443": "[2001:db8::1]:8443",
	} {
		if got, err := hub.NormalizeMoveTarget(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "host:0", "host:65536", "-bad", "a b", "user@host", "host/path", "ws://x:1"} {
		if got, err := hub.NormalizeMoveTarget(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}
