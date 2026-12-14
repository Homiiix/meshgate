package hub_test

// Reviewer probes for commit f94e325. These assert the security/concurrency
// properties the design claims; tests whose names start with TestReview are
// expected to fail and pin a bug (they say so in their failure message).

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

const pw = "correct horse battery"

// rawGet performs a GET with an explicit Cookie header and no jar, i.e. what an
// attacker holding a stolen cookie copy does.
func rawGet(t *testing.T, srv *httptest.Server, cookie string) int {
	t.Helper()
	req, err := http.NewRequest("GET", srv.URL+"/api/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "mg_session="+cookie)
	// srv.Client() trusts the rig's self-signed certificate, but carries no jar:
	// this is exactly what an attacker replaying a stolen cookie value has.
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func sessionCookie(t *testing.T, c *client) string {
	t.Helper()
	u, err := url.Parse(c.base)
	if err != nil {
		t.Fatal(err)
	}
	for _, ck := range c.hc.Jar.Cookies(u) {
		if ck.Name == "mg_session" {
			return ck.Value
		}
	}
	t.Fatal("no session cookie after login")
	return ""
}

// BUG (medium): rotating the owner password does not invalidate sessions that
// were issued under the old password. The only documented revocation is a hub
// restart, so the standard incident response ("someone stole my cookie, change
// the password") silently leaves the stolen cookie valid for up to 12h.
func TestReviewPasswordChangeDoesNotRevokeSessions(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	stolen := sessionCookie(t, c)
	if code := rawGet(t, r.srv, stolen); code != 200 {
		t.Fatalf("session should work before the change: %d", code)
	}

	if err := r.hub.SetPassword("a completely different password"); err != nil {
		t.Fatal(err)
	}
	if code := rawGet(t, r.srv, stolen); code != http.StatusUnauthorized {
		t.Fatalf("session issued before SetPassword still authenticates after the password changed: got %d, want 401", code)
	}
}

// BUG (medium, same root cause): POST /api/logout only clears the cookie in the
// browser. A copy of the cookie keeps working for the rest of the 12h TTL.
func TestReviewLogoutDoesNotInvalidateCookie(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	stolen := sessionCookie(t, c)
	if code, _ := c.do("POST", "/api/logout", nil, nil); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code := rawGet(t, r.srv, stolen); code != http.StatusUnauthorized {
		t.Fatalf("cookie captured before logout still authenticates: got %d, want 401", code)
	}
}

// ---------------------------------------------------------------- harness bits

// rigWith builds a rig with custom hub options (the shared newRig fixes them).
func rigWith(t *testing.T, opt hub.Options) *rig {
	t.Helper()
	cert, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	opt.CertSHA256 = hex.EncodeToString(sum[:])
	opt.Dir = t.TempDir()
	h, err := hub.New(opt)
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

// blockedExec answers Status only when released, to hold an operation in flight.
type blockedExec struct {
	*fakeExec
	entered chan struct{}
	release chan struct{}
}

func newBlockedExec(role string) *blockedExec {
	return &blockedExec{fakeExec: newExec(role), entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (b *blockedExec) Status(name string) ([]control.TunnelStatus, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return b.fakeExec.Status(name)
}

// gateStopExec blocks Stop until released, so a second operation can be driven
// into the same node while the first is still in flight.
type gateStopExec struct {
	*fakeExec
	entered chan struct{}
	release chan struct{}
}

func newGateStopExec(role string) *gateStopExec {
	return &gateStopExec{fakeExec: newExec(role), entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (g *gateStopExec) Stop(name string) error {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.release
	return g.fakeExec.Stop(name)
}

// BUG (low, "Concurrency in Hub.Call/readLoop"): Hub.Call waits for the full
// OpTimeout when the node connection dies; it never notices that the pending
// report can no longer arrive. Mid-deploy a node reconnect therefore stalls the
// deploy for OpTimeout (90s by default) instead of failing at once.
func TestReviewCallHangsUntilTimeoutAfterDisconnect(t *testing.T) {
	r := rigWith(t, hub.Options{OpTimeout: 3 * time.Second})
	ex := newBlockedExec("iran")
	id := r.join("a", "10.0.0.1", ex)

	done := make(chan error, 1)
	go func() {
		_, err := r.hub.Call(context.Background(), id, "", control.ActStatus, control.NamePayload{Name: "t1"})
		done <- err
	}()
	select {
	case <-ex.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("op never reached the node")
	}
	// The node is gone: its socket is closed and it will never answer this op.
	r.hub.Close()

	start := time.Now()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("call reported success after the connection dropped")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("call took %s to notice a dead connection (took the whole OpTimeout); want an immediate error", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("call never returned")
	}
	close(ex.release)
}

// BUG (low, "deploy locking"): Test is the only pair operation that does not
// take the per-pair lock (Deploy/RemovePair/StartPair/StopPair all do). An
// in-flight test therefore writes pair state after a later operation already
// settled it, so the badge and last_error describe a probe that finished before
// the owner's Stop did.
func TestReviewInFlightTestOverwritesStoppedState(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newExec("iran"), newGateStopExec("kharej")
	a := r.join("a", "10.0.0.1", iranEx)
	b := r.join("b", "10.0.0.2", kharejEx)

	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	if p, err = r.hub.Deploy(ctx, p.ID); err != nil {
		t.Fatalf("deploy: %v", err)
	}

	stopDone := make(chan error, 1)
	go func() { _, err := r.hub.StopPair(ctx, p.ID); stopDone <- err }()
	select {
	case <-kharejEx.entered: // stop is in flight, held on the kharej side
	case <-time.After(5 * time.Second):
		t.Fatal("stop never reached the node")
	}

	testCtx, testCancel := context.WithTimeout(ctx, 2*time.Second)
	defer testCancel()
	testDone := make(chan error, 1)
	go func() { _, err := r.hub.Test(testCtx, p.ID); testDone <- err }()
	time.Sleep(100 * time.Millisecond) // the test op is now in flight behind the stop
	close(kharejEx.release)

	if err := <-stopDone; err != nil {
		t.Fatalf("stop: %v", err)
	}
	// The stop has settled the pair...
	if got, _ := r.hub.Pair(p.ID); got.State != "stopped" {
		t.Fatalf("stop settled the pair as %q, want stopped", got.State)
	}
	<-testDone
	// ...and the test that was already running when it settled writes over it.
	got, _ := r.hub.Pair(p.ID)
	if got.State != "stopped" {
		t.Fatalf("stale Test verdict overwrote a settled Stop: state=%q last_error=%q, want state=%q last_error=\"\"",
			got.State, got.LastError, "stopped")
	}
}

// Control probe: one join token must enroll exactly one node even under
// concurrent use. Expected to pass (enroll holds the state lock).
func TestReviewJoinTokenSingleUseUnderConcurrency(t *testing.T) {
	r := newRig(t)
	tok, err := r.hub.NewJoinToken(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		id  string
		err error
	}
	outs := make(chan res, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			id, err := node.Join(r.ctx, tok, t.TempDir(), "n", "10.0.0.1")
			_ = i
			outs <- res{id.Node, err}
		}(i)
	}
	ok := 0
	for i := 0; i < 8; i++ {
		if r := <-outs; r.err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d concurrent enrollments succeeded with one single-use token, want 1", ok)
	}
	if n := len(r.hub.Nodes()); n != 1 {
		t.Fatalf("hub enrolled %d nodes from one token, want 1", n)
	}
}

// Control probe: two concurrent Deploys of the same pair must not leave two
// tunnels behind on a node (pairMu + nodeMu). Expected to pass.
func TestReviewConcurrentDeployLeavesOneTunnel(t *testing.T) {
	r := newRig(t)
	iranEx, kharejEx := newExec("iran"), newExec("kharej")
	a := r.join("a", "10.0.0.1", iranEx)
	b := r.join("b", "10.0.0.2", kharejEx)
	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() { _, _ = r.hub.Deploy(ctx, p.ID); done <- struct{}{} }()
	}
	<-done
	<-done
	iranEx.mu.Lock()
	defer iranEx.mu.Unlock()
	live := map[string]bool{}
	for name, up := range iranEx.running {
		if up {
			live[name] = true
		}
	}
	if len(live) != 1 {
		t.Fatalf("after two concurrent deploys the iran node runs %d tunnels %v, want 1", len(live), live)
	}
}

// Control probe: a failed Kharej import must not leave the Iran-side tunnel
// behind (documented rollback). Expected to pass.
func TestReviewDeployRollsBackIranOnImportFailure(t *testing.T) {
	r := newRig(t)
	iranEx := newExec("iran")
	a := r.join("a", "10.0.0.1", iranEx)
	b := r.join("b", "10.0.0.2", &failImportExec{fakeExec: newExec("kharej")})

	p, err := r.hub.PutPair(hub.PairSpec{Name: "web", Iran: a, Kharej: b, Method: "gre"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	got, err := r.hub.Deploy(ctx, p.ID)
	if err == nil {
		t.Fatal("deploy succeeded although the kharej import failed")
	}
	if got.State != hub.StateFailed {
		t.Fatalf("state %q, want failed", got.State)
	}
	iranEx.mu.Lock()
	running, created := iranEx.running["web"], len(iranEx.created)
	iranEx.mu.Unlock()
	if created != 1 {
		t.Fatalf("iran created %d tunnels, want 1", created)
	}
	if running {
		t.Fatal("rollback left the iran tunnel running")
	}
	if got.IranTunnel != "" {
		t.Fatalf("rollback left iran tunnel name %q recorded", got.IranTunnel)
	}
}

type failImportExec struct{ *fakeExec }

func (f *failImportExec) Import(p control.ImportPayload) (control.TunnelResult, error) {
	return control.TunnelResult{}, context.DeadlineExceeded
}

var _ = cookiejar.New
