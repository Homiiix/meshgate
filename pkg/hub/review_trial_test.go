package hub_test

// Reviewer probes for the hub trial feature (21bcf07, 4bea6ca, 05f30a3).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
)

// rigWithDir is rigWith, plus the state directory so a probe can reopen the hub
// over the same state (what a restart does).
func rigWithDir(t *testing.T) (*rig, string) {
	t.Helper()
	cert, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	dir := t.TempDir()
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); h.Close(); srv.Close() })
	return &rig{t: t, hub: h, srv: srv, ctx: ctx, stop: cancel}, dir
}

// BUG (medium-low): a hub restart or crash during a trial leaves the "trial"
// pair in hub.json (the job that would have removed it lives only in memory),
// and PutPair requires unique names — so the first thing every later trial does
// fails with `a pair named "trial" already exists` for as long as the leftover
// sits there, i.e. until the owner deletes it by hand.
func TestReviewLeftoverTrialPairDoesNotBlockLaterTrials(t *testing.T) {
	r, dir := rigWithDir(t)
	iran := r.join("tehran", "10.0.0.1", newExec("iran"))
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))

	// Exactly what a trial that died with the hub leaves behind.
	if _, err := r.hub.PutPairUnchecked(hub.PairSpec{Name: "trial", Iran: iran, Kharej: kharej, Method: "gre"}); err != nil {
		t.Fatal(err)
	}

	// Restart: a fresh hub over the same state directory.
	h2, err := hub.New(hub.Options{Dir: dir, CertSHA256: "00"})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()

	// The leftover must not block a new test tunnel of the same name.
	if _, err := h2.PutPairUnchecked(hub.PairSpec{Name: "trial", Iran: iran, Kharej: kharej, Method: "gre"}); err != nil {
		t.Fatalf("after a hub restart the leftover trial pair blocks every new trial: %v", err)
	}
	// And the owner cannot take a test-tunnel name: every trial removes those.
	for _, name := range []string{"trial", "tr-12345", "TR-1234abc"} {
		if _, err := h2.PutPair(hub.PairSpec{Name: name, Iran: iran, Kharej: kharej, Method: "gre"}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("PutPair(%q) = %v, want refused as reserved", name, err)
		}
	}
}

// slowCreateExec blocks Create so a trial stays in flight while a second one is
// attempted.
type slowCreateExec struct {
	*fakeExec
	entered chan struct{}
	release chan struct{}
}

func (s *slowCreateExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return s.fakeExec.Create(tc)
}

// BUG (low-medium): the admin-socket /trial route calls Hub.Trial directly
// instead of StartTrial, so it skips the single-trial guard and the job slot.
// A CLI trial can therefore run next to a dashboard trial (both use the pair
// name "trial"), it is invisible to TrialStatus, and StopTrial cannot cancel it.
func TestReviewAdminTrialRefusesWhileTrialIsRunning(t *testing.T) {
	r := newRig(t)
	iranEx := &slowCreateExec{fakeExec: newExec("iran"), entered: make(chan struct{}, 1), release: make(chan struct{})}
	iran := r.join("tehran", "10.0.0.1", iranEx)
	kharej := r.join("frankfurt", "10.0.0.2", newExec("kharej"))

	if err := r.hub.StartTrial(hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}}); err != nil {
		t.Fatalf("start trial: %v", err)
	}
	select {
	case <-iranEx.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("trial never reached the node")
	}
	defer close(iranEx.release)

	body, _ := json.Marshal(hub.TrialRequest{Iran: iran, Kharej: kharej, Methods: []string{"gre"}})
	req := httptest.NewRequest("POST", "/trial", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		r.hub.AdminHandler().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("admin /trial did not answer")
	}
	if rec.Code != http.StatusConflict {
		t.Fatalf("admin socket started a second trial while one is running: status %d body %q, want 409",
			rec.Code, rec.Body.String())
	}
	if v := r.hub.TrialStatus(); v == nil || !v.Running {
		t.Fatalf("the running trial lost its job slot: %+v", v)
	}
}
