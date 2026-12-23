package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stallWriter stands for a client that stops reading the snapshot.
type stallWriter struct {
	h       http.Header
	code    int
	entered chan struct{}
	release chan struct{}
}

func (s *stallWriter) Header() http.Header { return s.h }
func (s *stallWriter) WriteHeader(c int)   { s.code = c }
func (s *stallWriter) Write(b []byte) (int, error) {
	close(s.entered)
	<-s.release
	return len(b), nil
}

func newTestHubDir(t *testing.T) *Hub {
	t.Helper()
	dir := t.TempDir()
	cert, pin, err := LoadOrCreateCert(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	spki, err := SPKIPin(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Dir: dir, CertSHA256: pin, SPKIPin: spki})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	if err := h.SetPassword("test dashboard"); err != nil {
		t.Fatal(err)
	}
	return h
}

// A new server that stops reading the snapshot must not freeze the old hub:
// the dashboard, the CLI and every server's connection need its lock.
func TestMoveSnapshotSentWithoutHoldingTheHub(t *testing.T) {
	old := hubUpdateRunning
	hubUpdateRunning = func() bool { return false }
	defer func() { hubUpdateRunning = old }()
	h := newTestHubDir(t)
	tok := strings.Repeat("ab", 16)
	sum := sha256.Sum256([]byte(tok))
	m := &moveRec{to: "203.0.113.7:8443", phase: movePending, check: hex.EncodeToString(sum[:]), expires: time.Now().Add(time.Hour)}
	h.mu.Lock()
	h.move = m
	h.mu.Unlock()
	req := httptest.NewRequest("POST", "/move/x/state", strings.NewReader(strings.Repeat("p", 32)+"\n"))
	req.Header.Set(moveCheckH, tok)
	sw := &stallWriter{h: http.Header{}, entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { h.moveState(sw, req, m); close(done) }()
	select {
	case <-sw.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("no snapshot was sent")
	}
	locked := !h.mu.TryLock()
	if !locked {
		h.mu.Unlock()
	}
	close(sw.release)
	<-done
	if locked {
		t.Fatal("the snapshot is sent while holding the hub's lock: a stalled reader freezes the hub")
	}
	if sw.code != 0 || m.phase != moveFrozen || sw.h.Get(moveSessionH) == "" {
		t.Fatalf("the snapshot must be handed out with a session: code=%d phase=%s", sw.code, m.phase)
	}
}

// A script's abort names its own move: when that move already ended and
// another started, the newer one keeps going.
func TestMoveAbortNeverCancelsANewerMove(t *testing.T) {
	h := newTestHubDir(t)
	older := &moveRec{to: "203.0.113.7:8443", phase: moveCancelled}
	newer := &moveRec{to: "203.0.113.8:8443", phase: moveFrozen, frozenAt: time.Now(), expires: time.Now().Add(time.Hour)}
	h.mu.Lock()
	h.move, h.lastMove = newer, older
	h.mu.Unlock()
	if err := h.cancelMove(older); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.move != newer || newer.phase != moveFrozen {
		t.Fatalf("the abort of an ended move cancelled the newer one: phase %s", newer.phase)
	}
}
