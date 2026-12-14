package hub

import (
	"testing"
	"time"
)

// Forge review B: an older trial finishing late must not replace a newer
// saved result, and saved results survive a restart.
func TestSaveLastTrialKeepsTheNewestAndPersists(t *testing.T) {
	dir := t.TempDir()
	h, err := New(Options{Dir: dir, CertSHA256: "00"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	newer := &TrialView{Iran: "a", Kharej: "b", Started: now, Best: "gre", Results: []ResultView{{TrialResult: TrialResult{Method: "gre", OK: true}}}}
	older := &TrialView{Iran: "a", Kharej: "b", Started: now.Add(-time.Minute), Best: "tcp", Results: []ResultView{{TrialResult: TrialResult{Method: "tcp", OK: true}}}}
	h.saveLastTrial(newer)
	h.saveLastTrial(older)
	if got := h.LastTrials()["a|b"]; got == nil || got.Best != "gre" {
		t.Fatalf("older result replaced the newer one: %+v", got)
	}
	h.Close()
	h2, err := New(Options{Dir: dir, CertSHA256: "00"})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if got := h2.LastTrials()["a|b"]; got == nil || got.Best != "gre" {
		t.Fatalf("not persisted: %+v", got)
	}
}
