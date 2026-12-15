package hub

import (
	"testing"
	"time"
)

// The dashboard runs a pair test in the background, so the result must be
// visible afterwards: a running test is flagged, a test that could not run
// keeps its reason, and a finished test carries its time.
func TestPairViewShowsRunningAndRefusedTests(t *testing.T) {
	h := &Hub{}
	p := Pair{ID: "p1"}
	done := h.trackTest("p1")
	if v := h.pairViews([]Pair{p}); !v[0].Testing {
		t.Fatal("a running test must be visible")
	}
	done(errTestStopped, false)
	v := h.pairViews([]Pair{p})
	if v[0].Testing || v[0].TestError != errTestStopped.Error() {
		t.Fatalf("after a refused test: %+v", v[0])
	}
	// A test that ran reports through the pair itself, not as a refusal.
	done = h.trackTest("p1")
	if v := h.pairViews([]Pair{p}); v[0].TestError != "" {
		t.Fatal("a new test clears the old refusal")
	}
	done(errTestStopped, true)
	if v := h.pairViews([]Pair{p}); v[0].TestError != "" || v[0].Testing {
		t.Fatalf("a test that ran is not a refusal: %+v", v[0])
	}
	// Refusals expire.
	h.testRefused.Store("p1", testRefusal{at: time.Now().Add(-6 * time.Minute), err: "old"})
	if v := h.pairViews([]Pair{p}); v[0].TestError != "" {
		t.Fatal("an old refusal must not stay on the page")
	}
}

var errTestStopped = errString("pair is stopped; start it first")

type errString string

func (e errString) Error() string { return string(e) }
