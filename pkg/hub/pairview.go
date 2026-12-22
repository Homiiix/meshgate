package hub

import (
	"strings"
	"time"

	"meshgate/pkg/catalog"
)

// pairView is a Pair as the dashboard sees it: a failed pair also carries a
// plain-language reason and next step, and a test in progress is visible.
type pairView struct {
	Pair
	Hint       string `json:"hint,omitempty"`
	HintAction string `json:"hint_action,omitempty"`
	Testing    bool   `json:"testing,omitempty"`    // a test of this pair is running now
	TestError  string `json:"test_error,omitempty"` // why the last test could not run at all
}

func (h *Hub) pairViews(ps []Pair) []pairView {
	out := make([]pairView, len(ps))
	for i, p := range ps {
		out[i] = pairView{Pair: p}
		// An undone edit already says what happened and what runs now; a hint
		// about its cause would read as if the running tunnel had failed.
		if p.LastError != "" && !strings.HasPrefix(p.LastError, editNotApplied) {
			reason, action := catalog.ExplainFailure(p.Method, p.LastError)
			if reason != p.LastError || action != "" {
				out[i].Hint, out[i].HintAction = reason, action
			}
		}
		if _, ok := h.testing.Load(p.ID); ok {
			out[i].Testing = true
		}
		if v, ok := h.testRefused.Load(p.ID); ok {
			if r := v.(testRefusal); time.Since(r.at) < 5*time.Minute {
				out[i].TestError = r.err
			}
		}
	}
	return out
}

// testRefusal is a test that could not start (pair stopped, not deployed):
// the dashboard runs tests in the background, so the reason is kept briefly.
type testRefusal struct {
	at  time.Time
	err string
}

// trackTest marks a pair as being tested until the returned func runs, and
// remembers why a test could not run.
func (h *Hub) trackTest(id string) func(err error, ran bool) {
	h.testing.Store(id, time.Now())
	h.testRefused.Delete(id)
	return func(err error, ran bool) {
		h.testing.Delete(id)
		if err != nil && !ran {
			h.testRefused.Store(id, testRefusal{at: time.Now(), err: err.Error()})
		}
	}
}
