package hub

import "meshgate/pkg/catalog"

// pairView is a Pair as the dashboard sees it: a failed pair also carries a
// plain-language reason and next step.
type pairView struct {
	Pair
	Hint       string `json:"hint,omitempty"`
	HintAction string `json:"hint_action,omitempty"`
}

func pairViews(ps []Pair) []pairView {
	out := make([]pairView, len(ps))
	for i, p := range ps {
		out[i] = pairView{Pair: p}
		if p.LastError != "" {
			reason, action := catalog.ExplainFailure(p.Method, p.LastError)
			if reason != p.LastError || action != "" {
				out[i].Hint, out[i].HintAction = reason, action
			}
		}
	}
	return out
}
