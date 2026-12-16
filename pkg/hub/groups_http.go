package hub

import (
	"context"
	"net/http"
	"time"
)

// putGroup creates (POST) or edits (PUT) a group, then applies it on the Iran
// server in the background; the dashboard follows it through /api/state.
func (s *web) putGroup(w http.ResponseWriter, r *http.Request) {
	var spec GroupSpec
	if err := decode(r, &spec); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	g, err := s.h.PutGroup(r.PathValue("id"), spec)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.runOp(r, func(ctx context.Context) { _, _ = s.h.DeployGroup(ctx, g.ID) }) {
		for _, x := range s.h.Groups() {
			if x.ID == g.ID {
				g = x
			}
		}
		writeJSON(w, http.StatusOK, g)
		return
	}
	writeJSON(w, http.StatusAccepted, g)
}

func (s *web) deleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	if err := s.h.RemoveGroup(ctx, r.PathValue("id"), r.URL.Query().Get("force") == "1"); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *web) groupStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	st, err := s.h.GroupStatus(ctx, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(st)
}
