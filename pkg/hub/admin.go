package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// AdminHandler serves local administration for the meshgate-hub CLI over a
// 0600 unix socket in the state directory, so the command line acts on the
// running hub instead of racing it for hub.json. Only root (the socket owner)
// can reach it, so it needs no sign-in: it serves the dashboard's whole API
// under /api/ plus a few CLI-only calls.
func (h *Hub) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	(&web{h: h, sessionKey: h.sessionKey(), bg: context.Background()}).apiRoutes(mux,
		func(f http.HandlerFunc) http.HandlerFunc { return f })
	mux.HandleFunc("POST /join", h.guard(func(w http.ResponseWriter, r *http.Request) {
		tok, err := h.NewJoinToken(time.Hour)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": tok, "install": h.InstallCommand(tok)})
	}))
	mux.HandleFunc("POST /passwd", h.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := h.SetCredentials(req.Username, req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	// Trial streams one JSON line per method as each finishes.
	mux.HandleFunc("POST /trial", h.guard(func(w http.ResponseWriter, r *http.Request) {
		var req TrialRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		// Take the single-trial slot before answering, so a busy hub says 409.
		if err := h.beginTrial(); err != nil {
			code := http.StatusConflict
			if errors.Is(err, errHubClosing) {
				code = http.StatusServiceUnavailable
			}
			writeErr(w, code, err)
			return
		}
		defer h.endTrial()
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		fl, _ := w.(http.Flusher)
		j := &trialJob{req: req, started: time.Now()}
		err := h.runTrial(r.Context(), req, func(t TrialResult) {
			j.results = append(j.results, t)
			_ = enc.Encode(t)
			if fl != nil {
				fl.Flush()
			}
		})
		// Keep the result for the dashboard's Testing page, like a dashboard run.
		if iran, e1 := h.resolveNode(req.Iran); e1 == nil {
			if kharej, e2 := h.resolveNode(req.Kharej); e2 == nil {
				j.req.Iran, j.req.Kharej, j.finished = iran, kharej, time.Now()
				h.saveLastTrial(viewOf(j))
			}
		}
		if err != nil {
			_ = enc.Encode(map[string]string{"error": err.Error()})
		}
	}))
	return mux
}
