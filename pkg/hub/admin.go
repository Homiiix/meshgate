package hub

import (
	"encoding/json"
	"net/http"
	"time"
)

// AdminHandler serves local administration for the meshgate-hub CLI over a
// 0600 unix socket in the state directory, so `meshgate-hub join` and
// `meshgate-hub passwd` act on the running hub instead of racing it for
// hub.json. Only root (the socket owner) can reach it.
func (h *Hub) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		tok, err := h.NewJoinToken(time.Hour)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"token": tok})
	})
	mux.HandleFunc("POST /passwd", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := h.SetPassword(req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	return mux
}
