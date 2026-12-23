package hub

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"

	"meshgate/pkg/catalog"
	"meshgate/pkg/version"
)

//go:embed ui/index.html
var indexHTML []byte

type ownerRec struct {
	User string `json:"user,omitempty"` // empty: DefaultUser (hubs from before usernames)
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

func hashPassword(pw string, salt []byte) []byte {
	// N=2^14, r=8 needs 16 MiB transiently; return it to the OS right away so
	// the hub's idle footprint stays small on 512 MB servers.
	h, _ := scrypt.Key([]byte(pw), salt, 1<<14, 8, 1, 32)
	debug.FreeOSMemory()
	return h
}

// web is the owner-facing HTTP side: login, JSON API and the embedded UI.
type web struct {
	h          *Hub
	sessionKey []byte
	fails      sync.Map // ip -> *failWindow
	bg         context.Context
}

type failWindow struct {
	mu    sync.Mutex
	n     int
	start time.Time
}

const sessionTTL = 12 * time.Hour

// Handler serves /v1/node for nodes and the owner UI/API on everything else.
func (h *Hub) Handler() http.Handler {
	w := &web{h: h, sessionKey: h.sessionKey(), bg: context.Background()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/node", h.serveNode)
	mux.HandleFunc("GET /v1/node/update-bundle", h.serveUpdateBundle)
	mux.HandleFunc("GET /v1/addons/{sha}", h.serveAddon)
	mux.HandleFunc("GET /{$}", w.index)
	mux.HandleFunc("POST /api/login", w.login)
	mux.HandleFunc("POST /api/logout", w.auth(w.logout))
	w.apiRoutes(mux, w.auth)
	mux.HandleFunc("GET /install/{code}", h.serveInstall)
	mux.HandleFunc("GET /install/{code}/{file}", h.serveInstall)
	mux.HandleFunc("GET /move/{code}", h.serveMove)
	mux.HandleFunc("GET /move/{code}/{step}", h.serveMove)
	mux.HandleFunc("POST /move/{code}/{step}", h.serveMove)
	return securityHeaders(mux)
}

// apiRoutes is the owner's JSON API. The dashboard reaches it with a signed-in
// session (auth); the meshgate-hub command line through the root-only admin
// socket, so both always offer the same features.
func (s *web) apiRoutes(mux *http.ServeMux, signedIn func(http.HandlerFunc) http.HandlerFunc) {
	auth := func(f http.HandlerFunc) http.HandlerFunc { return signedIn(s.h.guard(f)) }
	mux.HandleFunc("GET /api/state", auth(s.state))
	mux.HandleFunc("GET /api/version", auth(s.versionInfo))
	mux.HandleFunc("GET /api/hub/update", auth(s.hubUpdateStatus))
	mux.HandleFunc("POST /api/hub/update", auth(s.startHubUpdate))
	mux.HandleFunc("POST /api/join", auth(s.join))
	mux.HandleFunc("PUT /api/nodes/{id}", auth(s.putNode))
	mux.HandleFunc("PUT /api/nodes/{id}/ips", auth(s.putNodeIPs))
	mux.HandleFunc("POST /api/nodes/update-all", auth(s.updateAllNodes))
	mux.HandleFunc("POST /api/nodes/{id}/update", auth(s.updateNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", auth(s.deleteNode))
	mux.HandleFunc("POST /api/pairs", auth(s.createPair))
	mux.HandleFunc("POST /api/pairs/{id}/{action}", auth(s.pairAction))
	mux.HandleFunc("DELETE /api/pairs/{id}", auth(s.deletePair))
	mux.HandleFunc("PUT /api/pairs/{id}/backup", auth(s.setBackup))
	mux.HandleFunc("PUT /api/pairs/{id}", auth(s.editPair))
	mux.HandleFunc("POST /api/trial", auth(s.startTrial))
	mux.HandleFunc("POST /api/trial/estimate", auth(s.estimateTrial))
	mux.HandleFunc("POST /api/trial/stop", auth(s.stopTrial))
	mux.HandleFunc("GET /api/live", auth(s.live))
	mux.HandleFunc("POST /api/groups", auth(s.putGroup))
	mux.HandleFunc("PUT /api/groups/{id}", auth(s.putGroup))
	mux.HandleFunc("DELETE /api/groups/{id}", auth(s.deleteGroup))
	mux.HandleFunc("GET /api/groups/{id}/status", auth(s.groupStatus))
	mux.HandleFunc("POST /api/move", auth(s.startMove))
	mux.HandleFunc("GET /api/move", auth(s.moveStatus))
	mux.HandleFunc("DELETE /api/move", auth(s.cancelMove))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		hd.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func decode(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func (s *web) mac(parts ...string) string {
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte(strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// session returns the caller's live session token. Sessions are server-side
// (state.Sessions, persisted), so logout and password changes revoke them
// immediately and a hub restart keeps them.
func (s *web) session(r *http.Request) (string, bool) {
	c, err := r.Cookie("mg_session")
	if err != nil || len(c.Value) != 43 {
		return "", false
	}
	return c.Value, s.h.sessionValid(c.Value)
}

func (s *web) csrfFor(session string) string { return s.mac("csrf", session) }

// auth requires a session; writes also need the CSRF header, JSON and same origin.
func (s *web) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.session(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, errors.New("login required"))
			return
		}
		if r.Method != http.MethodGet {
			if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
				writeErr(w, http.StatusForbidden, errors.New("cross-origin request refused"))
				return
			}
			if !hmac.Equal([]byte(r.Header.Get("X-MG-CSRF")), []byte(s.csrfFor(sess))) {
				writeErr(w, http.StatusForbidden, errors.New("missing or bad CSRF token"))
				return
			}
			if r.ContentLength > 0 && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, errors.New("JSON required"))
				return
			}
		}
		next(w, r)
	}
}

func sameOrigin(origin, host string) bool {
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return o == host
}

func clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		return p.Mask(net.CIDRMask(64, 128)).String() // one IPv6 /64 is one client
	}
	return ip
}

func (s *web) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

// hashSlots bounds concurrent password checks: each scrypt needs 16 MiB, so
// parallel login floods could otherwise exhaust a small hub's memory.
var hashSlots = make(chan struct{}, 2)

// pruneFails forgets failure windows that have expired, so addresses that
// tried once do not pile up for the life of the hub.
func (s *web) pruneFails(now time.Time) {
	s.fails.Range(func(k, v any) bool {
		fw := v.(*failWindow)
		fw.mu.Lock()
		old := now.Sub(fw.start) > 5*time.Minute
		fw.mu.Unlock()
		if old {
			s.fails.Delete(k)
		}
		return true
	})
}

func (s *web) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	now := time.Now()
	s.pruneFails(now)
	v, _ := s.fails.LoadOrStore(ip, &failWindow{start: now})
	fw := v.(*failWindow)
	fw.mu.Lock()
	if now.Sub(fw.start) > 5*time.Minute {
		fw.n, fw.start = 0, now
	}
	blocked := fw.n >= 5
	if !blocked {
		fw.n++ // counted before checking, so parallel guesses cannot all pass
	}
	fw.mu.Unlock()
	if blocked {
		writeErr(w, http.StatusTooManyRequests, errors.New("too many failed logins; wait 5 minutes"))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	err := decode(r, &req)
	ok := false
	if err == nil {
		select {
		case hashSlots <- struct{}{}:
			ok = s.h.checkLogin(req.Username, req.Password)
			<-hashSlots
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Second):
			writeErr(w, http.StatusServiceUnavailable, errors.New("busy; try again"))
			return
		}
	}
	if !ok {
		time.Sleep(300 * time.Millisecond)
		writeErr(w, http.StatusUnauthorized, errors.New("wrong username or password"))
		return
	}
	fw.mu.Lock()
	if fw.n > 0 {
		fw.n-- // a successful sign-in is not a failure
	}
	fw.mu.Unlock()
	val := s.h.newSession()
	http.SetCookie(w, &http.Cookie{Name: "mg_session", Value: val, Path: "/", HttpOnly: true, Secure: r.TLS != nil,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, http.StatusOK, map[string]string{"csrf": s.csrfFor(val)})
}

func (s *web) logout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.session(r); ok {
		s.h.endSession(sess)
	}
	http.SetCookie(w, &http.Cookie{Name: "mg_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Hub) newSession() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.Sessions == nil {
		h.st.Sessions = map[string]time.Time{}
	}
	for k, exp := range h.st.Sessions {
		if now.After(exp) {
			delete(h.st.Sessions, k)
		}
	}
	h.st.Sessions[sessionID(tok)] = now.Add(sessionTTL)
	_ = h.saveLocked() // on failure the session still works until the hub restarts
	return tok
}

// sessionID is how a session is stored: the state file never holds a usable
// cookie.
func sessionID(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (h *Hub) sessionValid(tok string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.st.Sessions[sessionID(tok)]
	return ok && time.Now().Before(exp)
}

func (h *Hub) endSession(tok string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.st.Sessions, sessionID(tok))
	_ = h.saveLocked()
}

// endAllSessions signs every browser out (used when the password changes).
// h.mu is held; the caller saves.
func (h *Hub) endAllSessions() {
	h.st.Sessions = nil
}

// sessionKey is the CSRF MAC key, kept in the state so tokens stay valid
// across restarts.
func (h *Hub) sessionKey() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]byte(nil), h.st.SessionKey...)
}

type methodView struct {
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Family    string   `json:"family"`
	Summary   string   `json:"summary,omitempty"`
	Encrypted bool     `json:"encrypted"`
	Backups   []string `json:"backups,omitempty"`   // valid automatic fallback methods
	Groupable bool     `json:"groupable,omitempty"` // may be a group member (built-in port forward)
	PinsIPs   bool     `json:"pins_ips,omitempty"`  // can be kept to chosen IPs
}

// methodsJSON is the encoded method list. The catalog is fixed at build time,
// so every dashboard poll shares one copy instead of building it again.
var methodsJSON = sync.OnceValue(func() json.RawMessage {
	b, _ := json.Marshal(methodViews())
	return b
})

func methodViews() []methodView {
	var out []methodView
	for _, m := range catalog.Methods {
		if !m.Legacy {
			v := methodView{Name: m.Name, Title: m.Title, Family: string(m.Family), Summary: m.Summary, Encrypted: catalog.AdviceFor(m.Name).Encrypted,
				Groupable: m.L4() && !m.Addon(), PinsIPs: catalog.PinsIPs(m.Name)}
			for _, b := range catalog.Methods {
				if !b.Legacy && catalog.BackupCompatible(m.Name, b.Name) {
					v.Backups = append(v.Backups, b.Name)
				}
			}
			out = append(out, v)
		}
	}
	return out
}

func (s *web) state(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.session(r)
	presets := trialPresets()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":           s.h.Nodes(),
		"pairs":           s.h.pairViews(s.h.Pairs()),
		"methods":         methodsJSON(),
		"trial":           s.h.TrialStatus(),
		"last_trials":     s.h.LastTrials(),
		"trial_shortlist": presets["shortlist"],
		"trial_presets":   presets,
		"trial_methods":   presets["all"],
		"groups":          s.h.Groups(),
		"cert":            s.h.CertStatus(),
		"user":            s.h.User(),
		"hub":             map[string]string{"version": version.Version, "url": s.h.hubBaseURL()},
		"move":            s.h.moveForState(),
		"csrf":            s.csrfFor(sess),
	})
}

func (s *web) join(w http.ResponseWriter, r *http.Request) {
	tok, err := s.h.NewJoinToken(time.Hour)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"token":   tok,
		"command": "meshgate node join '" + tok + "'",
		"install": s.h.InstallCommand(tok),
		"expires": time.Now().Add(time.Hour).Format(time.RFC3339),
	})
}

func (s *web) putNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address *string `json:"address"`
		Name    *string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Address == nil && req.Name == nil {
		writeErr(w, http.StatusBadRequest, errors.New("nothing to change"))
		return
	}
	if err := s.h.UpdateNode(r.PathValue("id"), req.Name, req.Address); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// putNodeIPs replaces the addresses that the owner added to a server.
func (s *web) putNodeIPs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPs *[]NodeIP `json:"ips"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.IPs == nil {
		writeErr(w, http.StatusBadRequest, errors.New("nothing to change"))
		return
	}
	if err := s.h.SetNodeIPs(r.PathValue("id"), *req.IPs); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *web) versionInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.h.VersionStatus(r.URL.Query().Get("refresh") == "1"))
}

func (s *web) hubUpdateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, ReadHubUpdateStatus())
}

func (s *web) startHubUpdate(w http.ResponseWriter, r *http.Request) {
	vs, err := s.h.StartHubUpdate()
	if err != nil {
		code := http.StatusConflict
		switch {
		case errors.Is(err, errHubUpdateCheck):
			code = http.StatusServiceUnavailable
		case errors.Is(err, errHubUpdateLaunch):
			code = http.StatusInternalServerError
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "from": vs.Current, "latest": vs.Latest})
}

func (s *web) updateAllNodes(w http.ResponseWriter, r *http.Request) {
	res, err := s.h.StartAllNodeUpdates()
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (s *web) updateNode(w http.ResponseWriter, r *http.Request) {
	if err := s.h.StartNodeUpdate(r.PathValue("id")); err != nil {
		code := http.StatusConflict
		if strings.HasPrefix(err.Error(), "unknown node") {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (s *web) deleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.h.RemoveNode(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// background runs a long pair operation after the HTTP response; the UI polls /api/state.
// A move waits for it to finish.
func (s *web) background(f func(ctx context.Context)) {
	s.h.holdWork()
	go func() {
		defer s.h.endWork()
		ctx, cancel := context.WithTimeout(s.bg, 5*time.Minute)
		defer cancel()
		f(ctx)
	}()
}

// runOp runs a long operation: in the background by default (the dashboard
// follows it through /api/state), or before answering with ?wait=1 (the
// command line). A caller that stops waiting does not cut it short.
func (s *web) runOp(r *http.Request, f func(ctx context.Context)) (waited bool) {
	if r.URL.Query().Get("wait") != "1" {
		s.background(f)
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
	defer cancel()
	f(ctx)
	return true
}

// writePair answers with a pair's current state after a waited operation.
func (s *web) writePair(w http.ResponseWriter, id string) {
	p, ok := s.h.Pair(id)
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("unknown pair %q", id))
		return
	}
	writeJSON(w, http.StatusOK, s.h.pairViews([]Pair{p})[0])
}

// startTrial begins "find best method" between two servers; the UI follows
// it through /api/state.
func (s *web) startTrial(w http.ResponseWriter, r *http.Request) {
	var req TrialRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.h.StartTrial(req); err != nil {
		writeErr(w, trialStatusCode(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// trialStatusCode: a trial that cannot start now is not a bad request.
func trialStatusCode(err error) int {
	switch {
	case errors.Is(err, errTrialRunning), errors.Is(err, errMoving), errors.Is(err, errOldServer), errors.Is(err, errSilent), errors.Is(err, ErrOffline):
		return http.StatusConflict
	case errors.Is(err, errHubClosing):
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

// estimateTrial predicts a trial without starting it.
func (s *web) estimateTrial(w http.ResponseWriter, r *http.Request) {
	var req TrialRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	e, err := s.h.EstimateTrial(req)
	if err != nil {
		writeErr(w, trialStatusCode(err), err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *web) stopTrial(w http.ResponseWriter, r *http.Request) {
	s.h.StopTrial()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *web) createPair(w http.ResponseWriter, r *http.Request) {
	var spec PairSpec
	if err := decode(r, &spec); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.h.PutPair(spec)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.runOp(r, func(ctx context.Context) { _, _ = s.h.Deploy(ctx, p.ID) }) {
		s.writePair(w, p.ID)
		return
	}
	writeJSON(w, http.StatusAccepted, p)
}

// editPair changes a pair's settings, then rebuilds it in the background
// (old tunnels removed where they run, new ones deployed).
func (s *web) editPair(w http.ResponseWriter, r *http.Request) {
	var spec PairSpec
	if err := decode(r, &spec); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id := r.PathValue("id")
	check := spec
	p, err := s.h.checkEdit(id, &check)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errActiveTrial) {
			code = http.StatusConflict
		}
		writeErr(w, code, err)
		return
	}
	if sameSpec(p.PairSpec, check) {
		writeJSON(w, http.StatusOK, p)
		return
	}
	if s.runOp(r, func(ctx context.Context) { _, _ = s.h.EditPair(ctx, id, spec) }) {
		s.writePair(w, id)
		return
	}
	writeJSON(w, http.StatusAccepted, p)
}

func (s *web) pairAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.h.Pair(id)
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("unknown pair %q", id))
		return
	}
	if activeTrial(p) {
		writeErr(w, http.StatusConflict, errActiveTrial)
		return
	}
	var run func(ctx context.Context)
	switch r.PathValue("action") {
	case "deploy":
		// Say so at once instead of failing in the background.
		if off := s.h.offlineNames(p.Iran, p.Kharej); off != "" {
			writeErr(w, http.StatusConflict, fmt.Errorf("%s, so nothing was changed; try again once both servers are connected", off))
			return
		}
		run = func(ctx context.Context) { _, _ = s.h.Deploy(ctx, id) }
	case "test":
		run = func(ctx context.Context) { _, _ = s.h.Test(ctx, id) }
	case "start":
		run = func(ctx context.Context) { _, _ = s.h.StartPair(ctx, id); _, _ = s.h.Test(ctx, id) }
	case "stop":
		run = func(ctx context.Context) { _, _ = s.h.StopPair(ctx, id) }
	default:
		writeErr(w, http.StatusNotFound, errors.New("unknown action"))
		return
	}
	if s.runOp(r, run) {
		s.writePair(w, id)
		return
	}
	writeJSON(w, http.StatusAccepted, p)
}

// setBackup sets or clears a pair's automatic fallback method, then
// redeploys it in the background.
func (s *web) setBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BackupMethod string `json:"backup_method"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id := r.PathValue("id")
	p, ok := s.h.Pair(id)
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("unknown pair %q", id))
		return
	}
	if activeTrial(p) {
		writeErr(w, http.StatusConflict, errActiveTrial)
		return
	}
	spec := p.PairSpec
	spec.BackupMethod = req.BackupMethod
	if _, err := s.h.checkEdit(id, &spec); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.runOp(r, func(ctx context.Context) { _, _ = s.h.SetBackupMethod(ctx, id, req.BackupMethod) }) {
		s.writePair(w, id)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (s *web) deletePair(w http.ResponseWriter, r *http.Request) {
	// Not cut short when the browser goes away: half a removal leaves the
	// tunnel on one server.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	var err error
	if r.URL.Query().Get("force") == "1" {
		err = s.h.ForceRemovePair(ctx, r.PathValue("id"))
	} else {
		err = s.h.RemovePair(ctx, r.PathValue("id"))
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var _ = hex.EncodeToString
