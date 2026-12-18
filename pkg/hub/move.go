package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/control"
)

// One-line hub move. The owner names the new server's address and runs, on
// that fresh server:
//
//	curl -fsSk --pinnedpubkey 'sha256//<hub key>' https://hub:8443/move/<code> | sudo bash
//
// The script installs this hub's MeshGate build from its bundle and first has
// this hub reach the new address, so a closed port fails before anything
// changes. Then this hub pauses every change and hands out an encrypted
// snapshot (the passphrase comes from the new server); the installer restores
// it there without starting it. The script starts the copy and asks for the
// switch: this hub checks that the new address presents its own certificate,
// tells every connected server to move (each one verifies the new hub itself
// before saving the address), and from then on only sends servers that
// reconnect here to the new address.

const (
	moveTTL       = time.Hour
	movePort      = "8443" // the hub unit listens here
	moveCheckPath = "/meshgate-move-check"
	moveSessionH  = "X-Move-Session"
	movedFile     = "moved.json"

	movePending   = "pending"   // command issued, nothing changed yet
	moveFrozen    = "frozen"    // snapshot handed out: changes paused
	moveSwitching = "switching" // servers are being moved
)

// repointSince is the first MeshGate version whose nodes follow a move.
var repointSince = [3]int{2, 10, 0}

var (
	moveFreezeLimit   = 20 * time.Minute // longest pause between snapshot and switch
	moveSwitchTimeout = 60 * time.Second
	moveDialTimeout   = 10 * time.Second
)

var errMoving = errors.New("this hub is moving to another server: changes are paused until the move finishes or is cancelled")

type moveRec struct {
	hash     string // hex sha256 of the code; the code itself is never stored
	to       string // HOST:PORT servers will use
	expires  time.Time
	phase    string
	session  string // hex sha256 of the session token handed out with the snapshot
	frozenAt time.Time
}

// MoveView is the owner's view of a move. Command is only shown once.
type MoveView struct {
	To      string    `json:"to"`
	Command string    `json:"command,omitempty"`
	Phase   string    `json:"phase"`
	Expires time.Time `json:"expires"`
	Older   []string  `json:"older,omitempty"`   // online, too old to follow the move on their own
	Offline []string  `json:"offline,omitempty"` // they follow when they next reach this hub
}

// Moved records that this hub handed over to another address.
type Moved struct {
	To string    `json:"to"`
	At time.Time `json:"at"`
}

func loadMoved(dir string) *Moved {
	b, err := os.ReadFile(filepath.Join(dir, movedFile))
	if err != nil {
		return nil
	}
	var m Moved
	if json.Unmarshal(b, &m) != nil || m.To == "" {
		return nil
	}
	return &m
}

var moveHost = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

// NormalizeMoveTarget turns what the owner typed (IP, name, either with a
// port, or a dashboard URL) into HOST:PORT. The port defaults to 8443.
func NormalizeMoveTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimSuffix(s, "/")
	bad := errors.New("enter the new server's address, for example 203.0.113.7 or hub.example.org:8443")
	if s == "" || len(s) > 260 {
		return "", bad
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), movePort), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, movePort
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", bad
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if !moveHost.MatchString(host) {
		return "", bad
	}
	return net.JoinHostPort(host, port), nil
}

// followsMove reports whether a node running version v moves on its own.
func followsMove(v string) bool {
	s, ok := parseSemver(v)
	if !ok {
		return false
	}
	for i := range s.nums {
		if s.nums[i] != repointSince[i] {
			return s.nums[i] > repointSince[i]
		}
	}
	return true // pre-releases of that version have it too
}

func (h *Hub) movePreflight() (older, offline []string) {
	for _, n := range h.Nodes() {
		switch {
		case !n.Online:
			offline = append(offline, n.Name)
		case !followsMove(n.Software):
			older = append(older, n.Name+" ("+n.Software+")")
		}
	}
	sort.Strings(older)
	sort.Strings(offline)
	return older, offline
}

// expireMoveLocked drops a move nobody continued. h.mu is held.
func (h *Hub) expireMoveLocked(now time.Time) {
	m := h.move
	if m == nil {
		return
	}
	if (m.phase == movePending && now.After(m.expires)) || (m.phase == moveFrozen && now.After(m.frozenAt.Add(moveFreezeLimit))) {
		h.move = nil
	}
}

// changeBlockedLocked says why the hub must not change its state now:
// during a move (the snapshot is out) or after one. h.mu is held.
func (h *Hub) changeBlockedLocked() error {
	if h.moved != nil {
		return fmt.Errorf("this hub moved to https://%s: use the dashboard there", h.moved.To)
	}
	h.expireMoveLocked(time.Now())
	if h.move != nil && h.move.phase != movePending {
		return errMoving
	}
	return nil
}

// MovedTo reports the new address once this hub handed over.
func (h *Hub) MovedTo() (Moved, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.moved == nil {
		return Moved{}, false
	}
	return *h.moved, true
}

// StartMove issues a single-use move command for the server at to. It
// refuses while servers that cannot follow a move are online, unless force.
func (h *Hub) StartMove(to string, force bool) (MoveView, error) {
	target, err := NormalizeMoveTarget(to)
	if err != nil {
		return MoveView{}, err
	}
	if h.opt.SPKIPin == "" || h.hubBaseURL() == "" {
		return MoveView{}, errors.New("this hub does not know its own address; restart it and try again")
	}
	if _, archs := h.bundleInfo(); len(archs) == 0 {
		return MoveView{}, errors.New("this hub has no MeshGate package to hand out; reinstall it from the offline bundle with: install.sh --hub")
	}
	older, offline := h.movePreflight()
	if len(older) > 0 && !force {
		return MoveView{}, fmt.Errorf("update these servers first (Overview → Update all servers), or move anyway and run `sudo meshgate node repoint %s` on them later: %s", target, strings.Join(older, ", "))
	}
	code := control.NewID() + control.NewID()
	sum := sha256.Sum256([]byte(code))
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.changeBlockedLocked(); err != nil {
		return MoveView{}, err
	}
	h.move = &moveRec{hash: hex.EncodeToString(sum[:]), to: target, expires: time.Now().Add(moveTTL), phase: movePending}
	v := h.moveViewLocked()
	v.Command = fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/move/%s | sudo bash", h.opt.SPKIPin, h.hubBaseURL(), code)
	v.Older, v.Offline = older, offline
	return v, nil
}

func (h *Hub) moveViewLocked() MoveView {
	m := h.move
	return MoveView{To: m.to, Phase: m.phase, Expires: m.expires}
}

// MoveStatus returns the current move, if any.
func (h *Hub) MoveStatus() (MoveView, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireMoveLocked(time.Now())
	if h.move == nil {
		return MoveView{}, false
	}
	return h.moveViewLocked(), true
}

// moveForState is the pending move for the dashboard, or nil.
func (h *Hub) moveForState() *MoveView {
	if v, ok := h.MoveStatus(); ok {
		return &v
	}
	return nil
}

// CancelMove withdraws a move command and resumes changes. A switch in
// progress cannot be cancelled.
func (h *Hub) CancelMove() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.move != nil && h.move.phase == moveSwitching {
		return errors.New("servers are being moved right now; wait for the result")
	}
	h.move = nil
	return nil
}

// moveFor returns the move whose code this is, or nil.
func (h *Hub) moveFor(code string) *moveRec {
	if !secretRe.MatchString(code) {
		return nil
	}
	sum := sha256.Sum256([]byte(code))
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireMoveLocked(time.Now())
	if h.move == nil || subtle.ConstantTimeCompare([]byte(h.move.hash), []byte(hex.EncodeToString(sum[:]))) != 1 {
		return nil
	}
	return h.move
}

func moveText(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}

// serveMove answers the move script and its steps (see the comment above).
func (h *Hub) serveMove(w http.ResponseWriter, r *http.Request) {
	m := h.moveFor(r.PathValue("code"))
	step := r.PathValue("step")
	if m == nil {
		if step == "" {
			moveText(w, http.StatusNotFound, `echo "✗ This move command expired (1 hour), was cancelled or was already used. In the old hub's dashboard create a new one." >&2; exit 1`)
			return
		}
		moveText(w, http.StatusNotFound, "This move command expired, was cancelled or was already used. The old hub keeps running.")
		return
	}
	switch {
	case r.Method == http.MethodGet && step == "":
		h.serveMoveScript(w, m, r.PathValue("code"))
	case r.Method == http.MethodGet && step == "bundle.tar.gz":
		files, archs := h.bundleInfo()
		if len(archs) == 0 || h.movePhase(m) != movePending {
			moveText(w, http.StatusConflict, "The old hub cannot hand out its MeshGate package now.")
			return
		}
		h.writeBundle(w, files)
	case r.Method == http.MethodPost && step == "check":
		h.moveCheck(w, r, m)
	case r.Method == http.MethodPost && step == "state":
		h.moveState(w, r, m)
	case r.Method == http.MethodPost && step == "abort":
		if !h.moveSession(r, m) {
			moveText(w, http.StatusForbidden, "This request does not belong to the running move.")
			return
		}
		if err := h.CancelMove(); err != nil {
			moveText(w, http.StatusConflict, err.Error())
			return
		}
		moveText(w, http.StatusOK, "Move cancelled. The old hub accepts changes again.")
	case r.Method == http.MethodPost && step == "switch":
		h.moveSwitch(w, r, m)
	default:
		http.NotFound(w, r)
	}
}

func (h *Hub) movePhase(m *moveRec) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return m.phase
}

func (h *Hub) moveSession(r *http.Request, m *moveRec) bool {
	tok := r.Header.Get(moveSessionH)
	if !secretRe.MatchString(tok) {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	h.mu.Lock()
	defer h.mu.Unlock()
	return m.session != "" && subtle.ConstantTimeCompare([]byte(m.session), []byte(hex.EncodeToString(sum[:]))) == 1
}

func (h *Hub) serveMoveScript(w http.ResponseWriter, m *moveRec, code string) {
	_, archs := h.bundleInfo()
	if len(archs) == 0 || h.movePhase(m) != movePending {
		moveText(w, http.StatusConflict, `echo "✗ This move already started or the old hub has no MeshGate package to hand out." >&2; exit 1`)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, moveScript(h.hubBaseURL(), h.opt.SPKIPin, code, m.to, archs))
}

var checkToken = regexp.MustCompile(`^[0-9a-f]{16,128}$`)

// moveCheck has this hub fetch a random token from the new address, served by
// a throwaway listener there, before anything changes on either side.
func (h *Hub) moveCheck(w http.ResponseWriter, r *http.Request, m *moveRec) {
	if h.movePhase(m) != movePending {
		moveText(w, http.StatusConflict, "This move already started.")
		return
	}
	want, err := io.ReadAll(io.LimitReader(r.Body, 129))
	token := strings.TrimSpace(string(want))
	if err != nil || !checkToken.MatchString(token) {
		moveText(w, http.StatusBadRequest, "bad check token")
		return
	}
	got, err := fetchMoveCheck(r.Context(), m.to)
	if err != nil {
		moveText(w, http.StatusBadGateway, fmt.Sprintf("The old hub cannot reach https://%s (%v). Open TCP port %s on the new server and check the address you entered, then run the same command again.", m.to, err, movePort))
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
		moveText(w, http.StatusConflict, fmt.Sprintf("https://%s answered, but it is not this server. Check the address you entered.", m.to))
		return
	}
	moveText(w, http.StatusOK, "reachable")
}

// fetchMoveCheck reads the check token from the new address. The listener
// there has a throwaway certificate: this only tests that the address leads
// to the server running the script.
var fetchMoveCheck = func(ctx context.Context, addr string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, moveDialTimeout)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+moveCheckPath, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected answer %s", resp.Status)
	}
	return strings.TrimSpace(string(b)), nil
}

// moveState pauses changes and hands out the snapshot, encrypted with the
// passphrase the new server sent. It works once per command.
func (h *Hub) moveState(w http.ResponseWriter, r *http.Request, m *moveRec) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 257))
	pass := strings.TrimSpace(string(raw))
	if err != nil || len(pass) < 24 || len(pass) > 256 {
		moveText(w, http.StatusBadRequest, "bad passphrase")
		return
	}
	var sb [32]byte
	_, _ = rand.Read(sb[:])
	session := base64.RawURLEncoding.EncodeToString(sb[:])
	ssum := sha256.Sum256([]byte(session))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.move != m || m.phase != movePending {
		moveText(w, http.StatusConflict, "This move already started; create a new move command.")
		return
	}
	// Under h.mu every save waits, so the snapshot is the state as paused.
	_, sealed, err := sealBackup(h.opt.Dir, pass)
	if err != nil {
		h.move = nil
		moveText(w, http.StatusConflict, "The old hub cannot be copied right now: "+err.Error()+". Nothing changed; create a new move command and try again.")
		return
	}
	m.phase, m.frozenAt, m.session = moveFrozen, time.Now(), hex.EncodeToString(ssum[:])
	w.Header().Set(moveSessionH, session)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(sealed)
}

// MoveResult says what happened to each server during a switch.
type MoveResult struct {
	To      string   `json:"to"`
	Moved   []string `json:"moved,omitempty"`
	Older   []string `json:"older,omitempty"`
	Failed  []string `json:"failed,omitempty"`
	Offline []string `json:"offline,omitempty"`
}

func (r MoveResult) text() string {
	var b strings.Builder
	line := func(label string, names []string) {
		if len(names) > 0 {
			fmt.Fprintf(&b, "  %-9s %s\n", label, strings.Join(names, "\n            "))
		}
	}
	line("moved:", r.Moved)
	line("offline:", r.Offline)
	line("too old:", r.Older)
	line("failed:", r.Failed)
	if len(r.Offline) > 0 {
		fmt.Fprintf(&b, "Offline servers move when they next reach the old hub, while it still runs.\n")
	}
	if len(r.Older)+len(r.Failed) > 0 {
		fmt.Fprintf(&b, "On the servers listed as too old or failed, update MeshGate if needed and run:\n  sudo meshgate node repoint %s\n", r.To)
	}
	return b.String()
}

func (h *Hub) moveSwitch(w http.ResponseWriter, r *http.Request, m *moveRec) {
	if !h.moveSession(r, m) {
		moveText(w, http.StatusForbidden, "This request does not belong to the running move.")
		return
	}
	h.mu.Lock()
	if h.move != m || m.phase != moveFrozen {
		h.mu.Unlock()
		moveText(w, http.StatusConflict, "This move is no longer waiting to switch (it was cancelled or timed out). The old hub keeps running.")
		return
	}
	m.phase = moveSwitching
	h.mu.Unlock()
	res, err := h.switchServers(r.Context(), m.to)
	if err != nil {
		h.mu.Lock()
		h.move = nil
		h.mu.Unlock()
		moveText(w, http.StatusConflict, "✗ "+err.Error()+"\n"+res.text()+"The old hub keeps running and accepts changes again.")
		return
	}
	moved := Moved{To: m.to, At: time.Now().UTC()}
	b, _ := json.Marshal(moved)
	h.mu.Lock()
	err = atomicfile.Write(filepath.Join(h.opt.Dir, movedFile), b, 0o600)
	h.moved, h.move = &moved, nil
	h.mu.Unlock()
	// Servers still connected (too old, failed) reconnect and are told where
	// the hub went.
	h.cmu.Lock()
	for id, c := range h.conns {
		c.close()
		delete(h.conns, id)
	}
	h.cmu.Unlock()
	msg := fmt.Sprintf("✓ The hub moved to https://%s\n%s", m.to, res.text())
	if err != nil {
		msg += "! The old hub could not record the move (" + err.Error() + "); turn it off now: systemctl disable --now meshgate-hub\n"
	}
	moveText(w, http.StatusOK, strings.TrimSuffix(msg, "\n"))
}

// switchServers proves the new address runs this hub's identity, then moves
// every connected server. It fails, changing nothing, when servers that can
// move all failed.
func (h *Hub) switchServers(ctx context.Context, to string) (MoveResult, error) {
	res := MoveResult{To: to}
	if err := sameCertificate(ctx, to, h.opt.CertSHA256); err != nil {
		return res, fmt.Errorf("the hub at %s is not running this hub's copy: %v", to, err)
	}
	h.cmu.Lock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	h.cmu.Unlock()
	online := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	cctx, cancel := context.WithTimeout(ctx, moveSwitchTimeout)
	defer cancel()
	for _, id := range ids {
		online[id] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := id
			if n, ok := h.node(id); ok {
				name = n.Name
			}
			_, err := h.Call(cctx, id, "", control.ActRepoint, control.RepointPayload{Addr: to})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				res.Moved = append(res.Moved, name)
				h.dropNode(id) // the node reconnects to the saved address
			case strings.Contains(err.Error(), "unsupported action"):
				res.Older = append(res.Older, name)
			default:
				res.Failed = append(res.Failed, name+": "+err.Error())
			}
		}()
	}
	wg.Wait()
	for _, n := range h.Nodes() {
		if !online[n.ID] {
			res.Offline = append(res.Offline, n.Name)
		}
	}
	for _, s := range [][]string{res.Moved, res.Older, res.Failed, res.Offline} {
		sort.Strings(s)
	}
	if len(res.Moved) == 0 && len(res.Failed) > 0 {
		return res, errors.New("no server could switch to the new hub, so the move was cancelled")
	}
	return res, nil
}

// sameCertificate connects to addr as a node would and requires the
// certificate pinned by every node: only a restored copy of this hub has it.
func sameCertificate(ctx context.Context, addr, pin string) error {
	want, err := hex.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return errors.New("this hub has no pinned certificate")
	}
	ctx, cancel := context.WithTimeout(ctx, moveDialTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: control.NodeSNI, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("it presents a different certificate")
			}
			return nil
		}}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// The owner's side: create, show and cancel a move (dashboard and CLI).
func (s *web) startMove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To    string `json:"to"`
		Force bool   `json:"force"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	v, err := s.h.StartMove(req.To, req.Force)
	if err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *web) moveStatus(w http.ResponseWriter, r *http.Request) {
	v, ok := s.h.MoveStatus()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *web) cancelMove(w http.ResponseWriter, r *http.Request) {
	if err := s.h.CancelMove(); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// dropNode closes a node's connection; the node reconnects on its own.
func (h *Hub) dropNode(id string) {
	h.cmu.Lock()
	c := h.conns[id]
	h.cmu.Unlock()
	if c != nil {
		c.close()
	}
}

// guard pauses changes during a move and turns the owner's API away after
// one. It runs after sign-in, for the dashboard and the admin socket alike.
func (h *Hub) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		moved := h.moved
		blocked := h.changeBlockedLocked()
		h.mu.Unlock()
		switch {
		case moved != nil:
			writeJSON(w, http.StatusGone, map[string]string{"error": blocked.Error(), "moved_to": "https://" + moved.To})
		case blocked != nil && r.Method != http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/move"):
			writeErr(w, http.StatusConflict, blocked)
		default:
			next(w, r)
		}
	}
}

func moveScript(base, pin, code, to string, archs []string) string {
	// Everything runs inside main(), so bash reads the whole script before
	// running any of it (it arrives on stdin). Globals, not locals, hold what
	// the EXIT trap needs.
	return `#!/usr/bin/env bash
# MeshGate: move the hub ` + base + ` to this server.
# Generated by that hub. Single use, valid for one hour.
set -euo pipefail
HUB=` + shQuote(base) + `
PIN=` + shQuote(pin) + `
CODE=` + shQuote(code) + `
TO=` + shQuote(to) + `
ARCHS=` + shQuote(strings.Join(archs, " ")) + `
PORT=` + movePort + `
T="" LP="" SESSION=""
die() { echo "✗ $*" >&2; exit 1; }
say() { echo "▸ $*"; }

# call STEP [curl options...]: one request to the old hub, pinned to its key.
call() {
  local step="$1"
  shift
  curl -sS -k --pinnedpubkey "$PIN" --connect-timeout 15 "$@" "$HUB/move/$CODE$step"
}

finish() {
  local rc=$?
  if [ -n "$LP" ]; then kill "$LP" 2>/dev/null || true; fi
  if [ "$rc" != 0 ] && [ -n "$SESSION" ]; then
    # Let the old hub accept changes again at once instead of in 20 minutes.
    call /abort -X POST -H "X-Move-Session: $SESSION" --max-time 30 -o /dev/null || true
  fi
  if [ -n "$T" ]; then rm -rf "$T"; fi
  exit "$rc"
}

main() {
  [ "$(id -u)" = 0 ] || die "run it as root: ... | sudo bash"
  local c
  for c in curl systemctl tar sha256sum awk od; do
    command -v "$c" >/dev/null || die "$c is required"
  done
  local A
  case "$(uname -m)" in
    x86_64|amd64) A=amd64 ;; aarch64|arm64) A=arm64 ;; armv7l|armv7|armv8l|armhf) A=armv7 ;;
    *) die "unsupported CPU $(uname -m)" ;;
  esac
  case " $ARCHS " in *" $A "*) ;; *) die "the old hub has no MeshGate build for $A (it has: $ARCHS)" ;; esac
  local p
  for p in /etc/meshgate /etc/meshgate-hub /usr/local/bin/meshgate /usr/local/bin/meshgate-hub /usr/local/bin/meshgate-engine; do
    [ ! -e "$p" ] || die "this server already has MeshGate ($p). Run this on a new server, or first remove MeshGate here: sudo meshgate, then Uninstall."
  done
  T="$(mktemp -d)"
  trap finish EXIT
  umask 077

  say "Downloading MeshGate from the old hub..."
  call /bundle.tar.gz -f --max-time 600 -o "$T/mg.tar.gz" || die "download from the old hub failed"
  tar --no-same-owner -xzf "$T/mg.tar.gz" -C "$T" || die "the package from the old hub is damaged; try again"
  local B="$T/meshgate-offline" want
  local HB="$B/meshgate-hub-linux-$A"
  [ -f "$HB" ] || die "the old hub has no MeshGate Hub build for $A"
  want="$(awk -v n="meshgate-hub-linux-$A" '$2 == n && length($1) == 64 {print $1; exit}' "$B/SHA256SUMS")"
  [ -n "$want" ] && [ "$(sha256sum < "$HB" | cut -d' ' -f1)" = "$want" ] || die "the package from the old hub failed its checksum; try again"
  chmod 0700 "$HB"

  say "Checking that the old hub reaches this server at $TO..."
  local R code
  R="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  "$HB" move-listen ":$PORT" "$R" &
  LP=$!
  sleep 1
  kill -0 "$LP" 2>/dev/null || die "TCP port $PORT is already in use on this server; free it and run the command again"
  code="$(call /check -X POST --max-time 60 --data-binary "$R" -o "$T/check" -w '%{http_code}')" || true
  kill "$LP" 2>/dev/null || true
  wait "$LP" 2>/dev/null || true
  LP=""
  [ "$code" = 200 ] || die "$(cat "$T/check" 2>/dev/null || echo "the old hub did not answer")"

  say "Pausing changes on the old hub and copying its settings (encrypted)..."
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/pass"
  echo >> "$T/pass"
  code="$(call /state -X POST --max-time 180 --data-binary "@$T/pass" -D "$T/headers" -o "$T/hub.mgb" -w '%{http_code}')" || true
  [ "$code" = 200 ] || die "$(head -c 2000 "$T/hub.mgb" 2>/dev/null || echo "the old hub did not answer")"
  SESSION="$(tr -d '\r' < "$T/headers" | sed -n 's/^[Xx]-[Mm]ove-[Ss]ession: *\([A-Za-z0-9_-]\{16,128\}\)$/\1/p' | head -n 1)"
  [ -n "$SESSION" ] || die "the old hub did not start the move"

  say "Installing MeshGate here with the hub's settings..."
  MESHGATE_NO_MENU=1 MESHGATE_RESTORE_PASSFILE="$T/pass" bash "$B/install.sh" --restore-hub "$T/hub.mgb" </dev/null ||
    die "installation failed (see above). The old hub keeps running and your servers did not change."

  say "Starting the hub on this server..."
  systemctl enable --now meshgate-hub >/dev/null 2>&1 || die "the hub did not start here (journalctl -u meshgate-hub). The old hub keeps running."
  for _ in $(seq 1 30); do
    [ -S /etc/meshgate-hub/admin.sock ] && break
    sleep 1
  done

  say "Moving your servers to this hub..."
  code="$(call /switch -X POST --max-time 240 -H "X-Move-Session: $SESSION" -o "$T/switch" -w '%{http_code}')" || true
  cat "$T/switch" 2>/dev/null || true
  if [ "$code" != 200 ]; then
    systemctl disable --now meshgate-hub >/dev/null 2>&1 || true
    die "the move did not happen. The old hub keeps running. This server keeps a stopped copy of the hub; to try again here, first remove MeshGate: sudo meshgate, then Uninstall (remove the dashboard too)."
  fi
  SESSION=""

  local tok pubip
  if tok="$(/usr/local/bin/meshgate-hub join -raw 2>/dev/null)" && [ "${tok#mgjoin1.}" != "$tok" ]; then
    pubip="$(/usr/local/bin/meshgate-hub info 2>/dev/null | sed -n 's#^dashboard: https://\([0-9.]*\):.*#\1#p')"
    if /usr/local/bin/meshgate node join "$tok" -hub "wss://127.0.0.1:$PORT/v1/node" ${pubip:+-ip "$pubip"} </dev/null >/dev/null 2>&1; then
      say "This server joined its hub as \"$(hostname)\"."
    else
      echo "! Adding this server to its own hub failed; in the dashboard click Add server." >&2
    fi
  fi
  echo
  echo "✓ The hub now runs here: https://$TO"
  echo "  Sign in with your existing dashboard login."
  echo "  The old hub only sends servers here now. Once every server shows online, turn it off there:"
  echo "    sudo systemctl disable --now meshgate-hub"
}
main "$@"
`
}
