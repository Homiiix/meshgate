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
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
)

// One-line hub move. The owner names the new server's address and runs, on
// that fresh server:
//
//	curl -fsSk --pinnedpubkey 'sha256//<hub key>' https://hub:8443/move/<code> | sudo bash
//
// The script installs this hub's MeshGate build from its bundle. Before
// anything changes, a throwaway listener there answers a random token, which
// this hub and every connected server must read back from the new address
// (/check). Then this hub waits until no change is running, pauses changes
// and hands out an encrypted snapshot (/state; the passphrase comes from the
// new server, which also has to show the check token). The installer
// restores it there without starting it; the script starts the copy and asks
// for the switch: this hub checks that the new address presents its own
// certificate, tells every connected server to move (each one verifies the
// new hub itself before saving the address), and from then on only sends
// servers that reconnect here to the new address. The switch runs on its
// own once started; asking again returns its result.

const (
	moveTTL      = time.Hour
	movePort     = "8443" // the hub unit listens here
	moveSessionH = "X-Move-Session"
	moveCheckH   = "X-Move-Check"
	movedFile    = "moved.json"

	movePending   = "pending"   // command issued, nothing changed yet
	moveFrozen    = "frozen"    // snapshot handed out: changes paused
	moveSwitching = "switching" // servers are being moved
	moveMoved     = "moved"     // finished: this hub retired
	moveCancelled = "cancelled" // finished: nothing moved, changes resumed
)

// repointSince is the first MeshGate version whose nodes follow a move.
var repointSince = [3]int{2, 10, 0}

var (
	moveFreezeLimit   = 20 * time.Minute // longest pause between snapshot and switch
	moveSwitchTimeout = 60 * time.Second
	moveDialTimeout   = 10 * time.Second
	moveReachTimeout  = 20 * time.Second
)

var errMoving = errors.New("this hub is moving to another server: changes are paused until the move finishes or is cancelled")

type moveRec struct {
	hash     string // hex sha256 of the code; the code itself is never stored
	to       string // HOST:PORT servers will use
	force    bool   // move even if some servers cannot follow now
	expires  time.Time
	phase    string
	check    string // hex sha256 of the token the new address answered at /check
	session  string // hex sha256 of the session token handed out with the snapshot
	frozenAt time.Time
	done     chan struct{} // closed when the switch has its result
	result   string        // what the switch reported (set before done closes)
}

// MoveView is the owner's view of a move. Command is only shown once.
type MoveView struct {
	To      string    `json:"to"`
	Command string    `json:"command,omitempty"`
	Phase   string    `json:"phase"`
	Expires time.Time `json:"expires"`
	Older   []string  `json:"older,omitempty"`   // online, too old to follow the move on their own
	Offline []string  `json:"offline,omitempty"` // they follow when they next reach this hub
	Result  string    `json:"result,omitempty"`  // the last switch's report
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

var moveHost = lazyre.New(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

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
func followsMove(v string) bool { return atLeast(v, repointSince) }

// atLeast reports whether v is that version or a later one; pre-releases of it
// count. An unreadable version does not.
func atLeast(v string, since [3]int) bool {
	s, ok := parseSemver(v)
	if !ok {
		return false
	}
	for i := range s.nums {
		if s.nums[i] != since[i] {
			return s.nums[i] > since[i]
		}
	}
	return true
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
	switch {
	case m.phase == movePending && now.After(m.expires):
		h.move = nil
	case m.phase == moveFrozen && now.After(m.frozenAt.Add(moveFreezeLimit)):
		h.endPausedLocked(m, "✗ The move was not finished within "+moveFreezeLimit.String()+", so it was cancelled. Nothing moved: the old hub accepts changes again.")
	}
}

// endPausedLocked cancels a paused move (snapshot out, nothing moved). It is
// kept as the last move so its script learns the outcome (409) and stops
// the copy it started. h.mu is held.
func (h *Hub) endPausedLocked(m *moveRec, why string) {
	m.phase, m.result = moveCancelled, why+"\n"
	h.move, h.lastMove = nil, m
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

// beginWork counts a change that may still run when a move wants its
// snapshot, and refuses one while a move pauses changes. Pair with endWork.
func (h *Hub) beginWork() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.changeBlockedLocked(); err != nil {
		return err
	}
	h.inflight++
	return nil
}

// holdWork counts work that continues a change already counted (for
// example its background part), so the count never drops to zero between.
func (h *Hub) holdWork() {
	h.mu.Lock()
	h.inflight++
	h.mu.Unlock()
}

func (h *Hub) endWork() {
	h.mu.Lock()
	h.inflight--
	h.mu.Unlock()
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
	base := h.hubBaseURL()
	if h.opt.SPKIPin == "" || base == "" {
		return MoveView{}, errors.New("this hub does not know its own address; restart it and try again")
	}
	if u, err := url.Parse(base); err == nil && strings.EqualFold(u.Host, target) {
		return MoveView{}, errors.New("that is this hub's own address; enter the new server's address")
	}
	if _, archs := h.bundleInfo(); len(archs) == 0 {
		return MoveView{}, errors.New("this hub has no MeshGate package to hand out; reinstall it from the offline bundle with: install.sh --hub")
	}
	if hubUpdateRunning() {
		return MoveView{}, errors.New("this hub is updating itself; move it when the update is done")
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
	h.move = &moveRec{hash: hex.EncodeToString(sum[:]), to: target, force: force, expires: time.Now().Add(moveTTL), phase: movePending}
	v := moveView(h.move)
	v.Command = fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/move/%s | sudo bash", h.opt.SPKIPin, base, code)
	v.Older, v.Offline = older, offline
	return v, nil
}

func moveView(m *moveRec) MoveView {
	return MoveView{To: m.to, Phase: m.phase, Expires: m.expires, Result: m.result}
}

// MoveStatus returns the running move, or else the last switch's result.
func (h *Hub) MoveStatus() (MoveView, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireMoveLocked(time.Now())
	switch {
	case h.move != nil:
		return moveView(h.move), true
	case h.lastMove != nil:
		return moveView(h.lastMove), true
	case h.moved != nil:
		return MoveView{To: h.moved.To, Phase: moveMoved, Result: fmt.Sprintf("✓ This hub moved to https://%s on %s.\n", h.moved.To, h.moved.At.Local().Format(time.RFC1123))}, true
	}
	return MoveView{}, false
}

// moveForState is the running move for the dashboard, or nil.
func (h *Hub) moveForState() *MoveView {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireMoveLocked(time.Now())
	if h.move == nil {
		return nil
	}
	v := moveView(h.move)
	return &v
}

// CancelMove withdraws a move command and resumes changes. A switch in
// progress cannot be cancelled.
func (h *Hub) CancelMove() error { return h.cancelMove(nil) }

// cancelMove cancels move m, or whatever move is current when m is nil. A
// script's abort names its own move, so it never cancels a newer one.
func (h *Hub) cancelMove(m *moveRec) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m != nil && h.move != m {
		return nil // that move already ended
	}
	if h.move != nil && h.move.phase == moveSwitching {
		return errors.New("servers are being moved right now; wait for the result")
	}
	if h.move != nil && h.move.phase == moveFrozen {
		h.endPausedLocked(h.move, "✗ The move was cancelled on the old hub. Nothing moved: it accepts changes again.")
		return nil
	}
	h.move = nil
	return nil
}

// moveFor returns the running or last finished move whose code this is.
func (h *Hub) moveFor(code string) *moveRec {
	if !secretRe.MatchString(code) {
		return nil
	}
	sum := sha256.Sum256([]byte(code))
	hash := []byte(hex.EncodeToString(sum[:]))
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireMoveLocked(time.Now())
	for _, m := range []*moveRec{h.move, h.lastMove} {
		if m != nil && subtle.ConstantTimeCompare([]byte(m.hash), hash) == 1 {
			return m
		}
	}
	return nil
}

func moveText(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}

// moveFail answers the script itself with a script that explains: curl -f
// would hide the text of an error status.
func moveFail(w http.ResponseWriter, msg string) {
	moveText(w, http.StatusOK, "echo "+shQuote("✗ "+msg)+" >&2; exit 1")
}

// serveMove answers the move script and its steps (see the comment above).
func (h *Hub) serveMove(w http.ResponseWriter, r *http.Request) {
	m := h.moveFor(r.PathValue("code"))
	step := r.PathValue("step")
	if m == nil {
		gone := "This move command expired (1 hour), was cancelled or was already used. In the old hub's dashboard create a new one."
		code := http.StatusNotFound
		if moved, ok := h.MovedTo(); ok {
			gone, code = "This hub already moved to https://"+moved.To+".", http.StatusGone
		}
		if step == "" {
			moveFail(w, gone)
			return
		}
		moveText(w, code, gone)
		return
	}
	if step == "switch" && r.Method == http.MethodPost {
		h.moveSwitch(w, r, m)
		return
	}
	if p := h.movePhase(m); p == moveMoved || p == moveCancelled {
		if step == "" {
			moveFail(w, "This move command was already used.")
			return
		}
		moveText(w, http.StatusNotFound, "This move command was already used.")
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
		if !h.moveSession(r, m) && !h.pausedBy(r, m) {
			moveText(w, http.StatusForbidden, "This request does not belong to the running move.")
			return
		}
		if err := h.cancelMove(m); err != nil {
			moveText(w, http.StatusConflict, err.Error())
			return
		}
		moveText(w, http.StatusOK, "Move cancelled. The old hub accepts changes again.")
	default:
		http.NotFound(w, r)
	}
}

func (h *Hub) movePhase(m *moveRec) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return m.phase
}

// sameSecret compares a presented secret with a stored hex sha256.
func sameSecret(tok, sum string) bool {
	got := sha256.Sum256([]byte(tok))
	return sum != "" && subtle.ConstantTimeCompare([]byte(sum), []byte(hex.EncodeToString(got[:]))) == 1
}

// pausedBy reports whether r holds the check token of the script that paused
// this hub. That script has no session when the answer to its pause was lost.
func (h *Hub) pausedBy(r *http.Request, m *moveRec) bool {
	tok := r.Header.Get(moveCheckH)
	h.mu.Lock()
	defer h.mu.Unlock()
	return m.phase == moveFrozen && checkToken.MatchString(tok) && sameSecret(tok, m.check)
}

func (h *Hub) moveSession(r *http.Request, m *moveRec) bool {
	tok := r.Header.Get(moveSessionH)
	if !secretRe.MatchString(tok) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return sameSecret(tok, m.session)
}

func (h *Hub) serveMoveScript(w http.ResponseWriter, m *moveRec, code string) {
	_, archs := h.bundleInfo()
	if len(archs) == 0 || h.movePhase(m) != movePending {
		moveFail(w, "This move already started, or the old hub has no MeshGate package to hand out.")
		return
	}
	f, err := openBundleFile(filepath.Join(h.bundleDir(), "SHA256SUMS"))
	if err != nil {
		moveFail(w, "The old hub cannot read its MeshGate package.")
		return
	}
	sum := sha256.New()
	_, err = io.Copy(sum, io.LimitReader(f, 1<<20))
	f.Close()
	if err != nil {
		moveFail(w, "The old hub cannot read its MeshGate package.")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, moveScript(h.hubBaseURL(), h.opt.SPKIPin, h.opt.CertSHA256, code, m.to, hex.EncodeToString(sum.Sum(nil)), archs))
}

var checkToken = lazyre.New(`^[0-9a-f]{32,128}$`)

// checkAnswer is what the throwaway listener serves for a check token. It
// serves only this hash, so reading it there does not give out the token
// that /state requires.
func checkAnswer(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// moveCheck proves, before anything changes on either side, that this hub
// and every connected server reach the new address: a throwaway listener
// there answers the random token the script sent here.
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
	answer := checkAnswer(token)
	got, err := fetchMoveCheck(r.Context(), m.to)
	if err != nil {
		moveText(w, http.StatusBadGateway, fmt.Sprintf("The old hub cannot reach https://%s (%v). Open TCP port %s on the new server and check the address you entered, then run the same command again.", m.to, err, movePort))
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(answer)) != 1 {
		moveText(w, http.StatusConflict, fmt.Sprintf("https://%s answered, but it is not this server. Check the address you entered.", m.to))
		return
	}
	cannot := h.reachAll(r.Context(), m.to, answer)
	if len(cannot) > 0 && !m.force {
		moveText(w, http.StatusConflict, fmt.Sprintf("These servers cannot reach https://%s, so they could not follow the move:\n  %s\nOpen TCP port %s on the new server to them and run the same command again, or create a move command with \"Move anyway\" and later run on them: sudo meshgate node repoint %s",
			m.to, strings.Join(cannot, "\n  "), movePort, m.to))
		return
	}
	sum := sha256.Sum256([]byte(token))
	h.mu.Lock()
	ok := h.move == m && m.phase == movePending
	if ok {
		m.check = hex.EncodeToString(sum[:])
	}
	h.mu.Unlock()
	if !ok {
		moveText(w, http.StatusConflict, "This move was cancelled.")
		return
	}
	msg := "reachable"
	if len(cannot) > 0 {
		msg = fmt.Sprintf("! These servers cannot reach the new address now; later run on them: sudo meshgate node repoint %s\n  %s", m.to, strings.Join(cannot, "\n  "))
	}
	moveText(w, http.StatusOK, msg)
}

// reachAll asks every connected server that can follow a move to read the
// check answer at the new address. It names those that cannot.
func (h *Hub) reachAll(ctx context.Context, to, answer string) (cannot []string) {
	h.cmu.Lock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	h.cmu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, moveReachTimeout)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range ids {
		n, ok := h.node(id)
		if !ok || !followsMove(n.Software) {
			continue // named before the move; they repoint by hand
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := h.Call(ctx, id, "", control.ActReach, control.ReachPayload{Addr: to})
			var got string
			if err == nil && (json.Unmarshal(rep.Result, &got) != nil || subtle.ConstantTimeCompare([]byte(got), []byte(answer)) != 1) {
				err = errors.New("another server answered there")
			}
			if errors.Is(err, ErrOffline) || err == nil {
				return
			}
			msg := err.Error()
			if len(msg) > 160 {
				msg = msg[:160] + "…"
			}
			mu.Lock()
			cannot = append(cannot, n.Name+" ("+msg+")")
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Strings(cannot)
	return cannot
}

// fetchMoveCheck reads the check token from the new address. The listener
// there has a throwaway certificate: this only tests that the address leads
// to the server running the script.
var fetchMoveCheck = func(ctx context.Context, addr string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, moveDialTimeout)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+control.ReachPath, nil)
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
// passphrase the new server sent. It needs the token the new address proved
// at /check, waits (423) while changes are still running, and works once.
func (h *Hub) moveState(w http.ResponseWriter, r *http.Request, m *moveRec) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 257))
	pass := strings.TrimSpace(string(raw))
	if err != nil || len(pass) < 24 || len(pass) > 256 {
		moveText(w, http.StatusBadRequest, "bad passphrase")
		return
	}
	check := r.Header.Get(moveCheckH)
	// A self-update restarts this hub later from its own unit: never pause
	// for a move while one runs.
	updating := hubUpdateRunning()
	var sb [32]byte
	_, _ = rand.Read(sb[:])
	session := base64.RawURLEncoding.EncodeToString(sb[:])
	ssum := sha256.Sum256([]byte(session))
	status, msg := 0, ""
	var sealed []byte
	h.mu.Lock()
	switch {
	case h.move != m || m.phase != movePending:
		status, msg = http.StatusConflict, "This move already started; create a new move command."
	case !checkToken.MatchString(check) || !sameSecret(check, m.check):
		status, msg = http.StatusForbidden, "The new address was not checked for this move; run the whole command again."
	case h.inflight > 0 || updating:
		status, msg = http.StatusLocked, "Changes are still running on the old hub (deployments, tests or updates)."
	default:
		// Under h.mu every save waits, so the snapshot is the state as paused.
		var err error
		if _, sealed, err = sealBackup(h.opt.Dir, pass); err != nil {
			status, msg = http.StatusConflict, "The old hub cannot be copied right now: "+err.Error()+". Nothing changed; fix that and run the same command again."
		} else {
			m.phase, m.frozenAt, m.session = moveFrozen, time.Now(), hex.EncodeToString(ssum[:])
		}
	}
	h.mu.Unlock()
	if status != 0 {
		moveText(w, status, msg)
		return
	}
	// Sent after unlocking: a slow or stalled reader must not hold up the
	// hub, and it gets a bounded time to read.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(moveStateWriteFor))
	w.Header().Set(moveSessionH, session)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(sealed)
}

// moveStateWriteFor bounds sending the snapshot (the script allows 180 s).
const moveStateWriteFor = 3 * time.Minute

// MoveResult says what happened to each server during a switch.
type MoveResult struct {
	To          string   `json:"to"`
	Moved       []string `json:"moved,omitempty"`
	Older       []string `json:"older,omitempty"`
	Failed      []string `json:"failed,omitempty"`      // answered that they cannot use the new hub
	Unconfirmed []string `json:"unconfirmed,omitempty"` // got the request but no answer came back
	Offline     []string `json:"offline,omitempty"`
}

func (r MoveResult) text() string {
	var b strings.Builder
	line := func(label string, names []string) {
		if len(names) > 0 {
			fmt.Fprintf(&b, "  %-12s %s\n", label, strings.Join(names, "\n               "))
		}
	}
	line("moved:", r.Moved)
	line("unconfirmed:", r.Unconfirmed)
	line("offline:", r.Offline)
	line("too old:", r.Older)
	line("failed:", r.Failed)
	if len(r.Offline)+len(r.Unconfirmed)+len(r.Failed) > 0 {
		fmt.Fprintf(&b, "Servers not listed as moved follow when they next reach the old hub, while it still runs.\n")
	}
	if len(r.Older)+len(r.Failed) > 0 {
		fmt.Fprintf(&b, "If one stays behind, update MeshGate there if needed and run:\n  sudo meshgate node repoint %s\n", r.To)
	}
	return b.String()
}

// moveSwitch starts the switch once and answers with its result. The switch
// does not depend on this request: asking again (same session) waits for
// or returns the same result.
func (h *Hub) moveSwitch(w http.ResponseWriter, r *http.Request, m *moveRec) {
	if !h.moveSession(r, m) {
		moveText(w, http.StatusForbidden, "This request does not belong to the running move.")
		return
	}
	h.mu.Lock()
	switch {
	case m.done != nil: // started earlier
	case h.move == m && m.phase == moveFrozen:
		m.phase, m.done = moveSwitching, make(chan struct{})
		go h.runSwitch(m)
	default:
		text := "This move is no longer waiting to switch (it was cancelled or timed out). Nothing moved; the old hub keeps running."
		if m.phase == moveCancelled && m.result != "" {
			text = strings.TrimSuffix(m.result, "\n")
		}
		h.mu.Unlock()
		moveText(w, http.StatusConflict, text)
		return
	}
	done := m.done
	h.mu.Unlock()
	select {
	case <-done:
	case <-r.Context().Done():
		return
	}
	h.mu.Lock()
	phase, text := m.phase, m.result
	h.mu.Unlock()
	code := http.StatusOK
	if phase != moveMoved {
		code = http.StatusConflict
	}
	moveText(w, code, strings.TrimSuffix(text, "\n"))
}

// runSwitch moves the servers and records the outcome. Only a definite
// "nobody moved" cancels: a server that may have moved must find a retired
// hub here that sends it on, never a hub that took control back.
func (h *Hub) runSwitch(m *moveRec) {
	ctx, cancel := context.WithTimeout(context.Background(), moveDialTimeout+moveSwitchTimeout+5*time.Second)
	defer cancel()
	cancelled := func(why string, res MoveResult) {
		h.mu.Lock()
		h.move, h.lastMove = nil, m
		m.phase, m.result = moveCancelled, "✗ "+why+"\n"+res.text()+"Nothing moved: the old hub keeps running and accepts changes again.\n"
		h.mu.Unlock()
		close(m.done)
	}
	if err := sameCertificate(ctx, m.to, h.opt.CertSHA256); err != nil {
		cancelled(fmt.Sprintf("the hub at %s is not running this hub's copy: %v", m.to, err), MoveResult{To: m.to})
		return
	}
	// Record the move before the first server can act on it: a hub that
	// stops (crash, restart, reboot) during the switch must come back
	// retired and send servers on, never take control back.
	moved := Moved{To: m.to, At: time.Now().UTC()}
	marker := filepath.Join(h.opt.Dir, movedFile)
	b, _ := json.Marshal(moved)
	if err := atomicfile.Write(marker, b, 0o600); err != nil {
		cancelled("the old hub cannot record the move: "+err.Error(), MoveResult{To: m.to})
		return
	}
	res, err := h.switchServers(ctx, m.to)
	if err != nil {
		why := err.Error()
		if rerr := os.Remove(marker); rerr != nil && !os.IsNotExist(rerr) {
			why += "; also remove " + marker + " before restarting this hub (" + rerr.Error() + ")"
		} else if serr := atomicfile.SyncDir(h.opt.Dir); serr != nil {
			// A removal lost to a power cut would retire this hub after all.
			why += "; check that " + marker + " is gone before restarting this hub (" + serr.Error() + ")"
		}
		cancelled(why, res)
		return
	}
	h.mu.Lock()
	h.moved, h.move, h.lastMove = &moved, nil, m
	h.retired.Store(true)
	m.phase, m.result = moveMoved, fmt.Sprintf("✓ The hub moved to https://%s\n%s", m.to, res.text())
	h.mu.Unlock()
	// Servers still connected reconnect and are told where the hub went;
	// one registering now sees retired and hangs up itself.
	h.cmu.Lock()
	for id, c := range h.conns {
		c.close()
		delete(h.conns, id)
	}
	h.cmu.Unlock()
	close(m.done)
}

// switchServers moves every connected server to the new address. It fails,
// changing nothing, only when every server that could move answered that it
// cannot.
func (h *Hub) switchServers(ctx context.Context, to string) (MoveResult, error) {
	res := MoveResult{To: to}
	h.cmu.Lock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	h.cmu.Unlock()
	asked := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	cctx, cancel := context.WithTimeout(ctx, moveSwitchTimeout)
	defer cancel()
	for _, id := range ids {
		asked[id] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := id
			if n, ok := h.node(id); ok {
				name = n.Name
			}
			rep, err := h.Call(cctx, id, "", control.ActRepoint, control.RepointPayload{Addr: to})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				res.Moved = append(res.Moved, name)
				h.dropNode(id) // the node reconnects to the saved address
			case errors.Is(err, ErrOffline):
				res.Offline = append(res.Offline, name) // never got the request
			case rep.OpID == "":
				// Lost connection or no answer in time: it may have moved.
				res.Unconfirmed = append(res.Unconfirmed, name)
			case strings.Contains(err.Error(), "unsupported action"):
				res.Older = append(res.Older, name)
			case strings.Contains(err.Error(), "the hub moved"):
				res.Moved = append(res.Moved, name) // moved already
			default:
				res.Failed = append(res.Failed, name+": "+err.Error())
			}
		}()
	}
	wg.Wait()
	for _, n := range h.Nodes() {
		if !asked[n.ID] {
			res.Offline = append(res.Offline, n.Name)
		}
	}
	for _, s := range [][]string{res.Moved, res.Older, res.Failed, res.Unconfirmed, res.Offline} {
		sort.Strings(s)
	}
	if len(res.Moved)+len(res.Unconfirmed) == 0 && len(res.Failed) > 0 {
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
// one. It runs after sign-in, for the dashboard and the admin socket alike,
// and counts the changes it lets through so a move waits for them.
func (h *Hub) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		change := r.Method != http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/move")
		h.mu.Lock()
		moved := h.moved
		blocked := h.changeBlockedLocked()
		counted := change && blocked == nil
		if counted {
			h.inflight++
		}
		h.mu.Unlock()
		switch {
		case moved != nil && r.Method == http.MethodGet && r.URL.Path == "/api/move":
			next(w, r) // move -status still says where the hub went
		case moved != nil:
			writeJSON(w, http.StatusGone, map[string]string{"error": blocked.Error(), "moved_to": "https://" + moved.To})
		case blocked != nil && change:
			writeErr(w, http.StatusConflict, blocked)
		default:
			if counted {
				defer h.endWork()
			}
			next(w, r)
		}
	}
}

func moveScript(base, pin, cert, code, to, sums string, archs []string) string {
	// Everything runs inside main(), so bash reads the whole script before
	// running any of it (it arrives on stdin). Globals, not locals, hold what
	// the EXIT trap needs. STAGE says what to undo when the script stops:
	//   frozen     old hub paused, or about to: abort the move there
	//   started    also stop the hub started here
	//   switching, unknown, done   leave both hubs alone (servers may have moved)
	//   cancelled  the old hub said nothing moved (409), or no longer knew
	//              the move after a restart (404): stop the hub here
	// Secrets (check token, session, move code) never go on a command line,
	// which every user on this server can read: they pass through stdin or
	// files in the private directory $T.
	return `#!/usr/bin/env bash
# MeshGate: move a hub to this server. Generated by that hub.
# Single use, valid for one hour.
set -euo pipefail
HUB=` + shQuote(base) + `
PIN=` + shQuote(pin) + `
CERT=` + shQuote(cert) + `
CODE=` + shQuote(code) + `
TO=` + shQuote(to) + `
SUMS=` + shQuote(sums) + `
ARCHS=` + shQuote(strings.Join(archs, " ")) + `
PORT=` + movePort + `
T="" B="" LP="" SESSION="" ABORT="" STAGE="" ONTO=0
HUBRM='sudo systemctl disable --now meshgate-hub; sudo rm -rf /etc/meshgate-hub /usr/local/bin/meshgate-hub /etc/systemd/system/meshgate-hub.service /etc/systemd/system/meshgate-hub.service.d; sudo systemctl daemon-reload'
die() { echo "✗ $*" >&2; exit 1; }
say() { echo "▸ $*"; }

# call STEP HEADER [curl options...]: one request to the old hub, pinned to
# its key. The URL (it holds the move code) and HEADER (secret, or "") reach
# curl through its stdin, never its command line. printf is part of bash, so
# it starts no process that would show them either.
call() {
  local step="$1" header="$2"
  shift 2
  {
    printf 'url = "%s"\n' "$HUB/move/$CODE$step"
    if [ -n "$header" ]; then printf 'header = "%s"\n' "$header"; fi
  } | curl -sS -k --pinnedpubkey "$PIN" --connect-timeout 15 "$@" -K -
}

stop_here() { systemctl disable --now meshgate-hub >/dev/null 2>&1 || true; }

# again: how to try once more on this server after a failed attempt. On one
# of the hub's own servers only the hub copy goes: Uninstall there would also
# remove its tunnels and its place in the hub.
again() {
  if [ "$ONTO" = 1 ]; then
    echo "Your MeshGate and tunnels here were not touched. To try again, first remove only the stopped hub copy: $HUBRM"
  else
    echo "This server keeps a stopped copy of the hub; to try again here, first remove MeshGate: sudo meshgate, then Uninstall (remove the dashboard too)."
  fi
}

# outcome CODE: what the old hub's answer to /switch means for this server.
outcome() {
  case "$1" in
    200|410) STAGE=done ;;
    409)
      STAGE=cancelled
      die "the move did not happen. The old hub keeps running. $(again)" ;;
    404)
      # The old hub restarted while paused. It records a move before any
      # server acts on it (410 from then on), so nothing moved and it is in
      # control again: the hub here must stop.
      STAGE=cancelled
      die "the old hub restarted during the move, so nothing moved and the old hub keeps control. $(again)" ;;
    *)
      STAGE=unknown
      die "could not get the result from the old hub." ;;
  esac
}

finish() {
  local rc=$?
  if [ -n "$LP" ]; then kill "$LP" 2>/dev/null || true; fi
  # The passphrase and the encrypted copy go first, whatever fails below.
  if [ -n "$T" ]; then rm -rf "$T"; fi
  if [ "$rc" != 0 ]; then
    case "$STAGE" in
      frozen|started)
        if [ "$STAGE" = started ]; then stop_here; fi
        # Let the old hub accept changes again at once instead of in 20 minutes.
        call /abort "$ABORT" -X POST --max-time 30 -o /dev/null 2>/dev/null || true ;;
      cancelled) stop_here ;;
      switching|unknown)
        echo "! The result of the move is not known. The hub here keeps running." >&2 || true
        echo "  Check here: sudo meshgate-hub servers   and on the old hub: sudo meshgate-hub move -status" >&2 || true ;;
    esac
  fi
  exit "$rc"
}

# verify NAME: a file of the downloaded package matches its checksum.
verify() {
  local want
  want="$(awk -v n="$1" '$2 == n && length($1) == 64 {print $1; exit}' "$B/SHA256SUMS")"
  [ -n "$want" ] && [ -f "$B/$1" ] && [ "$(sha256sum < "$B/$1" | cut -d' ' -f1)" = "$want" ]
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
  local p went
  if [ -f /etc/meshgate-hub/moved.json ]; then
    # The retired copy an earlier move away from this server left behind.
    went="$(sed -n 's/.*"to" *: *"\([^"]*\)".*/\1/p' /etc/meshgate-hub/moved.json | head -n 1)"
    die "this server still has the retired copy of a MeshGate Hub${went:+ that moved to https://$went}. To make this server the hub again, remove only that copy, then run this command again (don't use 'meshgate-hub move -undo' here: it would bring back that old copy): $HUBRM"
  fi
  for p in /etc/meshgate-hub /usr/local/bin/meshgate-hub /etc/systemd/system/meshgate-hub.service; do
    [ ! -e "$p" ] || die "this server already has a MeshGate Hub ($p). Run this on a new server or on one of this hub's servers."
  done
  if [ -e /etc/meshgate ] || [ -e /usr/local/bin/meshgate ]; then
    # One of this hub's own servers can take over the hub: only the hub is
    # added, its MeshGate and tunnels stay as they are. It is one of them
    # when it pins this hub's certificate, whatever address it saved.
    if grep -qiE "\"cert\" *: *\"$CERT\"" /etc/meshgate/node.json 2>/dev/null; then
      ONTO=1
    else
      die "this server has MeshGate but is not one of this hub's servers. Run this on a new server or on one of this hub's servers."
    fi
  fi
  T="$(mktemp -d)"
  trap finish EXIT
  trap 'exit 130' INT TERM HUP
  umask 077

  say "Downloading MeshGate from the old hub..."
  call /bundle.tar.gz "" -f --max-time 600 -o "$T/mg.tar.gz" || die "download from the old hub failed"
  tar --no-same-owner -xzf "$T/mg.tar.gz" -C "$T" || die "the package from the old hub is damaged; try again"
  B="$T/meshgate-offline"
  [ "$(sha256sum < "$B/SHA256SUMS" | cut -d' ' -f1)" = "$SUMS" ] || die "the package from the old hub changed or is damaged; run the command again"
  local HB="$B/meshgate-hub-linux-$A"
  [ -f "$HB" ] || die "the old hub has no MeshGate Hub build for $A"
  verify "meshgate-hub-linux-$A" || die "the package from the old hub failed its checksum; try again"
  chmod 0700 "$HB"
  if [ "$ONTO" = 1 ]; then
    verify "meshgate-linux-$A" || die "the package from the old hub failed its checksum; try again"
    chmod 0700 "$B/meshgate-linux-$A"
    [ "$("$B/meshgate-linux-$A" version 2>/dev/null)" = "$(/usr/local/bin/meshgate version 2>/dev/null)" ] ||
      die "this server runs another MeshGate version than the hub. Update it first: in the old hub's dashboard, Overview → Update all servers."
  fi

  say "Checking that the old hub and your servers reach this server at $TO..."
  local R code i
  R="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  printf '%s' "$R" > "$T/r"
  "$HB" move-listen ":$PORT" < "$T/r" &
  LP=$!
  sleep 1
  kill -0 "$LP" 2>/dev/null || die "TCP port $PORT is already in use on this server; free it and run the command again"
  code="$(call /check "" -X POST --max-time 90 --data-binary "@$T/r" -o "$T/check" -w '%{http_code}')" || true
  kill "$LP" 2>/dev/null || true
  wait "$LP" 2>/dev/null || true
  LP=""
  [ "$code" = 200 ] || die "$(cat "$T/check" 2>/dev/null || echo "the old hub did not answer")"
  grep -v '^reachable$' "$T/check" >&2 || true

  say "Pausing changes on the old hub and copying its settings (encrypted)..."
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/pass"
  echo >> "$T/pass"
  # The old hub pauses while it answers. If that answer gets lost, the check
  # token makes it resume; before the pause it refuses, which is harmless.
  ABORT="X-Move-Check: $R"
  STAGE=frozen
  for i in $(seq 1 60); do
    code="$(call /state "X-Move-Check: $R" -X POST --max-time 180 --data-binary "@$T/pass" -D "$T/headers" -o "$T/hub.mgb" -w '%{http_code}')" || true
    [ "$code" = 423 ] || break
    if [ "$i" = 1 ]; then say "Waiting for running changes on the old hub to finish..."; fi
    sleep 10
  done
  [ "$code" = 200 ] || die "$(head -c 2000 "$T/hub.mgb" 2>/dev/null || echo "the old hub did not answer")"
  SESSION="$(tr -d '\r' < "$T/headers" | sed -n 's/^[Xx]-[Mm]ove-[Ss]ession: *\([A-Za-z0-9_-]\{16,128\}\)$/\1/p' | head -n 1)"
  [ -n "$SESSION" ] || die "the old hub did not start the move"
  ABORT="X-Move-Session: $SESSION"

  say "Installing MeshGate here with the hub's settings..."
  MESHGATE_NO_MENU=1 MESHGATE_RESTORE_PASSFILE="$T/pass" MESHGATE_RESTORE_ONTO_NODE="$ONTO" bash "$B/install.sh" --restore-hub "$T/hub.mgb" </dev/null ||
    die "installation failed (see above). The old hub keeps running and your servers did not change."

  say "Starting the hub on this server..."
  STAGE=started
  systemctl enable --now meshgate-hub >/dev/null 2>&1 || die "the hub did not start here (journalctl -u meshgate-hub). The old hub keeps running. $(again)"
  for _ in $(seq 1 30); do
    [ -S /etc/meshgate-hub/admin.sock ] && break
    sleep 1
  done

  say "Moving your servers to this hub..."
  STAGE=switching
  # The switch runs on the old hub on its own; asking again returns its result.
  for i in $(seq 1 20); do
    code="$(call /switch "X-Move-Session: $SESSION" -X POST --max-time 300 -o "$T/switch" -w '%{http_code}')" || code=000
    case "$code" in 200|404|409|410) break ;; esac
    sleep 5
  done
  cat "$T/switch" 2>/dev/null || true
  outcome "$code"

  local tok pubip st
  if [ "$ONTO" = 1 ]; then
    # This server's own MeshGate normally moved with the others. If it did
    # not (no route to its own public address, say), point it here directly.
    st="$(/usr/local/bin/meshgate node status 2>/dev/null || true)"
    case "$st" in
      *"wss://$TO/v1/node"*) say "This server's MeshGate now uses the hub here." ;;
      *)
        if /usr/local/bin/meshgate node repoint "127.0.0.1:$PORT" </dev/null >/dev/null 2>&1; then
          say "This server's MeshGate now uses the hub here (through 127.0.0.1)."
        else
          echo "! This server's MeshGate did not switch to the hub here. Run: sudo meshgate node repoint 127.0.0.1:$PORT" >&2
        fi ;;
    esac
  elif tok="$(/usr/local/bin/meshgate-hub join -raw 2>/dev/null)" && [ "${tok#mgjoin1.}" != "$tok" ]; then
    pubip="$(/usr/local/bin/meshgate-hub info 2>/dev/null | sed -n 's#^dashboard: https://\([0-9.]*\):.*#\1#p' || true)"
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
