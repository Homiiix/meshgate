// Package hub is MeshGate Hub: one small control plane that owns the desired
// state (servers and tunnel pairs) and drives nodes over their outbound
// WebSocket connections. It never carries tunnel traffic.
package hub

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
	"meshgate/pkg/tunnel"
)

// Pair states.
const (
	StatePending   = "pending"
	StateDeploying = "deploying"
	StateHealthy   = "healthy"
	StateDegraded  = "degraded"
	StateFailed    = "failed"
)

var ErrOffline = errors.New("node is offline")

// errConnLost: the node's connection closed while an operation was pending.
var errConnLost = errors.New("connection to node lost before it answered")

type Options struct {
	Dir        string // state directory (hub.json, 0600)
	CertSHA256 string // hex SHA-256 of the TLS leaf certificate nodes must pin
	PublicURL  string // wss://host:port/v1/node, as nodes should dial it
	OpTimeout  time.Duration
	SPKIPin    string // curl --pinnedpubkey value of the TLS certificate (one-line install)
	BundleDir  string // offline bundle served to servers that install from the hub (default Dir/bundle)
}

// NodeRec is an enrolled server.
type NodeRec struct {
	ID       string                 `json:"id"`
	Name     string                 `json:"name"`
	PubKey   ed25519.PublicKey      `json:"pubkey"`
	PublicIP string                 `json:"public_ip,omitempty"` // reported by the node or set by the owner
	SeenIP   string                 `json:"seen_ip,omitempty"`   // source address of its last connection
	LocalIPs []string               `json:"local_ips,omitempty"` // on its interfaces, as it reports them
	IPs      []NodeIP               `json:"ips,omitempty"`       // added by the owner
	Software string                 `json:"software,omitempty"`
	Created  time.Time              `json:"created"`
	LastSeen time.Time              `json:"last_seen"`
	Tunnels  []control.TunnelStatus `json:"tunnels,omitempty"`

	PortIP bool `json:"port_ip,omitempty"` // can offer ports on one IP only (AddressesResult)

	// During a deploy, the server's own addresses: of a pinned tunnel, and of
	// the forwarded ports if they have one.
	bind, portBind string
}

// Address is the IP peers should use to reach this node.
func (n NodeRec) Address() string {
	if n.PublicIP != "" {
		return n.PublicIP
	}
	return n.SeenIP
}

// NodeView is what the API and UI show for a node.
type NodeView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Address     string    `json:"address"`
	IPs         []NodeIP  `json:"ips,omitempty"`       // that tunnels can choose
	LocalIPs    []string  `json:"local_ips,omitempty"` // on its interfaces
	Online      bool      `json:"online"`
	LastSeen    time.Time `json:"last_seen"`
	Software    string    `json:"software,omitempty"`
	Updating    bool      `json:"updating,omitempty"`
	UpdateError string    `json:"update_error,omitempty"`
	// CannotTest: the server said that it lacks what tests need, so it needs
	// an update even if its version string is the hub's.
	CannotTest bool `json:"cannot_test,omitempty"`
}

type nodeUpdate struct {
	Started  time.Time // button pressed; once Err is set, when it was set
	From     string    // version the node ran before
	Err      string
	Launched time.Time // installer started (the node answered or dropped while restarting)
	session  *conn     // that got the update
	tooOld   bool      // the node could not run tests then (see settleNodeUpdate)
}

// PairSpec is what the owner asks for: one tunnel between two servers.
type PairSpec struct {
	Name    string   `json:"name"`
	Iran    string   `json:"iran"`   // node id
	Kharej  string   `json:"kharej"` // node id
	Method  string   `json:"method"`
	Ports   []string `json:"ports,omitempty"`
	Profile string   `json:"profile,omitempty"`
	// BackupMethod is the automatic fallback (same mode as Method; see
	// catalog.BackupCompatible). Empty: no fallback.
	BackupMethod string `json:"backup_method,omitempty"`
	// IranIP and KharejIP are the addresses the tunnel is kept to. Both empty:
	// automatic, any address. One empty: that server's main address.
	IranIP   string `json:"iran_ip,omitempty"`
	KharejIP string `json:"kharej_ip,omitempty"`
	// PortIP is the only IP of the Iran server where users reach the ports;
	// the tunnel itself may use another one. Empty: IranIP if the tunnel is
	// kept to IPs, else every IP.
	PortIP string `json:"port_ip,omitempty"`
}

// Pair is a PairSpec plus what the hub observed while realising it.
type Pair struct {
	PairSpec
	ID           string `json:"id"`
	Revision     int    `json:"revision"`
	State        string `json:"state"`
	LastError    string `json:"last_error,omitempty"`
	IranTunnel   string `json:"iran_tunnel,omitempty"`
	KharejTunnel string `json:"kharej_tunnel,omitempty"`
	// IranBind is the only address of the Iran server on which IranTunnel
	// offers its ports; empty: all of them.
	IranBind string `json:"iran_bind,omitempty"`
	// HeldPort is the port that IranTunnel listens on instead of its own ones
	// since it left a group; the server leaves it the one it had there.
	HeldPort   int                 `json:"held_port,omitempty"`
	IranTest   *control.TestResult `json:"iran_test,omitempty"`
	KharejTest *control.TestResult `json:"kharej_test,omitempty"`
	TestedAt   time.Time           `json:"tested_at,omitempty"`
	Speed      *SpeedCheck         `json:"speed,omitempty"` // last throughput check (Test button)
	Updated    time.Time           `json:"updated"`
	// Trial: created by a test, so the hub removes it on its own. The recorded
	// tunnel names are the sides that still have to be removed.
	Trial bool `json:"trial,omitempty"`
	// TestID proves that a tunnel on a server is the one a test made for this
	// pair (control.TestID). It stays as long as that tunnel does, also when
	// the owner takes it over.
	TestID string `json:"test_id,omitempty"`

	// The secret TestID is derived from, known only to the hub process that
	// runs the test.
	testToken string
}

type joinRec struct {
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used"`
}

type state struct {
	HubKeySeed []byte                `json:"hub_key_seed"`
	Nodes      map[string]*NodeRec   `json:"nodes"`
	Joins      map[string]*joinRec   `json:"joins"` // key: hex sha256(secret)
	Pairs      map[string]*Pair      `json:"pairs"`
	Owner      *ownerRec             `json:"owner,omitempty"`
	LastTrials map[string]*TrialView `json:"last_trials,omitempty"` // key: iran|kharej node ids
	Groups     map[string]*Group     `json:"groups,omitempty"`
	// Dashboard sign-ins survive hub restarts (an update restarts the hub).
	Sessions   map[string]time.Time `json:"sessions,omitempty"`    // key: hex sha256(cookie) -> expiry
	SessionKey []byte               `json:"session_key,omitempty"` // CSRF token MAC key
	// Test tunnels made lately, by server and name (see removeLostTests).
	Tests map[string]testRec `json:"tests,omitempty"`
}

type conn struct {
	ws      *websocket.Conn
	wmu     sync.Mutex
	pending map[string]chan control.Report
	pmu     sync.Mutex
	done    chan struct{} // closed when the connection is gone
	once    sync.Once
	since   time.Time
	canTest atomic.Pointer[bool] // what the server said in this session; nil: not asked yet
}

func newConn(ws *websocket.Conn) *conn {
	return &conn{ws: ws, pending: map[string]chan control.Report{}, done: make(chan struct{}), since: time.Now()}
}

// close tears the connection down and wakes every Call waiting on it.
func (c *conn) close() {
	c.once.Do(func() { _ = c.ws.Close(); close(c.done) })
}

// Hub holds state and live node connections.
type Hub struct {
	opt            Options
	mu             sync.Mutex // guards st and saves
	st             state
	key            ed25519.PrivateKey
	cmu            sync.Mutex
	conns          map[string]*conn
	pairMu         sync.Map // pair id -> *sync.Mutex (one deploy/remove at a time per pair)
	nodeMu         sync.Map // node id -> turn (one install at a time per node: index allocation)
	opTurn         sync.Map // node id -> turn (one changing operation at a time per node, see Call)
	gate           *trialGate
	reserved       subnetReservations
	claims         map[*wireClaim]bool // deploys of the owner under way (guarded by mu)
	clearing       map[string]bool     // pairs a cleanup is removing (guarded by mu)
	hostMu         sync.Mutex          // guards hosts
	hosts          map[string]hostInfo
	askHost        func(ctx context.Context, id string) (control.HostMetrics, error) // fetchHost; tests replace it
	upgrade        websocket.Upgrader
	handlers       sync.WaitGroup // live node connection handlers
	closing        bool           // set by Close (guarded by cmu)
	tmu            sync.Mutex     // guards job
	trialRun       sync.Mutex     // held while any trial (dashboard or CLI) runs
	trialWG        sync.WaitGroup
	trialShut      bool            // set by Close under tmu: no new trials
	trialStop      context.Context // canceled by Close: ends every running trial
	trialEnd       context.CancelFunc
	job            *trialJob // the dashboard's current or last trial
	testing        sync.Map  // pair id -> start time of a running test
	testRefused    sync.Map  // pair id -> testRefusal
	mon            *monitor  // live metrics (see monitor.go)
	certs          *CertManager
	umu            sync.Mutex // guards updates (in-memory per-run node update state)
	updates        map[string]*nodeUpdate
	vmu            sync.Mutex // guards versionCached/versionChecked
	versionCached  VersionStatus
	versionChecked time.Time
	hubuMu         sync.Mutex  // serializes starting a hub self-update
	move           *moveRec    // a running move to another server (guarded by mu)
	lastMove       *moveRec    // the finished or cancelled switch, for its script (guarded by mu)
	moved          *Moved      // set once this hub moved away (guarded by mu)
	retired        atomic.Bool // moved != nil, readable without mu (node registration)
	inflight       int         // changes still running; a move waits for none (guarded by mu)
}

func New(opt Options) (*Hub, error) {
	if opt.OpTimeout == 0 {
		opt.OpTimeout = 90 * time.Second
	}
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return nil, err
	}
	h := &Hub{opt: opt, conns: map[string]*conn{}, updates: map[string]*nodeUpdate{}, mon: newMonitor(), upgrade: websocket.Upgrader{
		ReadBufferSize: 4096, WriteBufferSize: 4096,
		// Nodes are not browsers: refuse any request carrying an Origin.
		CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
	}, gate: newTrialGate(), hosts: map[string]hostInfo{}, claims: map[*wireClaim]bool{}, clearing: map[string]bool{}}
	h.askHost = h.fetchHost
	b, err := os.ReadFile(h.statePath())
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &h.st); err != nil {
			return nil, fmt.Errorf("corrupt %s: %w", h.statePath(), err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	if h.st.Nodes == nil {
		h.st.Nodes = map[string]*NodeRec{}
	}
	if h.st.Joins == nil {
		h.st.Joins = map[string]*joinRec{}
	}
	if h.st.Pairs == nil {
		h.st.Pairs = map[string]*Pair{}
	}
	if len(h.st.HubKeySeed) != ed25519.SeedSize {
		h.st.HubKeySeed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(h.st.HubKeySeed); err != nil {
			return nil, err
		}
	}
	h.key = ed25519.NewKeyFromSeed(h.st.HubKeySeed)
	if len(h.st.SessionKey) != 32 {
		h.st.SessionKey = make([]byte, 32)
		if _, err := rand.Read(h.st.SessionKey); err != nil {
			return nil, err
		}
	}
	// A restarted hub knows no in-flight deploys: they did not finish.
	for _, p := range h.st.Pairs {
		if p.State == StateDeploying {
			p.State, p.LastError = StateDegraded, "hub restarted during deployment; deploy again"
		}
	}
	// A "trial" pair is a test tunnel whose trial died with the hub. Rename it
	// so new trials can run, and keep it visible: it may still run on the
	// servers. reconcileTrials removes it once they connect.
	for _, p := range h.st.Pairs {
		if isTrialPairName(p.Name) {
			// A create or import may have been under way.
			if p.IranTunnel == "" {
				p.IranTunnel = p.Name
			}
			if p.KharejTunnel == "" {
				p.KharejTunnel = kharejTunnelName(p.Name)
			}
			h.retireLocked(p, whyInterrupted)
		}
	}
	h.moved = loadMoved(opt.Dir)
	h.retired.Store(h.moved != nil)
	h.trialStop, h.trialEnd = context.WithCancel(context.Background())
	return h, h.saveLocked()
}

// freeNameLocked returns base, or base2, base3... if taken. h.mu is held.
func (h *Hub) freeNameLocked(base string) string {
	name := base
	for i := 2; ; i++ {
		taken := false
		for _, p := range h.st.Pairs {
			taken = taken || p.Name == name
		}
		if !taken {
			return name
		}
		name = fmt.Sprintf("%s%d", base, i)
	}
}

func (h *Hub) statePath() string     { return filepath.Join(h.opt.Dir, "hub.json") }
func (h *Hub) Dir() string           { return h.opt.Dir }
func (h *Hub) CertSHA256() string    { return h.opt.CertSHA256 }
func (h *Hub) SetPublicURL(u string) { h.mu.Lock(); h.opt.PublicURL = u; h.mu.Unlock() }

// Do not let indentation alone make a restored state too large to back up.
func marshalState(st *state) ([]byte, error) {
	b, err := json.MarshalIndent(st, "", "  ")
	if err == nil && len(b) > backupLimit {
		return json.Marshal(st)
	}
	return b, err
}

func (h *Hub) saveLocked() error {
	b, err := marshalState(&h.st)
	if err != nil {
		return err
	}
	return atomicfile.Write(h.statePath(), b, 0o600)
}

func (h *Hub) save() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.saveLocked()
}

// NewJoinToken creates a single-use enrollment token valid for ttl.
func (h *Hub) NewJoinToken(ttl time.Duration) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.changeBlockedLocked(); err != nil {
		return "", err
	}
	if h.opt.PublicURL == "" {
		return "", errors.New("hub public URL is not set")
	}
	secret := control.NewID() + control.NewID()
	sum := sha256.Sum256([]byte(secret))
	now := time.Now()
	for k, j := range h.st.Joins { // forget tokens that can no longer be used
		if j.Used || now.After(j.Expires) {
			delete(h.st.Joins, k)
		}
	}
	h.st.Joins[hex.EncodeToString(sum[:])] = &joinRec{Expires: now.Add(ttl)}
	if err := h.saveLocked(); err != nil {
		return "", err
	}
	return control.JoinToken{Hub: h.opt.PublicURL, Secret: secret, CertSHA256: h.opt.CertSHA256, HubKey: h.key.Public().(ed25519.PublicKey)}.Encode()
}

// Nodes lists enrolled servers, sorted by name.
func (h *Hub) Nodes() []NodeView {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cmu.Lock()
	defer h.cmu.Unlock()
	out := make([]NodeView, 0, len(h.st.Nodes))
	h.umu.Lock()
	now := time.Now()
	for id, u := range h.updates {
		if now.Sub(u.Started) > updateCallLimit+updateResultWindow+5*time.Minute {
			delete(h.updates, id)
		}
	}
	for _, n := range h.st.Nodes {
		c, online := h.conns[n.ID]
		v := NodeView{ID: n.ID, Name: n.Name, Address: n.Address(), IPs: n.addresses(), LocalIPs: n.LocalIPs, Online: online, LastSeen: n.LastSeen, Software: n.Software,
			CannotTest: online && c.tooOld()}
		if u := h.updates[n.ID]; u != nil {
			v.Updating, v.UpdateError = u.status(now)
		}
		out = append(out, v)
	}
	h.umu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (h *Hub) node(id string) (NodeRec, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.st.Nodes[id]
	if !ok {
		return NodeRec{}, false
	}
	return *n, true
}

// UpdateNode changes a node's name and/or peer address atomically.
func (h *Hub) UpdateNode(id string, name, ip *string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.st.Nodes[id]
	if !ok {
		return fmt.Errorf("unknown node %q", id)
	}
	var newName, newIP *string
	if name != nil {
		v := strings.TrimSpace(*name)
		if v == "" || len(v) > 40 || strings.ContainsAny(v, "\r\n	") {
			return errors.New("name must be 1-40 characters without line breaks")
		}
		for oid, other := range h.st.Nodes {
			if oid != id && strings.EqualFold(other.Name, v) {
				return fmt.Errorf("another server is already named %q", v)
			}
		}
		newName = &v
	}
	if ip != nil {
		v := strings.TrimSpace(*ip)
		if v != "" && net.ParseIP(v) == nil {
			return fmt.Errorf("invalid IP address %q", v)
		}
		newIP = &v
	}
	if newName != nil {
		n.Name = *newName
	}
	if newIP != nil {
		n.PublicIP = *newIP
	}
	return h.saveLocked()
}

// RenameNode changes the display name of an enrolled server.
func (h *Hub) RenameNode(id, name string) error { return h.UpdateNode(id, &name, nil) }

// SetNodeAddress overrides the public address peers use for a node.
func (h *Hub) SetNodeAddress(id, ip string) error { return h.UpdateNode(id, nil, &ip) }

// RemoveNode forgets a server. It refuses while pairs still use it.
func (h *Hub) RemoveNode(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.st.Pairs {
		if p.Iran == id || p.Kharej == id {
			return fmt.Errorf("node is used by pair %q; remove the pair first", p.Name)
		}
	}
	delete(h.st.Nodes, id)
	h.cmu.Lock()
	if c := h.conns[id]; c != nil {
		c.close()
	}
	h.cmu.Unlock()
	return h.saveLocked()
}

// Pair names become tunnel names on the servers, which allow 10 characters.
var pairName = lazyre.New(`^[a-z0-9][a-z0-9-]{0,9}$`)

func (h *Hub) validate(s *PairSpec, existingID string) error {
	s.Name = strings.ToLower(strings.TrimSpace(s.Name))
	if !pairName.MatchString(s.Name) {
		return fmt.Errorf("name must be 1-%d characters: a-z, 0-9 and '-'", tunnel.MaxNameLen)
	}
	if s.Iran == s.Kharej {
		return errors.New("choose two different servers")
	}
	for _, id := range []string{s.Iran, s.Kharej} {
		if _, ok := h.st.Nodes[id]; !ok {
			return fmt.Errorf("unknown server %q", id)
		}
	}
	m, ok := catalog.LookupMethod(s.Method)
	if !ok {
		return fmt.Errorf("unknown method %q", s.Method)
	}
	if m.Legacy {
		return fmt.Errorf("method %q is not available for new tunnels", s.Method)
	}
	s.Method = m.Name
	if err := tunnel.CheckDevNames(s.Name, s.Method, 0); err != nil {
		return err
	}
	if s.BackupMethod = strings.TrimSpace(s.BackupMethod); s.BackupMethod != "" {
		if !catalog.BackupCompatible(s.Method, s.BackupMethod) {
			return fmt.Errorf("%s cannot be the automatic backup of %s (it must work the same way: packet tunnel for packet tunnel, port forward for port forward; add-ons cannot be swapped in)", s.BackupMethod, s.Method)
		}
		bm, _ := catalog.LookupMethod(s.BackupMethod)
		s.BackupMethod = bm.Name
	}
	if s.Profile == "" {
		s.Profile = catalog.ProfileAuto
	}
	if p, ok := catalog.NormalizeProfile(s.Profile); ok {
		s.Profile = p
	} else {
		return fmt.Errorf("unknown profile %q", s.Profile)
	}
	if len(s.Ports) > 0 && tunnel.IPv6Only(s.Method) {
		return fmt.Errorf("%s carries only IPv6, so ports cannot be forwarded over it; use 6to4 instead", s.Method)
	}
	if err := h.checkIPsLocked(s); err != nil {
		return err
	}
	for _, p := range h.st.Pairs {
		if p.ID != existingID && p.Name == s.Name {
			return fmt.Errorf("a pair named %q already exists", s.Name)
		}
	}
	return nil
}

// PutPair stores a new pair (state pending). Deploy realises it. Test-tunnel
// names are refused, so that a pair with one is always a test's.
func (h *Hub) PutPair(s PairSpec) (Pair, error) {
	if n := strings.ToLower(strings.TrimSpace(s.Name)); isTrialPairName(n) {
		return Pair{}, fmt.Errorf("%q is reserved for test tunnels; choose another name", n)
	}
	return h.putPair(s)
}

func (h *Hub) putPair(s PairSpec) (Pair, error) { return h.addPair(s, false) }

func (h *Hub) addPair(s PairSpec, trial bool) (Pair, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.validate(&s, ""); err != nil {
		return Pair{}, err
	}
	p := &Pair{PairSpec: s, ID: control.NewID()[:12], Revision: 1, State: StatePending, Updated: time.Now(), Trial: trial}
	if trial {
		if why := h.testRefusedLocked(s.Method, s.Iran, s.Kharej); why != "" {
			return Pair{}, errors.New(why)
		}
		p.testToken = catalog.GenerateToken()
		p.TestID = control.TestID(p.testToken)
		if !h.noteTestLocked(p) {
			return Pair{}, fmt.Errorf("a test tunnel named %q already exists", s.Name)
		}
	}
	h.st.Pairs[p.ID] = p
	return *p, h.saveLocked()
}

func (h *Hub) Pair(id string) (Pair, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.st.Pairs[id]
	if !ok {
		return Pair{}, false
	}
	return *p, true
}

func (h *Hub) Pairs() []Pair {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Pair, 0, len(h.st.Pairs))
	for _, p := range h.st.Pairs {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (h *Hub) updatePair(id string, f func(*Pair)) (Pair, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.st.Pairs[id]
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	// Only its LastError tells such a pair from the owner's: mark it before
	// that changes. Taking it over clears the mark.
	p.Trial = p.Trial || isOldLeftover(*p)
	f(p)
	p.Updated = time.Now()
	return *p, h.saveLocked()
}

func lockFor(m *sync.Map, key string) func() {
	v, _ := m.LoadOrStore(key, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// takeTurn waits for the turn of key, or until ctx ends. Turns are given in
// the order they were asked for.
func takeTurn(ctx context.Context, m *sync.Map, key string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	v, _ := m.LoadOrStore(key, make(chan struct{}, 1))
	turn := v.(chan struct{})
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// takesTurn reports whether a node carries action out one at a time, in the
// order received. The others answer next to a running change.
func takesTurn(action string) bool {
	switch action {
	case control.ActTest, control.ActSpeed, control.ActSpeedLive, control.ActStatus, control.ActMetrics,
		control.ActReach, control.ActRepoint, control.ActAddresses:
		return false
	}
	return true
}

func (h *Hub) connOf(nodeID string) (*conn, error) {
	if c := h.liveConn(nodeID); c != nil {
		return c, nil
	}
	name := nodeID
	if n, ok := h.node(nodeID); ok {
		name = n.Name
	}
	return nil, fmt.Errorf("%s: %w", name, ErrOffline)
}

// Call sends one signed operation to a node and waits for its report.
func (h *Hub) Call(ctx context.Context, nodeID, pairID, action string, payload any) (control.Report, error) {
	limit := h.opt.OpTimeout
	if action == control.ActUpdate && limit < updateCallLimit {
		limit = updateCallLimit // download, check and installer run before the node answers
	}
	if action == control.ActSpeed && limit < speedCallLimit {
		limit = speedCallLimit // an upload and a download, each up to speedTestSeconds
	}
	return h.callWithin(ctx, limit, nodeID, pairID, action, payload)
}

// callWithin is Call with its own limit for the operation itself. Waiting for
// the node's earlier changes is bounded by ctx only: the operation is signed
// and its time starts when it is its turn.
func (h *Hub) callWithin(ctx context.Context, limit time.Duration, nodeID, pairID, action string, payload any) (control.Report, error) {
	return h.callOn(ctx, nil, limit, nodeID, pairID, action, payload)
}

// callOn is callWithin with a last check when it is the operation's turn, right
// before it is sent over session c: if ready refuses, nothing is sent.
func (h *Hub) callOn(ctx context.Context, ready func(c *conn) error, limit time.Duration, nodeID, pairID, action string, payload any) (control.Report, error) {
	c, err := h.connOf(nodeID)
	if err != nil {
		return control.Report{}, err
	}
	// Never send an operation the caller can no longer wait for: the node
	// would carry it out (a create, say) while the hub reports a timeout.
	if err := ctx.Err(); err != nil {
		return control.Report{}, fmt.Errorf("%s on node timed out: %w", action, err)
	}
	release := func() {}
	if takesTurn(action) {
		if release, err = takeTurn(ctx, &h.opTurn, nodeID); err != nil {
			return control.Report{}, fmt.Errorf("%s on node timed out: %w", action, err)
		}
		if c, err = h.connOf(nodeID); err != nil { // it may have reconnected meanwhile
			release()
			return control.Report{}, err
		}
	}
	if ready != nil {
		if err := ready(c); err != nil {
			release()
			return control.Report{}, err
		}
	}
	env := control.Envelope{V: control.Version, Node: nodeID, OpID: control.NewID(), PairID: pairID, Action: action,
		Expires: time.Now().Add(min(max(h.opt.OpTimeout, limit), control.MaxTTL)).UnixMilli()}
	if payload != nil {
		env.Payload = control.MustJSON(payload)
	}
	control.Sign(h.key, &env)
	ch := make(chan control.Report, 1)
	c.pmu.Lock()
	c.pending[env.OpID] = ch
	c.pmu.Unlock()
	over := func() { c.pmu.Lock(); delete(c.pending, env.OpID); c.pmu.Unlock(); release() }
	abandoned := false
	defer func() {
		if !abandoned {
			over()
			return
		}
		// The node may still be at it: its turn ends with its answer.
		go func() {
			defer over()
			select {
			case <-ch:
			case <-c.done:
			}
		}()
	}()
	c.wmu.Lock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	err = c.ws.WriteJSON(control.Frame{Type: control.FrameOp, Op: &env})
	c.wmu.Unlock()
	if err != nil {
		return control.Report{}, fmt.Errorf("send to node: %w", err)
	}
	tctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	select {
	case r := <-ch:
		if !r.OK {
			return r, errors.New(r.Error)
		}
		return r, nil
	case <-c.done:
		return control.Report{}, fmt.Errorf("%s: %w", action, errConnLost)
	case <-tctx.Done():
		abandoned = takesTurn(action)
		return control.Report{}, fmt.Errorf("%s on node timed out: %w", action, tctx.Err())
	}
}

func decodeResult[T any](r control.Report) (T, error) {
	var v T
	if len(r.Result) == 0 {
		return v, errors.New("node returned no result")
	}
	return v, json.Unmarshal(r.Result, &v)
}

// Deploy realises a pair: create + start on the Iran server, hand its setup
// link to the Kharej server, then test from both sides. A failure rolls back
// whatever this attempt created.
func (h *Hub) Deploy(ctx context.Context, id string) (Pair, error) {
	if err := h.refuseActive(id); err != nil {
		return Pair{}, err
	}
	p, err := h.deployWithin(ctx, id, 0, defaultTestWindow)
	if p.IranTunnel != "" {
		h.reapplyGroupFor(ctx, id) // a fresh Iran tunnel has its own ports again
	}
	return p, err
}

// defaultTestWindow is how long a fresh tunnel may take to answer its probe.
var defaultTestWindow = 45 * time.Second // a variable for tests

// deployWithin is Deploy with its own probe window: ctx bounds the whole
// install (downloads included), window only the wait for the tunnel to answer.
func (h *Hub) deployWithin(ctx context.Context, id string, install, window time.Duration) (Pair, error) {
	defer lockFor(&h.pairMu, id)()
	return h.deployLocked(ctx, id, install, window)
}

// deployLocked is deployWithin for a caller that holds the pair's lock.
func (h *Hub) deployLocked(ctx context.Context, id string, install, window time.Duration) (Pair, error) {
	if p, err := h.installPair(ctx, id, install); err != nil {
		return p, err
	}
	return h.testWithin(ctx, id, window)
}

// errNotRedeployed: a redeploy was refused before it touched anything.
var errNotRedeployed = errors.New("not redeployed")

// installPair creates and starts a pair's tunnels on both servers. The caller
// holds the pair lock. The two servers are locked only in here: others may
// deploy between them while this pair is probed. install bounds teardown,
// create and import, not the wait for the servers.
func (h *Hub) installPair(ctx context.Context, id string, install time.Duration) (Pair, error) {
	p, ok := h.Pair(id)
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	iranN, ok1 := h.node(p.Iran)
	kharejN, ok2 := h.node(p.Kharej)
	if !ok1 || !ok2 {
		return h.fail(id, errors.New("a server of this pair is no longer enrolled"))
	}
	if kharejN.Address() == "" || iranN.Address() == "" {
		return h.fail(id, errors.New("a server has no known public address; set it on the Servers page"))
	}
	// A redeploy removes the running tunnel first. What could keep the new one
	// from being built is checked before, and leaves the running one alone.
	deployed := p.IranTunnel != "" || p.KharejTunnel != ""
	refuse := func(err error) (Pair, error) {
		err = fmt.Errorf("%w: %w", errNotRedeployed, err)
		q, _ := h.updatePair(id, func(q *Pair) { q.LastError = err.Error() })
		return q, err
	}
	if off := h.offlineNames(p.Iran, p.Kharej); deployed && off != "" {
		return refuse(errors.New(off + untouched))
	}
	if !activeTrial(p) {
		release, err := h.claimWire(ctx, id, p.PairSpec)
		if err != nil && deployed {
			return refuse(err)
		}
		if err != nil {
			return h.fail(id, err)
		}
		defer release()
	}
	// Subnet index allocation happens on the hub after querying both servers;
	// serialize deploys that touch them.
	first, second := p.Iran, p.Kharej
	if second < first {
		first, second = second, first
	}
	var turns []func()
	unlockNodes := func() {
		for _, release := range turns {
			release()
		}
		turns = nil
	}
	defer unlockNodes()
	for _, node := range []string{first, second} {
		release, err := takeTurn(ctx, &h.nodeMu, node)
		if err != nil {
			return h.fail(id, fmt.Errorf("waiting for another deployment: %w", err))
		}
		turns = append(turns, release)
	}
	// Waiting for a test or for another deploy may have taken minutes.
	if off := h.offlineNames(p.Iran, p.Kharej); deployed && off != "" {
		return refuse(errors.New(off + untouched))
	}
	if p.choosesIPs() {
		ips, err := h.chosenIPs(ctx, p.PairSpec)
		if err != nil && deployed {
			return refuse(err)
		}
		if err != nil {
			return h.fail(id, err)
		}
		// Only in these copies: this tunnel's ends, instead of the servers'
		// main addresses.
		if p.pinned() {
			iranN.PublicIP, iranN.bind = ips.iran.IP, ips.iran.bindIP()
			kharejN.PublicIP, kharejN.bind = ips.kharej.IP, ips.kharej.bindIP()
		}
		iranN.portBind = ips.ports.bindIP()
	}
	if deployed && !activeTrial(p) {
		// It had its ports, but the main address may have changed since, or the
		// tunnel gave them up to a group and another one took them.
		h.mu.Lock()
		err := h.portTakenLocked(id, p.PairSpec)
		h.mu.Unlock()
		if err != nil {
			return refuse(err)
		}
	}
	trial := isTrialPairName(p.Name)
	ictx := ctx
	if trial && install > 0 {
		// Test tunnels are set up several at a time (see below), so each create
		// and import has the budget to itself; this only ends a stuck wait.
		install *= maxTrialWorkers
	}
	if install > 0 {
		var cancel context.CancelFunc
		ictx, cancel = context.WithTimeout(ctx, install)
		defer cancel()
	}

	if _, err := h.updatePair(id, func(q *Pair) {
		q.State, q.LastError, q.Revision = StateDeploying, "", q.Revision+1
	}); err != nil {
		return Pair{}, err
	}
	// Redeploy: tear down the previous incarnation first. This is also the
	// key-rotation path, so a failed removal must stop the deploy: otherwise
	// the old generation (with the secret being retired) could keep running
	// untracked next to the new one.
	if p.IranTunnel != "" || p.KharejTunnel != "" {
		if errs := h.teardown(ictx, p); len(errs) > 0 {
			return h.fail(id, fmt.Errorf("could not remove the previous tunnel, so nothing was redeployed: %w", errors.Join(errs...)))
		}
	}
	if !activeTrial(p) {
		// A leftover deployed on purpose is the owner's now, but not before
		// the test tunnel is gone: until then only its identity may remove it.
		_, _ = h.updatePair(id, func(q *Pair) { q.Trial, q.TestID = false, "" })
	}

	// Read before asking: a test tunnel that a server completes meanwhile is
	// in this list, if not yet in the server's answer.
	iranHeld, kharejHeld := h.reserved.of(p.Iran), h.reserved.of(p.Kharej)
	var iranUsed, kharejUsed map[int]bool
	var okIran, okKharej bool
	var iranErr, kharejErr error
	var asked sync.WaitGroup
	asked.Go(func() { iranUsed, okIran, iranErr = h.nodeSubnets(ictx, p.Iran) })
	asked.Go(func() { kharejUsed, okKharej, kharejErr = h.nodeSubnets(ictx, p.Kharej) })
	asked.Wait()
	if iranErr != nil {
		return h.fail(id, fmt.Errorf("read used subnets from %s: %w", iranN.Name, iranErr))
	}
	if kharejErr != nil {
		return h.fail(id, fmt.Errorf("read used subnets from %s: %w", kharejN.Name, kharejErr))
	}
	tc := catalog.TunnelConfig{Name: p.Name, Role: "iran", Method: p.Method, RemoteIP: kharejN.Address(),
		Ports: append([]string(nil), p.Ports...), Profile: p.Profile, BackupMethod: p.BackupMethod,
		LocalIP: iranN.bind, PinIPs: p.pinned(), PortIP: iranN.portBind}
	if activeTrial(p) {
		tc.Token = p.testToken // everything else gets its secret from the server
	}
	var created, imported control.TunnelResult
	var err error
	if okIran && okKharej {
		// Both servers reported their used subnets: pick one free on both.
		tc.Index = freeSubnet(iranUsed, kharejUsed, iranHeld, kharejHeld)
		if tc.Index == 0 {
			return h.fail(id, errors.New("no free 10.77 subnet is left on both servers (all 1-250 indexes are used)"))
		}
		if trial {
			// With its subnet reserved, the next test tunnel need not wait: Iran
			// creates it while Kharej still imports this one.
			defer h.reserved.hold(tc.Index, p.Iran, p.Kharej)()
			unlockNodes()
		}
		created, imported, _, err = h.attemptDeploy(ictx, id, p, iranN, kharejN, tc)
		if err != nil {
			return h.fail(id, err)
		}
	} else {
		// One or both nodes predate ActSubnets. If Iran reports its set, try
		// explicit candidates skipping it. If Iran is old, first let Iran pick
		// its own next free index (it knows host interfaces too); only when
		// Kharej rejects that subnet, retry explicit indexes above Iran's pick.
		const maxSubnetAttempts = 32
		var lastErr error
		attempts := 0
		deployed := false
		if okIran {
			for candidate := 1; candidate <= tunnel.MaxIndex && attempts < maxSubnetAttempts; candidate++ {
				if iranUsed[candidate] || (okKharej && kharejUsed[candidate]) {
					continue
				}
				attempts++
				tc.Index = candidate
				c, k, conflict, err := h.attemptDeploy(ictx, id, p, iranN, kharejN, tc)
				if err == nil {
					created, imported, deployed, lastErr = c, k, true, nil
					break
				}
				lastErr = err
				if !conflict {
					return h.fail(id, err)
				}
			}
		} else {
			tc.Index = 0
			c, k, conflict, err := h.attemptDeploy(ictx, id, p, iranN, kharejN, tc)
			if err == nil {
				created, imported, deployed = c, k, true
			} else if !conflict {
				return h.fail(id, err)
			} else {
				lastErr = err
				// Iran's NextIndex uses every index below its chosen one, so
				// retries start above the rejected index and never reuse them.
				firstIdx := 0
				if c.Link != "" {
					if decoded, derr := catalog.DecodeSetupLink(c.Link); derr == nil {
						firstIdx = decoded.Index
					}
				}
				start := firstIdx + 1
				if start < 1 {
					start = 1
				}
				for candidate := start; candidate <= tunnel.MaxIndex && attempts < maxSubnetAttempts; candidate++ {
					if okKharej && kharejUsed[candidate] {
						continue
					}
					attempts++
					tc.Index = candidate
					c2, k2, conflict, err := h.attemptDeploy(ictx, id, p, iranN, kharejN, tc)
					if err == nil {
						created, imported, deployed, lastErr = c2, k2, true, nil
						break
					}
					lastErr = err
					if !conflict {
						return h.fail(id, err)
					}
				}
			}
		}
		if !deployed {
			if lastErr != nil {
				return h.fail(id, fmt.Errorf("could not find a 10.77 subnet free on both servers: %w", lastErr))
			}
			return h.fail(id, errors.New("no free 10.77 subnet is left on both servers (all 1-250 indexes are used)"))
		}
	}
	if !created.Started || !imported.Started {
		msg := strings.TrimSpace(created.StartError + " " + imported.StartError)
		return h.fail(id, fmt.Errorf("saved on both servers but not started: %s", msg))
	}
	p, _ = h.Pair(id)
	return p, nil
}

// attemptDeploy creates the tunnel with tc.Index on Iran and imports it on
// Kharej. On a subnet conflict it rolls back both sides and reports conflict;
// other errors are final. When a server's answer never arrives it may still
// have the tunnel: the rollback removes it, or keeps it recorded on the pair
// so the next redeploy or delete does.
func (h *Hub) attemptDeploy(ctx context.Context, id string, p Pair, iranN, kharejN NodeRec, tc catalog.TunnelConfig) (created, imported control.TunnelResult, conflict bool, err error) {
	limit := h.opt.OpTimeout
	trial := isTrialPairName(p.Name)
	if trial {
		limit = trialInstallBudget // a first-time add-on download fits
	}
	// had: the server already had a tunnel of this name, which is not the
	// hub's to remove. A test needs no such question: what it made is known by
	// its identity.
	had := false
	look := func(node, name string) (err error) {
		if !trial {
			had, err = h.hasTunnel(ctx, node, name)
		}
		return err
	}
	// mayExist: a failed operation may still complete on the server. A test
	// tunnel's budget ends the single operation, not ctx; if its answer was
	// lost with the connection, its recorded name is removed after the test.
	mayExist := func(r control.Report, err error) bool {
		if trial {
			return ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)
		}
		return outcomeUnknown(r, err) && !had
	}
	call := func(node, action string, payload any) (r control.Report, sent bool, err error) {
		if activeTrial(p) {
			return h.callTest(ctx, limit, p, node, action, payload)
		}
		r, err = h.callWithin(ctx, limit, node, id, action, payload)
		return r, true, err
	}
	if err := look(p.Iran, tc.Name); err != nil {
		return created, imported, false, fmt.Errorf("%s (iran): %w", iranN.Name, err)
	}
	var iranWas, kharejWas string // what an earlier attempt could not remove
	if trial {
		// Recorded before it exists: if the answer is lost, or the hub dies,
		// the name still says what to remove.
		if _, err := h.updatePair(id, func(q *Pair) {
			iranWas, kharejWas = q.IranTunnel, q.KharejTunnel
			q.IranTunnel = tc.Name
		}); err != nil {
			return created, imported, false, err
		}
	}
	// Also before it exists: a lost answer must not leave the old address here.
	_, _ = h.updatePair(id, func(q *Pair) { q.IranBind, q.HeldPort = cmp.Or(iranN.portBind, iranN.bind), 0 })
	r, sent, err := call(p.Iran, control.ActCreate, control.CreatePayload{Tunnel: tc})
	if !sent {
		_, _ = h.updatePair(id, func(q *Pair) { q.IranTunnel = iranWas })
		return created, imported, false, err
	}
	if err != nil {
		if mayExist(r, err) {
			_ = h.rollback(id, p.Iran, tc.Name, "", "")
		}
		return created, imported, ctx.Err() == nil && isSubnetConflict(err.Error()), fmt.Errorf("%s (iran): %w", iranN.Name, err)
	}
	created, err = decodeResult[control.TunnelResult](r)
	if err != nil || created.Link == "" {
		// The node answered success, so the tunnel may exist there: remove it.
		_ = h.rollback(id, p.Iran, tc.Name, "", "")
		return created, imported, false, fmt.Errorf("%s (iran) returned no setup link", iranN.Name)
	}
	if p.pinned() {
		// A server that went back to an older version since it was asked.
		if link, err := catalog.DecodeSetupLink(created.Link); err != nil || !link.PinIPs {
			_ = h.rollback(id, p.Iran, created.Name, "", "")
			return created, imported, false, fmt.Errorf("%s (iran): %w", iranN.Name, errOldPin)
		}
	}
	if created.PortIP != tc.PortIP { // likewise; its ports are open on every IP
		_ = h.rollback(id, p.Iran, created.Name, "", "")
		return created, imported, false, fmt.Errorf("%s (iran): %w", iranN.Name, errOldPortIP)
	}
	_, _ = h.updatePair(id, func(q *Pair) {
		q.IranTunnel = created.Name
		if trial {
			q.KharejTunnel = kharejTunnelName(created.Name)
		}
	})

	if err := look(p.Kharej, kharejTunnelName(created.Name)); err != nil {
		_ = h.rollback(id, p.Iran, created.Name, "", "")
		return created, imported, false, fmt.Errorf("%s (kharej): %w", kharejN.Name, err)
	}
	r, sent, err = call(p.Kharej, control.ActImport, control.ImportPayload{Link: created.Link, RemoteIP: iranN.Address(), LocalIP: kharejN.bind, Fresh: activeTrial(p)})
	if !sent {
		_, _ = h.updatePair(id, func(q *Pair) { q.KharejTunnel = kharejWas })
		_ = h.rollback(id, p.Iran, created.Name, "", "")
		return created, imported, false, err
	}
	if err != nil {
		kharejName := ""
		if mayExist(r, err) {
			kharejName = kharejTunnelName(created.Name)
		}
		_ = h.rollback(id, p.Iran, created.Name, p.Kharej, kharejName)
		return created, imported, ctx.Err() == nil && isSubnetConflict(err.Error()), fmt.Errorf("%s (kharej): %w", kharejN.Name, err)
	}
	imported, err = decodeResult[control.TunnelResult](r)
	if err != nil {
		// Kharej answered success, so its tunnel (named from the link) may exist.
		_ = h.rollback(id, p.Iran, created.Name, p.Kharej, kharejTunnelName(created.Name))
		return created, imported, false, fmt.Errorf("%s (kharej): %w", kharejN.Name, err)
	}
	_, _ = h.updatePair(id, func(q *Pair) { q.KharejTunnel = imported.Name })
	return created, imported, false, nil
}

// outcomeUnknown reports whether a failed call may still have been carried
// out: it was sent, but the node's answer never arrived.
func outcomeUnknown(r control.Report, err error) bool {
	return err != nil && r.OpID == "" && !errors.Is(err, ErrOffline)
}

// hasTunnel reports whether a server already has a tunnel of this name. Such a
// tunnel is not the hub's to remove when the answer to a create is lost. A
// server that does not answer is an error: creating a tunnel then could leave
// one that nobody can attribute. The name of a test tunnel makes no difference:
// it does not prove that a test made it.
func (h *Hub) hasTunnel(ctx context.Context, node, name string) (bool, error) {
	r, err := h.Call(ctx, node, "", control.ActStatus, control.NamePayload{Name: name})
	if err != nil {
		if r.OpID == "" {
			return false, err
		}
		return !strings.Contains(err.Error(), "not found on this server"), nil
	}
	ts, err := decodeResult[[]control.TunnelStatus](r)
	return err != nil || slices.ContainsFunc(ts, func(t control.TunnelStatus) bool { return t.Name == name }), nil
}

// StateStopped is a pair the owner stopped; tests do not overwrite it.
const StateStopped = "stopped"

// Test probes a deployed pair from both servers, retrying while the tunnel
// comes up, and records the verdict. It takes the pair lock, so it never races
// a Deploy, Stop or Remove of the same pair.
func (h *Hub) Test(ctx context.Context, id string) (Pair, error) {
	if err := h.refuseActive(id); err != nil {
		return Pair{}, err
	}
	done, start := h.trackTest(id), time.Now()
	defer lockFor(&h.pairMu, id)()
	p, err := h.testWithin(ctx, id, defaultTestWindow)
	if err == nil {
		sc := h.measureSpeed(ctx, p)
		if q, uerr := h.updatePair(id, func(q *Pair) { q.Speed = sc }); uerr == nil {
			p = q
		}
	}
	done(err, !p.TestedAt.Before(start))
	return p, err
}

// errProbeFailed: both servers answered, and no traffic crossed the tunnel.
var errProbeFailed = errors.New("tunnel is up but the end-to-end probe failed")

func (h *Hub) testWithin(ctx context.Context, id string, window time.Duration) (Pair, error) {
	p, ok := h.Pair(id)
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	if p.IranTunnel == "" || p.KharejTunnel == "" {
		return p, errors.New("pair is not deployed")
	}
	if p.State == StateStopped {
		return p, errors.New("pair is stopped; start it first")
	}
	var it, kt control.TestResult
	var iErr, kErr error
	haveI, haveK := false, false
	deadline := time.Now().Add(window)
	// Probe calls share the window, so a hung probe cannot stretch it.
	ctx, cancel := context.WithTimeout(ctx, window+2*time.Second)
	defer cancel()
	// side asks one server to test; a call cut off because the window closed
	// keeps that server's last real answer instead of reporting a timeout.
	side := func(node, name string, res *control.TestResult, rerr *error, have *bool) {
		r, err := h.Call(ctx, node, id, control.ActTest, control.NamePayload{Name: name})
		var t control.TestResult
		if err == nil {
			t, err = decodeResult[control.TestResult](r)
		}
		if err != nil && ctx.Err() != nil && *have {
			return
		}
		*res, *rerr, *have = t, err, true
	}
	for attempt := 0; ; attempt++ {
		// Kharej first: an add-on's echo responder starts with the Kharej
		// test, and the Iran probe reaches it through the tunnel.
		side(p.Kharej, p.KharejTunnel, &kt, &kErr, &haveK)
		side(p.Iran, p.IranTunnel, &it, &iErr, &haveI)
		if iErr == nil && kErr == nil && it.OK && kt.OK {
			break
		}
		wait := min(time.Duration(attempt+1)*time.Second, 5*time.Second, time.Until(deadline))
		if wait <= 0 || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		if ctx.Err() != nil {
			break
		}
	}
	return h.recordTest(id, it, kt, iErr, kErr)
}

// recordTest stores what both servers answered to a probe of a pair.
func (h *Hub) recordTest(id string, it, kt control.TestResult, iErr, kErr error) (Pair, error) {
	lastErr := kErr
	if iErr != nil {
		lastErr = iErr
	}
	if lastErr == nil && !(it.OK && kt.OK) {
		lastErr = fmt.Errorf("%w: %s", errProbeFailed, strings.TrimSpace(it.Detail+" "+kt.Detail))
	}
	q, err := h.updatePair(id, func(q *Pair) {
		q.IranTest, q.KharejTest, q.TestedAt = &it, &kt, time.Now()
		if lastErr == nil {
			q.State, q.LastError = StateHealthy, ""
		} else {
			q.State, q.LastError = StateDegraded, lastErr.Error()
		}
	})
	if err != nil {
		return q, err
	}
	return q, lastErr
}

func (h *Hub) fail(id string, err error) (Pair, error) {
	p, _ := h.updatePair(id, func(q *Pair) { q.State, q.LastError = StateFailed, err.Error() })
	return p, err
}

// rollbackBudget bounds each server's rollback removal (a variable for tests).
var rollbackBudget = 60 * time.Second

// kharejTunnelName is the name the Kharej node gives a tunnel it imports from
// a link carrying iranName (tunnel.Import mirrors an "ir-" prefix to "kh-").
// Used when an import's result is unknown and the hub must remove it by name.
// It is a best guess: Import also renames on a collision with another peer's
// tunnel (kh-t<N>), and then this name removes nothing.
func kharejTunnelName(iranName string) string {
	return tunnel.SanitizeName(tunnel.MirrorName(iranName, "kharej"))
}

// rollback removes what a failed deploy may have left, best effort. Each
// server gets its own bounded context, and both run at once, so a slow or
// vanished server cannot use up the other's time. The deploy's context has
// often just expired, which is exactly when something may be left behind.
// A removal that fails stays recorded on the pair, so a later remove retries.
func (h *Hub) rollback(pairID, iranNode, iranTunnel, kharejNode, kharejTunnel string) error {
	p, _ := h.Pair(pairID)
	remove := func(node, name string) error {
		if name == "" {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), removeTurnWait+rollbackBudget)
		defer cancel()
		var err error
		if p.Trial || isOldLeftover(p) {
			_, err = h.removeTest(ctx, rollbackBudget, node, testOf(p, name))
		} else {
			_, err = h.callWithin(ctx, rollbackBudget, node, pairID, control.ActRemove, control.NamePayload{Name: name})
		}
		if n, ok := h.node(node); err != nil && ok && !errors.Is(err, ErrOffline) && !errors.Is(err, errOldServer) { // these name the server
			err = fmt.Errorf("%s: %w", n.Name, err)
		}
		return err
	}
	var wg sync.WaitGroup
	var iranErr, kharejErr error
	wg.Go(func() { iranErr = remove(iranNode, iranTunnel) })
	wg.Go(func() { kharejErr = remove(kharejNode, kharejTunnel) })
	wg.Wait()
	_, _ = h.updatePair(pairID, func(q *Pair) {
		if iranTunnel != "" {
			q.IranTunnel = map[bool]string{true: "", false: iranTunnel}[iranErr == nil]
		}
		if kharejTunnel != "" {
			q.KharejTunnel = map[bool]string{true: "", false: kharejTunnel}[kharejErr == nil]
		}
	})
	return errors.Join(iranErr, kharejErr)
}

// removeTurnWait is how long a removal may wait for a change that is still
// running on the server: longer than any single create.
const removeTurnWait = 4 * time.Minute

// teardown removes a pair's tunnels because the owner asked for it. Each
// removed side is forgotten at once, so the pair never claims a tunnel that is
// gone and a retry asks only the server that still has one. A test identity
// stays on the pair: the other side may still need it.
func (h *Hub) teardown(ctx context.Context, p Pair) []error {
	var errs []error
	remove := func(node, name string, forget func(*Pair)) {
		if name == "" {
			return
		}
		var err error
		if p.Trial || p.TestID != "" || isOldLeftover(p) {
			t := testOf(p, name)
			t.byOwner = true
			if !p.Trial && !isOldLeftover(p) { // taken over: the owner may have changed it since
				t.id, t.method = "", ""
			}
			_, err = h.removeTest(ctx, h.opt.OpTimeout, node, t)
		} else {
			_, err = h.Call(ctx, node, p.ID, control.ActRemove, control.NamePayload{Name: name})
		}
		if err != nil {
			errs = append(errs, err)
			return
		}
		_, _ = h.updatePair(p.ID, forget)
	}
	remove(p.Iran, p.IranTunnel, func(q *Pair) { q.IranTunnel = "" })
	remove(p.Kharej, p.KharejTunnel, func(q *Pair) { q.KharejTunnel = "" })
	return errs
}

// RemovePair removes the tunnels on both servers, then forgets the pair. If a
// server is offline the pair is kept (state degraded) so nothing is orphaned,
// unless force is set.
func (h *Hub) RemovePair(ctx context.Context, id string) error {
	return h.removePair(ctx, id, false)
}

func (h *Hub) ForceRemovePair(ctx context.Context, id string) error {
	return h.removePair(ctx, id, true)
}

func (h *Hub) removePair(ctx context.Context, id string, force bool) error {
	if err := errors.Join(h.refuseActive(id), h.errInGroup(id)); err != nil {
		return err
	}
	defer lockFor(&h.pairMu, id)()
	p, ok := h.Pair(id)
	if !ok {
		return fmt.Errorf("unknown pair %q", id)
	}
	errs := h.teardown(ctx, p)
	if len(errs) > 0 && !force {
		err := errors.Join(errs...)
		_, _ = h.updatePair(id, func(q *Pair) { q.State, q.LastError = StateDegraded, "remove: "+err.Error() })
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(errs) > 0 && p.Trial && p.TestID != "" {
		h.recordTestLocked(p) // the server's list is searched for it later
	}
	delete(h.st.Pairs, id)
	return h.saveLocked()
}

// SetPairState lets callers that run their own operations (start/stop) record results.
func (h *Hub) startStop(ctx context.Context, id string, start bool) (Pair, error) {
	if err := h.refuseActive(id); err != nil {
		return Pair{}, err
	}
	defer lockFor(&h.pairMu, id)()
	p, ok := h.Pair(id)
	if !ok {
		return Pair{}, fmt.Errorf("unknown pair %q", id)
	}
	if p.IranTunnel == "" || p.KharejTunnel == "" {
		return p, errors.New("pair is not deployed")
	}
	if isLeftoverTrial(p) && touchesIPsec(p.Method) {
		return p, errors.New("starting or stopping this leftover of a test could remove the encryption of another tunnel; delete it instead, or deploy it to keep it")
	}
	action := control.ActStop
	if start {
		action = control.ActStart
	}
	var errs []error
	if _, err := h.Call(ctx, p.Iran, id, action, control.NamePayload{Name: p.IranTunnel}); err != nil {
		errs = append(errs, err)
	}
	if _, err := h.Call(ctx, p.Kharej, id, action, control.NamePayload{Name: p.KharejTunnel}); err != nil {
		errs = append(errs, err)
	}
	err := errors.Join(errs...)
	q, _ := h.updatePair(id, func(q *Pair) {
		switch {
		case err != nil:
			q.State, q.LastError = StateDegraded, err.Error()
		case start:
			q.State, q.LastError = StatePending, "started; run a test"
		default:
			q.State, q.LastError = StateStopped, ""
		}
	})
	return q, err
}

func (h *Hub) StartPair(ctx context.Context, id string) (Pair, error) {
	return h.startStop(ctx, id, true)
}
func (h *Hub) StopPair(ctx context.Context, id string) (Pair, error) {
	return h.startStop(ctx, id, false)
}

// Close drops every node connection (nodes reconnect with backoff) and waits
// for their handlers to finish saving state. Call it on shutdown: hijacked
// WebSockets are not closed by http.Server.Shutdown.
func (h *Hub) Close() {
	// Close the gate for trials and edits first, then cancel every trial
	// (dashboard, CLI, admin socket). Give it time to remove its test tunnel,
	// and a running edit time to end with a working tunnel, while the node
	// connections are still open.
	h.tmu.Lock()
	h.trialShut = true
	h.tmu.Unlock()
	if h.trialEnd != nil {
		h.trialEnd()
	}
	h.waitTrial(90 * time.Second)
	h.stopMonitor()
	h.cmu.Lock()
	h.closing = true
	for id, c := range h.conns {
		c.close()
		delete(h.conns, id)
	}
	h.cmu.Unlock() // handlers take cmu on their way out
	h.handlers.Wait()
}

// ---------------------------------------------------------------- node channel

func (h *Hub) serveNode(w http.ResponseWriter, r *http.Request) {
	h.cmu.Lock()
	if h.closing {
		h.cmu.Unlock()
		http.Error(w, "hub is shutting down", http.StatusServiceUnavailable)
		return
	}
	h.handlers.Add(1)
	h.cmu.Unlock()
	defer h.handlers.Done()
	ws, err := h.upgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(1 << 20)
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ws.WriteJSON(control.Frame{Type: control.FrameChallenge, Nonce: nonce}); err != nil {
		ws.Close()
		return
	}
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	var f control.Frame
	if err := ws.ReadJSON(&f); err != nil {
		ws.Close()
		return
	}
	seen, _, _ := net.SplitHostPort(r.RemoteAddr)
	refuse := func(msg string) {
		_ = ws.WriteJSON(control.Frame{Type: control.FrameError, Error: msg})
		ws.Close()
	}
	switch f.Type {
	case control.FrameEnroll:
		id, err := h.enroll(f, nonce, seen)
		if err != nil {
			refuse(err.Error())
			return
		}
		_ = ws.WriteJSON(control.Frame{Type: control.FrameWelcome, Node: id})
		ws.Close()
	case control.FrameProbe:
		// Check a move without touching enrollment, last seen or the live connection.
		n, ok := h.node(f.Node)
		both := append(nonce, f.Nonce...)
		if !ok || len(f.Nonce) != 32 || !control.VerifyHello(n.PubKey, f.Node, "probe", both, f.Sig) {
			refuse("unknown node or bad signature")
			return
		}
		if h.retired.Load() {
			// A retired hub must never become a move target again.
			refuse("this hub moved to another server")
			return
		}
		_ = ws.WriteJSON(control.Frame{Type: control.FrameProbe, Node: f.Node, Sig: control.SignHello(h.key, f.Node, "proof", both)})
		ws.Close()
	case control.FrameHello:
		n, ok := h.node(f.Node)
		if !ok || !control.VerifyHello(n.PubKey, f.Node, f.PublicIP, nonce, f.Sig) {
			refuse("unknown node or bad signature")
			return
		}
		if m, moved := h.MovedTo(); moved {
			// Send the server on; it verifies the new hub before using it.
			_ = ws.WriteJSON(control.Frame{Type: control.FrameMoved, Hub: m.To,
				Error: "this hub moved to " + m.To + "; on this server run: sudo meshgate node repoint " + m.To})
			ws.Close()
			return
		}
		h.mu.Lock()
		if rec := h.st.Nodes[f.Node]; rec != nil {
			rec.SeenIP, rec.LastSeen, rec.Software = seen, time.Now(), f.Software
			if f.PublicIP != "" && net.ParseIP(f.PublicIP) != nil && rec.PublicIP == "" {
				rec.PublicIP = f.PublicIP
			}
		}
		_ = h.saveLocked()
		h.clearNodeUpdate(f.Node, f.Software)
		h.mu.Unlock()
		// Welcome before publishing the connection: once it is in h.conns, Call
		// may write to it concurrently.
		if err := ws.WriteJSON(control.Frame{Type: control.FrameWelcome, Node: f.Node}); err != nil {
			ws.Close()
			return
		}
		c := newConn(ws)
		h.cmu.Lock()
		if h.retired.Load() {
			// The hub moved after this hello was checked: hang up, and
			// the server learns the new address when it says hello again.
			h.cmu.Unlock()
			c.close()
			return
		}
		if old := h.conns[f.Node]; old != nil {
			old.close()
		}
		h.conns[f.Node] = c
		h.cmu.Unlock()
		h.handlers.Go(func() { h.reconcileTrials(f.Node, c) })
		h.handlers.Go(func() { h.followAddresses(f.Node, c) })
		h.readLoop(f.Node, n.PubKey, c)
	default:
		refuse("expected hello or enroll")
	}
}

func (h *Hub) enroll(f control.Frame, nonce []byte, seen string) (string, error) {
	if len(f.PubKey) != ed25519.PublicKeySize || !control.VerifyHello(f.PubKey, "enroll", f.PublicIP, nonce, f.Sig) {
		return "", errors.New("bad enrollment signature")
	}
	sum := sha256.Sum256([]byte(f.Secret))
	h.mu.Lock()
	defer h.mu.Unlock()
	// A server enrolled after the move's snapshot would be lost.
	if err := h.changeBlockedLocked(); err != nil {
		return "", err
	}
	j, ok := h.st.Joins[hex.EncodeToString(sum[:])]
	if !ok || j.Used || time.Now().After(j.Expires) {
		return "", errors.New("join token is invalid, expired or already used")
	}
	j.Used = true
	id := control.NewID()[:12]
	name := strings.TrimSpace(f.Name)
	if name == "" || len(name) > 40 {
		name = "server-" + id[:4]
	}
	ip := ""
	if net.ParseIP(f.PublicIP) != nil {
		ip = f.PublicIP
	}
	h.st.Nodes[id] = &NodeRec{ID: id, Name: name, PubKey: f.PubKey, PublicIP: ip, SeenIP: seen, Software: f.Software,
		Created: time.Now(), LastSeen: time.Now()}
	return id, h.saveLocked()
}

func (h *Hub) readLoop(nodeID string, pub ed25519.PublicKey, c *conn) {
	defer func() {
		h.cmu.Lock()
		if h.conns[nodeID] == c {
			delete(h.conns, nodeID)
		}
		h.cmu.Unlock()
		c.close()
		h.mu.Lock()
		if rec := h.st.Nodes[nodeID]; rec != nil {
			rec.LastSeen = time.Now()
			_ = h.saveLocked()
		}
		h.mu.Unlock()
	}()
	c.ws.SetPingHandler(func(data string) error {
		_ = c.ws.SetReadDeadline(time.Now().Add(120 * time.Second))
		c.wmu.Lock()
		defer c.wmu.Unlock()
		return c.ws.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(10*time.Second))
	})
	for {
		_ = c.ws.SetReadDeadline(time.Now().Add(120 * time.Second))
		var f control.Frame
		if err := c.ws.ReadJSON(&f); err != nil {
			return
		}
		if f.Type != control.FrameReport || f.Report == nil || f.Report.Node != nodeID || control.VerifyReport(pub, *f.Report) != nil {
			continue
		}
		if f.Report.OpID == "" {
			continue // unsolicited status push: reserved for a later version
		}
		c.pmu.Lock()
		ch := c.pending[f.Report.OpID]
		c.pmu.Unlock()
		if ch != nil {
			select {
			case ch <- *f.Report:
			default:
			}
		}
	}
}
