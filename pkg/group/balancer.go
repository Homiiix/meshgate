// Package group implements multi-location redundancy for a single public port.
//
// A group binds one public port and steers each new connection or flow to one of
// its member tunnels, which may point at Kharej servers in different locations.
// Policy selects the member; health feedback demotes a member that stops
// carrying traffic and restores it when it recovers.
//
// The balancer in this file is pure logic: no sockets, no clock other than the
// one passed in, so its behaviour is fully testable.
package group

import (
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"time"
)

// Policy decides which healthy member serves a new connection.
type Policy string

const (
	// PolicyFailover keeps the whole load on the first healthy member in
	// configured order and moves to the next only when that one fails. This is
	// the least surprising policy for an Xray panel: one exit path at a time,
	// so per-user state and egress IP stay stable.
	PolicyFailover Policy = "failover"
	// PolicyBalance spreads new connections across healthy members by weight.
	PolicyBalance Policy = "balance"
	// PolicySticky pins a client to one member so its sessions keep landing on
	// the same exit, and only re-pins when that member fails.
	PolicySticky Policy = "sticky"
)

// NormalizePolicy parses a user-supplied policy name. Empty means failover.
func NormalizePolicy(s string) (Policy, bool) {
	switch Policy(strings.ToLower(strings.TrimSpace(s))) {
	case "", PolicyFailover, "active-passive", "primary":
		return PolicyFailover, true
	case PolicyBalance, "round-robin", "rr", "weighted":
		return PolicyBalance, true
	case PolicySticky, "affinity", "hash", "session":
		return PolicySticky, true
	default:
		return "", false
	}
}

// Member is one endpoint of a group: a member tunnel's local forward address.
type Member struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`   // host:port of the member's local forward
	Weight int    `json:"weight"` // relative share under PolicyBalance, 1 if unset
}

// maxPins bounds the sticky affinity map, which otherwise grows with every
// client address that ever connects.
const maxPins = 65536

// ErrNoHealthyMember reports that every member is currently demoted.
var ErrNoHealthyMember = errors.New("group: no healthy member")

// Tunables. Exported so tests and operators can reason about the same numbers.
type Options struct {
	// FailThreshold is how many consecutive failures demote a member.
	FailThreshold int
	// RecoverThreshold is how many consecutive successes restore it.
	RecoverThreshold int
	// Cooldown suppresses a member's health reports for this long after it
	// recovers, so a flapping link cannot thrash the group. Zero takes the
	// default; a negative value disables the cooldown.
	Cooldown time.Duration
}

// DefaultOptions return the thresholds used when none are given.
//
// Two failures is deliberate: one dropped probe is normal on a lossy Iran-route,
// but two in a row means the exit is not carrying traffic. Recovery needs three
// successes because a member that comes back and immediately dies again is worse
// than one that stays out.
func DefaultOptions() Options {
	return Options{FailThreshold: 2, RecoverThreshold: 3, Cooldown: 10 * time.Second}
}

// Status is a point-in-time view of one member, for the CLI and the panel.
type Status struct {
	Member
	Up          bool      `json:"up"`
	ConsecOK    int       `json:"consec_ok"`
	ConsecFail  int       `json:"consec_fail"`
	LastChange  time.Time `json:"last_change"`
	LastErr     string    `json:"last_err,omitempty"`
	Connections uint64    `json:"connections"`
}

type memberState struct {
	member      Member
	up          bool
	consecOK    int
	consecFail  int
	lastChange  time.Time
	lastErr     string
	connections uint64
	// current is the weighted round-robin credit, used by PolicyBalance.
	current int
	// silenced is when the post-change cooldown ends.
	silenced time.Time
}

// Balancer picks a member for each new connection and tracks member health.
// It is safe for concurrent use.
type Balancer struct {
	mu      sync.Mutex
	policy  Policy
	opts    Options
	members []*memberState
	byName  map[string]*memberState
	// pinned remembers a sticky client's member name.
	pinned map[string]string
}

// New builds a balancer over members in the order given. Order matters: it is
// the failover precedence and the tie-break for sticky re-pinning.
func New(policy Policy, members []Member, opts Options) (*Balancer, error) {
	if len(members) == 0 {
		return nil, errors.New("group: needs at least one member")
	}
	// An entirely unset Options takes the defaults, so the safe behaviour is the
	// one you get by forgetting to think about it. Individual fields are filled
	// the same way; a negative Cooldown is the explicit way to run without one.
	if opts == (Options{}) {
		opts = DefaultOptions()
	} else if d := DefaultOptions(); opts.FailThreshold <= 0 || opts.RecoverThreshold <= 0 || opts.Cooldown == 0 {
		if opts.Cooldown == 0 {
			opts.Cooldown = d.Cooldown
		}
		if opts.FailThreshold <= 0 {
			opts.FailThreshold = d.FailThreshold
		}
		if opts.RecoverThreshold <= 0 {
			opts.RecoverThreshold = d.RecoverThreshold
		}
	}
	b := &Balancer{
		policy: policy,
		opts:   opts,
		byName: make(map[string]*memberState, len(members)),
		pinned: make(map[string]string),
	}
	for _, m := range members {
		if strings.TrimSpace(m.Name) == "" || strings.TrimSpace(m.Addr) == "" {
			return nil, fmt.Errorf("group: member needs a name and an address, got %q/%q", m.Name, m.Addr)
		}
		if _, dup := b.byName[m.Name]; dup {
			return nil, fmt.Errorf("group: duplicate member %q", m.Name)
		}
		if m.Weight <= 0 {
			m.Weight = 1
		}
		st := &memberState{member: m, up: true, lastChange: time.Time{}}
		b.members = append(b.members, st)
		b.byName[m.Name] = st
	}
	return b, nil
}

// Policy reports the configured policy.
func (b *Balancer) Policy() Policy {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.policy
}

// Members returns the configured members in failover order.
func (b *Balancer) Members() []Member {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Member, len(b.members))
	for i, st := range b.members {
		out[i] = st.member
	}
	return out
}

// Pick chooses a member for a new connection.
//
// key identifies the client for PolicySticky (its address); it is ignored by the
// other policies. The returned member should be used for exactly one connection
// and then recorded with Report.
func (b *Balancer) Pick(key string, now time.Time) (Member, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.policy == PolicySticky {
		if m, ok := b.pickSticky(key); ok {
			m.connections++
			return m.member, nil
		}
	}
	var (
		m   *memberState
		err error
	)
	switch b.policy {
	case PolicyBalance:
		m, err = b.pickWeighted()
	default: // failover
		m, err = b.pickFirst()
	}
	if err != nil {
		return Member{}, err
	}
	m.connections++
	return m.member, nil
}

// pickFirst returns the first member that is up, in configured order.
func (b *Balancer) pickFirst() (*memberState, error) {
	for _, st := range b.members {
		if st.up {
			return st, nil
		}
	}
	return nil, ErrNoHealthyMember
}

// pickWeighted is smooth weighted round-robin: it converges on the configured
// ratio without the bursts a plain random pick produces on short connections.
func (b *Balancer) pickWeighted() (*memberState, error) {
	total := 0
	var best *memberState
	for _, st := range b.members {
		if !st.up {
			continue
		}
		st.current += st.member.Weight
		total += st.member.Weight
		if best == nil || st.current > best.current {
			best = st
		}
	}
	if best == nil {
		return nil, ErrNoHealthyMember
	}
	best.current -= total
	return best, nil
}

// pickSticky keeps a client on its pinned member while that member is up, then
// re-pins it to a healthy one. Re-pinning is sticky too: the client stays on the
// new member rather than oscillating back.
func (b *Balancer) pickSticky(key string) (*memberState, bool) {
	if key == "" {
		return nil, false
	}
	if name, ok := b.pinned[key]; ok {
		if st, found := b.byName[name]; found && st.up {
			return st, true
		}
	}
	if len(b.pinned) >= maxPins {
		// A public port collects pins from scanners and IPv6 privacy addresses
		// forever otherwise. Evicting one entry costs one client its affinity,
		// which is cheaper than unbounded memory.
		for k := range b.pinned {
			delete(b.pinned, k)
			break
		}
	}
	start := hashKey(key) % uint64(len(b.members))
	for i := range b.members {
		st := b.members[(start+uint64(i))%uint64(len(b.members))]
		if st.up {
			b.pinned[key] = st.member.Name
			return st, true
		}
	}
	return nil, false
}

func hashKey(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return h.Sum64()
}

// SetInitialHealth seeds a member's state without going through the hysteresis.
// The runtime uses it at startup to reflect whether a peer is already connected,
// so a group does not briefly advertise dead locations as healthy.
func (b *Balancer) SetInitialHealth(name string, up bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, found := b.byName[name]
	if !found {
		return
	}
	st.up = up
	st.consecOK, st.consecFail = 0, 0
	if !up {
		st.lastErr = "no authenticated peer"
	}
}

// Report records the outcome of using a member. A failure is recorded as an
// error string for the panel; the important part is the success/failure signal
// that drives the hysteresis.
//
// Reports inside a member's cooldown window are ignored, so one flapping path
// cannot empty the group every few seconds.
func (b *Balancer) Report(name string, ok bool, errText string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, found := b.byName[name]
	if !found {
		return
	}
	// The cooldown only suppresses recovery reports. Letting it swallow failures
	// meant a member that recovered and immediately died again kept serving for
	// a whole cooldown window.
	if ok {
		if now.Before(st.silenced) {
			return
		}
		st.consecOK++
		st.consecFail = 0
		st.lastErr = ""
		if !st.up && st.consecOK >= b.opts.RecoverThreshold {
			st.up = true
			st.consecOK = 0
			st.lastChange = now
			st.silenced = now.Add(b.opts.Cooldown)
		}
		return
	}
	st.consecFail++
	st.consecOK = 0
	st.lastErr = errText
	if st.up && st.consecFail >= b.opts.FailThreshold {
		st.up = false
		st.consecFail = 0
		st.lastChange = now
		// Gate the recovery, not the failures: a member that comes back and dies
		// again must be demoted at once, but it should not be revived instantly
		// by the first stray success either.
		st.silenced = now.Add(b.opts.Cooldown)
		// A demoted member invalidates the pins that pointed at it, so the next
		// connection from those clients re-pins immediately instead of waiting
		// for pickSticky to notice.
		for k, v := range b.pinned {
			if v == name {
				delete(b.pinned, k)
			}
		}
	}
}

// Status returns a snapshot ordered by configured precedence.
func (b *Balancer) Status() []Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Status, 0, len(b.members))
	for _, st := range b.members {
		out = append(out, Status{
			Member:      st.member,
			Up:          st.up,
			ConsecOK:    st.consecOK,
			ConsecFail:  st.consecFail,
			LastChange:  st.lastChange,
			LastErr:     st.lastErr,
			Connections: st.connections,
		})
	}
	return out
}

// Healthy reports how many members are currently up.
func (b *Balancer) Healthy() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, st := range b.members {
		if st.up {
			n++
		}
	}
	return n
}

// Format renders the member table for the CLI in the same shape as `status`.
func (b *Balancer) Format() string {
	rows := b.Status()
	sort.SliceStable(rows, func(i, j int) bool { return false }) // keep precedence
	var sb strings.Builder
	fmt.Fprintf(&sb, "%-16s %-24s %-6s %-6s %6s %8s  %s\n",
		"NAME", "ADDRESS", "WEIGHT", "STATE", "OK", "CONNS", "LAST ERROR")
	for _, r := range rows {
		state := "up"
		if !r.Up {
			state = "DOWN"
		}
		fmt.Fprintf(&sb, "%-16s %-24s %-6d %-6s %6d %8d  %s\n",
			r.Name, r.Addr, r.Weight, state, r.ConsecOK, r.Connections, r.LastErr)
	}
	return sb.String()
}
