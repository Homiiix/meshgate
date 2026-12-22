package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
)

// Planning a trial: which methods, how many at once, how long. The estimate
// and the run share it, so the dashboard and the command line are told what
// will really happen.

// trialPresetNames lists the presets in display order.
var trialPresetNames = []string{"shortlist", "all", "kernel", "encrypted", "udp", "ports", "addons"}

// trialPresets derives every preset from the catalog; all hold only methods a
// trial can run.
func trialPresets() map[string][]string {
	out := map[string][]string{"all": allTrialMethods()}
	for _, name := range DefaultTrialMethods {
		if slices.Contains(out["all"], name) {
			out["shortlist"] = append(out["shortlist"], name)
		}
	}
	for _, name := range out["all"] {
		m, _ := catalog.LookupMethod(name)
		for preset, in := range map[string]bool{
			"kernel":    !m.Userspace && (m.Family == catalog.FamilyKernelL3 || m.Family == catalog.FamilyKernelL2),
			"encrypted": !m.Addon() && catalog.AdviceFor(name).Encrypted,
			"udp":       catalog.TrialUDP(m),
			"ports":     m.L4() && !m.Addon(),
			"addons":    m.Addon(),
		} {
			if in {
				out[preset] = append(out[preset], name)
			}
		}
	}
	return out
}

// TrialEstimate answers POST /api/trial/estimate.
type TrialEstimate struct {
	Count       int      `json:"count"`
	Concurrency int      `json:"concurrency"` // methods set up at once
	Seconds     int      `json:"seconds"`     // rough total, not a deadline
	Notes       []string `json:"notes"`
}

// trialSide is one server of a trial as it was when the trial was planned.
type trialSide struct {
	id     string
	conn   *conn // the session host was read from
	trial2 bool
	host   control.HostMetrics
}

// trialPlan is a checked trial request. It does not change during the run.
type trialPlan struct {
	req          TrialRequest // node ids, canonical method names, a real mode
	selection    string       // preset name or "custom"
	settings     control.TrialSettings
	window       time.Duration // how long a running tunnel may take to answer
	iran, kharej trialSide
	basePort     int // each worker forwards its own port from here up; 0 = req.Ports as given
	concurrency  int
	notes        []string
	seconds      int
}

// partial: only some methods were compared, by choice.
func (p *trialPlan) partial() bool { return p.selection != "shortlist" && p.selection != "all" }

// speedPlan is what the Iran server is asked to measure; nil means the
// fixed-size transfer older servers know.
func (p *trialPlan) speedPlan() *control.SpeedPlan {
	if !p.iran.trial2 {
		return nil
	}
	plan := p.settings.Plan
	plan.LegacyResponder = !p.kharej.trial2
	return &plan
}

// checkTrial validates a request and resolves its servers and methods without
// changing anything.
func (h *Hub) checkTrial(req TrialRequest) (*trialPlan, error) {
	p := &trialPlan{req: req, window: time.Duration(req.PerTry) * time.Second}
	if p.window <= 0 {
		p.window = 15 * time.Second
	}
	var err error
	if p.req.Methods, p.selection, err = selectTrial(req); err != nil {
		return nil, err
	}
	if p.req.Mode = strings.ToLower(strings.TrimSpace(req.Mode)); p.req.Mode == "" {
		p.req.Mode = "quick"
	}
	if p.settings, err = control.TrialMode(p.req.Mode); err != nil {
		return nil, err
	}
	if req.Concurrency < 0 || req.Concurrency > maxTrialWorkers {
		return nil, fmt.Errorf("concurrency must be 0 (automatic) or 1 to %d", maxTrialWorkers)
	}
	if p.req.Iran, err = h.resolveNode(req.Iran); err != nil {
		return nil, err
	}
	if p.req.Kharej, err = h.resolveNode(req.Kharej); err != nil {
		return nil, err
	}
	if p.req.Iran == p.req.Kharej {
		return nil, errors.New("pick two different servers")
	}
	return p, nil
}

// selectTrial returns the methods a request asks for and what they are called.
func selectTrial(req TrialRequest) (methods []string, selection string, err error) {
	token := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	all, preset, scope := allTrialMethods(), token(req.Preset), token(req.Scope)
	if len(req.Methods) > 0 {
		if preset != "" {
			return nil, "", errors.New("choose methods or a preset, not both")
		}
		for _, name := range req.Methods {
			m, ok := catalog.LookupMethod(name)
			switch {
			case !ok:
				return nil, "", fmt.Errorf("unknown method %q; valid methods: %s", token(name), strings.Join(all, ", "))
			case !slices.Contains(all, m.Name):
				return nil, "", fmt.Errorf("method %q is known but not testable on an IPv4 trial; valid methods: %s", token(name), strings.Join(all, ", "))
			case !slices.Contains(methods, m.Name):
				methods = append(methods, m.Name)
			}
		}
		return methods, "custom", nil
	}
	valid := trialPresetNames
	if scope != "" {
		if preset != "" {
			return nil, "", errors.New("choose a preset or a scope, not both")
		}
		preset, valid = scope, []string{"shortlist", "all"}
	}
	if preset == "" {
		preset = "shortlist"
	}
	if !slices.Contains(valid, preset) {
		return nil, "", fmt.Errorf("unknown preset %q; valid presets: %s", preset, strings.Join(valid, ", "))
	}
	return trialPresets()[preset], preset, nil
}

// EstimateTrial checks a request like StartTrial and predicts the run.
func (h *Hub) EstimateTrial(req TrialRequest) (TrialEstimate, error) {
	p, err := h.planTrial(context.Background(), req)
	if err != nil {
		return TrialEstimate{}, err
	}
	return TrialEstimate{Count: len(p.req.Methods), Concurrency: p.concurrency, Seconds: p.seconds, Notes: p.notes}, nil
}

func (h *Hub) planTrial(ctx context.Context, req TrialRequest) (*trialPlan, error) {
	p, err := h.checkTrial(req)
	if err == nil {
		h.fitTrial(ctx, p)
	}
	return p, err
}

// fitTrial fits a checked plan to what both servers can do now.
func (h *Hub) fitTrial(ctx context.Context, p *trialPlan) {
	var wg sync.WaitGroup
	wg.Go(func() { p.iran = h.trialSide(ctx, p.req.Iran) })
	wg.Go(func() { p.kharej = h.trialSide(ctx, p.req.Kharej) })
	wg.Wait()

	p.notes = []string{}
	p.concurrency = p.req.Concurrency
	if p.concurrency == 0 {
		p.concurrency = autoConcurrency(p.iran.host, p.kharej.host)
	}
	switch {
	case !p.iran.trial2 && !p.kharej.trial2:
		p.notes = append(p.notes, "Both servers lack trial2: concurrency 1, legacy speed test.")
	case !p.iran.trial2:
		p.notes = append(p.notes, "Iran lacks trial2: concurrency 1, legacy speed test.")
	case !p.kharej.trial2:
		p.notes = append(p.notes, "Kharej lacks trial2: concurrency 1, limited streams and Iran-only live metrics.")
	}
	if len(p.notes) > 0 {
		p.concurrency = 1
	}
	if len(p.req.Ports) == 1 {
		if n, err := strconv.Atoi(strings.TrimSpace(p.req.Ports[0])); err == nil && n > 0 && n <= 65535 {
			p.basePort = n
		}
	}
	if len(p.req.Ports) > 0 && p.basePort == 0 {
		p.concurrency = 1 // two tunnels cannot forward the same ports
		p.notes = append(p.notes, "Explicit port mappings require concurrency 1.")
	}
	p.concurrency = min(p.concurrency, len(p.req.Methods))
	if slices.ContainsFunc(p.req.Methods, isAddonMethod) {
		p.notes = append(p.notes, "First-time add-on downloads may vary (30 s allowed per method).")
	}
	p.seconds = p.estimate()
}

func isAddonMethod(name string) bool {
	m, ok := catalog.LookupMethod(name)
	return ok && m.Addon()
}

// maxTrialWorkers bounds how many methods are set up at once.
const maxTrialWorkers = 4

// autoConcurrency is how many methods both servers can set up at once: the
// lower of the two, by CPU cores and available memory. Unknown means 1.
func autoConcurrency(iran, kharej control.HostMetrics) int {
	level := func(m control.HostMetrics) int {
		byCores := 1
		switch {
		case m.Cores >= 8:
			byCores = 4
		case m.Cores >= 5:
			byCores = 3
		case m.Cores >= 3:
			byCores = 2
		}
		return min(byCores, 1+int(min(m.MemAvailable>>30, maxTrialWorkers-1)))
	}
	return min(level(iran), level(kharej))
}

// estimate predicts the seconds of a run in which every method works. Speed
// tests never overlap, so only probing is divided among the workers.
func (p *trialPlan) estimate() int {
	probe := 3
	if p.req.Mode == "deep" {
		probe = 10
	}
	pass := func(speeds []int, workers int) (ms int) {
		n := len(speeds)
		if n == 0 {
			return 0
		}
		for _, s := range speeds {
			ms += s
		}
		return ms + 2000*n + 1000*((probe*n+workers-1)/workers)
	}
	var speeds []int
	addons := 0
	for _, name := range p.req.Methods {
		if isAddonMethod(name) {
			addons++
		}
		speeds = append(speeds, p.speedMS(isAddonMethod(name)))
	}
	ms := pass(speeds, p.concurrency) + 30000*addons
	slices.Sort(speeds)
	confirm := speeds[len(speeds)-min(p.settings.Confirm, len(speeds)):]
	ms += pass(confirm, min(p.concurrency, max(1, len(confirm))))
	return (ms + 999) / 1000
}

// speedMS is how long one method's speed test takes, both directions.
func (p *trialPlan) speedMS(addon bool) (ms int) {
	plan := p.speedPlan()
	if plan == nil {
		return 2 * speedTestSeconds * 1000
	}
	for _, dir := range []byte{'U', 'D'} {
		d := plan.For(dir, addon)
		ms += d.RampMS + d.WindowMS + d.StageMS*len(d.Streams)
	}
	return ms
}

// trialConflicts names what each method occupies between two servers. Methods
// sharing a key would disturb each other on the wire or in the kernel, so they
// are never up together; "alone" shares with every method. No keys: only
// ports that follow the tunnel's own subnet index.
var trialConflicts = func() map[string][]string {
	out := map[string][]string{}
	for keys, methods := range map[string]string{
		"sit":        "6to4",
		"sit gre":    "6to4-gre",
		"gre":        "gre ecmp-lanes xgre eoip gretap erspan",
		"gre ipip":   "xgre-ip",
		"gre esp":    "xfrm-ipsec", // its policy covers all GRE between the servers
		"esp ipip":   "vti",        // receives all IPIP between the servers
		"gre u5555":  "fou-gre",
		"ipip":       "ipip",
		"ipip u5556": "gue-ipip",
		"u4789":      "vxlan",
		"u6081":      "geneve",
		"u6635":      "bareudp",
		"u3478":      "stun-turn",
		"u2152":      "gtp-u",
		"u4500":      "esp-udp",
		"l2tp":       "l2tpv3",
		"ether":      "etherip",
		"icmp":       "icmp backpack-icmp pingtunnel",
		"rawtcp":     "faketcp pck backpack-pck paqet",
		// One or two ports per forward from the tunnel port up, or firewall
		// rules for everything from the peer.
		"alone rawtcp": "udp2raw",
		"alone icmp":   "backhaul-ipx-icmp",
		"alone ipip":   "backhaul-ipx-ipip",
		"alone gre":    "backhaul-ipx-gre",
		"alone":        "waterwall backhaul-ipx-udp backhaul-ipx-tcp backhaul-ipx-bip",
		"": "wireguard quic-v1 srtp-direct wg-stealth rudp-fec dnscrypt-udp ntp-direct openvpn-dco stealth-tcp stealth-ws " +
			"tcp tcpmux ws wsmux wss wssmux udp udpmux quic-datagram game-udp game-fec game-dup game-kcp game-dtls " +
			"frp rathole chisel gost hysteria2 backpack backpack-kcp backpack-wss xray " +
			"backhaul backhaul-tcpmux backhaul-ws backhaul-wss backhaul-wsmux backhaul-wssmux backhaul-xtcpmux backhaul-xwsmux backhaul-tun",
	} {
		for _, m := range strings.Fields(methods) {
			out[m] = strings.Fields(keys)
		}
	}
	return out
}()

func conflictKeys(method string) []string {
	if keys, ok := trialConflicts[method]; ok {
		return keys
	}
	return []string{"alone"} // not classified yet
}

// conflicts reports whether two methods must not be up at the same time.
func conflicts(a, b string) bool {
	ka, kb := conflictKeys(a), conflictKeys(b)
	return slices.Contains(ka, "alone") || slices.Contains(kb, "alone") ||
		slices.ContainsFunc(ka, func(k string) bool { return slices.Contains(kb, k) })
}

// hostInfo is a server's last answer about itself, valid for one session.
type hostInfo struct {
	conn *conn
	at   time.Time
	host control.HostMetrics
}

const hostInfoFresh = 15 * time.Second

func (h *Hub) liveConn(id string) *conn {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	return h.conns[id]
}

// trialSide reads what a server can do. A server that does not answer counts
// as an older one.
func (h *Hub) trialSide(ctx context.Context, id string) trialSide {
	c := h.liveConn(id)
	host, _ := h.askHost(ctx, id)
	return trialSide{id: id, conn: c, host: host, trial2: slices.Contains(host.Caps, control.CapTrial2)}
}

// fetchHost asks a server for its metrics, or reuses an answer of the same
// session that is at most 15 s old. Servers older than ActMetrics report none.
func (h *Hub) fetchHost(ctx context.Context, id string) (control.HostMetrics, error) {
	c := h.liveConn(id)
	h.hostMu.Lock()
	old, ok := h.hosts[id]
	h.hostMu.Unlock()
	if ok && c != nil && old.conn == c && time.Since(old.at) < hostInfoFresh {
		return old.host, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := h.Call(ctx, id, "", control.ActMetrics, control.MetricsRequest{})
	var m control.NodeMetrics
	switch {
	case err == nil:
		m, err = decodeResult[control.NodeMetrics](r)
	case strings.Contains(err.Error(), "unsupported action"):
		err = nil
	}
	if err != nil {
		return control.HostMetrics{}, err
	}
	h.hostMu.Lock()
	h.hosts[id] = hostInfo{conn: c, at: time.Now(), host: m.Host}
	h.hostMu.Unlock()
	return m.Host, nil
}
