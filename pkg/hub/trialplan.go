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

// trialPlan is a checked trial request. It does not change during the run.
type trialPlan struct {
	req         TrialRequest // node ids, canonical method names, a real mode
	selection   string       // preset name or "custom"
	settings    control.TrialSettings
	window      time.Duration // how long a running tunnel may take to answer
	basePort    int           // each worker forwards its own port from here up; 0 = req.Ports as given
	concurrency int
	notes       []string
	seconds     int
	skipped     []string // methods of the preset that cannot be kept to the chosen IPs
}

// partial: only some methods were compared, by choice.
func (p *trialPlan) partial() bool {
	return p.selection != "shortlist" && p.selection != "all" || len(p.skipped) > 0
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
	return p, h.checkTrialIPs(p)
}

// checkTrialIPs checks the chosen addresses. A preset is tested without the
// methods that cannot be kept to them; one asked for by name is refused.
func (h *Hub) checkTrialIPs(p *trialPlan) error {
	s := PairSpec{Iran: p.req.Iran, Kharej: p.req.Kharej, IranIP: p.req.IranIP, KharejIP: p.req.KharejIP}
	if s.pinned() && p.selection != "custom" {
		var fit []string
		for _, m := range p.req.Methods {
			if catalog.PinsIPs(m) {
				fit = append(fit, m)
			} else {
				p.skipped = append(p.skipped, m)
			}
		}
		if p.req.Methods = fit; len(fit) == 0 {
			return fmt.Errorf("no method of preset %q can be kept to chosen IPs; choose another one, or leave the IPs on automatic", p.selection)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s.Method = range p.req.Methods {
		if err := h.checkIPsLocked(&s); err != nil {
			return err
		}
	}
	p.req.IranIP, p.req.KharejIP = s.IranIP, s.KharejIP
	return nil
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
		err = h.fitTrial(ctx, p)
	}
	return p, err
}

// fitTrial fits a checked plan to what both servers can do now, or refuses if
// one of them cannot run tests.
func (h *Hub) fitTrial(ctx context.Context, p *trialPlan) error {
	ids := [2]string{p.req.Iran, p.req.Kharej}
	var hosts [2]control.HostMetrics
	var errs [2]error
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() { hosts[i], errs[i] = h.askHost(ctx, id) })
	}
	wg.Wait()
	var old []string
	for i, id := range ids {
		switch {
		case errs[i] == nil && !canTest(hosts[i].Caps):
			old = append(old, h.nodeName(id))
		case errs[i] != nil && !errors.Is(errs[i], ErrOffline): // that one names the server
			errs[i] = fmt.Errorf("%s %w: %v", h.nodeName(id), errSilent, errs[i])
		}
	}
	if len(old) > 0 {
		return fmt.Errorf("%s: %w", strings.Join(old, " and "), errOldServer)
	}
	if err := errors.Join(errs[:]...); err != nil {
		return err
	}

	p.notes = []string{}
	if len(p.skipped) > 0 {
		p.notes = append(p.notes, "Skipped, cannot be kept to chosen IPs: "+strings.Join(p.skipped, ", ")+".")
	}
	p.concurrency = p.req.Concurrency
	if p.concurrency == 0 {
		p.concurrency = autoConcurrency(hosts[0], hosts[1])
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
	return nil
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
	plan := p.settings.Plan
	// Both directions. Few methods need the settling time, and rarely all of it.
	speed := 2 * (plan.RampMS + plan.WindowMS + plan.SettleMS/10 + plan.StageMS*len(plan.Streams))
	pass := func(n, workers int) (ms int) {
		if n == 0 {
			return 0
		}
		return speed*n + 2000*n + 1000*((probe*n+workers-1)/workers)
	}
	addons := 0
	for _, name := range p.req.Methods {
		if isAddonMethod(name) {
			addons++
		}
	}
	confirm := min(p.settings.Confirm, len(p.req.Methods))
	ms := pass(len(p.req.Methods), p.concurrency) + 30000*addons + pass(confirm, min(p.concurrency, confirm))
	return (ms + 999) / 1000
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

// fetchHost asks a server for its metrics, or reuses an answer of the same
// session that is at most 15 s old, and notes whether it can run tests.
// Servers older than ActMetrics report none.
func (h *Hub) fetchHost(ctx context.Context, id string) (control.HostMetrics, error) {
	c, err := h.connOf(id)
	if err != nil {
		return control.HostMetrics{}, err
	}
	h.hostMu.Lock()
	old, ok := h.hosts[id]
	h.hostMu.Unlock()
	if ok && old.conn == c && time.Since(old.at) < hostInfoFresh {
		return old.host, nil
	}
	// Longer than the latency probes of a poll that is under way there.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	same := func(now *conn) error {
		if now != c {
			return errOtherSession // its answer would be noted for the wrong one
		}
		return nil
	}
	r, err := h.callOn(ctx, same, h.opt.OpTimeout, id, "", control.ActMetrics, control.MetricsRequest{})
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
	able := canTest(m.Host.Caps)
	c.canTest.Store(&able)
	h.settleNodeUpdate(id, c)
	h.hostMu.Lock()
	h.hosts[id] = hostInfo{conn: c, at: time.Now(), host: m.Host}
	h.hostMu.Unlock()
	return m.Host, nil
}
