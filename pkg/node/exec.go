package node

import (
	"context"
	"crypto/hmac"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hostip"
	"meshgate/pkg/tunnel"
)

// TunnelExecutor runs operations against this server's real MeshGate store and
// systemd units, exactly as the local panel would.
type TunnelExecutor struct {
	StoreDir string
	mu       sync.Mutex // one change at a time
	init     sync.Once

	// Probes and speed tests by tunnel (see track and fence).
	workMu   sync.Mutex
	works    map[string]map[*work]bool
	removing map[string]bool

	liveMu sync.Mutex
	live   map[string]*liveSpeed
}

// store reads the store file. The first read may create it, so it finishes
// before any other; after that reads may run next to a change, because the
// file is replaced atomically.
func (e *TunnelExecutor) store() (*catalog.Store, error) {
	e.init.Do(func() { _, _ = catalog.LoadStore(e.StoreDir) })
	return catalog.LoadStore(e.StoreDir)
}

// defaultLocalIP mirrors the panel's choice: kernel tunnels bind the interface
// address; L4/reverse/carrier tunnels advertise the public IPv4 behind 1:1 NAT.
func defaultLocalIP(tc catalog.TunnelConfig) string {
	loc := hostip.Local4()
	if m, ok := catalog.LookupMethod(tc.Method); ok && (m.L4() || tc.Reverse || tc.Carrier || m.StreamStealth()) {
		if ip := net.ParseIP(loc); ip == nil || ip.IsPrivate() {
			if pub := hostip.Public4(); pub != "" {
				return pub
			}
		}
	}
	return loc
}

func (e *TunnelExecutor) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if tc.Role != "iran" {
		return control.TunnelResult{}, fmt.Errorf("create is only used for the iran side, got role %q", tc.Role)
	}
	if strings.TrimSpace(tc.LocalIP) == "" {
		tc.LocalIP = defaultLocalIP(tc)
	}
	if tc.MTU == 0 && !tc.InterfaceLess() {
		if m, ok := catalog.LookupMethod(tc.Method); ok && !m.L4() {
			if underlay, detected := tunnel.DetectUnderlayMTU(tc.LocalIP, tc.RemoteIP); detected && underlay < 1500 {
				tc.MTU = tunnel.DefaultMTUForConfig(tc, m, underlay)
			}
		}
	}
	st, err := e.store()
	if err != nil {
		return control.TunnelResult{}, err
	}
	if err := tunnel.Create(st, &tc); err != nil {
		return control.TunnelResult{}, err
	}
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		return control.TunnelResult{}, err
	}
	res := control.TunnelResult{Name: tc.Name, Link: link, Started: true}
	started := time.Now()
	if err := tunnel.Apply(tc); err != nil {
		res.Started, res.StartError = false, startFailure(tc, err, started)
	}
	return res, nil
}

func (e *TunnelExecutor) Import(p control.ImportPayload) (control.TunnelResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tc, err := catalog.DecodeSetupLink(p.Link)
	if err != nil {
		return control.TunnelResult{}, err
	}
	if p.RemoteIP != "" {
		if net.ParseIP(p.RemoteIP) == nil {
			return control.TunnelResult{}, fmt.Errorf("invalid peer address %q", p.RemoteIP)
		}
		tc.RemoteIP = p.RemoteIP
	}
	if p.Name != "" {
		tc.Name = p.Name
	}
	st, err := e.store()
	if err != nil {
		return control.TunnelResult{}, err
	}
	if err := tunnel.Import(st, &tc); err != nil {
		return control.TunnelResult{}, err
	}
	res := control.TunnelResult{Name: tc.Name, Started: true}
	started := time.Now()
	if err := tunnel.Apply(tc); err != nil {
		res.Started, res.StartError = false, startFailure(tc, err, started)
	}
	return res, nil
}

func (e *TunnelExecutor) find(name string) (*catalog.Store, catalog.TunnelConfig, error) {
	st, err := e.store()
	if err != nil {
		return nil, catalog.TunnelConfig{}, err
	}
	tc, ok := st.Find(name)
	if !ok {
		return st, tc, fmt.Errorf("tunnel %q not found on this server", name)
	}
	return st, tc, nil
}

func (e *TunnelExecutor) Start(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, tc, err := e.find(name)
	if err != nil {
		return err
	}
	return tunnel.Apply(tc)
}

func (e *TunnelExecutor) Stop(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, tc, err := e.find(name)
	if err != nil {
		return err
	}
	return tunnel.Stop(tc)
}

// Remove deletes a tunnel; a tunnel that is already gone counts as removed.
// Probes and speed tests on it end first, and its probe responder with them.
func (e *TunnelExecutor) Remove(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.fence(name)()
	e.dropLive(name)
	st, tc, err := e.find(name)
	if err != nil {
		if st != nil {
			return nil
		}
		return err
	}
	key := probeKey(tc)
	stopResponders(func(r *responder) bool { return hmac.Equal(r.key, key) })
	if err := tunnel.Remove(st, name); err != nil {
		return err
	}
	// Drop the add-on's rendered configs too: they hold keys derived from the
	// removed tunnel's secret (rotation must leave nothing behind).
	return addon.RemoveRun(filepath.Join(e.StoreDir, "addons"), name)
}

// UsedSubnets reports every 10.77.N subnet this server must not reuse: all
// tunnels kept in its store (even stopped ones) plus any 10.77.N address
// already assigned to an interface by MeshGate, c-tunnel or another tool.
func (e *TunnelExecutor) UsedSubnets() ([]int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.store()
	if err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, tc := range st.Tunnels {
		if tc.Index > 0 {
			used[tc.Index] = true
		}
	}
	for _, n := range tunnel.HostSubnetIndices() {
		used[n] = true
	}
	out := make([]int, 0, len(used))
	for n := range used {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

func (e *TunnelExecutor) Status(name string) ([]control.TunnelStatus, error) {
	st, err := e.store()
	if err != nil {
		return nil, err
	}
	var tcs []catalog.TunnelConfig
	for _, tc := range st.Tunnels {
		if name == "" || tc.Name == name {
			tcs = append(tcs, tc)
		}
	}
	if name != "" && len(tcs) == 0 {
		return nil, fmt.Errorf("tunnel %q not found on this server", name)
	}
	states := tunnel.GetStatuses(tcs)
	out := make([]control.TunnelStatus, len(tcs))
	for i, tc := range tcs {
		s := states[i]
		out[i] = control.TunnelStatus{Name: tc.Name, Method: tc.Method, Role: tc.Role, Service: s.Service,
			LinkUp: s.LinkUp, Up: s.Up(), RxBytes: s.RxBytes, TxBytes: s.TxBytes,
			BackupMethod: tc.BackupMethod, Peers: append([]string{tc.RemoteIP}, tc.RemoteAlternates...)}
	}
	return out, nil
}

func (e *TunnelExecutor) Test(ctx context.Context, name string) (control.TestResult, error) {
	ctx, end, err := e.track(ctx, name)
	if err != nil {
		return control.TestResult{}, err
	}
	defer end()
	_, tc, err := e.find(name)
	if err != nil {
		return control.TestResult{}, err
	}
	res := control.TestResult{Name: name}
	s := tunnel.GetStatus(tc)
	if isAddon(tc) {
		return testAddon(ctx, tc, s.Service), nil
	}
	if !s.Up() {
		res.Detail = fmt.Sprintf("service %s, link up %v", s.Service, s.LinkUp)
		return res, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !tunnel.VerifiedPeer(tc, s) {
			res.Detail = "peer not reachable through the tunnel yet"
			return
		}
		p := tunnel.MeasurePing(tc)
		res.OK, res.RTTms, res.Loss = true, p.RTTMs, p.LossPct
	}()
	select {
	case <-done:
		return res, nil
	case <-ctx.Done():
		return control.TestResult{Name: name, Detail: "test timed out"}, nil
	}
}
