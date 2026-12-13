// Group support: turning a catalog group into a runnable supervisor, and
// keeping the member tunnels bound to loopback so the group owns the entry.
package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/group"
)

// GroupRunDir holds the published status of every running group, so the CLI and
// the panel can read live member health without talking to the agent.
var GroupRunDir = "/run/meshgate"

// DefaultGroupProbeEvery is the active probe interval when a group does not set
// one. Long enough not to hammer the tunnels, short enough to notice death.
const DefaultGroupProbeEvery = 15 * time.Second

// DefaultGroupReconcile is how often the agent re-reads the store so a group
// added from the CLI or the panel starts without restarting the agent.
const DefaultGroupReconcile = 10 * time.Second

// GroupStatusFile is where a group's live status is written.
func GroupStatusFile(name string) string {
	return filepath.Join(GroupRunDir, "group-"+name+".json")
}

// GroupStatus is the published view of one running group.
type GroupStatus struct {
	Name    string         `json:"name"`
	Port    int            `json:"port"`
	Policy  string         `json:"policy"`
	Healthy int            `json:"healthy"`
	Open    int64          `json:"open"`
	Members []group.Status `json:"members"`
	At      time.Time      `json:"at"`
	Error   string         `json:"error,omitempty"`
}

// BuildGroupConfig turns a stored group into a runnable configuration.
//
// Member health is wired to the tunnel layer: L4Links reports whether the
// Kharej peer currently holds an authenticated connection, which is the only
// signal that distinguishes "server unreachable" from "the local listener is
// still accepting".
func BuildGroupConfig(g catalog.Group) (group.Config, error) {
	return BuildGroupConfigWith(g, false)
}

// BuildGroupConfigWith is BuildGroupConfig with the tunnel-health wiring made
// optional. ignoreLinkProbe exists for debugging a group on a workstation where
// the member tunnels are not running under systemd; production must not use it,
// because without the peer check a dead location looks healthy.
func BuildGroupConfigWith(g catalog.Group, ignoreLinkProbe bool) (group.Config, error) {
	policy, ok := catalog.NormalizeGroupPolicy(g.Policy)
	if !ok {
		return group.Config{}, fmt.Errorf("group %q has an unknown policy %q", g.Name, g.Policy)
	}
	members := make([]group.Member, 0, len(g.Members))
	for _, m := range g.Members {
		if m.Local < 1 {
			return group.Config{}, fmt.Errorf("group %q member %q has no local port; run the installer or re-add the group", g.Name, m.Tunnel)
		}
		members = append(members, group.Member{
			Name:   m.Tunnel,
			Addr:   fmt.Sprintf("127.0.0.1:%d", m.Local),
			Weight: m.Weight,
		})
	}
	probeEvery := DefaultGroupProbeEvery
	switch {
	case g.ProbeSeconds < 0:
		probeEvery = 0
	case g.ProbeSeconds > 0:
		probeEvery = time.Duration(g.ProbeSeconds) * time.Second
	}
	cfg := group.Config{
		Name:              g.Name,
		Listen:            fmt.Sprintf(":%d", g.Port),
		Policy:            group.Policy(policy),
		Members:           members,
		SendProxyProtocol: g.ProxyProtocol,
		ProbeEvery:        probeEvery,
		Logf:              log.Printf,
	}
	if !ignoreLinkProbe {
		cfg.LinkProbe = func(name string) (bool, string) {
			if L4Links(name) > 0 {
				return true, ""
			}
			return false, "no authenticated peer"
		}
	}
	if g.IdleSeconds > 0 {
		cfg.IdleTimeout = time.Duration(g.IdleSeconds) * time.Second
	}
	return cfg, nil
}

// CreateGroup validates and stores a group, then makes each member tunnel serve
// it: the member forwards its loopback port to the target and stops listening on
// every interface, so the group's port is the only way in.
func CreateGroup(st *catalog.Store, g *catalog.Group) error {
	return createGroupWith(st, g, Apply)
}

// createGroupWith is CreateGroup with the restart step injected, so the
// configuration rewrite can be tested without systemd.
func createGroupWith(st *catalog.Store, g *catalog.Group, apply func(catalog.TunnelConfig) error) error {
	if err := catalog.NormalizeGroup(g, st.Tunnels, st.Groups); err != nil {
		return err
	}
	// Write every member's new configuration and the group itself before
	// restarting anything. A restart that fails must not leave the store holding
	// half a group: the configuration is the durable part, and `meshgate up`
	// finishes the job.
	for _, m := range g.Members {
		var tc catalog.TunnelConfig
		var found bool
		for _, t := range st.Tunnels {
			if t.Name == m.Tunnel {
				tc, found = t, true
				break
			}
		}
		if !found {
			return fmt.Errorf("member tunnel %q vanished", m.Tunnel)
		}
		updated := g.MemberTunnel(tc, m)
		if err := Save(st, &updated); err != nil {
			return err
		}
	}
	if err := st.UpsertGroup(*g); err != nil {
		return err
	}
	if apply == nil {
		return nil
	}
	var failed []string
	for _, m := range g.Members {
		for _, t := range st.Tunnels {
			if t.Name != m.Tunnel {
				continue
			}
			if err := apply(t); err != nil {
				failed = append(failed, fmt.Sprintf("%s: %v", m.Tunnel, err))
			}
			break
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("group %q saved, but %d member tunnel(s) did not restart: %s (run `meshgate up <name>` once the units are installed)",
			g.Name, len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// RemoveGroup drops a group and restores its member tunnels to a standalone
// configuration, so they keep working after the group is gone.
func RemoveGroup(st *catalog.Store, name string) error {
	return removeGroupWith(st, name, Apply)
}

// removeGroupWith is RemoveGroup with the restart step injected.
func removeGroupWith(st *catalog.Store, name string, apply func(catalog.TunnelConfig) error) error {
	g, ok := st.FindGroup(name)
	if !ok {
		return fmt.Errorf("group %q not found", name)
	}
	var toApply []catalog.TunnelConfig
	for _, m := range g.Members {
		for _, t := range st.Tunnels {
			if t.Name != m.Tunnel {
				continue
			}
			restored := t
			restored.ForwardHost = ""
			restored.Ports = []string{fmt.Sprintf("%d=%d", m.Local, m.Target)}
			if err := Save(st, &restored); err != nil {
				return err
			}
			toApply = append(toApply, restored)
			break
		}
	}
	if err := st.DeleteGroup(name); err != nil {
		return err
	}
	if apply != nil {
		for _, tc := range toApply {
			if err := apply(tc); err != nil {
				return fmt.Errorf("group removed, but tunnel %q did not restart: %w", tc.Name, err)
			}
		}
	}
	return nil
}

// GroupSupervisor owns every running group listener in one process.
type GroupSupervisor struct {
	storeDir string

	// IgnoreLinkProbe disables the peer-health input. Debugging only.
	IgnoreLinkProbe bool

	mu      sync.Mutex
	runners map[string]*runningGroup
	ctx     context.Context
}

// runningGroup pairs a live runner with the config it was built from.
type runningGroup struct {
	runner *group.Runner
	group  catalog.Group
}

// NewGroupSupervisor prepares a supervisor bound to a store directory.
func NewGroupSupervisor(ctx context.Context, storeDir string) *GroupSupervisor {
	return &GroupSupervisor{
		storeDir: storeDir,
		runners:  make(map[string]*runningGroup),
		ctx:      ctx,
	}
}

// Reload reconciles the running groups with the stored state: new groups start,
// removed ones stop, and a changed group restarts so its listener picks up the
// new port or policy.
func (s *GroupSupervisor) Reload() error {
	st, err := catalog.LoadStore(s.storeDir)
	if err != nil {
		return err
	}
	want := make(map[string]catalog.Group, len(st.Groups))
	for _, g := range st.Groups {
		want[g.Name] = g
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Stop groups that are gone.
	for name, rg := range s.runners {
		if _, keep := want[name]; !keep {
			_ = rg.runner.Close()
			delete(s.runners, name)
			_ = os.Remove(GroupStatusFile(name))
			log.Printf("group %s: stopped", name)
		}
	}
	// Start new groups and restart changed ones.
	for name, g := range want {
		if rg, running := s.runners[name]; running && rg.group.Port == g.Port && rg.group.Policy == g.Policy && sameMembers(rg.group, g) {
			rg.group = g
			continue
		}
		if rg, running := s.runners[name]; running {
			_ = rg.runner.Close()
			delete(s.runners, name)
		}
		cfg, err := BuildGroupConfigWith(g, s.IgnoreLinkProbe)
		if err != nil {
			log.Printf("group %s: %v", name, err)
			s.publishError(g, err)
			continue
		}
		r, err := group.Start(s.ctx, cfg)
		if err != nil {
			log.Printf("group %s: %v", name, err)
			s.publishError(g, err)
			continue
		}
		s.runners[name] = &runningGroup{runner: r, group: g}
		log.Printf("group %s: serving %s on port %d (%s)", name, cfg.Members[0].Addr, g.Port, g.Policy)
	}
	return nil
}

func (s *GroupSupervisor) publishError(g catalog.Group, err error) {
	_ = writeGroupStatus(GroupStatus{
		Name: g.Name, Port: g.Port, Policy: g.Policy,
		At: time.Now(), Error: err.Error(),
	})
}

// Publish writes every running group's status for the CLI and the panel.
func (s *GroupSupervisor) Publish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rg := range s.runners {
		st := rg.runner.Stats()
		_ = writeGroupStatus(GroupStatus{
			Name:    st.Name,
			Port:    rg.group.Port,
			Policy:  string(st.Policy),
			Healthy: st.Healthy,
			Open:    st.Open,
			Members: st.Members,
			At:      time.Now(),
		})
	}
}

// Run reloads on a timer so a group added from the CLI or the panel starts
// without restarting the agent.
func (s *GroupSupervisor) Run(every time.Duration) {
	if every <= 0 {
		every = 10 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Reload(); err != nil {
			log.Printf("group reload: %v", err)
		}
		s.Publish()
		select {
		case <-s.ctx.Done():
			s.CloseAll()
			return
		case <-t.C:
		}
	}
}

// sameMembers reports whether two stored groups serve the same members on the
// same ports, so an unchanged group is not needlessly restarted.
func sameMembers(a, b catalog.Group) bool {
	if len(a.Members) != len(b.Members) {
		return false
	}
	for i := range a.Members {
		if a.Members[i] != b.Members[i] {
			return false
		}
	}
	return true
}

// CloseAll stops every runner.
func (s *GroupSupervisor) CloseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, rg := range s.runners {
		_ = rg.runner.Close()
		delete(s.runners, name)
	}
}

// writeGroupStatus publishes one group's status atomically.
func writeGroupStatus(st GroupStatus) error {
	if err := os.MkdirAll(GroupRunDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(GroupRunDir, ".group-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, GroupStatusFile(st.Name))
}

// ReadGroupStatus loads the published status of one group.
func ReadGroupStatus(name string) (GroupStatus, error) {
	b, err := os.ReadFile(GroupStatusFile(name))
	if err != nil {
		return GroupStatus{}, err
	}
	var st GroupStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return GroupStatus{}, fmt.Errorf("%s is corrupt: %w", GroupStatusFile(name), err)
	}
	return st, nil
}

// ReadAllGroupStatus returns every published group status, sorted by name.
func ReadAllGroupStatus() []GroupStatus {
	entries, err := filepath.Glob(filepath.Join(GroupRunDir, "group-*.json"))
	if err != nil {
		return nil
	}
	out := make([]GroupStatus, 0, len(entries))
	for _, e := range entries {
		b, err := os.ReadFile(e)
		if err != nil {
			continue
		}
		var st GroupStatus
		if json.Unmarshal(b, &st) == nil {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
