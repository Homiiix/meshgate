package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"meshgate/pkg/hub"
)

// ---- groups ---------------------------------------------------------------

func printGroups(s *apiState) {
	if len(s.Groups) == 0 {
		fmt.Println("No groups. Create one: meshgate-hub group create NAME -iran SERVER -port N -members TUNNEL:PORT,...")
		return
	}
	t := &table{}
	t.row("GROUP", "IRAN SERVER", "PORT", "POLICY", "MEMBERS", "STATE")
	for _, g := range s.Groups {
		t.rowc([]string{g.Name, s.nodeName(g.Iran), strconv.Itoa(g.Port), g.Policy, members(s, g.Members), g.State},
			[]func(string) string{nil, nil, nil, nil, nil, stateColor(g.State)})
	}
	t.print(os.Stdout)
	for _, g := range s.Groups {
		if g.LastError != "" {
			fmt.Printf("  %s %s: %s\n", red("!"), g.Name, g.LastError)
		}
	}
}

func members(s *apiState, ms []hub.GroupMemberSpec) string {
	var out []string
	for _, m := range ms {
		x := fmt.Sprintf("%s:%d", s.pairName(m.Pair), m.Target)
		if m.Weight > 0 {
			x += ":" + strconv.Itoa(m.Weight)
		}
		out = append(out, x)
	}
	return strings.Join(out, ",")
}

// parseMembers reads TUNNEL:PORT[:WEIGHT],...
func parseMembers(s *apiState, v string) ([]hub.GroupMemberSpec, error) {
	var out []hub.GroupMemberSpec
	for _, item := range splitList(v) {
		f := strings.Split(item, ":")
		if len(f) < 2 || len(f) > 3 {
			return nil, fmt.Errorf("member %q: write TUNNEL:PORT or TUNNEL:PORT:WEIGHT", item)
		}
		p, err := s.pair(f[0])
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("member %q: bad port %q", item, f[1])
		}
		m := hub.GroupMemberSpec{Pair: p.ID, Target: port}
		if len(f) == 3 {
			if m.Weight, err = strconv.Atoi(f[2]); err != nil {
				return nil, fmt.Errorf("member %q: bad weight %q", item, f[2])
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func cmdGroups(o *opts, args []string) error {
	if _, err := parse(flags(o, "groups", "groups"), args, 0, 0); err != nil {
		return err
	}
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(s.Groups)
	}
	printGroups(s)
	return nil
}

func cmdGroup(o *opts, sub string, args []string) error {
	c := newClient(o.dir)
	switch sub {
	case "", "list", "ls":
		return cmdGroups(o, args)
	case "show", "status", "info":
		if _, err := parse(flags(o, "group show", "group show GROUP"), args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		g, err := s.group(args[0])
		if err != nil {
			return err
		}
		var live json.RawMessage
		lerr := c.do("GET", "/api/groups/"+url.PathEscape(g.ID)+"/status", nil, &live, 30*time.Second)
		if o.json {
			return printJSON(map[string]any{"group": g, "live": live})
		}
		kv("Group", bold(g.Name))
		kv("ID", g.ID)
		kv("Iran server", s.nodeName(g.Iran))
		kv("Port", strconv.Itoa(g.Port))
		kv("Policy", g.Policy)
		kv("State", stateColor(g.State)(g.State))
		if g.LastError != "" {
			kv("Problem", red(g.LastError))
		}
		fmt.Println()
		var st struct {
			Healthy int   `json:"healthy"`
			Open    int64 `json:"open"`
			Members []struct {
				Name        string `json:"name"`
				Up          bool   `json:"up"`
				Connections int64  `json:"connections"`
				LastErr     string `json:"last_err"`
			} `json:"members"`
			Error string `json:"error"`
		}
		liveOK := lerr == nil && json.Unmarshal(live, &st) == nil
		t := &table{}
		t.row("MEMBER", "TARGET PORT", "WEIGHT", "HEALTH", "CONNECTIONS", "LAST ERROR")
		for _, m := range g.Members {
			name := s.pairName(m.Pair)
			health, conns, lastErr := "?", "–", ""
			if liveOK {
				for _, lm := range st.Members {
					if lm.Name == name || strings.HasPrefix(lm.Name, name) {
						health = map[bool]string{true: "up", false: "down"}[lm.Up]
						conns, lastErr = strconv.FormatInt(lm.Connections, 10), lm.LastErr
					}
				}
			}
			w := "–"
			if m.Weight > 0 {
				w = strconv.Itoa(m.Weight)
			}
			t.rowc([]string{name, strconv.Itoa(m.Target), w, health, conns, lastErr},
				[]func(string) string{nil, nil, nil, map[string]func(string) string{"up": green, "down": red}[health]})
		}
		t.print(os.Stdout)
		switch {
		case lerr != nil:
			fmt.Printf("\n%s live status unavailable: %v\n", yellow("!"), lerr)
		case st.Error != "":
			fmt.Printf("\n%s %s\n", red("!"), st.Error)
		default:
			fmt.Printf("\n%d of %d members working, %d open connections.\n", st.Healthy, len(st.Members), st.Open)
		}
		return nil
	case "create", "add", "new", "edit", "set":
		return groupPut(c, o, sub, args)
	case "remove", "rm", "delete":
		fs := flags(o, "group remove", "group remove GROUP [-force] [-yes]")
		force := fs.Bool("force", false, "forget it in the hub even if the server cannot remove it")
		if _, err := parse(fs, args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		g, err := s.group(args[0])
		if err != nil {
			return err
		}
		if !confirm(o, fmt.Sprintf("Remove group %s? Its tunnels stay.", g.Name)) {
			return errQuiet
		}
		path := "/api/groups/" + url.PathEscape(g.ID)
		if *force {
			path += "?force=1"
		}
		if err := c.do("DELETE", path, nil, nil, 3*time.Minute); err != nil {
			return err
		}
		fmt.Printf("%s Removed group %s.\n", green("✓"), g.Name)
		return nil
	}
	return usageErr("group show|create|edit|remove ...  (meshgate-hub help)")
}

func groupPut(c *client, o *opts, sub string, args []string) error {
	create := sub == "create" || sub == "add" || sub == "new"
	usage := "group create NAME -iran SERVER -port N -members TUNNEL:PORT[:WEIGHT],... [-policy failover|balance|sticky] [-no-wait]"
	if !create {
		usage = "group edit GROUP [-name N] [-iran S] [-port N] [-members ...] [-policy P] [-no-wait]"
	}
	fs := flags(o, "group "+sub, usage)
	name := fs.String("name", "", "group name (1-10 characters)")
	iran := fs.String("iran", "", "Iran server the group listens on")
	port := fs.Int("port", 0, "port clients connect to on the Iran server")
	mem := fs.String("members", "", "TUNNEL:PORT[:WEIGHT],... (PORT: the port on the far side)")
	policy := fs.String("policy", "", "failover (default), balance or sticky")
	noWait := fs.Bool("no-wait", false, "return at once")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var spec hub.GroupSpec
	path, method := "/api/groups", "POST"
	if create {
		spec.Name = pos[0]
		if *iran == "" || *port == 0 || *mem == "" {
			return usageErr(usage)
		}
	} else {
		g, err := s.group(pos[0])
		if err != nil {
			return err
		}
		spec = g.GroupSpec
		path, method = "/api/groups/"+url.PathEscape(g.ID), "PUT"
	}
	if set["name"] {
		spec.Name = *name
	}
	if set["iran"] {
		n, err := s.node(*iran)
		if err != nil {
			return err
		}
		spec.Iran = n.ID
	}
	if set["port"] {
		spec.Port = *port
	}
	if set["members"] {
		if spec.Members, err = parseMembers(s, *mem); err != nil {
			return err
		}
	}
	if set["policy"] {
		spec.Policy = *policy
	}
	if !*noWait {
		path += "?wait=1"
	}
	var out hub.Group
	if err := c.do(method, path, spec, &out, 0); err != nil {
		return err
	}
	if o.json {
		return printJSON(out)
	}
	if *noWait {
		fmt.Println("Applying; follow it with: meshgate-hub group show " + out.Name)
		return nil
	}
	if out.LastError != "" || out.State == "failed" {
		fmt.Printf("%s Group %s: %s\n", red("✗"), out.Name, orDash(out.LastError))
		return errQuiet
	}
	fmt.Printf("%s Group %s listens on port %d of %s (%s, %d members).\n", green("✓"), out.Name, out.Port, s.nodeName(out.Iran), out.Policy, len(out.Members))
	return nil
}

// ---- live -----------------------------------------------------------------

type liveView struct {
	Range string `json:"range"`
	Pairs []struct {
		ID           string  `json:"id"`
		Name         string  `json:"name"`
		Method       string  `json:"method"`
		Active       string  `json:"active_method"`
		OnBackup     bool    `json:"on_backup"`
		State        string  `json:"state"`
		Up           bool    `json:"up"`
		RxMbps       float32 `json:"rx_mbps"`
		TxMbps       float32 `json:"tx_mbps"`
		UsedRx       uint64  `json:"used_rx"`
		UsedTx       uint64  `json:"used_tx"`
		RTT          float32 `json:"rtt"`
		Loss         float32 `json:"loss"`
		UptimeSec    uint64  `json:"uptime_sec"`
		TrafficKnown bool    `json:"traffic_known"`
	} `json:"pairs"`
	Nodes []struct {
		Name      string  `json:"name"`
		Online    bool    `json:"online"`
		Error     string  `json:"error"`
		HasHost   bool    `json:"has_host"`
		CPU       float32 `json:"cpu"`
		Cores     int     `json:"cores"`
		MemUsed   uint64  `json:"mem_used"`
		MemTotal  uint64  `json:"mem_total"`
		DiskUsed  uint64  `json:"disk_used"`
		DiskTotal uint64  `json:"disk_total"`
		Load1     float32 `json:"load1"`
		UptimeSec int64   `json:"uptime_sec"`
		RxMbps    float32 `json:"rx_mbps"`
		TxMbps    float32 `json:"tx_mbps"`
	} `json:"nodes"`
}

func pct(used, total uint64) string {
	if total == 0 {
		return "–"
	}
	return fmt.Sprintf("%.0f%%", float64(used)*100/float64(total))
}

func printLive(v *liveView) {
	if len(v.Pairs) > 0 {
		t := &table{}
		t.row("TUNNEL", "METHOD", "STATE", "IN MBPS", "OUT MBPS", "RTT", "LOSS", "USED ("+v.Range+")", "UP FOR")
		for _, p := range v.Pairs {
			m := p.Method
			if p.OnBackup && p.Active != "" {
				m = p.Active + " (backup)"
			}
			st := p.State
			if st == hub.StateHealthy && !p.Up {
				st = "down"
			}
			rt, loss := "–", "–"
			if p.RTT >= 0 {
				rt = fmt.Sprintf("%.0f ms", p.RTT)
			}
			if p.Loss >= 0 {
				loss = fmt.Sprintf("%.0f%%", p.Loss)
			}
			t.rowc([]string{p.Name, m, st, mbps(p.RxMbps), mbps(p.TxMbps), rt, loss, bytesHuman(p.UsedRx + p.UsedTx), dur(p.UptimeSec)},
				[]func(string) string{nil, nil, stateColor(st)})
		}
		t.print(os.Stdout)
		fmt.Println()
	}
	t := &table{}
	t.row("SERVER", "STATUS", "CPU", "MEMORY", "DISK", "LOAD", "IN MBPS", "OUT MBPS", "UP FOR")
	for _, n := range v.Nodes {
		st := map[bool]string{true: "online", false: "offline"}[n.Online]
		cpu, mem, disk, load := "–", "–", "–", "–"
		if n.HasHost {
			cpu = fmt.Sprintf("%.0f%% of %d", n.CPU, n.Cores)
			mem = pct(n.MemUsed, n.MemTotal) + " of " + bytesHuman(n.MemTotal)
			disk = pct(n.DiskUsed, n.DiskTotal)
			load = fmt.Sprintf("%.2f", n.Load1)
		}
		t.rowc([]string{n.Name, st, cpu, mem, disk, load, mbps(n.RxMbps), mbps(n.TxMbps), dur(uint64(max(n.UptimeSec, 0)))},
			[]func(string) string{nil, stateColor(st)})
	}
	t.print(os.Stdout)
}

func cmdLive(o *opts, args []string) error {
	fs := flags(o, "live", "live [-watch] [-range 15m|1h|6h|24h] [-every 5]")
	watch := fs.Bool("watch", false, "refresh until Ctrl-C")
	rng := fs.String("range", "15m", "traffic window: 15m, 1h, 6h or 24h")
	every := fs.Int("every", 5, "seconds between refreshes with -watch")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	c := newClient(o.dir)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fetch := func() (*liveView, json.RawMessage, error) {
		var v liveView
		var raw json.RawMessage
		if err := c.do("GET", "/api/live?range="+url.QueryEscape(*rng), nil, &raw, 30*time.Second); err != nil {
			return nil, nil, err
		}
		return &v, raw, json.Unmarshal(raw, &v)
	}
	// The hub samples quickly only while someone watches, and a rate needs
	// two samples: right after a quiet period, wait briefly for them.
	v, raw, err := fetch()
	for i := 0; err == nil && !*watch && !v.hasRates() && i < 5; i++ {
		if i == 0 && !o.json {
			fmt.Fprintln(os.Stderr, gray("Collecting live samples…"))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(3 * time.Second):
		}
		v, raw, err = fetch()
	}
	for {
		if err != nil {
			return err
		}
		if o.json {
			_, err := os.Stdout.Write(append(raw, '\n'))
			return err
		}
		if *watch {
			fmt.Print("\033[H\033[2J")
			fmt.Printf("%s  %s  (every %ds, Ctrl-C to quit)\n\n", bold("MeshGate live"), time.Now().Format("15:04:05"), *every)
		}
		printLive(v)
		if !*watch {
			return nil
		}
		select {
		case <-ctx.Done():
			fmt.Println()
			return nil
		case <-time.After(time.Duration(max(*every, 1)) * time.Second):
		}
		v, raw, err = fetch()
	}
}

// hasRates reports whether the hub had two samples to compute rates from.
func (v *liveView) hasRates() bool {
	for _, n := range v.Nodes {
		if n.Online && n.RxMbps >= 0 {
			return true
		}
	}
	for _, p := range v.Pairs {
		if p.TrafficKnown {
			return true
		}
	}
	return len(v.Nodes) == 0 && len(v.Pairs) == 0
}
