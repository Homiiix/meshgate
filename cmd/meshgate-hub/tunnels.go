package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"meshgate/pkg/hub"
)

// ---- tunnels --------------------------------------------------------------

func rtt(p pairInfo) string {
	if t := p.IranTest; t != nil && t.OK && t.RTTms > 0 {
		return fmt.Sprintf("%.0f ms", t.RTTms)
	}
	return "–"
}

func speed(sc *hub.SpeedCheck) string {
	if sc == nil || !sc.Measured {
		if sc != nil && sc.Error != "" {
			return "not measured"
		}
		return "–"
	}
	s := fmt.Sprintf("%.0f/%.0f", sc.UpMbps, sc.DownMbps)
	if sc.Slow {
		s += " slow"
	}
	return s
}

func methodLabel(p hub.PairSpec) string {
	if p.BackupMethod != "" {
		return p.Method + " (+" + p.BackupMethod + ")"
	}
	return p.Method
}

func printTunnels(s *apiState) {
	if len(s.Pairs) == 0 {
		fmt.Println("No tunnels yet. Create one: meshgate-hub tunnel create NAME -iran SERVER -kharej SERVER -method best")
		return
	}
	t := &table{}
	t.row("TUNNEL", "METHOD", "IRAN → KHAREJ", "PORTS", "STATE", "RTT", "MBPS UP/DOWN", "TESTED")
	for _, p := range s.Pairs {
		st := p.State
		if p.Testing {
			st = "testing"
		}
		tested := "–"
		if !p.TestedAt.IsZero() {
			tested = ago(p.TestedAt)
		}
		var sp func(string) string
		if p.Speed != nil && p.Speed.Slow {
			sp = yellow
		}
		t.rowc([]string{p.Name, methodLabel(p.PairSpec), s.nodeName(p.Iran) + " → " + s.nodeName(p.Kharej),
			orDash(strings.Join(p.Ports, ",")), st, rtt(p), speed(p.Speed), tested},
			[]func(string) string{nil, nil, nil, nil, stateColor(st), nil, sp})
	}
	t.print(os.Stdout)
	for _, p := range s.Pairs {
		if hasProblem(p) {
			fmt.Printf("  %s %s: %s\n", red("!"), p.Name, problem(p))
		}
	}
}

// hasProblem: the tunnel does not work, or it runs but the last change to it
// was not applied.
func hasProblem(p pairInfo) bool {
	return p.State == hub.StateFailed || p.State == hub.StateDegraded || (p.State == hub.StateHealthy && p.LastError != "")
}

// problem is the plain-language cause and next step of a failed tunnel.
func problem(p pairInfo) string {
	msg := p.LastError
	if p.Hint != "" {
		msg = p.Hint
	}
	if p.HintAction != "" {
		msg += " → " + p.HintAction
	}
	if msg == "" && p.IranTest != nil && !p.IranTest.OK {
		msg = p.IranTest.Detail
	}
	return orDash(msg)
}

func cmdTunnels(o *opts, args []string) error {
	if _, err := parse(flags(o, "tunnels", "tunnels"), args, 0, 0); err != nil {
		return err
	}
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(s.Pairs)
	}
	printTunnels(s)
	return nil
}

func showTunnel(s *apiState, p pairInfo) {
	st := p.State
	if p.Testing {
		st = "testing"
	}
	kv("Tunnel", bold(p.Name))
	kv("ID", p.ID)
	kv("Method", methodLabel(p.PairSpec))
	kv("Iran", fmt.Sprintf("%s  (tunnel %s)", withIP(s.nodeName(p.Iran), p.IranIP), orDash(p.IranTunnel)))
	kv("Kharej", fmt.Sprintf("%s  (tunnel %s)", withIP(s.nodeName(p.Kharej), p.KharejIP), orDash(p.KharejTunnel)))
	shown := p.PairSpec
	for _, g := range s.Groups {
		for _, m := range g.Members {
			if m.Pair == p.ID {
				shown.PortIP = "" // the group offers the port, on every IP
			}
		}
	}
	kv("Ports", portsOn(shown))
	kv("Profile", p.Profile)
	kv("State", stateColor(st)(st))
	if hasProblem(p) {
		kv("Problem", problem(p))
		if p.Hint != "" && p.LastError != "" && p.Hint != p.LastError {
			kv("Details", gray(p.LastError))
		}
	}
	if t := p.IranTest; t != nil {
		res := green("works")
		if !t.OK {
			res = red("failed") + " " + t.Detail
		}
		if t.RTTms > 0 {
			res += fmt.Sprintf(", %.1f ms, %.0f%% loss", t.RTTms, t.Loss)
		}
		kv("Last test", fmt.Sprintf("%s (%s)", res, ago(p.TestedAt)))
	}
	if p.TestError != "" {
		kv("Test", red(p.TestError))
	}
	if sc := p.Speed; sc != nil {
		line := speed(sc) + " Mbps (Iran→Kharej / Kharej→Iran)"
		if !sc.Measured {
			line = "not measured"
		}
		if sc.Error != "" {
			line += " – " + sc.Error
		}
		kv("Speed", line)
	}
	for _, g := range s.Groups {
		for _, m := range g.Members {
			if m.Pair == p.ID {
				kv("Group", fmt.Sprintf("%s (port %d → %d)", g.Name, g.Port, m.Target))
			}
		}
	}
	kv("Changed", fmt.Sprintf("%s (revision %d)", ago(p.Updated), p.Revision))
}

// reportPair prints the outcome of a waited change; a tunnel that does not
// end healthy (or stopped, when asked), or a change that was undone, is an
// error for the exit status.
func reportPair(s *apiState, p pairInfo, want string) error {
	fmt.Println()
	showTunnel(s, p)
	if p.State == want && !hasProblem(p) {
		return nil
	}
	return errQuiet
}

func pairPath(id, action string, wait bool) string {
	p := "/api/pairs/" + url.PathEscape(id)
	if action != "" {
		p += "/" + action
	}
	if wait {
		p += "?wait=1"
	}
	return p
}

func cmdTunnel(o *opts, sub string, args []string) error {
	c := newClient(o.dir)
	switch sub {
	case "", "list", "ls":
		return cmdTunnels(o, args)
	case "show", "info", "status":
		if _, err := parse(flags(o, "tunnel show", "tunnel show TUNNEL"), args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		p, err := s.pair(args[0])
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(p)
		}
		showTunnel(s, p)
		return nil
	case "create", "add", "new":
		return tunnelCreate(c, o, args)
	case "edit", "set":
		return tunnelEdit(c, o, args)
	case "test", "start", "stop", "redeploy", "deploy":
		usage := "tunnel " + sub + " TUNNEL [-no-wait]"
		fs := flags(o, "tunnel "+sub, usage)
		noWait := fs.Bool("no-wait", false, "return at once")
		if _, err := parse(fs, args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		p, err := s.pair(args[0])
		if err != nil {
			return err
		}
		action := map[string]string{"redeploy": "deploy"}[sub]
		if action == "" {
			action = sub
		}
		verb := map[string]string{"test": "Testing", "start": "Starting", "stop": "Stopping", "deploy": "Setting up"}[action]
		fmt.Printf("▸ %s %s (%s)...\n", verb, p.Name, p.Method)
		var out pairInfo
		if err := c.do("POST", pairPath(p.ID, action, !*noWait), nil, &out, 0); err != nil {
			return err
		}
		if o.json {
			return printJSON(out)
		}
		if *noWait {
			fmt.Println("Started; follow it with: meshgate-hub tunnel show " + p.Name)
			return nil
		}
		want := hub.StateHealthy
		if action == "stop" {
			want = hub.StateStopped
		}
		return reportPair(s, out, want)
	case "backup":
		fs := flags(o, "tunnel backup", "tunnel backup TUNNEL METHOD|none [-no-wait]")
		noWait := fs.Bool("no-wait", false, "return at once")
		if _, err := parse(fs, args, 2, 2); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		p, err := s.pair(args[0])
		if err != nil {
			return err
		}
		m := args[1]
		if strings.EqualFold(m, "none") || m == "-" {
			m = ""
		}
		if m != "" {
			mi, ok := s.method(p.Method)
			if ok && !contains(mi.Backups, m) {
				return fmt.Errorf("%s cannot back up %s; possible: %s", m, p.Method, orDash(strings.Join(mi.Backups, ", ")))
			}
		}
		var out pairInfo
		if err := c.do("PUT", pairPath(p.ID, "backup", !*noWait), map[string]string{"backup_method": m}, &out, 0); err != nil {
			return err
		}
		if o.json {
			return printJSON(out)
		}
		if *noWait {
			fmt.Println("Applying; follow it with: meshgate-hub tunnel show " + p.Name)
			return nil
		}
		return reportPair(s, out, hub.StateHealthy)
	case "remove", "rm", "delete":
		fs := flags(o, "tunnel remove", "tunnel remove TUNNEL [-force] [-yes]")
		force := fs.Bool("force", false, "forget it in the hub even if a server cannot remove it")
		if _, err := parse(fs, args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		p, err := s.pair(args[0])
		if err != nil {
			return err
		}
		if !confirm(o, fmt.Sprintf("Remove tunnel %s from both servers?", p.Name)) {
			return errQuiet
		}
		path := pairPath(p.ID, "", false)
		if *force {
			path += "?force=1"
		}
		if err := c.do("DELETE", path, nil, nil, 3*time.Minute); err != nil {
			if !*force {
				return fmt.Errorf("%v\n  (if a server is gone for good: meshgate-hub tunnel remove %s -force)", err, p.Name)
			}
			return err
		}
		fmt.Printf("%s Removed %s.\n", green("✓"), p.Name)
		return nil
	}
	return usageErr("tunnel show|create|edit|test|start|stop|redeploy|backup|remove ...  (meshgate-hub help)")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// best turns "-method best" into the last test's recommendation.
func best(s *apiState, iran, kharej string) (primary, backup string, err error) {
	t := s.LastTrials[iran+"|"+kharej]
	if t == nil || t.Running || t.Finished.IsZero() || t.Iran != iran || t.Kharej != kharej || t.Recommend == nil || t.Recommend.Primary == "" {
		return "", "", fmt.Errorf("no test results for %s → %s yet; run: meshgate-hub test -iran %q -kharej %q",
			s.nodeName(iran), s.nodeName(kharej), s.nodeName(iran), s.nodeName(kharej))
	}
	m, ok := s.method(t.Recommend.Primary)
	if !ok {
		return "", "", fmt.Errorf("recommended method %q is no longer available; run a new test", t.Recommend.Primary)
	}
	if b, ok := s.method(t.Recommend.Backup); ok && t.Recommend.BackupBuiltIn && contains(m.Backups, b.Name) {
		backup = b.Name
	}
	return m.Name, backup, nil
}

// autoIP: "auto" and "none" leave the choice to the servers.
func autoIP(v string) string {
	if v = strings.TrimSpace(v); strings.EqualFold(v, "auto") || strings.EqualFold(v, "none") {
		return ""
	}
	return v
}

// withIP shows a server with the address a tunnel is kept to.
func withIP(name, ip string) string {
	if ip == "" {
		return name
	}
	return name + " " + ip
}

var errNoPorts = errors.New("-port-ip is where users reach the ports, and this tunnel has no ports; add -ports")

// portsOn lists the forwarded ports with the IP that users connect to.
func portsOn(s hub.PairSpec) string {
	v := strings.Join(s.Ports, ", ")
	if v != "" && s.PortIP != "" {
		v += "  (users connect to " + s.PortIP + ")"
	}
	return v
}

func tunnelCreate(c *client, o *opts, args []string) error {
	const usage = "tunnel create NAME -iran SERVER -kharej SERVER -method METHOD|best [-iran-ip IP] [-kharej-ip IP] [-port-ip IP] [-ports P] [-profile P] [-backup M] [-no-wait]"
	fs := flags(o, "tunnel create", usage)
	name := fs.String("name", "", "tunnel name (1-10 characters: a-z, 0-9, -)")
	iran := fs.String("iran", "", "Iran server")
	kharej := fs.String("kharej", "", "Kharej server")
	method := fs.String("method", "", "tunnel method, or best (the last test's recommendation)")
	ports := fs.String("ports", "", "ports to forward, comma-separated (443, 8443=443)")
	profile := fs.String("profile", "", "performance profile: auto, eco, turbo or hyper")
	backup := fs.String("backup", "", "automatic fallback method")
	iranIP := fs.String("iran-ip", "", "keep the tunnel and its ports to this IP of the Iran server (auto: any)")
	kharejIP := fs.String("kharej-ip", "", "keep the tunnel to this IP of the Kharej server (auto: any)")
	portIP := fs.String("port-ip", "", "IP of the Iran server where users reach the ports (auto: the -iran-ip, or any)")
	noWait := fs.Bool("no-wait", false, "return at once")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		*name = pos[0]
	}
	if *name == "" || *iran == "" || *kharej == "" || *method == "" {
		return usageErr(usage)
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	in, err := s.node(*iran)
	if err != nil {
		return err
	}
	kn, err := s.node(*kharej)
	if err != nil {
		return err
	}
	m, bk := *method, *backup
	if strings.EqualFold(m, "best") {
		var rb string
		if m, rb, err = best(s, in.ID, kn.ID); err != nil {
			return err
		}
		if bk == "" {
			bk = rb
		}
		fmt.Printf("▸ Best method from the last test: %s", m)
		if bk != "" {
			fmt.Printf(" (backup %s)", bk)
		}
		fmt.Println()
	}
	if strings.EqualFold(bk, "none") {
		bk = ""
	}
	spec := hub.PairSpec{Name: *name, Iran: in.ID, Kharej: kn.ID, Method: m, Ports: splitPorts(*ports), Profile: *profile, BackupMethod: bk,
		IranIP: autoIP(*iranIP), KharejIP: autoIP(*kharejIP), PortIP: autoIP(*portIP)}
	if spec.PortIP != "" && len(spec.Ports) == 0 {
		return errNoPorts
	}
	fmt.Printf("▸ Creating %s: %s between %s (Iran) and %s (Kharej)...\n", spec.Name, m, in.Name, kn.Name)
	var out pairInfo
	if err := c.do("POST", "/api/pairs"+map[bool]string{true: "?wait=1"}[!*noWait], spec, &out, 0); err != nil {
		return err
	}
	if o.json {
		return printJSON(out)
	}
	if *noWait {
		fmt.Println("Started; follow it with: meshgate-hub tunnel show " + out.Name)
		return nil
	}
	return reportPair(s, out, hub.StateHealthy)
}

func tunnelEdit(c *client, o *opts, args []string) error {
	const usage = "tunnel edit TUNNEL [-name N] [-iran S] [-kharej S] [-iran-ip IP|auto] [-kharej-ip IP|auto] [-port-ip IP|auto] [-method M] [-ports P|none] [-profile P] [-backup M|none] [-no-wait]"
	fs := flags(o, "tunnel edit", usage)
	name := fs.String("name", "", "new name")
	iran := fs.String("iran", "", "Iran server")
	kharej := fs.String("kharej", "", "Kharej server")
	method := fs.String("method", "", "tunnel method, or best")
	ports := fs.String("ports", "", "ports to forward (none: no ports)")
	profile := fs.String("profile", "", "auto, eco, turbo or hyper")
	backup := fs.String("backup", "", "fallback method (none: no fallback)")
	iranIP := fs.String("iran-ip", "", "keep the tunnel and its ports to this IP of the Iran server (auto: any)")
	kharejIP := fs.String("kharej-ip", "", "keep the tunnel to this IP of the Kharej server (auto: any)")
	portIP := fs.String("port-ip", "", "IP of the Iran server where users reach the ports (auto: the -iran-ip, or any)")
	noWait := fs.Bool("no-wait", false, "return at once")
	if _, err := parse(fs, args, 1, 1); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	p, err := s.pair(args[0])
	if err != nil {
		return err
	}
	spec := p.PairSpec
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["name"] {
		spec.Name = *name
	}
	if set["iran"] {
		n, err := s.node(*iran)
		if err != nil {
			return err
		}
		if spec.Iran != n.ID {
			spec.Iran, spec.IranIP, spec.PortIP = n.ID, "", "" // the old server's addresses
		}
	}
	if set["kharej"] {
		n, err := s.node(*kharej)
		if err != nil {
			return err
		}
		if spec.Kharej != n.ID {
			spec.Kharej, spec.KharejIP = n.ID, ""
		}
	}
	if set["iran-ip"] {
		spec.IranIP = autoIP(*iranIP)
	}
	if set["kharej-ip"] {
		spec.KharejIP = autoIP(*kharejIP)
	}
	if set["port-ip"] {
		spec.PortIP = autoIP(*portIP)
	}
	if set["method"] {
		spec.Method = *method
		if strings.EqualFold(*method, "best") {
			m, bk, err := best(s, spec.Iran, spec.Kharej)
			if err != nil {
				return err
			}
			spec.Method = m
			if !set["backup"] {
				spec.BackupMethod = bk
			}
		}
	}
	if set["ports"] {
		spec.Ports = splitPorts(*ports)
	}
	if set["port-ip"] && spec.PortIP != "" && len(spec.Ports) == 0 {
		return errNoPorts
	}
	if set["profile"] {
		spec.Profile = *profile
	}
	if set["backup"] {
		spec.BackupMethod = *backup
		if strings.EqualFold(*backup, "none") {
			spec.BackupMethod = ""
		}
	}
	if len(set) == 0 || (len(set) == 1 && set["no-wait"]) {
		return fmt.Errorf("nothing to change: give at least one of -name -iran -kharej -iran-ip -kharej-ip -port-ip -method -ports -profile -backup")
	}
	fmt.Printf("▸ Changing %s and setting it up again...\n", p.Name)
	var out pairInfo
	if err := c.do("PUT", pairPath(p.ID, "", !*noWait), spec, &out, 0); err != nil {
		return err
	}
	if o.json {
		return printJSON(out)
	}
	if *noWait {
		fmt.Println("Started; follow it with: meshgate-hub tunnel show " + out.Name)
		return nil
	}
	return reportPair(s, out, hub.StateHealthy)
}

// ---- methods --------------------------------------------------------------

func cmdMethods(o *opts, args []string) error {
	const usage = "methods [-v] [-family F] [-goal ports|ip|ethernet|gaming|addons] [-search TEXT] [-encrypted] | -presets"
	fs := flags(o, "methods", usage)
	verbose := fs.Bool("v", false, "show descriptions")
	var f methodFilter
	fs.StringVar(&f.family, "family", "", "only this family")
	fs.StringVar(&f.goal, "goal", "", "filter by purpose: "+strings.Join(goalKeys(), ", "))
	fs.StringVar(&f.search, "search", "", "search names, families and descriptions")
	fs.BoolVar(&f.encrypted, "encrypted", false, "only encrypted methods")
	presets := fs.Bool("presets", false, "list the groups of methods that test -preset takes")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *presets {
		if *verbose || f != (methodFilter{}) {
			return usageErr(usage)
		}
		return printPresets(o)
	}
	f.goal = strings.ToLower(f.goal)
	if f.goal != "" && !contains(goalKeys(), f.goal) {
		return usageErr(usage)
	}
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	ms := f.apply(s.Methods)
	if o.json {
		return printJSON(ms)
	}
	short := map[string]bool{}
	for _, m := range s.Shortlist {
		short[m] = true
	}
	t := &table{}
	t.row("METHOD", "FAMILY", "ENCRYPTED", "DESCRIPTION")
	for _, m := range ms {
		name := m.Name
		if short[m.Name] {
			name += " *"
		}
		enc := "no"
		if m.Encrypted {
			enc = "yes"
		}
		t.row(name, m.Family, enc, m.Title)
		if *verbose && m.Summary != "" {
			t.row("", "", "", "  "+m.Summary)
		}
	}
	t.print(os.Stdout)
	fmt.Printf("\n%d methods. * = tested by default (meshgate-hub test); -all tests every method.\n", len(ms))
	return nil
}

// presetInfo is the order and a short description of the hub's test presets;
// their members come from the hub.
var presetInfo = []struct{ name, desc string }{
	{"shortlist", "the methods that most often work (default)"},
	{"all", "every method a test can try"},
	{"kernel", "kernel tunnels, nothing to download"},
	{"encrypted", "built-in methods that encrypt"},
	{"udp", "methods that travel over UDP"},
	{"ports", "built-in port forwarding"},
	{"addons", "third-party tools (frp, xray, …)"},
}

func presetDesc(name string) string {
	for _, p := range presetInfo {
		if p.name == name {
			return p.desc
		}
	}
	return ""
}

// presetNames lists the hub's presets in display order.
func presetNames(s *apiState) []string {
	var names, more []string
	for _, p := range presetInfo {
		if s.Presets[p.name] != nil {
			names = append(names, p.name)
		}
	}
	for name := range s.Presets {
		if !contains(names, name) {
			more = append(more, name)
		}
	}
	sort.Strings(more)
	return append(names, more...)
}

func printPresets(o *opts) error {
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	if len(s.Presets) == 0 {
		return errOldHub
	}
	if o.json {
		return printJSON(s.Presets)
	}
	for _, name := range presetNames(s) {
		fmt.Printf("%s (%d)  %s\n  %s\n\n", bold(name), len(s.Presets[name]), gray(presetDesc(name)), strings.Join(s.Presets[name], ", "))
	}
	fmt.Println("Test one: meshgate-hub test -iran SERVER -kharej SERVER -preset NAME")
	return nil
}
