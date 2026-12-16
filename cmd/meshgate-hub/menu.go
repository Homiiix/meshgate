package main

// The interactive menu: numbered screens over the same commands, for people
// who prefer to be asked instead of typing flags. Every action runs the
// matching meshgate-hub command, so both behave the same.

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"meshgate/pkg/catalog"
	"meshgate/pkg/hub"
	"meshgate/pkg/l4"
	"meshgate/pkg/tunnel"
)

func clearScreen() {
	if color {
		fmt.Print("\033[H\033[2J")
	}
}

func ask(prompt, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	s, err := in().ReadString('\n')
	if err != nil && s == "" {
		fmt.Println()
		os.Exit(0) // end of input (Ctrl-D)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func pause() { ask(gray("Enter to go back"), "") }

func opt(key, title, desc string) {
	fmt.Printf("  %s  %-22s %s\n", bold(fmt.Sprintf("%2s", key)), title, gray(desc))
}

// pick shows a numbered list and returns the chosen index, or -1.
func pick(title string, items []string) int {
	if len(items) == 0 {
		return -1
	}
	fmt.Println(bold(title))
	for i, it := range items {
		fmt.Printf("  %s  %s\n", bold(fmt.Sprintf("%2d", i+1)), it)
	}
	fmt.Printf("  %s  %s\n", bold(" 0"), "back")
	n, err := strconv.Atoi(ask("Choice", ""))
	if err != nil || n < 1 || n > len(items) {
		return -1
	}
	return n - 1
}

// run executes a command the way the command line would and shows errors.
func (m *menu) run(cmd string, args ...string) bool {
	fmt.Println()
	err := dispatch(m.o, cmd, args)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errQuiet), errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
	default:
		fmt.Println(red("✗") + " " + err.Error())
	}
	return false
}

type menu struct {
	o *opts
	c *client
	s *apiState
}

func (m *menu) refresh() bool {
	s, err := m.c.state()
	if err != nil {
		fmt.Println(red("✗") + " " + err.Error())
		return false
	}
	m.s = s
	return true
}

func runMenu(o *opts) error {
	m := &menu{o: &opts{dir: o.dir}, c: newClient(o.dir)}
	if !m.refresh() {
		return errQuiet
	}
	for {
		if !m.refresh() {
			return errQuiet
		}
		s := m.s
		clearScreen()
		online, healthy := 0, 0
		for _, n := range s.Nodes {
			if n.Online {
				online++
			}
		}
		for _, p := range s.Pairs {
			if p.State == hub.StateHealthy {
				healthy++
			}
		}
		fmt.Printf("%s %s  %s\n", bold("MeshGate Hub"), s.Hub.Version, gray(s.Hub.URL))
		fmt.Printf("%d servers (%d online) · %d tunnels (%d healthy) · test: %s\n\n", len(s.Nodes), online, len(s.Pairs), healthy, trialLine(s))
		opt("1", "Status", "servers and tunnels at a glance")
		opt("2", "Servers", "add, rename, update, remove")
		opt("3", "Tunnels", "create, test, start/stop, edit, remove")
		opt("4", "Find the best method", "test methods between two servers")
		opt("5", "Groups", "several tunnels behind one port")
		opt("6", "Live", "traffic, latency and server load")
		opt("7", "Dashboard login", "address, username and password")
		opt("0", "Exit", "")
		fmt.Println()
		switch ask("Choice", "") {
		case "1":
			clearScreen()
			m.run("status")
			pause()
		case "2":
			m.servers()
		case "3":
			m.tunnels()
		case "4":
			m.test()
		case "5":
			m.groups()
		case "6":
			m.run("live", "-watch")
		case "7":
			m.login()
		case "0", "q", "exit", "quit":
			return nil
		}
	}
}

func (m *menu) serverNames() []string {
	var out []string
	for _, n := range m.s.Nodes {
		out = append(out, fmt.Sprintf("%-22s %-16s %s", n.Name, n.Address, nodeStatus(n)))
	}
	return out
}

func (m *menu) pickServer(title string) (hub.NodeView, bool) {
	i := pick(title, m.serverNames())
	if i < 0 {
		return hub.NodeView{}, false
	}
	return m.s.Nodes[i], true
}

func (m *menu) servers() {
	for {
		if !m.refresh() {
			pause()
			return
		}
		clearScreen()
		fmt.Println(bold("Servers"))
		fmt.Println()
		printServers(m.s)
		fmt.Println()
		opt("a", "Add a server", "one line to run on the new server")
		if len(m.s.Nodes) > 0 {
			opt("s", "Choose a server", "show, rename, address, update, remove")
			opt("u", "Update all", "every online server to the hub's version")
		}
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice", "") {
		case "a":
			m.run("server", "add")
			pause()
		case "u":
			m.run("server", "update", "-all")
			pause()
		case "s":
			n, ok := m.pickServer("Which server?")
			if !ok {
				continue
			}
			m.serverActions(n)
		case "0", "":
			return
		}
	}
}

func (m *menu) serverActions(n hub.NodeView) {
	clearScreen()
	m.run("server", "show", n.ID)
	fmt.Println()
	opt("1", "Rename", "")
	opt("2", "Set public address", "if other servers must reach it at another IP")
	opt("3", "Update MeshGate", "to the hub's version")
	opt("4", "Remove from the hub", "")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice", "") {
	case "1":
		if v := ask("New name", n.Name); v != n.Name {
			m.run("server", "rename", n.ID, v)
		}
	case "2":
		m.run("server", "address", n.ID, ask("Address (auto: detect it)", orDefault(n.Address, "auto")))
	case "3":
		m.run("server", "update", n.ID)
	case "4":
		m.run("server", "remove", n.ID)
	default:
		return
	}
	pause()
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (m *menu) tunnels() {
	for {
		if !m.refresh() {
			pause()
			return
		}
		clearScreen()
		fmt.Println(bold("Tunnels"))
		fmt.Println()
		printTunnels(m.s)
		fmt.Println()
		opt("c", "Create a tunnel", "")
		if len(m.s.Pairs) > 0 {
			opt("t", "Choose a tunnel", "show, test, start/stop, edit, backup, remove")
		}
		opt("m", "Methods", "every method with a short description")
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice", "") {
		case "c":
			m.createTunnel()
			pause()
		case "m":
			clearScreen()
			m.run("methods", "-v")
			pause()
		case "t":
			var items []string
			for _, p := range m.s.Pairs {
				items = append(items, fmt.Sprintf("%-10s %-18s %s", p.Name, methodLabel(p.PairSpec), p.State))
			}
			i := pick("Which tunnel?", items)
			if i < 0 {
				continue
			}
			m.tunnelActions(m.s.Pairs[i])
		case "0", "":
			return
		}
	}
}

func (m *menu) tunnelActions(p pairInfo) {
	clearScreen()
	m.run("tunnel", "show", p.ID)
	fmt.Println()
	opt("1", "Test", "probe end to end and measure the speed")
	opt("2", "Start", "")
	opt("3", "Stop", "")
	opt("4", "Set up again", "on both servers")
	opt("5", "Edit", "name, servers, method, ports, profile")
	opt("6", "Backup method", "automatic fallback")
	opt("7", "Remove", "from both servers")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice", "") {
	case "1":
		m.run("tunnel", "test", p.ID)
	case "2":
		m.run("tunnel", "start", p.ID)
	case "3":
		m.run("tunnel", "stop", p.ID)
	case "4":
		m.run("tunnel", "redeploy", p.ID)
	case "5":
		m.editTunnel(p)
	case "6":
		mi, _ := m.s.method(p.Method)
		fmt.Printf("\nPossible backups for %s: %s\n", p.Method, orDash(strings.Join(mi.Backups, ", ")))
		v := ask("Backup method (none: no backup)", orDefault(p.BackupMethod, "none"))
		m.run("tunnel", "backup", p.ID, v)
	case "7":
		m.run("tunnel", "remove", p.ID)
	default:
		return
	}
	pause()
}

func (m *menu) createTunnel() {
	clearScreen()
	fmt.Println(bold("Create a tunnel"))
	m.tunnelForm(pairInfo{})
}

func (m *menu) editTunnel(p pairInfo) {
	fmt.Println(gray("Enter keeps the current value."))
	m.tunnelForm(p)
}

func (m *menu) tunnelForm(p pairInfo) {
	if len(m.s.Nodes) < 2 {
		fmt.Println("Add two servers first (Servers → Add a server).")
		return
	}
	edit := p.ID != ""
	s := p.PairSpec
	original := p.PairSpec
	fmt.Println(bold("\n1 · Route"))
	for {
		s.Name = strings.ToLower(ask("Name (1-10 letters, numbers or hyphens)", p.Name))
		if s.Name == "" {
			return
		}
		if len(s.Name) <= tunnel.MaxNameLen && s.Name[0] != '-' && tunnel.SanitizeName(s.Name) == s.Name {
			break
		}
		fmt.Println(yellow("Start with a letter or number. Use only a-z, 0-9 and hyphens."))
	}
	if !edit || strings.EqualFold(ask("Change the servers? (y/N)", "n"), "y") {
		in, ok := m.pickServer("Iran server (where users connect)")
		if !ok {
			return
		}
		s.Iran = in.ID
		for {
			kh, ok := m.pickServer("Kharej server (the far end)")
			if !ok {
				return
			}
			if kh.ID != s.Iran {
				s.Kharej = kh.ID
				break
			}
			fmt.Println(yellow("Choose two different servers."))
		}
	}
	route := m.s.nodeName(s.Iran) + " → " + m.s.nodeName(s.Kharej)
	fmt.Println(bold(route))
	s.Method, s.BackupMethod = m.askMethod(s)
	if s.Method == "" {
		return
	}
	mi, _ := m.s.method(s.Method)
	fmt.Printf("%s · %s\n", bold(mi.Name), mi.Title)
	fmt.Println(bold("\n3 · Forwarding & backup"))
	var ok bool
	s.Ports, ok = askForwards(mi, s.Ports)
	if !ok {
		return
	}
	for {
		v := ask("Profile: auto, eco, turbo or hyper", orDefault(p.Profile, "auto"))
		if v == "q" {
			return
		}
		if s.Profile, ok = catalog.NormalizeProfile(v); ok {
			break
		}
		fmt.Println(yellow("Unknown profile."))
	}
	s.BackupMethod, ok = m.askBackup(mi, s.BackupMethod)
	if !ok {
		return
	}
	fields := [][3]string{
		{"-iran", s.Iran, p.Iran}, {"-kharej", s.Kharej, p.Kharej}, {"-method", s.Method, p.Method},
		{"-ports", strings.Join(s.Ports, ","), strings.Join(p.Ports, ",")},
		{"-profile", s.Profile, p.Profile}, {"-backup", s.BackupMethod, p.BackupMethod},
	}
	changed := !edit || s.Name != p.Name
	for _, field := range fields {
		if field[1] != field[2] {
			changed = true
		}
	}
	if !changed {
		fmt.Println("Nothing changed.")
		return
	}
	args := []string{"create", s.Name}
	prompt := "Create this tunnel on both servers?"
	// Send the complete reviewed settings, not just deltas, so another edit
	// between form and dispatch cannot silently change what gets applied.
	if edit {
		args = []string{"edit", p.ID, "-name", s.Name}
		prompt = "Rebuild this tunnel? Traffic will pause briefly."
	}
	for _, field := range fields {
		args = append(args, field[0], orDefault(field[1], "none"))
	}
	fmt.Println(bold("\nReview · " + s.Name + " · " + route))
	kv("Method", s.Method)
	kv("Backup", orDefault(s.BackupMethod, "none"))
	kv("Ports", orDefault(strings.Join(s.Ports, ", "), "none"))
	kv("Profile", s.Profile)
	// The menu always confirms the reviewed draft, independent of script flags.
	if !isTerminal(os.Stdin) {
		fmt.Println(yellow("No terminal: use tunnel create or tunnel edit for scripts."))
		return
	}
	if confirm(&opts{}, prompt) {
		if edit && !m.unchangedPair(p, original) {
			return
		}
		m.run("tunnel", args...)
	}
}

// unchangedPair reloads the tunnel right before dispatch. If another client
// edited it while the form was open, discard the stale review instead of
// overwriting that edit.
func (m *menu) unchangedPair(p pairInfo, reviewed hub.PairSpec) bool {
	s, err := m.c.state()
	if err != nil {
		fmt.Println(red("✗") + " " + err.Error())
		return false
	}
	m.s = s
	for _, current := range s.Pairs {
		if current.ID != p.ID {
			continue
		}
		if samePairSpec(current.PairSpec, reviewed) {
			return true
		}
		break
	}
	fmt.Println(yellow("This tunnel changed since you opened the form. Nothing was sent; reopen Edit to review the latest settings."))
	return false
}

func askForwards(mi methodInfo, current []string) ([]string, bool) {
	for {
		v := ask("Ports (443,8443=443; none to clear; q cancel)", orDefault(strings.Join(current, ","), "none"))
		if v == "q" {
			return nil, false
		}
		ports := splitPorts(v)
		if len(ports) == 0 && mi.Family == string(catalog.FamilyAddon) {
			fmt.Println(yellow("Add-ons need a port to forward."))
			continue
		}
		if len(ports) > 0 && tunnel.IPv6Only(mi.Name) {
			fmt.Println(yellow("This IPv6-only method cannot forward ports. Enter none."))
			continue
		}
		forwards, err := l4.ParseForwards(ports)
		if err != nil {
			fmt.Println(yellow(err.Error()))
			continue
		}
		seen := map[int]bool{}
		for _, f := range forwards {
			seen[f.Listen] = true
		}
		if len(seen) == len(forwards) {
			return ports, true
		}
		fmt.Println(yellow("Use each Iran port only once."))
	}
}

func (m *menu) test() {
	if !m.refresh() {
		pause()
		return
	}
	clearScreen()
	fmt.Println(bold("Find the best method"))
	fmt.Println()
	if t := m.s.Trial; t != nil && t.Running {
		fmt.Println("A test is running: " + trialLine(m.s))
		fmt.Println()
		opt("w", "Watch it", "")
		opt("s", "Stop it", "")
		opt("0", "Back", "")
		switch ask("Choice", "w") {
		case "w":
			m.run("test", "watch")
		case "s":
			m.run("test", "stop")
		default:
			return
		}
		pause()
		return
	}
	opt("1", "Start a test", "each method is set up, tested and removed in turn")
	opt("2", "Earlier results", "ranking and recommendation per server pair")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice", "1") {
	case "1":
	case "2":
		clearScreen()
		m.run("test", "results")
		pause()
		return
	default:
		return
	}
	if len(m.s.Nodes) < 2 {
		fmt.Println("Add two servers first (Servers → Add a server).")
		pause()
		return
	}
	in, ok := m.pickServer("Iran server")
	if !ok {
		return
	}
	kh, ok := m.pickServer("Kharej server")
	if !ok {
		return
	}
	args := []string{"-iran", in.ID, "-kharej", kh.ID}
	fmt.Printf("\n  1  the shortlist (%d methods, a few minutes)\n  2  every method (%d, about 15 minutes)\n  3  methods I name\n", len(m.s.Shortlist), len(m.s.Methods))
	switch ask("Which methods", "1") {
	case "2":
		args = append(args, "-all")
	case "3":
		args = append(args, "-methods", ask("Methods, comma-separated", ""))
	}
	args = append(args, "-ports", ask("Port to forward through each test tunnel", "40080"))
	clearScreen()
	m.run("test", args...)
	pause()
}

func (m *menu) groups() {
	for {
		if !m.refresh() {
			pause()
			return
		}
		clearScreen()
		fmt.Println(bold("Groups"))
		fmt.Println(gray("A group listens on one port of an Iran server and spreads connections over several tunnels."))
		fmt.Println()
		printGroups(m.s)
		fmt.Println()
		opt("c", "Create a group", "")
		if len(m.s.Groups) > 0 {
			opt("g", "Choose a group", "live status, edit, remove")
		}
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice", "") {
		case "c":
			m.groupForm(nil)
			pause()
		case "g":
			var items []string
			for _, g := range m.s.Groups {
				items = append(items, fmt.Sprintf("%-10s port %-6d %s", g.Name, g.Port, g.State))
			}
			i := pick("Which group?", items)
			if i < 0 {
				continue
			}
			g := m.s.Groups[i]
			clearScreen()
			m.run("group", "show", g.ID)
			fmt.Println()
			opt("1", "Edit", "port, members, policy")
			opt("2", "Remove", "the tunnels stay")
			opt("0", "Back", "")
			switch ask("Choice", "") {
			case "1":
				m.groupForm(&g)
			case "2":
				m.run("group", "remove", g.ID)
			default:
				continue
			}
			pause()
		case "0", "":
			return
		}
	}
}

func (m *menu) groupForm(g *hub.Group) {
	var args []string
	cur := hub.GroupSpec{Policy: "failover"}
	if g == nil {
		name := ask("Group name (1-10 characters)", "")
		if name == "" {
			return
		}
		in, ok := m.pickServer("Iran server the group listens on")
		if !ok {
			return
		}
		args = []string{"create", name, "-iran", in.ID}
	} else {
		cur = g.GroupSpec
		args = []string{"edit", g.ID}
	}
	port := ask("Port users connect to", orDefault(strconv.Itoa(cur.Port), ""))
	if port != "" && port != "0" {
		args = append(args, "-port", port)
	}
	fmt.Println(gray("Members: TUNNEL:PORT[:WEIGHT], comma-separated; PORT is the port on the Kharej side."))
	var names []string
	for _, p := range m.s.Pairs {
		names = append(names, p.Name)
	}
	fmt.Println(gray("Tunnels: " + strings.Join(names, ", ")))
	if v := ask("Members", members(m.s, cur.Members)); v != "" {
		args = append(args, "-members", v)
	}
	args = append(args, "-policy", ask("Policy: failover, balance or sticky", cur.Policy))
	m.run("group", args...)
}

func (m *menu) login() {
	clearScreen()
	fmt.Println(bold("Dashboard login"))
	fmt.Println()
	kv("Address", m.s.Hub.URL)
	kv("Username", m.s.User)
	if b, err := os.ReadFile(m.o.dir + "/initial-password"); err == nil {
		kv("Password", strings.TrimSpace(string(b))+"  (generated at install)")
	}
	kv("Certificate", certLine(m.s.Cert))
	fmt.Println()
	if strings.EqualFold(ask("Set a new username and password? (y/N)", "n"), "y") {
		if err := adminCommand(m.o.dir, "passwd"); err != nil {
			fmt.Println(red("✗") + " " + err.Error())
		}
	}
	pause()
}
