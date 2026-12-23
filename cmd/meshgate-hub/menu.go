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
	fmt.Printf("  %s  %-24s %s\n", bold(fmt.Sprintf("%2s", key)), title, gray(desc))
}

// pick shows a numbered list and returns the chosen index, or -1.
func pick(title string, items []string) int {
	return pickNamed(title, items, nil)
}

// pickNamed also accepts a name (or unique beginning) when names is supplied.
// Invalid input asks again instead of silently dropping back to the menu.
func pickNamed(title string, items, names []string) int {
	if len(items) == 0 {
		return -1
	}
	fmt.Println(bold(title))
	for i, it := range items {
		fmt.Printf("  %s  %s\n", bold(fmt.Sprintf("%2d", i+1)), it)
	}
	fmt.Printf("  %s  %s\n", bold(" 0"), "Back")
	if len(names) > 0 {
		fmt.Println(gray("Enter a number or a name; 0 goes back."))
	} else {
		fmt.Println(gray("Enter a number; 0 goes back."))
	}
	for {
		v := strings.ToLower(ask("Choice", ""))
		if v == "" || v == "0" || v == "q" {
			return -1
		}
		if n, err := strconv.Atoi(v); err == nil {
			if n >= 1 && n <= len(items) {
				return n - 1
			}
			fmt.Printf("%s Choose a number from 1 to %d, or 0 to go back.\n", yellow("?"), len(items))
			continue
		}
		if len(names) > 0 {
			match := -1
			for i, name := range names {
				if strings.EqualFold(name, v) {
					match = i
					break
				}
			}
			if match < 0 {
				for i, name := range names {
					if strings.HasPrefix(strings.ToLower(name), v) {
						if match >= 0 {
							match = -2
							break
						}
						match = i
					}
				}
			}
			if match >= 0 {
				return match
			}
			if match == -2 {
				fmt.Println(yellow("More than one matches that name; type more of the name or use its number."))
				continue
			}
		}
		fmt.Printf("%s Choose %s or 0 to go back.\n", yellow("?"),
			func() string {
				if len(names) > 0 {
					return fmt.Sprintf("1-%d or a name", len(items))
				}
				return fmt.Sprintf("1-%d", len(items))
			}())
	}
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
		fmt.Println(gray("Everything here uses the hub's own commands. Nothing changes until you confirm."))
		opt("1", "Status", "servers, tunnels and a running test at a glance")
		opt("2", "Servers", "add, rename, set address, update or remove")
		opt("3", "Tunnels", "create, test, start/stop, edit, backup or remove")
		opt("4", "Find the best method", "test which tunnel methods work between two servers")
		opt("5", "Groups", "share one Iran port across several tunnels")
		opt("6", "Live", "traffic, latency and server load (Ctrl-C to stop)")
		opt("7", "Dashboard login", "dashboard address, username and password")
		opt("0", "Exit", "")
		fmt.Println()
		switch ask("What do you want to do? (number)", "") {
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
		default:
			fmt.Println(yellow("Choose one of the numbers shown on the menu, or 0 to exit."))
			pause()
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
	names := make([]string, len(m.s.Nodes))
	for i, n := range m.s.Nodes {
		names[i] = n.Name
	}
	i := pickNamed(title, m.serverNames(), names)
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
		fmt.Println(gray("Servers are the machines in this hub. Add one by running its join line there; MeshGate installs and connects it."))
		fmt.Println()
		printServers(m.s)
		fmt.Println()
		opt("a", "Add a server", "print a one-time line to run on the new server")
		if len(m.s.Nodes) > 0 {
			opt("s", "Choose a server", "show details, rename, address, update or remove")
			opt("u", "Update all", "install the hub's version on every online server")
		}
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice (letter)", "") {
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
		default:
			fmt.Println(yellow("Choose one of the letters shown, or 0 to go back."))
			pause()
		}
	}
}

func (m *menu) serverActions(n hub.NodeView) {
	clearScreen()
	m.run("server", "show", n.ID)
	fmt.Println()
	fmt.Println(gray("Choose what to change on " + n.Name + ". Changes are sent through the hub."))
	opt("1", "Rename", "give this server a new name in the hub")
	opt("2", "Set public address", "how other servers reach it; auto usually works")
	opt("3", "Update MeshGate", "install the hub's version on this server")
	opt("4", "Remove from the hub", "disconnect it; MeshGate stays installed")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice (number)", "") {
	case "1":
		v := ask("New name", n.Name)
		if v != n.Name {
			m.run("server", "rename", n.ID, v)
		} else {
			fmt.Println(gray("No change."))
		}
	case "2":
		fmt.Println(gray("Use the public IP or hostname other servers can reach. Enter auto to detect it."))
		v := ask("Address", orDefault(n.Address, "auto"))
		if v != n.Address {
			m.run("server", "address", n.ID, v)
		} else {
			fmt.Println(gray("No change."))
		}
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
		fmt.Println(gray("A tunnel connects an Iran server (where users connect) to a Kharej server (the far end). Create is a short guided form; press 0 at any step to cancel."))
		fmt.Println()
		printTunnels(m.s)
		fmt.Println()
		opt("c", "Create a tunnel", "guided: servers, method, ports, profile, backup")
		if len(m.s.Pairs) > 0 {
			opt("t", "Choose a tunnel", "inspect, test, start/stop, edit, backup, remove")
		}
		opt("m", "Browse methods", "every method with a plain-language description")
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice (letter)", "") {
		case "c":
			m.createTunnel()
			pause()
		case "m":
			clearScreen()
			m.run("methods", "-v")
			pause()
		case "t":
			var items, names []string
			for _, p := range m.s.Pairs {
				items = append(items, fmt.Sprintf("%-10s %-18s %s", p.Name, methodLabel(p.PairSpec), p.State))
				names = append(names, p.Name)
			}
			i := pickNamed("Which tunnel? (number or name)", items, names)
			if i < 0 {
				continue
			}
			m.tunnelActions(m.s.Pairs[i])
		case "0", "":
			return
		default:
			fmt.Println(yellow("Choose one of the letters shown, or 0 to go back."))
			pause()
		}
	}
}

func (m *menu) tunnelActions(p pairInfo) {
	clearScreen()
	m.run("tunnel", "show", p.ID)
	fmt.Println()
	fmt.Println(gray("Choose what to do with this tunnel. Changes are applied on both servers."))
	opt("1", "Test now", "probe connectivity end to end and measure speed")
	opt("2", "Start", "bring the tunnel up")
	opt("3", "Stop", "take it down but keep its settings")
	opt("4", "Set up again", "reinstall it on both servers")
	opt("5", "Edit", "guided: name, servers, method, ports, profile, backup")
	opt("6", "Backup method", "choose a fallback that takes over automatically")
	opt("7", "Remove", "delete the tunnel from both servers")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice (number)", "") {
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
		if mi, ok := m.s.method(p.Method); ok {
			if b, ok := m.askBackup(mi, p.BackupMethod); ok {
				if b == p.BackupMethod {
					fmt.Println(gray("No change."))
				} else {
					m.run("tunnel", "backup", p.ID, orDefault(b, "none"))
				}
			}
		} else {
			fmt.Println(yellow("The tunnel's method is not in the current catalog."))
		}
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
	var ok bool
	fmt.Println(bold("\n1 · Route"))
	fmt.Println(gray("Users connect to the Iran server; traffic exits through the Kharej server. Pick a short name and both servers."))
	if edit {
		fmt.Println(gray("Current route: " + m.s.nodeName(p.Iran) + " → " + m.s.nodeName(p.Kharej)))
	}
	for {
		s.Name = strings.ToLower(ask("Name (1-10 letters, numbers or hyphens; e.g. web)", p.Name))
		if s.Name == "" {
			return
		}
		if len(s.Name) <= tunnel.MaxNameLen && s.Name[0] != '-' && tunnel.SanitizeName(s.Name) == s.Name {
			break
		}
		fmt.Println(yellow("Start with a letter or number. Use only a-z, 0-9 and hyphens."))
	}
	if !edit || strings.EqualFold(ask("Change the servers? (y/N)", "n"), "y") {
		in, ok := m.pickServer("Iran server — where users connect")
		if !ok {
			return
		}
		s.Iran = in.ID
		for {
			kh, ok := m.pickServer("Kharej server — the far end")
			if !ok {
				return
			}
			if kh.ID != s.Iran {
				s.Kharej = kh.ID
				break
			}
			fmt.Println(yellow("Choose two different servers. Iran is the entry point; Kharej is the exit."))
		}
	}
	if s.Iran != p.Iran {
		s.IranIP, s.PortIP = "", ""
	}
	if s.Kharej != p.Kharej {
		s.KharejIP = ""
	}
	if s.IranIP, ok = m.askIP("Iran", s.Iran, s.IranIP, tunnelIPHint); !ok {
		return
	}
	if s.KharejIP, ok = m.askIP("Kharej", s.Kharej, s.KharejIP, tunnelIPHint); !ok {
		return
	}
	route := withIP(m.s.nodeName(s.Iran), s.IranIP) + " → " + withIP(m.s.nodeName(s.Kharej), s.KharejIP)
	fmt.Println(bold(route))
	s.Method, s.BackupMethod = m.askMethod(s)
	if s.Method == "" {
		return
	}
	mi, _ := m.s.method(s.Method)
	fmt.Printf("%s · %s\n", bold(mi.Name), mi.Title)
	if mi.Summary != "" {
		fmt.Println(gray(clip(mi.Summary, 120)))
	}
	fmt.Println(bold("\n3 · Ports & performance"))
	fmt.Println(gray("Forward ports to let users on Iran reach services on Kharej. Use 443 for the same port, or 8443=443 to map Iran 8443 to Kharej 443. Leave none for a plain routed tunnel."))
	s.Ports, ok = askForwards(mi, s.Ports)
	if !ok {
		return
	}
	if len(s.Ports) == 0 || !catalog.PortsOnIP(s.Method) {
		s.PortIP = ""
	} else if s.PortIP, ok = m.askIP("Users'", s.Iran, s.PortIP, portIPHint); !ok {
		return
	}
	fmt.Println(bold("\nProfile"))
	fmt.Println(gray("Performance trade-off. Auto adapts to load; Eco uses the fewest resources; Turbo and Hyper use more for speed."))
	opt("1", "auto", "balances CPU with speed — recommended default")
	opt("2", "eco", "lowest CPU and memory")
	opt("3", "turbo", "faster transfers, more CPU")
	opt("4", "hyper", "maximum throughput, most resources")
	for {
		v := strings.ToLower(ask("Profile (1-4 or name; q cancels)", orDefault(p.Profile, "auto")))
		if v == "q" {
			return
		}
		switch v {
		case "1":
			v = "auto"
		case "2":
			v = "eco"
		case "3":
			v = "turbo"
		case "4":
			v = "hyper"
		}
		if s.Profile, ok = catalog.NormalizeProfile(v); ok {
			break
		}
		fmt.Println(yellow("Choose 1-4, or type auto, eco, turbo or hyper."))
	}
	fmt.Println(bold("\n4 · Automatic backup (optional)"))
	s.BackupMethod, ok = m.askBackup(mi, s.BackupMethod)
	if !ok {
		return
	}
	fields := [][3]string{
		{"-iran", s.Iran, p.Iran}, {"-kharej", s.Kharej, p.Kharej}, {"-method", s.Method, p.Method},
		{"-iran-ip", s.IranIP, p.IranIP}, {"-kharej-ip", s.KharejIP, p.KharejIP}, {"-port-ip", s.PortIP, p.PortIP},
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
	kv("Ports", orDefault(portsOn(s), "none"))
	kv("Profile", s.Profile)
	if edit {
		fmt.Println(gray("Saving removes the old tunnel and creates it again with new keys; traffic pauses briefly."))
	} else {
		fmt.Println(gray("Creating installs the tunnel on both servers and runs a connectivity test."))
	}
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

const (
	tunnelIPHint = " has several IPs. auto uses any; a chosen IP carries this tunnel, and its ports unless you give them another one."
	portIPHint   = " can offer these ports on one IP. auto: the Iran IP you chose for the tunnel, or every IP."
)

// askIP asks for one of a server's IPs, if there is a choice.
func (m *menu) askIP(side, id, current, hint string) (string, bool) {
	var n hub.NodeView
	for _, v := range m.s.Nodes {
		if v.ID == id {
			n = v
		}
	}
	if len(n.IPs) < 2 && current == "" {
		return "", true
	}
	fmt.Println(gray(n.Name + hint))
	for i, ip := range nodeIPs(n) {
		opt(strconv.Itoa(i+1), ip, "")
	}
	for {
		v := strings.ToLower(ask(side+" IP (number, IP or auto; q cancels)", orDefault(current, "auto")))
		if v == "q" {
			return "", false
		}
		if autoIP(v) == "" {
			return "", true
		}
		if i, err := strconv.Atoi(v); err == nil && i >= 1 && i <= len(n.IPs) {
			return n.IPs[i-1].IP, true
		}
		for _, a := range n.IPs {
			if a.IP == v {
				return v, true
			}
		}
		fmt.Println(yellow("Choose one of the IPs shown, or auto."))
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
		v := ask("Ports to forward (e.g. 443,8443=443; none skips; q cancels)", orDefault(strings.Join(current, ","), "none"))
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
	fmt.Println(gray("Tests set up each candidate method as a temporary tunnel, check connectivity and speed, then remove it. Your existing tunnels are left alone."))
	fmt.Println()
	if t := m.s.Trial; t != nil && t.Running {
		fmt.Println("A test is running: " + trialLine(m.s))
		fmt.Println()
		opt("w", "Watch progress", "follow the current test and ranking")
		opt("s", "Stop the test", "stop and remove the temporary tunnels")
		opt("0", "Back", "")
		fmt.Println()
		switch strings.ToLower(ask("Choice (letter)", "w")) {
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
	opt("1", "Start a test", "try the shortlist, a group of methods, or methods you name")
	opt("2", "Earlier results", "last ranking and recommendation per server pair")
	opt("0", "Back", "")
	fmt.Println()
	switch ask("Choice (number)", "1") {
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
	in, ok := m.pickServer("Iran server — where users connect")
	if !ok {
		return
	}
	kh, ok := m.pickServer("Kharej server — the far end")
	if !ok {
		return
	}
	args, ok := m.askTest(in.ID, kh.ID)
	if !ok {
		return
	}
	fmt.Println(gray("Each test tunnel uses a temporary local port for its connectivity check. 40080 is safe on most servers; the port is only used during the test."))
	args = append(args, "-ports", ask("Test forward port", "40080"))
	clearScreen()
	m.run("test", args...)
	pause()
}

// askTest asks what to test and how, with the hub's own estimate for every
// choice, and returns the flags for the test command.
func (m *menu) askTest(iran, kharej string) ([]string, bool) {
	presets := presetNames(m.s)
	if len(presets) == 0 {
		fmt.Println(yellow(errOldHub.Error()))
		pause()
		return nil, false
	}
	req := hub.TrialRequest{Iran: iran, Kharej: kharej, Ports: []string{"40080"}}
	estimate := func(req hub.TrialRequest) string {
		est, err := m.c.estimate(req)
		if err != nil {
			return "no estimate: " + err.Error()
		}
		return fmt.Sprintf("%d methods · %s · %d at a time", est.Count, about(est.Seconds), est.Concurrency)
	}

	fmt.Println(bold("\nWhich methods should be tested?"))
	for i, name := range presets {
		r := req
		r.Preset = name
		opt(strconv.Itoa(i+1), name, estimate(r)+" — "+presetDesc(name))
	}
	named := strconv.Itoa(len(presets) + 1)
	opt(named, "Methods I name", "comma-separated names, e.g. gre,wireguard,tcp")
	opt("0", "Back", "")
	fmt.Println(gray("You can keep using existing tunnels while the test runs in the background."))
	v, ok := choose(fmt.Sprintf("Which methods (1-%s or name)", named), "1", append(presets, "custom"))
	if !ok {
		return nil, false
	}
	args := []string{"-iran", iran, "-kharej", kharej}
	if v != "custom" {
		req.Preset = v
		args = append(args, "-preset", v)
	} else {
		for {
			names := ask("Methods, comma-separated", "")
			if req.Methods = splitList(names); len(req.Methods) == 0 {
				return nil, false
			}
			if _, err := m.c.estimate(req); err != nil {
				fmt.Println(yellow(err.Error()))
				continue
			}
			args = append(args, "-methods", names)
			break
		}
	}

	fmt.Println(bold("\nHow thorough?"))
	for i, mode := range []struct{ name, desc string }{
		{"quick", "short measurements"}, {"deep", "long measurements; the best methods are measured twice"},
	} {
		r := req
		r.Mode = mode.name
		opt(strconv.Itoa(i+1), mode.name, estimate(r)+" — "+mode.desc)
	}
	opt("0", "Back", "")
	if req.Mode, ok = choose("Mode (1-2 or name)", "quick", []string{"quick", "deep"}); !ok {
		return nil, false
	}

	fmt.Println(bold("\nHow many methods at once?"))
	fmt.Println(gray("They are only set up and checked together; speed is always measured one at a time."))
	for _, key := range []string{"auto", "1", "2", "3", "4"} {
		r := req
		r.Concurrency, _ = parseConcurrency(key)
		opt(key, estimate(r), map[string]string{"auto": "chosen by the size of both servers"}[key])
	}
	opt("0", "Back", "")
	for {
		v := strings.ToLower(ask("Methods at once (auto or 1-4)", "auto"))
		if v == "0" || v == "q" {
			return nil, false
		}
		if _, err := parseConcurrency(v); err != nil {
			fmt.Println(yellow(err.Error()))
			continue
		}
		return append(args, "-mode", req.Mode, "-concurrency", v), true
	}
}

// choose asks for one of names, by number or name, until it gets one; false
// means back.
func choose(prompt, def string, names []string) (string, bool) {
	for {
		v := strings.ToLower(ask(prompt, def))
		if v == "0" || v == "q" {
			return "", false
		}
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= len(names) {
			return names[n-1], true
		}
		if contains(names, v) {
			return v, true
		}
		fmt.Printf("%s Choose a number from 1 to %d, a name, or 0 to go back.\n", yellow("?"), len(names))
	}
}

func (m *menu) groups() {
	for {
		if !m.refresh() {
			pause()
			return
		}
		clearScreen()
		fmt.Println(bold("Groups"))
		fmt.Println(gray("A group listens on one port of an Iran server and spreads connections over several tunnels. If one tunnel stops working, the group can use another."))
		fmt.Println()
		printGroups(m.s)
		fmt.Println()
		opt("c", "Create a group", "combine tunnels behind one Iran port")
		if len(m.s.Groups) > 0 {
			opt("g", "Choose a group", "live status, edit members or policy, remove")
		}
		opt("0", "Back", "")
		fmt.Println()
		switch ask("Choice (letter)", "") {
		case "c":
			m.groupForm(nil)
			pause()
		case "g":
			var items, names []string
			for _, g := range m.s.Groups {
				items = append(items, fmt.Sprintf("%-10s port %-6d %s", g.Name, g.Port, g.State))
				names = append(names, g.Name)
			}
			i := pickNamed("Which group? (number or name)", items, names)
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
		default:
			fmt.Println(yellow("Choose one of the letters shown, or 0 to go back."))
			pause()
		}
	}
}

func (m *menu) groupForm(g *hub.Group) {
	var args []string
	cur := hub.GroupSpec{Policy: "failover"}
	if g == nil {
		fmt.Println(gray("A group gives several tunnels one shared entry port on an Iran server. Pick a name and the server users connect to."))
		name := ask("Group name (1-10 characters, e.g. edge)", "")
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
	fmt.Println(gray("Entry port: users connect to this port on the Iran server. Any free port from 1 to 65535 works."))
	portDefault := ""
	if cur.Port > 0 {
		portDefault = strconv.Itoa(cur.Port)
	}
	for {
		v := ask("Port users connect to (1-65535)", portDefault)
		n, err := strconv.Atoi(v)
		if err == nil && n >= 1 && n <= 65535 {
			if v != strconv.Itoa(cur.Port) {
				args = append(args, "-port", v)
			}
			break
		}
		fmt.Println(yellow("Enter a port number between 1 and 65535."))
	}
	fmt.Println(gray("Members: TUNNEL:PORT[:WEIGHT], comma-separated. PORT is the service port on the Kharej side; WEIGHT (optional) sets share in balance mode."))
	var names []string
	for _, p := range m.s.Pairs {
		names = append(names, p.Name+":"+strconv.Itoa(samplePort(p)))
	}
	fmt.Println(gray("Tunnels you can add (tunnel:example port): " + orDash(strings.Join(names, ", "))))
	for {
		v := ask("Members (e.g. web:443,game:8443:2; Enter keeps current)", members(m.s, cur.Members))
		if v == "" && g != nil {
			break
		}
		if v == "" {
			fmt.Println(yellow("Add at least one member, for example: web:443"))
			continue
		}
		if _, err := parseMembers(m.s, v); err != nil {
			fmt.Println(yellow(err.Error()))
			continue
		}
		args = append(args, "-members", v)
		break
	}
	fmt.Println(bold("\nPolicy"))
	opt("1", "failover", "use the first working member; switch when it fails (default)")
	opt("2", "balance", "spread new connections across working members")
	opt("3", "sticky", "keep a client's connections on one member")
	policy := cur.Policy
	for {
		v := strings.ToLower(ask("Policy (1-3 or name)", cur.Policy))
		switch v {
		case "1":
			v = "failover"
		case "2":
			v = "balance"
		case "3":
			v = "sticky"
		}
		if v == "failover" || v == "balance" || v == "sticky" {
			policy = v
			break
		}
		fmt.Println(yellow("Choose 1-3, or type failover, balance or sticky."))
	}
	args = append(args, "-policy", policy)
	m.run("group", args...)
}

// samplePort suggests a member target port from the tunnel's own forward.
func samplePort(p pairInfo) int {
	for _, f := range p.Ports {
		_, target, ok := strings.Cut(f, "=")
		if !ok {
			target = f
		}
		if n, err := strconv.Atoi(target); err == nil && n > 0 {
			return n
		}
	}
	return 80
}

func (m *menu) login() {
	clearScreen()
	fmt.Println(bold("Dashboard login"))
	fmt.Println(gray("Open this address in a web browser and sign in with the username and password below."))
	fmt.Println()
	kv("Address", m.s.Hub.URL)
	kv("Username", m.s.User)
	if b, err := os.ReadFile(m.o.dir + "/initial-password"); err == nil {
		kv("Password", strings.TrimSpace(string(b))+"  (generated at install — change it after first login)")
	}
	kv("Certificate", certLine(m.s.Cert))
	fmt.Println()
	fmt.Println(gray("If you forgot the password, you can set a new username and password here."))
	if strings.EqualFold(ask("Set a new username and password? (y/N)", "n"), "y") {
		if err := adminCommand(m.o.dir, "passwd"); err != nil {
			fmt.Println(red("✗") + " " + err.Error())
		}
	}
	pause()
}
