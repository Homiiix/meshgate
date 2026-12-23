package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/hub"
)

const helpText = `MeshGate Hub: manage servers and tunnels from the command line.
Run it as root on the server that hosts the dashboard.

Overview
  status                         servers, tunnels and a running test at a glance
  live [-watch] [-range 15m]     traffic, latency and server load right now
  menu                           interactive menu with the same features

Servers
  servers                        list servers
  server add [-raw]              one-time line that installs MeshGate on a new server and joins it
  server show SERVER
  server rename SERVER NAME
  server address SERVER IP|auto  public address other servers use to reach it
  server ip SERVER               IPs that tunnels can choose; also: add IP[=INTERNAL] [LABEL] | remove IP
  server update SERVER...|-all   update MeshGate on servers to the hub's version
  server remove SERVER

Tunnels
  tunnels                        list tunnels
  tunnel show TUNNEL
  tunnel create NAME -iran SERVER -kharej SERVER -method METHOD|best
                 [-iran-ip IP] [-kharej-ip IP] [-port-ip IP]   (servers with several IPs)
                 [-ports 443,8443=443] [-profile auto|eco|turbo|hyper] [-backup METHOD]
  tunnel edit TUNNEL [-name N] [-iran S] [-kharej S] [-method M] [-ports P|none]
                 [-iran-ip IP|auto] [-kharej-ip IP|auto] [-port-ip IP|auto]
                 [-profile P] [-backup M|none]
  tunnel test TUNNEL             probe end to end and measure the speed
  tunnel start|stop TUNNEL
  tunnel redeploy TUNNEL         set it up again on both servers
  tunnel backup TUNNEL METHOD|none   automatic fallback method
  tunnel remove TUNNEL [-force]
  methods [-v] [-family F] [-goal ports|ip|ethernet|gaming|addons] [-search TEXT] [-encrypted]
                                filter methods (* = in the default test shortlist)
  methods -presets               the groups of methods that test -preset takes

Finding the best method
  test -iran SERVER -kharej SERVER [-methods a,b | -preset NAME | -all]
                 [-iran-ip IP] [-kharej-ip IP] [-mode quick|deep] [-concurrency auto|1|2|3|4]
                 [-ports 40080] [-per 15] [-detach]
  test status | watch | stop
  test results [-iran SERVER -kharej SERVER]

Groups (several tunnels behind one port on the Iran server)
  groups
  group show GROUP               settings and live member health
  group create NAME -iran SERVER -port N -members TUNNEL:PORT[:WEIGHT],...
                 [-policy failover|balance|sticky]
  group edit GROUP [-name N] [-iran S] [-port N] [-members ...] [-policy P]
  group remove GROUP [-force]

Move to another server
  move -to NEW_SERVER[:PORT]     one-line command for the new server: installs the hub there and
                 [-force]        moves every server to it (fresh server; TCP 8443 open)
  move -status | -cancel         show or withdraw a pending move
  move -undo                     use this hub again after a move

Back up (local files, no running hub needed)
  backup FILE                    encrypted hub settings and identity; enter passphrase twice
  backup-verify FILE             verify integrity and show inventory without restoring
  restore FILE -dir NEW_DIR      restore into a path that does not exist; never starts the hub

Dashboard
  info                           dashboard address and certificate fingerprint
  update [-status] [-no-wait]    update the hub itself to the latest release from GitHub
  passwd [-user NAME]            set the dashboard username and password
  completion bash                shell completion: source <(meshgate-hub completion bash)
  version

Flags for every command: -json (machine-readable output), -yes (do not ask), -dir DIR.
SERVER, TUNNEL and GROUP take a name, an id, or a unique beginning of either.
Changes wait until the hub has applied them; add -no-wait to return at once.
`

// cliCommands are handled by runCLI; anything else is the hub itself or one
// of the older commands in main.go.
var cliCommands = map[string]bool{
	"backup": true, "backup-verify": true, "restore": true, "move": true,
	"status": true, "servers": true, "server": true, "tunnels": true, "tunnel": true,
	"methods": true, "test": true, "trial": true, "groups": true, "group": true,
	"live": true, "menu": true, "update": true, "help": true, "completion": true, "__complete": true,
	"node": true, "nodes": true, "pair": true, "pairs": true,
}

// runCLI runs one command and returns the process exit code.
func runCLI(dir, cmd string, args []string) int {
	o := &opts{dir: dir}
	err := dispatch(o, cmd, args)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	case errors.Is(err, errQuiet):
		return 1
	}
	fmt.Fprintln(os.Stderr, red("✗")+" "+err.Error())
	return 1
}

// errQuiet: the failure was already explained on screen.
var errQuiet = errors.New("failed")

func dispatch(o *opts, cmd string, args []string) error {
	sub := func() (string, []string) {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return "", args
		}
		return args[0], args[1:]
	}
	switch cmd {
	case "backup", "backup-verify", "restore":
		return cmdBackup(o, cmd, args)
	case "move":
		return cmdMove(o, args)
	case "help":
		if len(args) > 0 {
			return dispatch(o, args[0], []string{"-h"})
		}
		fmt.Print(helpText)
		return nil
	case "status":
		return cmdStatus(o, args)
	case "servers", "nodes":
		return cmdServers(o, args)
	case "server", "node":
		s, rest := sub()
		return cmdServer(o, s, rest)
	case "tunnels", "pairs":
		return cmdTunnels(o, args)
	case "tunnel", "pair":
		s, rest := sub()
		return cmdTunnel(o, s, rest)
	case "methods":
		return cmdMethods(o, args)
	case "test", "trial":
		s, rest := sub()
		return cmdTest(o, s, rest)
	case "groups":
		return cmdGroups(o, args)
	case "group":
		s, rest := sub()
		return cmdGroup(o, s, rest)
	case "live":
		return cmdLive(o, args)
	case "menu":
		return runMenu(o)
	case "update", "upgrade":
		return cmdHubUpdate(o, args)
	case "completion":
		return cmdCompletion(args)
	case "__complete":
		return cmdComplete(o, args)
	}
	fmt.Fprint(os.Stderr, helpText)
	return errUsage
}

// flags makes a flag set that also takes the common flags.
func flags(o *opts, name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.json, "json", o.json, "machine-readable output")
	fs.BoolVar(&o.yes, "yes", o.yes, "do not ask for confirmation")
	fs.BoolVar(&o.yes, "y", o.yes, "do not ask for confirmation")
	fs.StringVar(&o.dir, "dir", o.dir, "hub state directory")
	fs.Usage = func() { fmt.Fprintf(os.Stderr, "usage: meshgate-hub %s\n", usage) }
	return fs
}

// parse accepts flags before, between and after positional arguments.
func parse(fs *flag.FlagSet, args []string, min, max int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fs.SetOutput(os.Stdout)
				fs.Usage()
				fmt.Println("flags:")
				fs.PrintDefaults()
				return nil, err
			}
			fs.Usage()
			fmt.Fprintln(os.Stderr, err)
			return nil, errUsage
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	if len(pos) < min || (max >= 0 && len(pos) > max) {
		fs.Usage()
		return nil, errUsage
	}
	return pos, nil
}

func usageErr(usage string) error {
	fmt.Fprintf(os.Stderr, "usage: meshgate-hub %s\n", usage)
	return errUsage
}

// ---- status ---------------------------------------------------------------

func cmdStatus(o *opts, args []string) error {
	if _, err := parse(flags(o, "status", "status"), args, 0, 0); err != nil {
		return err
	}
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(s)
	}
	online := 0
	for _, n := range s.Nodes {
		if n.Online {
			online++
		}
	}
	states := map[string]int{}
	for _, p := range s.Pairs {
		states[p.State]++
	}
	fmt.Printf("%s %s  %s\n\n", bold("MeshGate Hub"), s.Hub.Version, s.Hub.URL)
	kv("Servers", fmt.Sprintf("%d (%d online)", len(s.Nodes), online))
	kv("Tunnels", fmt.Sprintf("%d%s", len(s.Pairs), countStates(states)))
	kv("Groups", strconv.Itoa(len(s.Groups)))
	kv("Test", trialLine(s))
	kv("Certificate", certLine(s.Cert))
	kv("Login", s.User)
	fmt.Println()
	printServers(s)
	if len(s.Pairs) > 0 {
		fmt.Println()
		printTunnels(s)
	}
	return nil
}

func countStates(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", m[k], k))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func trialLine(s *apiState) string {
	t := s.Trial
	if t == nil || !t.Running {
		return "none running"
	}
	cur := ""
	if names := activeNames(t); names != "" {
		cur = ", now " + names
	}
	return fmt.Sprintf("running: %d of %d methods between %s and %s%s", len(t.Results), t.Total,
		s.nodeName(t.Iran), s.nodeName(t.Kharej), cur)
}

func certLine(c hub.CertStatus) string {
	switch {
	case c.Mode == "letsencrypt" && !c.Expires.IsZero():
		return fmt.Sprintf("Let's Encrypt, valid until %s", c.Expires.Format("2006-01-02"))
	case c.Error != "":
		return c.Mode + " (" + c.Error + ")"
	case c.Pending:
		return c.Mode + " (requesting a trusted certificate)"
	}
	return c.Mode
}

// ---- servers --------------------------------------------------------------

func nodeStatus(n hub.NodeView) string {
	switch {
	case n.Updating:
		return "updating"
	case n.UpdateError != "":
		return "update failed"
	case n.Online:
		return "online"
	}
	return "offline"
}

func printServers(s *apiState) {
	if len(s.Nodes) == 0 {
		fmt.Println("No servers yet. Add one: meshgate-hub server add")
		return
	}
	use := map[string]int{}
	for _, p := range s.Pairs {
		use[p.Iran]++
		use[p.Kharej]++
	}
	t := &table{}
	t.row("SERVER", "ADDRESS", "STATUS", "VERSION", "TUNNELS", "LAST SEEN", "ID")
	for _, n := range s.Nodes {
		st := nodeStatus(n)
		ver := n.Software
		var vtint func(string) string
		if ver != "" && s.Hub.Version != "" && ver != s.Hub.Version {
			vtint = yellow
		}
		seen := "now"
		if !n.Online {
			seen = ago(n.LastSeen)
		}
		t.rowc([]string{n.Name, n.Address, st, ver, strconv.Itoa(use[n.ID]), seen, n.ID},
			[]func(string) string{nil, nil, stateColor(st), vtint})
	}
	t.print(os.Stdout)
	for _, n := range s.Nodes {
		if n.UpdateError != "" {
			fmt.Printf("  %s %s: %s\n", red("!"), n.Name, n.UpdateError)
		}
	}
}

func cmdServers(o *opts, args []string) error {
	if _, err := parse(flags(o, "servers", "servers"), args, 0, 0); err != nil {
		return err
	}
	s, err := newClient(o.dir).state()
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(s.Nodes)
	}
	printServers(s)
	return nil
}

func nodeIPs(n hub.NodeView) (out []string) {
	for _, a := range n.IPs {
		s := a.IP
		if a.Local != "" {
			s += "=" + a.Local
		}
		if a.Label != "" {
			s += " (" + a.Label + ")"
		}
		out = append(out, s)
	}
	return out
}

// serverIP lists the IPs of a server that tunnels can choose, and adds what
// the server cannot report itself: a public IP that a NAT passes on to it.
func serverIP(c *client, o *opts, args []string) error {
	const usage = "server ip SERVER [add IP[=INTERNAL-IP] [LABEL] | remove IP]"
	pos, err := parse(flags(o, "server ip", usage), args, 1, 4)
	if err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	n, err := s.node(pos[0])
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		if o.json {
			return printJSON(n.IPs)
		}
		if len(n.IPs) == 0 {
			fmt.Printf("%s has not reported its IPs; it must be online and up to date (meshgate-hub server update %s).\n", n.Name, n.Name)
			return nil
		}
		t := &table{}
		t.row("IP", "ON THE SERVER", "LABEL", "SOURCE")
		for _, a := range n.IPs {
			source := "reported"
			if a.Added {
				source = "added"
			}
			t.row(a.IP, orDefault(a.Local, a.IP), a.Label, source)
		}
		t.print(os.Stdout)
		return nil
	}
	list := []hub.NodeIP{}
	for _, a := range n.IPs {
		if a.Added {
			list = append(list, a)
		}
	}
	at := func(ip string) int {
		return slices.IndexFunc(list, func(a hub.NodeIP) bool { return a.IP == ip })
	}
	done := ""
	switch {
	case pos[1] == "add" && len(pos) >= 3:
		var a hub.NodeIP
		a.IP, a.Local, _ = strings.Cut(pos[2], "=")
		if len(pos) == 4 {
			a.Label = pos[3]
		}
		if i := at(a.IP); i >= 0 {
			list[i] = a
		} else {
			list = append(list, a)
		}
		done = "tunnels can now use " + a.IP
	case pos[1] == "remove" && len(pos) == 3:
		i := at(pos[2])
		if i < 0 {
			return fmt.Errorf("%s was not added to %s by hand; the server reports its own IPs itself", pos[2], n.Name)
		}
		list = slices.Delete(list, i, i+1)
		done = pos[2] + " removed"
	default:
		return usageErr(usage)
	}
	if err := c.do("PUT", "/api/nodes/"+n.ID+"/ips", map[string]any{"ips": list}, nil, 30*time.Second); err != nil {
		return err
	}
	fmt.Printf("%s %s: %s.\n", green("✓"), n.Name, done)
	return nil
}

func cmdServer(o *opts, sub string, args []string) error {
	c := newClient(o.dir)
	switch sub {
	case "add", "join":
		fs := flags(o, "server add", "server add [-raw]")
		raw := fs.Bool("raw", false, "print only the join token")
		if _, err := parse(fs, args, 0, 0); err != nil {
			return err
		}
		var out struct {
			Token   string `json:"token"`
			Install string `json:"install"`
			Expires string `json:"expires"`
		}
		if err := c.do("POST", "/api/join", nil, &out, 30*time.Second); err != nil {
			return err
		}
		if o.json {
			return printJSON(out)
		}
		rawJoin = *raw
		printJoin(out.Token, out.Install)
		return nil
	case "show", "info":
		if _, err := parse(flags(o, "server show", "server show SERVER"), args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		n, err := s.node(args[0])
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(n)
		}
		st := nodeStatus(n)
		kv("Server", bold(n.Name))
		kv("ID", n.ID)
		kv("Address", n.Address)
		if len(n.IPs) > 1 {
			kv("IPs", strings.Join(nodeIPs(n), ", "))
		}
		kv("Status", stateColor(st)(st))
		kv("Version", n.Software)
		if !n.Online {
			kv("Last seen", ago(n.LastSeen))
		}
		if n.UpdateError != "" {
			kv("Update", red(n.UpdateError))
		}
		var ts []string
		for _, p := range s.Pairs {
			switch n.ID {
			case p.Iran:
				ts = append(ts, p.Name+" (Iran side)")
			case p.Kharej:
				ts = append(ts, p.Name+" (Kharej side)")
			}
		}
		kv("Tunnels", strings.Join(ts, ", "))
		return nil
	case "rename":
		if _, err := parse(flags(o, "server rename", "server rename SERVER NEW-NAME"), args, 2, 2); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		n, err := s.node(args[0])
		if err != nil {
			return err
		}
		if err := c.do("PUT", "/api/nodes/"+n.ID, map[string]string{"name": args[1]}, nil, 30*time.Second); err != nil {
			return err
		}
		fmt.Printf("%s Renamed %s to %s.\n", green("✓"), n.Name, args[1])
		return nil
	case "address":
		if _, err := parse(flags(o, "server address", "server address SERVER IP|auto"), args, 2, 2); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		n, err := s.node(args[0])
		if err != nil {
			return err
		}
		ip := args[1]
		if strings.EqualFold(ip, "auto") {
			ip = ""
		}
		if err := c.do("PUT", "/api/nodes/"+n.ID, map[string]string{"address": ip}, nil, 30*time.Second); err != nil {
			return err
		}
		if ip == "" {
			fmt.Printf("%s %s: address detected automatically again.\n", green("✓"), n.Name)
		} else {
			fmt.Printf("%s %s: other servers now reach it at %s. Redeploy its tunnels to use it: meshgate-hub tunnel redeploy TUNNEL\n", green("✓"), n.Name, ip)
		}
		return nil
	case "ip", "ips":
		return serverIP(c, o, args)
	case "update":
		fs := flags(o, "server update", "server update SERVER... | -all [-no-wait]")
		all := fs.Bool("all", false, "every online server that is not on the hub's version")
		noWait := fs.Bool("no-wait", false, "do not wait for the result")
		pos, err := parse(fs, args, 0, -1)
		if err != nil {
			return err
		}
		if len(pos) == 0 && !*all {
			return usageErr("server update SERVER... | -all [-no-wait]")
		}
		return updateServers(c, o, pos, *all, !*noWait)
	case "remove", "rm", "delete":
		if _, err := parse(flags(o, "server remove", "server remove SERVER [-yes]"), args, 1, 1); err != nil {
			return err
		}
		s, err := c.state()
		if err != nil {
			return err
		}
		n, err := s.node(args[0])
		if err != nil {
			return err
		}
		if !confirm(o, fmt.Sprintf("Remove server %s from the hub? (MeshGate stays installed there)", n.Name)) {
			return errQuiet
		}
		if err := c.do("DELETE", "/api/nodes/"+n.ID, nil, nil, 30*time.Second); err != nil {
			return err
		}
		fmt.Printf("%s Removed %s. To uninstall MeshGate there, run on it: sudo meshgate → Uninstall\n", green("✓"), n.Name)
		return nil
	case "":
		return cmdServers(o, args)
	}
	return usageErr("server add|show|rename|address|update|remove ...  (meshgate-hub help)")
}

func updateServers(c *client, o *opts, names []string, all, wait bool) error {
	s, err := c.state()
	if err != nil {
		return err
	}
	var targets []hub.NodeView
	if all {
		for _, n := range s.Nodes {
			if n.Online && (n.Software != s.Hub.Version || n.CannotTest) {
				targets = append(targets, n)
			}
		}
		if len(targets) == 0 {
			fmt.Printf("Every online server already runs %s.\n", s.Hub.Version)
			return nil
		}
	}
	for _, q := range names {
		n, err := s.node(q)
		if err != nil {
			return err
		}
		targets = append(targets, n)
	}
	failed := false
	for _, n := range targets {
		if err := c.do("POST", "/api/nodes/"+n.ID+"/update", nil, nil, 30*time.Second); err != nil {
			fmt.Printf("%s %s: %v\n", red("✗"), n.Name, err)
			failed = true
			continue
		}
		fmt.Printf("▸ Updating %s from %s to %s...\n", n.Name, orDash(n.Software), s.Hub.Version)
	}
	if !wait {
		return nil
	}
	pending := map[string]hub.NodeView{}
	for _, n := range targets {
		pending[n.ID] = n
	}
	deadline := time.Now().Add(5 * time.Minute)
	time.Sleep(3 * time.Second)
	for len(pending) > 0 && time.Now().Before(deadline) {
		cur, err := c.state()
		if err == nil {
			for _, n := range cur.Nodes {
				before, ok := pending[n.ID]
				if !ok || n.Updating {
					continue
				}
				switch {
				case n.UpdateError != "":
					fmt.Printf("%s %s: %s\n", red("✗"), n.Name, n.UpdateError)
					failed = true
				case n.Online && n.Software == cur.Hub.Version:
					fmt.Printf("%s %s now runs %s.\n", green("✓"), n.Name, n.Software)
				case n.Online:
					fmt.Printf("%s %s is back on %s (from %s).\n", yellow("!"), n.Name, n.Software, before.Software)
				default:
					continue // not back yet
				}
				delete(pending, n.ID)
			}
		}
		if len(pending) > 0 {
			time.Sleep(3 * time.Second)
		}
	}
	for _, n := range pending {
		fmt.Printf("%s %s: no result within 5 minutes; check it with: meshgate-hub server show %s\n", yellow("!"), n.Name, n.Name)
		failed = true
	}
	if failed {
		return errQuiet
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

// ---- hub self-update --------------------------------------------------------

func cmdHubUpdate(o *opts, args []string) error {
	fs := flags(o, "update", "update [-status] [-no-wait]")
	status := fs.Bool("status", false, "show the last or running hub update")
	noWait := fs.Bool("no-wait", false, "do not wait for the hub to come back")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	c := newClient(o.dir)
	if *status {
		var st hub.HubUpdateStatus
		if err := c.do("GET", "/api/hub/update", nil, &st, 30*time.Second); err != nil {
			return err
		}
		if o.json {
			return printJSON(st)
		}
		printHubUpdateStatus(st)
		return nil
	}
	var vs hub.VersionStatus
	if err := c.do("GET", "/api/version?refresh=1", nil, &vs, 30*time.Second); err != nil {
		return err
	}
	if vs.Error != "" {
		return fmt.Errorf("cannot check for updates: %s", vs.Error)
	}
	if !vs.UpdateAvailable {
		fmt.Printf("MeshGate %s is already the latest version.\n", vs.Current)
		return nil
	}
	var started struct {
		Started bool   `json:"started"`
		From    string `json:"from"`
		Latest  string `json:"latest"`
	}
	if err := c.do("POST", "/api/hub/update", nil, &started, 30*time.Second); err != nil {
		return err
	}
	if *noWait {
		if o.json {
			return printJSON(started)
		}
		fmt.Printf("▸ Updating MeshGate Hub from %s to %s...\n", started.From, started.Latest)
		fmt.Println("The hub restarts when the update runs; follow it with: meshgate-hub update -status")
		return nil
	}
	if !o.json {
		fmt.Printf("▸ Updating MeshGate Hub from %s to %s...\n", started.From, started.Latest)
	}
	deadline := time.Now().Add(5 * time.Minute)
	time.Sleep(2 * time.Second)
	for time.Now().Before(deadline) {
		var st hub.HubUpdateStatus
		if err := c.do("GET", "/api/hub/update", nil, &st, 15*time.Second); err == nil && st.Done {
			if o.json {
				return printJSON(st)
			}
			if st.OK {
				fmt.Printf("%s Hub updated to %s.\n", green("✓"), orDash(st.DiskVersion))
				return nil
			}
			printHubUpdateStatus(st)
			return errQuiet
		}
		time.Sleep(2 * time.Second)
	}
	fmt.Printf("%s The hub did not report a result within 5 minutes; check it with: meshgate-hub update -status\n", yellow("!"))
	return errQuiet
}

func printHubUpdateStatus(st hub.HubUpdateStatus) {
	switch {
	case st.Running:
		fmt.Printf("%s Updating the hub...\n", yellow("▸"))
	case st.Done && st.OK:
		fmt.Printf("%s Hub updated to %s.\n", green("✓"), orDash(st.DiskVersion))
	case st.Done:
		msg := "Hub update failed"
		if st.Stage != "" {
			msg += " at " + st.Stage
		}
		fmt.Printf("%s %s.\n", red("✗"), msg)
		if st.FailedService != "" {
			fmt.Printf("  failed service: %s\n", st.FailedService)
		}
		lines := strings.Split(strings.TrimRight(st.Log, "\n"), "\n")
		if len(lines) > 12 {
			lines = lines[len(lines)-12:]
		}
		if log := strings.TrimSpace(strings.Join(lines, "\n")); log != "" {
			fmt.Println(log)
		}
	default:
		fmt.Println("No hub update is running.")
	}
}
