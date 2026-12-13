package cli

import (
	"flag"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// GroupCommand implements `meshgate group ...`: add, list, status and remove.
// Groups are the redundancy layer, so these commands are the everyday way to
// wire several Kharej locations behind one public port.
func GroupCommand(args []string) error {
	if len(args) == 0 {
		GroupUsage()
		return nil
	}
	switch strings.ToLower(args[0]) {
	case "add", "create":
		return groupAdd(args[1:])
	case "list", "ls":
		return groupList()
	case "status", "stat":
		return groupStatus(args[1:])
	case "remove", "rm", "delete":
		return groupRemove(args[1:])
	default:
		GroupUsage()
		return fmt.Errorf("unknown group command %q", args[0])
	}
}

// GroupUsage prints the group command help.
func GroupUsage() {
	fmt.Print(`Usage: meshgate group <command>

  add <name> --port <p> --member <tunnel>:<target>[:<weight>] ...
      Create a group: one public port served by several tunnel members.
        --port <p>          public port users connect to
        --policy <p>        failover (default) | balance | sticky
        --member, -m        repeatable; tunnel name, service port on the far
                            side, and optional weight for balance
        --proxy             send a PROXY v2 header so the far side logs the
                            real client address
        --probe <seconds>   active probe interval (0 = default, -1 = off)
  list                    groups with policy, members and port
  status [name]           live health from the running agent
  remove <name>           delete a group and restore its member tunnels
`)
}

// memberList collects repeated -m flags.
type memberList []string

func (m *memberList) String() string { return strings.Join(*m, ",") }
func (m *memberList) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func groupAdd(args []string) error {
	// Go's flag package stops at the first non-flag argument, but the natural
	// way to type this is `group add web --port 443 -m a:8443`. Take the name
	// out first so both orders work.
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		args = args[1:]
	}

	fs := flag.NewFlagSet("group add", flag.ContinueOnError)
	port := fs.Int("port", 0, "public port")
	policy := fs.String("policy", "failover", "failover | balance | sticky")
	proxy := fs.Bool("proxy", false, "send a PROXY v2 header to the member")
	probe := fs.Int("probe", 0, "probe interval in seconds (0 default, -1 off)")
	var mem memberList
	fs.Var(&mem, "member", "tunnel:target[:weight] (repeatable)")
	fs.Var(&mem, "m", "alias of --member")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" && fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if name == "" || fs.NArg() > 1 {
		return fmt.Errorf("usage: meshgate group add <name> --port <p> -m <tunnel>:<target>")
	}
	if len(mem) == 0 {
		return fmt.Errorf("a group needs at least one --member")
	}

	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		return err
	}
	g := catalog.Group{
		Name: name, Port: *port, Policy: *policy,
		ProxyProtocol: *proxy, ProbeSeconds: *probe,
	}
	for _, spec := range mem {
		m, perr := parseMember(spec)
		if perr != nil {
			return perr
		}
		g.Members = append(g.Members, m)
	}

	if err := tunnel.CreateGroup(st, &g); err != nil {
		return err
	}
	fmt.Printf("group %s created: port %d, %s, %d members\n", g.Name, g.Port, g.Policy, len(g.Members))
	for _, m := range g.Members {
		fmt.Printf("  %-12s 127.0.0.1:%d -> :%d\n", m.Tunnel, m.Local, m.Target)
	}
	fmt.Println("\nThe member tunnels now listen on loopback only; the group is the public entry.")
	if g.ProxyProtocol {
		fmt.Println("PROXY v2 is on: enable proxy_protocol on the service at the far end.")
	}
	return nil
}

// parseMember reads tunnel:target[:weight].
func parseMember(spec string) (catalog.GroupMember, error) {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) < 2 || len(parts) > 3 {
		return catalog.GroupMember{}, fmt.Errorf("member %q must be tunnel:target[:weight]", spec)
	}
	m := catalog.GroupMember{Tunnel: parts[0]}
	target, err := strconv.Atoi(parts[1])
	if err != nil || target < 1 || target > 65535 {
		return catalog.GroupMember{}, fmt.Errorf("member %q: target port must be 1-65535", spec)
	}
	m.Target = target
	if len(parts) == 3 {
		w, err := strconv.Atoi(parts[2])
		if err != nil || w < 1 || w > 100 {
			return catalog.GroupMember{}, fmt.Errorf("member %q: weight must be 1-100", spec)
		}
		m.Weight = w
	}
	return m, nil
}

func groupList() error {
	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		return err
	}
	if len(st.Groups) == 0 {
		fmt.Println("no groups configured")
		return nil
	}
	live := map[string]tunnel.GroupStatus{}
	for _, s := range tunnel.ReadAllGroupStatus() {
		live[s.Name] = s
	}
	fmt.Printf("%-12s %-6s %-10s %-8s %s\n", "NAME", "PORT", "POLICY", "MEMBERS", "HEALTH")
	for _, g := range st.Groups {
		health := "-"
		if s, ok := live[g.Name]; ok {
			if s.Error != "" {
				health = "error: " + s.Error
			} else {
				health = fmt.Sprintf("%d/%d up, %d open", s.Healthy, len(g.Members), s.Open)
			}
		}
		fmt.Printf("%-12s %-6d %-10s %-8d %s\n", g.Name, g.Port, g.Policy, len(g.Members), health)
	}
	return nil
}

func groupStatus(args []string) error {
	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		return err
	}
	var groups []catalog.Group
	if len(args) == 1 {
		g, ok := st.FindGroup(args[0])
		if !ok {
			return fmt.Errorf("group %q not found", args[0])
		}
		groups = []catalog.Group{g}
	} else {
		groups = st.Groups
	}
	if len(groups) == 0 {
		fmt.Println("no groups configured")
		return nil
	}
	live := map[string]tunnel.GroupStatus{}
	for _, s := range tunnel.ReadAllGroupStatus() {
		live[s.Name] = s
	}
	for _, g := range groups {
		s, running := live[g.Name]
		fmt.Printf("group %s: port %d, policy %s", g.Name, g.Port, g.Policy)
		if running && s.Error == "" {
			fmt.Printf(", %d/%d up, %d open connections", s.Healthy, len(g.Members), s.Open)
			if !s.At.IsZero() {
				fmt.Printf(" (updated %s)", s.At.Format("15:04:05"))
			}
			fmt.Println()
		} else {
			fmt.Println(" — not running")
		}
		fmt.Printf("  %-12s %-18s %-8s %-6s %s\n", "MEMBER", "LOOPBACK", "TARGET", "WEIGHT", "STATE")
		for _, m := range g.Members {
			state := "unknown"
			if running && s.Error == "" {
				for _, ms := range s.Members {
					if ms.Name == m.Tunnel {
						state = "up"
						if !ms.Up {
							state = "DOWN"
							if ms.LastErr != "" {
								state = "DOWN (" + ms.LastErr + ")"
							}
						}
					}
				}
			}
			// A stored weight of 0 means "unset", which the balancer treats as 1.
			weight := m.Weight
			if weight == 0 {
				weight = 1
			}
			fmt.Printf("  %-12s %-18s %-8d %-6d %s\n", m.Tunnel,
				fmt.Sprintf("127.0.0.1:%d", m.Local), m.Target, weight, state)
		}
		fmt.Println()
	}
	return nil
}

func groupRemove(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: meshgate group remove <name>")
	}
	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		return err
	}
	if err := tunnel.RemoveGroup(st, args[0]); err != nil {
		return err
	}
	fmt.Printf("group %s removed; member tunnels restored to standalone forwarding\n", args[0])
	return nil
}

// GroupStatusSummary is used by the status table: groups that have no healthy
// member are worth showing next to failing tunnels.
func GroupStatusSummary() []string {
	var out []string
	statuses := tunnel.ReadAllGroupStatus()
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	for _, s := range statuses {
		if s.Healthy == 0 {
			out = append(out, fmt.Sprintf("group %s has no healthy member", s.Name))
		}
	}
	return out
}
