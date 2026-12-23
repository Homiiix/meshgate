package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"meshgate/pkg/catalog"
	"meshgate/pkg/hub"
)

// Keep the goal filters in sync with the Hub dashboard. Gaming spans
// both port forwarding (game-kcp) and IP tunnels.
var methodGoals = []struct{ key, title, desc string }{
	{"ports", "Port forwarding", "forward websites or services to users on Iran"},
	{"ip", "IP tunnels", "route all traffic between the two servers"},
	{"ethernet", "Ethernet", "bridge networks like one Ethernet switch"},
	{"gaming", "Gaming", "low-latency transports for online games"},
	{"addons", "Add-ons", "third-party forwarding tools (frp, xray, …)"},
}

func goalKeys() []string {
	var keys []string
	for _, g := range methodGoals {
		keys = append(keys, g.key)
	}
	return keys
}

func (m methodInfo) matchesGoal(goal string) bool {
	family := catalog.Family(m.Family)
	switch goal {
	case "":
		return true
	case "gaming":
		return family == catalog.FamilyGaming
	case "ports":
		return m.Groupable
	case "ip":
		return !m.Groupable && (family == catalog.FamilyKernelL3 || family == catalog.FamilyUDPCrypt || family == catalog.FamilyStealth || family == catalog.FamilyGaming)
	case "ethernet":
		return family == catalog.FamilyKernelL2
	case "addons":
		return family == catalog.FamilyAddon
	}
	return false
}

type methodFilter struct {
	goal, family, search string
	encrypted            bool
}

func samePairSpec(a, b hub.PairSpec) bool {
	return a.Name == b.Name && a.Iran == b.Iran && a.Kharej == b.Kharej && a.Method == b.Method &&
		a.Profile == b.Profile && a.BackupMethod == b.BackupMethod &&
		a.IranIP == b.IranIP && a.KharejIP == b.KharejIP && a.PortIP == b.PortIP && slices.Equal(a.Ports, b.Ports)
}

func (f methodFilter) apply(methods []methodInfo) []methodInfo {
	// Keep nil for no matches so `-json` stays `null`, as it did before filters.
	var ms []methodInfo
	q := strings.ToLower(strings.TrimSpace(f.search))
	for _, m := range methods {
		if !m.matchesGoal(f.goal) || f.encrypted && !m.Encrypted || f.family != "" && !strings.EqualFold(f.family, m.Family) {
			continue
		}
		if q == "" || strings.Contains(strings.ToLower(m.Name+" "+m.Family+" "+m.Title+" "+m.Summary), q) {
			ms = append(ms, m)
		}
	}
	return ms
}

// browseMethods keeps the displayed numbers local to the current page. A
// typed name is also constrained by the active filters (and backup list).
func browseMethods(methods []methodInfo, f methodFilter, title string) string {
	const size = 8
	start := 0
	for {
		ms := f.apply(methods)
		end := min(start+size, len(ms))
		head := title
		if f.goal != "" {
			head += " · " + f.goal
		}
		if f.encrypted {
			head += " · encrypted only"
		}
		if f.search != "" {
			head += fmt.Sprintf(" · %q", f.search)
		}
		fmt.Printf("\n%s · %d matches\n", bold(head), len(ms))
		if len(ms) == 0 {
			fmt.Println(yellow("No matching methods. Use / to clear search or 0 to go back."))
		} else {
			fmt.Println(gray("  #  E  Method             Description"))
		}
		for i, m := range ms[start:end] {
			enc := "–"
			if m.Encrypted {
				enc = green("E")
			}
			fmt.Printf("  %d  %s  %-18s %s\n", i+1, enc, m.Name, clip(m.Title, 46))
		}
		if len(ms) > size {
			fmt.Printf("%d–%d of %d · n next · p previous\n", start+1, end, len(ms))
		}
		fmt.Println(gray("E = encrypted · type a number or name · /text search · e encrypted-only · 0 back"))
		v := strings.ToLower(ask("Number or name", ""))
		switch {
		case v == "0" || v == "q" || v == "":
			return ""
		case v == "e":
			f.encrypted, start = !f.encrypted, 0
		case strings.HasPrefix(v, "/"):
			f.search, start = strings.TrimSpace(v[1:]), 0
		case v == "n" && end < len(ms):
			start = end
		case v == "p" && start > 0:
			start -= size
		default:
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= end-start {
				return ms[start+n-1].Name
			}
			for _, m := range ms {
				if m.Name == v {
					return m.Name
				}
			}
			fmt.Println(yellow("Choose a matching method or change the filter."))
		}
	}
}

func (m *menu) askMethod(spec hub.PairSpec) (string, string) {
	primary, backup, err := best(m.s, spec.Iran, spec.Kharej)
	for {
		fmt.Println(bold("\n2 · Tunnel method"))
		if err == nil {
			fmt.Printf("%s %s · type best to use it\n", green("Recommended:"), methodLabel(hub.PairSpec{Method: primary, BackupMethod: backup}))
			if t := m.s.LastTrials[spec.Iran+"|"+spec.Kharej]; t != nil && t.Recommend != nil && len(t.Recommend.Why) > 0 {
				fmt.Println(gray("  " + clip(t.Recommend.Why[0], 120)))
			}
		} else {
			fmt.Println(gray("No saved recommendation yet. Main menu option 4 tests methods and recommends one for this route."))
		}
		fmt.Println(gray("Pick the purpose that sounds closest, or type a method name:"))
		for i, g := range methodGoals {
			opt(strconv.Itoa(i+1), g.title, fmt.Sprintf("%s · %d methods", g.desc, len((methodFilter{goal: g.key}).apply(m.s.Methods))))
		}
		fmt.Println(gray("  ?  Browse every method        /name  search   0  cancel"))
		v := strings.ToLower(ask("Goal 1-5, method name, best, /search or ?", spec.Method))
		if v == "0" || v == "q" {
			return "", ""
		}
		if v == "best" {
			if err != nil {
				fmt.Println(yellow(err.Error()))
				continue
			}
			return primary, backup
		}
		if mi, ok := m.s.method(v); ok {
			return mi.Name, spec.BackupMethod
		}
		var f methodFilter
		if n, e := strconv.Atoi(v); e == nil && n > 0 && n <= len(methodGoals) {
			f.goal = methodGoals[n-1].key
		} else if strings.HasPrefix(v, "/") {
			f.search = v[1:]
		} else if v != "?" {
			fmt.Println(yellow("Choose a goal number, enter a method name, type best, /text to search, or ? to browse."))
			continue
		}
		if name := browseMethods(m.s.Methods, f, "Choose a method"); name != "" {
			return name, spec.BackupMethod
		}
	}
}

func (m *menu) askBackup(primary methodInfo, current string) (string, bool) {
	var eligible []methodInfo
	for _, b := range m.s.Methods {
		if contains(primary.Backups, b.Name) {
			eligible = append(eligible, b)
		}
	}
	if len(eligible) == 0 {
		fmt.Println(gray("No automatic backup available for " + primary.Name + " (add-ons and incompatible tunnel kinds cannot be swapped in)."))
		return "", true
	}
	if _, ok := m.s.method(current); !ok || !contains(primary.Backups, current) {
		current = "none"
	}
	fmt.Println(gray(fmt.Sprintf("Automatic backup — %s has %d compatible methods. If the main method stops passing traffic, MeshGate switches to a backup on the same servers. Backups are optional.", primary.Name, len(eligible))))
	for {
		v := strings.ToLower(ask("Backup (name, ? lists choices, none disables, 0 cancels)", current))
		switch v {
		case "0", "q":
			return "", false
		case "none":
			return "", true
		case "?":
			if name := browseMethods(eligible, methodFilter{}, "Compatible backups for "+primary.Name); name != "" {
				return name, true
			}
		default:
			for _, b := range eligible {
				if b.Name == v {
					return b.Name, true
				}
			}
			fmt.Printf("%q is not a compatible backup for %s. Type ? to see the %d allowed choices.\n", v, primary.Name, len(eligible))
		}
	}
}
