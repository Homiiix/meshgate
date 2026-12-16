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
var methodGoals = []struct{ key, title string }{
	{"ports", "Port forwarding"},
	{"ip", "IP tunnels"},
	{"ethernet", "Ethernet"},
	{"gaming", "Gaming"},
	{"addons", "Add-ons"},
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
		a.Profile == b.Profile && a.BackupMethod == b.BackupMethod && slices.Equal(a.Ports, b.Ports)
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
func browseMethods(methods []methodInfo, f methodFilter) string {
	const size = 8
	start := 0
	for {
		ms := f.apply(methods)
		end := min(start+size, len(ms))
		fmt.Printf("\n%s · %d matches", bold(orDefault(f.goal, "All methods")), len(ms))
		if f.encrypted {
			fmt.Print(green(" · encrypted only"))
		}
		if f.search != "" {
			fmt.Printf(" · %q", f.search)
		}
		fmt.Println()
		if len(ms) == 0 {
			fmt.Println(yellow("No matching methods. Use / to clear search or 0 to go back."))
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
		fmt.Println(gray("/text search · / clear · e toggle encrypted (E) · 0 back"))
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
		} else {
			fmt.Println(gray("No saved recommendation. Use Find the best method in the main menu to compare."))
		}
		for i, g := range methodGoals {
			opt(strconv.Itoa(i+1), g.title, fmt.Sprintf("%d methods", len((methodFilter{goal: g.key}).apply(m.s.Methods))))
		}
		fmt.Println(gray("? all · /text search · 0 cancel"))
		v := strings.ToLower(ask("Goal number or method name", spec.Method))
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
			fmt.Println(yellow("Choose a goal, enter a method name or type ? to browse."))
			continue
		}
		if name := browseMethods(m.s.Methods, f); name != "" {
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
		fmt.Println(gray("No automatic backup available for " + primary.Name))
		return "", true
	}
	if _, ok := m.s.method(current); !ok || !contains(primary.Backups, current) {
		current = "none"
	}
	for {
		v := strings.ToLower(ask("Backup (? compatible methods, none to disable, 0 cancel)", current))
		switch v {
		case "0", "q":
			return "", false
		case "none":
			return "", true
		case "?":
			if name := browseMethods(eligible, methodFilter{}); name != "" {
				return name, true
			}
		default:
			for _, b := range eligible {
				if b.Name == v {
					return b.Name, true
				}
			}
			fmt.Printf("%q is not a compatible backup for %s.\n", v, primary.Name)
		}
	}
}
