package main

import (
	"strings"

	"meshgate/pkg/catalog"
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

func (f methodFilter) apply(methods []methodInfo) []methodInfo {
	ms := make([]methodInfo, 0)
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
