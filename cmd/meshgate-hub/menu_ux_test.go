package main

import (
	"strings"
	"testing"
)

func TestMenuGuidesChoicesAndAcceptsNames(t *testing.T) {
	dir := cliHub(t)
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	// Invalid numbers and unknown names ask again instead of dropping back.
	idx := -1
	out := menuInput(t, "nope\n9\ngre\n", func() {
		idx = pickNamed("Pick a method", []string{"gre", "wireguard"}, []string{"gre", "wireguard"})
	})
	want(t, 0, out, 0, "Enter a number or a name", "Choose a number from 1 to 2", "Pick a method")
	if idx != 0 {
		t.Fatalf("picked %d", idx)
	}
	// Names may be abbreviated when only one item matches.
	idx = -1
	menuInput(t, "wire\n", func() {
		idx = pickNamed("Pick a method", []string{"gre", "wireguard"}, []string{"gre", "wireguard"})
	})
	if idx != 1 {
		t.Fatalf("abbrev picked %d", idx)
	}
	// The top-level menu explains where to go and survives a typo.
	out = menuInput(t, "9\n\n0\n", func() { _ = runMenu(&opts{dir: dir}) })
	want(t, 0, out, 0, "What do you want to do?", "Find the best method", "Choose one of the numbers")
}

func TestGroupFormShowsOptionsAndValidates(t *testing.T) {
	dir := cliHub(t)
	code, out := mg(t, dir, "tunnel", "create", "web", "-iran", "teh", "-kharej", "frank", "-method", "tcp", "-ports", "8443")
	want(t, code, out, 0, "healthy")
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	// Tehran is 2. Retry the bad port, then retry empty members, then policy by number.
	out = menuInput(t, "edge\n2\n99999\n8080\n\nweb:443\n9\n2\n", func() { m.groupForm(nil) })
	want(t, 0, out, 0, "Entry port", "1 and 65535", "Add at least one member", "Policy", "spread new connections", "balance")
	if !m.refresh() || len(m.s.Groups) != 1 {
		t.Fatalf("group not created: %s", out)
	}
	g := m.s.Groups[0]
	if g.Name != "edge" || g.Port != 8080 || g.Policy != "balance" || len(g.Members) != 1 || !strings.EqualFold(m.s.pairName(g.Members[0].Pair), "web") {
		t.Fatalf("bad group: %+v", g)
	}
}
