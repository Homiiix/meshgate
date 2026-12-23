package l4

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"meshgate/pkg/pck"
)

// inOwnNamespaces runs the calling test again in new network and mount
// namespaces and reports whether this is that run. It needs root.
func inOwnNamespaces(t *testing.T) bool {
	const inside = "MESHGATE_TEST_OWN_NETNS"
	if parent := os.Getenv(inside); parent != "" {
		if now, err := os.Readlink("/proc/self/ns/net"); err != nil || now == parent {
			t.Fatalf("not in a namespace of its own: %s, %v", now, err)
		}
		if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mount("tmpfs", "/run", "tmpfs", 0, ""); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if os.Getuid() != 0 {
		t.Skip("needs root for its own network namespace")
	}
	for _, tool := range []string{"iptables", "ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run", "^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), inside+"="+parent)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS}
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Skipf("cannot create namespaces: %v", err)
	}
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	return false
}

func command(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", args, err, out)
	}
}

func address(t *testing.T, dev, addr string) {
	t.Helper()
	command(t, "ip", "addr", "add", addr, "dev", dev)
	command(t, "ip", "link", "set", dev, "up")
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

func firewall(t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for _, table := range []string{"filter", "raw"} {
		out, err := exec.Command("iptables", "-w", "5", "-t", table, "-S").CombinedOutput()
		if err != nil {
			t.Fatalf("iptables: %v: %s", err, out)
		}
		all.Write(out)
	}
	return all.String()
}

// The engine exits as soon as Run returns, so by then the last pck carrier must
// have removed its firewall rules, connected or not.
func TestPCKDialerRemovesItsRulesBeforeRunReturns(t *testing.T) {
	config := func(role, local, remote string) Config {
		return Config{Role: role, Transport: "pck", Port: 39081, LocalIP: local, RemoteIP: remote, Token: testToken, Conns: 4, Logf: t.Logf}
	}
	const peer = "MESHGATE_TEST_PCK_PEER"
	if os.Getenv(peer) != "" { // the other server, in a namespace of its own
		until(t, "link", func() bool { _, err := net.InterfaceByName("peer"); return err == nil })
		address(t, "peer", "192.0.2.1/30")
		command(t, "ip", "route", "add", "default", "via", "192.0.2.2")
		if err := Run(t.Context(), config("iran", "192.0.2.1", "192.0.2.2"), nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !inOwnNamespaces(t) {
		return
	}
	command(t, "ip", "link", "add", "local", "type", "veth", "peer", "name", "peer")
	address(t, "local", "192.0.2.2/30")
	command(t, "iptables", "-A", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", "owner", "-j", "DROP")
	before := firewall(t)
	dialer := func() (st *Stats, stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		st = &Stats{}
		done := make(chan error, 1)
		go func() { done <- Run(ctx, config("kharej", "192.0.2.2", "192.0.2.1"), st) }()
		return st, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}

	_, stop := dialer()
	until(t, "unanswered dial", func() bool { return strings.Count(firewall(t), "meshgate-pck-") == 3 })
	stop()
	if now := firewall(t); now != before {
		t.Errorf("left after a dial without a peer:\n%s", now)
	}

	server := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$")
	server.Env = append(os.Environ(), peer+"=1")
	server.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	command(t, "ip", "link", "set", "peer", "netns", strconv.Itoa(server.Process.Pid))
	st, stop := dialer()
	until(t, "connection", func() bool { return st.Links.Load() == 4 })
	stop()
	if now := firewall(t); now != before {
		t.Errorf("left after a connected tunnel:\n%s", now)
	}
}

// What a killed engine leaves is removed by the tunnel's secret; other rules stay.
func TestPCKCleanupKeepsOtherRules(t *testing.T) {
	if !inOwnNamespaces(t) {
		return
	}
	command(t, "ip", "link", "add", "local", "type", "dummy")
	address(t, "local", "192.0.2.2/30")
	command(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	command(t, "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "65432", "-j", "DROP")
	other, err := pck.Listen(39082, "another-tunnel-of-the-owner")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	before := firewall(t)
	mine, err := pck.Listen(39081, testToken)
	if err != nil {
		t.Fatal(err)
	}
	listed := firewall(t)
	pck.CleanupPckGuards(testToken)
	if now := firewall(t); now != listed {
		t.Fatalf("rules of a running carrier were removed:\n%s", now)
	}
	// An engine exits as soon as any Close returns, whoever called it first.
	closed := make(chan struct{}, 2)
	for range 2 {
		go func() { mine.Close(); closed <- struct{}{} }()
	}
	<-closed
	if now := firewall(t); now != before {
		t.Fatalf("after close:\n%s", now)
	}
	left := 0 // put the rules back, as if the engine had been killed
	for _, line := range strings.Split(listed, "\n") {
		if !strings.HasPrefix(line, "-A") || strings.Contains(before, line) {
			continue
		}
		table := "raw"
		if strings.Contains(line, "RST") {
			table = "filter"
		}
		left++
		command(t, append([]string{"iptables", "-w", "5", "-t", table}, strings.Fields(strings.ReplaceAll(line, `"`, ""))...)...)
	}
	if left != 3 {
		t.Fatalf("the carrier had %d rules:\n%s", left, listed)
	}
	pck.CleanupPckGuards(testToken)
	if now := firewall(t); now != before {
		t.Fatalf("after cleanup:\n%s\nwant\n%s", now, before)
	}
}
