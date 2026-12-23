package hub_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
	"meshgate/pkg/tunnel"
)

// The kernel's own view of a leftover vti next to an xfrm-ipsec tunnel that was
// made on the server: a real hub, the real node executor and the real kernel
// helper on Kharej. Only systemd is replaced, and Iran is a store without
// interfaces. It needs root and runs only in namespaces of its own:
//
//	TMPDIR=/tmp go test -c -o /tmp/hub.test ./pkg/hub
//	unshare --net --mount --propagation private -- bash -ec '
//	  mount -t sysfs -o ro sysfs /sys; mount -t tmpfs tmpfs /run
//	  mount -t tmpfs tmpfs /usr/local/lib; mkdir /usr/local/lib/meshgate /run/bin
//	  install -m 755 scripts/meshgate-kernel.sh /usr/local/lib/meshgate/meshgate-kernel
//	  printf "#!/bin/sh\nexit 1\n" > /run/bin/modprobe; chmod 755 /run/bin/modprobe
//	  ip link set lo up; ip link add underlay type dummy
//	  ip addr add 192.0.2.2/30 dev underlay; ip link set underlay up
//	  cd pkg/hub; PATH=/run/bin:$PATH TMPDIR=/tmp MESHGATE_TEST_NETNS=1 \
//	    /tmp/hub.test -test.v -test.run TestKernelIPsecSurvivesTestCleanup'
func TestKernelIPsecSurvivesTestCleanup(t *testing.T) {
	if os.Getenv("MESHGATE_TEST_NETNS") != "1" {
		t.Skip("needs its own network and mount namespaces, see the comment")
	}
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name != "lo" && l.Name != "underlay" && l.Flags&net.FlagUp != 0 {
			t.Fatalf("not an isolated namespace: it has %s", l.Name)
		}
	}
	for _, route := range []string{"reconnect", "preflight"} {
		t.Run(route, func(t *testing.T) { kernelIPsec(t, route) })
	}
}

func kernelIPsec(t *testing.T, route string) {
	sweep := time.Hour
	if route == "reconnect" {
		sweep = 100 * time.Millisecond
	}
	hub.SetTrialTimers(t, time.Second, sweep, 2*sweep)
	dir := t.TempDir()
	t.Setenv("CT_DIR", dir)
	fakeSystemd(t)
	r := newRig(t)
	iran, kharej := &storeExec{dir: t.TempDir()}, &node.TunnelExecutor{StoreDir: dir}
	r.join("tehran", "192.0.2.1", iran)
	r.join("frankfurt", "192.0.2.2", kharej)
	trial := func(method string) error {
		req := trialReq(method)
		req.PerTry, req.Ports = 1, nil
		_, err := r.trial(req)
		return err
	}
	base := xfrm(t)

	// Control: with no such tunnel on the server, a test leaves nothing.
	var during string
	iran.onTest(func() { during = xfrm(t) })
	if err := trial("vti"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(during, "mark") || xfrm(t) != base || len(r.hub.Pairs()) != 0 {
		t.Fatalf("normal cleanup: during\n%s\nafter\n%s", during, xfrm(t))
	}
	t.Logf("CONTROL normal cleanup: %d policies during the test, %d after", strings.Count(during, "dir "), strings.Count(xfrm(t), "dir "))

	// The owner sets up xfrm-ipsec in the server's panel while a vti is tested.
	var before string
	iran.onTest(func() {
		st, err := catalog.LoadStore(dir)
		office := catalog.TunnelConfig{Name: "office", Role: "kharej", Method: "xfrm-ipsec", Index: 200, LocalIP: "192.0.2.2", RemoteIP: "192.0.2.1", MTU: 1400}
		if err == nil {
			err = tunnel.Create(st, &office)
		}
		if err == nil {
			err = tunnel.Apply(office)
		}
		if err != nil {
			t.Error(err)
		}
		before = xfrm(t)
	})
	err := trial("vti")
	t.Logf("trial: %v", err)
	t.Logf("BEFORE cleanup\n%s", before)
	if !strings.Contains(before, "proto gre") {
		t.Fatal("the owner's policy was never there")
	}
	if route == "reconnect" {
		_, b := r.nodeIDs()
		r.hub.DropNodeForTest(b)
		time.Sleep(2 * time.Second) // it reconnects and is swept
	} else if err := trial("wireguard"); err != nil {
		t.Fatal(err)
	}
	after := xfrm(t)
	t.Logf("AFTER cleanup by %s\n%s", route, after)
	if after != before {
		t.Fatal("the owner's IPsec changed")
	}
	ps := r.hub.Pairs()
	if len(ps) != 1 || !strings.Contains(ps[0].LastError, "office") {
		t.Fatalf("not kept for later: %+v", ps)
	}

	// The owner deletes his tunnel: now the leftover can go.
	st, err := catalog.LoadStore(dir)
	if err == nil {
		err = tunnel.Remove(st, "office")
	}
	if err != nil {
		t.Fatal(err)
	}
	if route == "reconnect" {
		r.wait("the leftover to be removed", func() bool { return len(r.hub.Pairs()) == 0 })
	} else if err := trial("wireguard"); err != nil {
		t.Fatal(err)
	}
	if got := xfrm(t); got != base || len(r.hub.Pairs()) != 0 {
		t.Fatalf("left after the retry: %+v\n%s", r.hub.Pairs(), got)
	}
	t.Log("RETRY removed the leftover, no policy or state left")
}

// xfrm lists the kernel's IPsec policies and states, the latter with a hash in
// place of the keys and without the packet counters.
func xfrm(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	for _, what := range []string{"policy", "state"} {
		b, err := exec.Command("ip", "xfrm", what).CombinedOutput()
		if err != nil {
			t.Errorf("ip xfrm %s: %v %s", what, err, b)
		}
		for _, line := range strings.SplitAfter(string(b), "\n") {
			if key, ok := strings.CutPrefix(strings.TrimSpace(line), "aead "); ok {
				line = fmt.Sprintf("	aead sha256 %.8x\n", sha256.Sum256([]byte(key)))
			}
			// Not the counters, which change with every encrypted packet.
			if !strings.Contains(line, "replay") && slices.ContainsFunc([]string{"src ", "dir ", "mark ", "proto ", "aead "}, func(s string) bool { return strings.Contains(line, s) }) {
				out.WriteString(line)
			}
		}
	}
	return out.String()
}

// fakeSystemd runs the kernel helper for meshgate@ units.
func fakeSystemd(t *testing.T) {
	var mu sync.Mutex
	active := map[string]bool{}
	orig := tunnel.Run
	t.Cleanup(func() { tunnel.Run = orig })
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name != "systemctl" {
			return orig(name, args...)
		}
		mu.Lock()
		defer mu.Unlock()
		unit := args[len(args)-1]
		tun, kernel := strings.CutPrefix(strings.TrimSuffix(unit, ".service"), "meshgate@")
		switch args[0] {
		case "is-active":
			if !active[unit] {
				return "inactive", errors.New("inactive")
			}
			return "active", nil
		case "disable", "restart":
			if active[unit] && kernel {
				if out, err := orig(tunnel.KernelHelper, "down", tun); err != nil {
					return out, err
				}
			}
			active[unit] = false
		}
		if args[0] == "restart" && kernel {
			if out, err := orig(tunnel.KernelHelper, "up", tun); err != nil {
				return out, err
			}
			active[unit] = true
		}
		return "", nil
	}
}

// storeExec is an Iran server that keeps its tunnels in a store only.
type storeExec struct {
	dir  string
	mu   sync.Mutex
	hook func()
}

func (e *storeExec) onTest(f func()) { e.mu.Lock(); e.hook = f; e.mu.Unlock() }

func (e *storeExec) Create(tc catalog.TunnelConfig) (control.TunnelResult, error) {
	st, err := catalog.LoadStore(e.dir)
	if err != nil {
		return control.TunnelResult{}, err
	}
	tc.LocalIP = "192.0.2.1"
	if err := tunnel.Create(st, &tc); err != nil {
		return control.TunnelResult{}, err
	}
	link, err := catalog.EncodeSetupLink(tc)
	return control.TunnelResult{Name: tc.Name, Link: link, Started: true}, err
}

func (e *storeExec) Import(control.ImportPayload) (control.TunnelResult, error) {
	return control.TunnelResult{}, errors.New("not used")
}
func (e *storeExec) Start(string) error { return nil }
func (e *storeExec) Stop(string) error  { return nil }

func (e *storeExec) Remove(name string) error {
	st, err := catalog.LoadStore(e.dir)
	if err != nil {
		return err
	}
	return st.Delete(name)
}

// RemoveTest removes only the tunnel that the hub's test made.
func (e *storeExec) RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error) {
	st, err := catalog.LoadStore(e.dir)
	if err != nil {
		return control.RemoveTestResult{}, err
	}
	tc, ok := st.Find(p.Name)
	switch {
	case !ok:
		return control.RemoveTestResult{}, nil
	case tc.Method != p.Method || control.TestID(tc.Token) != p.ID:
		return control.RemoveTestResult{Kept: "it is another tunnel"}, nil
	}
	return control.RemoveTestResult{}, st.Delete(p.Name)
}

func (e *storeExec) Metrics(context.Context, control.MetricsRequest) (control.NodeMetrics, error) {
	return control.NodeMetrics{Host: control.HostMetrics{Caps: allCaps}}, nil
}

func (e *storeExec) Status(string) (out []control.TunnelStatus, err error) {
	st, err := catalog.LoadStore(e.dir)
	if err != nil {
		return nil, err
	}
	for _, tc := range st.Tunnels {
		out = append(out, control.TunnelStatus{Name: tc.Name, Method: tc.Method, Role: tc.Role, Peers: []string{tc.RemoteIP}})
	}
	return out, nil
}

func (e *storeExec) UsedSubnets() ([]int, error) { return nil, nil }

func (e *storeExec) Test(_ context.Context, name string) (control.TestResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hook != nil {
		e.hook()
		e.hook = nil
	}
	return control.TestResult{Name: name, Detail: "no interface here"}, nil
}
