package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/hub"
)

// Feed the production menu reader, including all retries and cancellations.
func menuInput(t *testing.T, keys string, fn func()) string {
	t.Helper()
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	oldIn, oldReader, oldOut := stdinF, stdinR, os.Stdout
	defer func() { stdinF, stdinR, os.Stdout = oldIn, oldReader, oldOut }()
	stdinF, stdinR = os.Stdin, bufio.NewReader(strings.NewReader(keys))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	os.Stdout = w
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	fn()
	w.Close()
	out := <-done
	if left, _ := io.ReadAll(stdinR); len(left) != 0 {
		t.Fatalf("unused menu input %q; output:\n%s", left, out)
	}
	return out
}

// Use a real terminal for the confirmation guard, with answers from menuInput.
func menuTerminal(t *testing.T) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	id, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", id), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = tty
	t.Cleanup(func() { os.Stdin = old; tty.Close() })
}

func TestGuidedTunnelMenu(t *testing.T) {
	menuTerminal(t)
	dir := cliHub(t)
	m := &menu{o: &opts{dir: dir, yes: true}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	// Servers sorted by name: Frankfurt 1, Tehran 2. Invalid input stays on the current step.
	// Even inherited -yes must not skip the interactive review.
	out := menuInput(t, "decline\n2\n1\ngre\n\n\n\nn\n", m.createTunnel)
	want(t, 0, out, 0, "Create this tunnel on both servers? [y/N]")
	if !m.refresh() || len(m.s.Pairs) != 0 {
		t.Fatal("declined create was dispatched")
	}
	out = menuInput(t, "bad!\nweb\n2\n2\n1\n2\n/nothing-here\n/wireguard\ne\n1\n0\n443,443=80\n443,8443=443\nfastest\n2\ntcp\n?\n/gre\ngre\ny\n", m.createTunnel)
	want(t, 0, out, 0, "Port forwarding", "IP tunnels", "Ethernet", "Gaming", "Add-ons", "different", "No matching", "Review", "tehran → frankfurt", "healthy",
		"Users connect to the Iran server", "forward websites or services", "Ports to forward", "lowest CPU and memory", "Automatic backup", "Compatible backups for", "E = encrypted")
	if !m.refresh() || len(m.s.Pairs) != 1 {
		t.Fatal(out)
	}
	p := m.s.Pairs[0]
	if p.Name != "web" || p.Method != "wireguard" || p.BackupMethod != "gre" || p.Profile != "eco" || strings.Join(p.Ports, ",") != "443,8443=443" || p.Iran != m.s.Nodes[1].ID || p.Kharej != m.s.Nodes[0].ID {
		t.Fatalf("bad create: %+v", p.PairSpec)
	}
	out = menuInput(t, "\nn\n\n\n\n\n", func() { m.editTunnel(p) })
	want(t, 0, out, 0, "Nothing changed")
	// Only the new direction has a saved recommendation in the displayed snapshot.
	// The live hub has none: re-resolving 'best' behind the review would fail.
	m.s.LastTrials = map[string]*hub.TrialView{p.Kharej + "|" + p.Iran: {
		Iran: p.Kharej, Kharej: p.Iran, Finished: time.Now(),
		Recommend: &hub.Recommendation{Primary: "tcp", Backup: "game-kcp", BackupBuiltIn: true},
	}}
	out = menuInput(t, "\ny\n1\n2\nbest\n\n\n\ny\n", func() { m.editTunnel(p) })
	want(t, 0, out, 0, "Recommended", "frankfurt → tehran", "game-kcp", "healthy")
	if !m.refresh() || len(m.s.Pairs) != 1 {
		t.Fatal(out)
	}
	q := m.s.Pairs[0]
	if q.ID != p.ID || q.Iran != p.Kharej || q.Kharej != p.Iran || q.Method != "tcp" || q.BackupMethod != "game-kcp" || q.Profile != p.Profile || strings.Join(q.Ports, ",") != strings.Join(p.Ports, ",") {
		t.Fatalf("bad edit: %+v", q.PairSpec)
	}
	out = menuInput(t, "\nn\ngre\n\n\n\nn\n", func() { m.editTunnel(q) })
	want(t, 0, out, 0, "Rebuild this tunnel? Traffic will pause briefly. [y/N]")
	if !m.refresh() || m.s.Pairs[0].Revision != q.Revision || m.s.Pairs[0].Method != q.Method {
		t.Fatal("declined edit was dispatched")
	}
	out = menuInput(t, "\nn\ngre\n\n\n\ny\n", func() { m.editTunnel(q) })
	if !m.refresh() || m.s.Pairs[0].Method != "gre" || m.s.Pairs[0].BackupMethod != "" {
		t.Fatalf("incompatible fallback survived: %s", out)
	}
	q = m.s.Pairs[0]
	out = menuInput(t, "web2\n\n\n\n\n\ny\n", func() { m.editTunnel(q) })
	if !m.refresh() || m.s.Pairs[0].Name != "web2" || m.s.Pairs[0].Method != "gre" || strings.Join(m.s.Pairs[0].Ports, ",") != "443,8443=443" || m.s.Pairs[0].Profile != "eco" {
		t.Fatalf("rename lost settings: %s", out)
	}
}

func TestGuidedMenuChoosesIPs(t *testing.T) {
	menuTerminal(t)
	dir := cliHubIPs(t)
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	out := menuInput(t, "web\n2\n1\n9\n2\nauto\ngre\n443\n1\n\n\ny\n", m.createTunnel)
	want(t, 0, out, 0, "tehran has several IPs", "Choose one of the IPs shown", "tehran 192.0.2.11 → frankfurt", "healthy")
	if !m.refresh() || len(m.s.Pairs) != 1 || m.s.Pairs[0].IranIP != "192.0.2.11" || m.s.Pairs[0].KharejIP != "" || m.s.Pairs[0].PortIP == "" {
		t.Fatalf("%+v\n%s", m.s.Pairs, out)
	}
	p := m.s.Pairs[0] // Enter keeps the IP; the servers trade places: it goes
	out = menuInput(t, "\nn\n\n\n\n\n\n\n\n", func() { m.editTunnel(p) })
	want(t, 0, out, 0, "Nothing changed")
	out = menuInput(t, "\ny\n1\n2\n\n\n\n\n\n\n\ny\n", func() { m.editTunnel(p) })
	if !m.refresh() || m.s.Pairs[0].IranIP != "" || m.s.Pairs[0].KharejIP != "" || m.s.Pairs[0].PortIP != "" || m.s.Pairs[0].Iran != p.Kharej {
		t.Fatalf("%+v\n%s", m.s.Pairs[0].PairSpec, out)
	}
}

func TestGuidedEditRejectsStaleReview(t *testing.T) {
	menuTerminal(t)
	dir := cliHub(t)
	code, out := mg(t, dir, "tunnel", "create", "web", "-iran", "teh", "-kharej", "frank", "-method", "gre", "-ports", "443")
	want(t, code, out, 0, "healthy")
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	original := m.s.Pairs[0]
	// The menu holds this snapshot while another client changes the ports.
	code, out = mg(t, dir, "tunnel", "edit", "web", "-ports", "8443")
	want(t, code, out, 0, "healthy", "8443")
	out = menuInput(t, "\nn\n\n\neco\n\ny\n", func() { m.editTunnel(original) })
	want(t, 0, out, 0, "Review", "443", "changed since")
	if !m.refresh() || len(m.s.Pairs) != 1 || strings.Join(m.s.Pairs[0].Ports, ",") != "8443" || m.s.Pairs[0].Profile != original.Profile {
		t.Fatal("stale edit applied")
	}
}

func TestGuidedCancelAndNoImplicitDeployment(t *testing.T) {
	nonTTY, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = nonTTY
	defer func() { os.Stdin = old; nonTTY.Close() }()
	dir := cliHub(t)
	m := &menu{o: &opts{dir: dir}, c: newClient(dir)}
	if !m.refresh() {
		t.Fatal("load")
	}
	menuInput(t, "skip\n2\n1\nbest\n?\nn\np\n0\nq\n", m.createTunnel)
	out := menuInput(t, "skip\n2\n1\nfrp\nnone\n80\n\n", m.createTunnel)
	want(t, 0, out, 0, "No terminal")
	if !m.refresh() || len(m.s.Pairs) != 0 {
		t.Fatal("cancellation or missing confirmation created a tunnel")
	}
}
