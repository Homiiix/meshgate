package addon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Topology says which server dials the other.
const (
	Reverse = "reverse" // Kharej dials Iran (Iran only needs an open port)
	Direct  = "direct"  // Iran dials Kharej
)

// Forward is one user-facing port on Iran mapped to a port on Kharej.
type Forward struct {
	Listen int // port users connect to on the Iran server
	Target int // port of the service on the Kharej server (ForwardHost)
}

// Side is everything a spec needs to render one end of a tunnel.
type Side struct {
	Tunnel       string // tunnel name (unique on this server)
	Role         string // "iran" or "kharej"
	LocalIP      string
	RemoteIP     string
	Port         int    // the tool's own control/data port (on whichever side listens)
	Secret       string // 64 hex chars shared by both sides
	Forwards     []Forward
	ForwardHost  string // where Kharej reaches the service; default 127.0.0.1
	SNI          string // TLS server name for tools that borrow a real site (xray-reality)
	Profile      string // MeshGate performance profile: auto, eco, turbo, hyper
	RealClientIP bool   // send a PROXY v2 header to forwarded TCP destinations
	TunLocal4    string // this side's tunnel IPv4 address (10.77.N.x)
	TunRemote4   string // the peer's tunnel IPv4 address
	Dir          string // private directory for rendered config files
}

// Iran reports whether this side is the Iran server.
func (s Side) Iran() bool { return s.Role == "iran" }

// Plan is a rendered side: files (relative to Side.Dir) and the argv after the binary.
type Plan struct {
	Files map[string][]byte
	Args  []string
	Env   []string // extra KEY=value pairs (keeps secrets out of argv, which `ps` shows)
	// More runs additional processes of the same binary (same dir and env),
	// for tools that handle one forward or one protocol per process. The
	// group lives and dies together.
	More [][]string
	// RawTCP lists ports the tool drives with crafted TCP packets; the kernel
	// is told to ignore them for the tool's lifetime (see rawnet.go).
	RawTCP []int
	// TunRelay makes the engine supervise the tool (instead of exec'ing it)
	// and relay the Kharej-side TUN address back to ForwardHost, so TUN tools
	// reach services bound on 127.0.0.1 like every other MeshGate add-on.
	TunRelay bool
}

// Spec describes one third-party tool.
type Spec struct {
	Name     string // MeshGate method name
	Title    string
	Version  string
	License  string
	Topology string
	// Assets maps "GOOS/GOARCH" to the pinned release file. A key with a
	// ":role" suffix ("linux/amd64:kharej") overrides it for that side, for
	// tools that ship separate server and client binaries.
	Assets map[string]Asset
	Render func(Side) (Plan, error)
}

var registry = map[string]Spec{}

// Register adds a spec; it panics on duplicates (programmer error).
func Register(s Spec) {
	if _, dup := registry[s.Name]; dup {
		panic("addon: duplicate spec " + s.Name)
	}
	registry[s.Name] = s
}

// Lookup returns the spec for a method name.
func Lookup(name string) (Spec, bool) { s, ok := registry[name]; return s, ok }

// Names lists registered add-ons, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// AssetFor returns the pinned asset for this machine and side.
func (s Spec) AssetFor(goos, goarch, role string) (Asset, error) {
	if a, ok := s.Assets[goos+"/"+goarch+":"+role]; ok {
		return a, nil
	}
	a, ok := s.Assets[goos+"/"+goarch]
	if !ok {
		return Asset{}, fmt.Errorf("%s has no pinned build for %s/%s", s.Name, goos, goarch)
	}
	return a, nil
}

// ParseForwards reads the FORWARDS env value: "443 2053=8443".
func ParseForwards(v string) ([]Forward, error) {
	var out []Forward
	for _, f := range strings.Fields(v) {
		l, t, ok := strings.Cut(f, "=")
		if !ok {
			t = l
		}
		lp, err1 := strconv.Atoi(l)
		tp, err2 := strconv.Atoi(t)
		if err1 != nil || err2 != nil || lp < 1 || lp > 65535 || tp < 1 || tp > 65535 {
			return nil, fmt.Errorf("bad forward %q", f)
		}
		out = append(out, Forward{Listen: lp, Target: tp})
	}
	return out, nil
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$`)
	hexRe  = regexp.MustCompile(`^[0-9a-fA-F]{32,128}$`)
)

// SideFromEnv builds a Side from a tunnel env file's values.
func SideFromEnv(env map[string]string, dir string) (Side, error) {
	port, _ := strconv.Atoi(env["PORT"])
	fw, err := ParseForwards(env["FORWARDS"])
	if err != nil {
		return Side{}, err
	}
	s := Side{Tunnel: env["NAME"], Role: env["ROLE"], LocalIP: env["LOCAL_IP"], RemoteIP: env["REMOTE_IP"],
		Port: port, Secret: env["SECRET"], Forwards: fw, ForwardHost: env["FORWARD_HOST"], SNI: env["SNI"], Profile: env["PROFILE"],
		RealClientIP: env["SEND_REAL_CLIENT_IP"] == "1", TunLocal4: env["TUN_LOCAL4"], TunRemote4: env["TUN_REMOTE4"], Dir: dir}
	if s.ForwardHost == "" {
		s.ForwardHost = "127.0.0.1"
	}
	if s.Role != "iran" && s.Role != "kharej" {
		return s, fmt.Errorf("bad role %q", s.Role)
	}
	// These values are interpolated into TOML/YAML/argv of tools run as root.
	// tunnel.Normalize validates them first; check again at this boundary.
	if !nameRe.MatchString(s.Tunnel) {
		return s, fmt.Errorf("bad tunnel name %q", s.Tunnel)
	}
	if net.ParseIP(s.RemoteIP) == nil {
		return s, fmt.Errorf("bad peer address %q", s.RemoteIP)
	}
	if s.LocalIP != "" && net.ParseIP(s.LocalIP) == nil {
		return s, fmt.Errorf("bad local address %q", s.LocalIP)
	}
	if net.ParseIP(s.ForwardHost) == nil && !hostRe.MatchString(s.ForwardHost) {
		return s, fmt.Errorf("bad forward host %q", s.ForwardHost)
	}
	if s.SNI != "" && !hostRe.MatchString(s.SNI) {
		return s, fmt.Errorf("bad SNI %q", s.SNI)
	}
	if !hexRe.MatchString(s.Secret) {
		return s, errors.New("tunnel secret must be 32-128 hex characters")
	}
	if s.Port < 1 || s.Port > 65535 {
		return s, fmt.Errorf("bad port %d", s.Port)
	}
	return s, nil
}

// Prepared is a rendered add-on ready to exec.
type Prepared struct {
	Bin    string
	Args   []string
	Env    []string
	More   [][]string // extra processes of the same binary (see Plan.More)
	RawTCP []int
	Tunnel string
	Dir    string
	// TunRelay is set when this side must relay its TUN address to ForwardHost.
	TunRelay  bool
	TunIP     string
	TunTarget string
	Forwards  []Forward
}

// Prepare renders the spec for env, writes its files (0600 in a 0700 dir) and
// returns the verified binary and argv. It does not start anything.
func Prepare(ctx context.Context, env map[string]string, baseDir string, fetchers []Fetcher) (Prepared, error) {
	spec, ok := Lookup(env["KIND"])
	if !ok {
		return Prepared{}, fmt.Errorf("unknown add-on %q", env["KIND"])
	}
	dir := filepath.Join(baseDir, "run", filepath.Base(env["NAME"]))
	side, err := SideFromEnv(env, dir)
	if err != nil {
		return Prepared{}, err
	}
	plan, err := spec.Render(side)
	if err != nil {
		return Prepared{}, fmt.Errorf("%s: %w", spec.Name, err)
	}
	a, err := spec.AssetFor(runtime.GOOS, runtime.GOARCH, side.Role)
	if err != nil {
		return Prepared{}, err
	}
	bin, err := Ensure(ctx, filepath.Join(baseDir, "bin"), a, fetchers)
	if err != nil {
		return Prepared{}, fmt.Errorf("%s %s: %w", spec.Name, spec.Version, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Prepared{}, err
	}
	_ = os.Chmod(dir, 0o700)
	for name, body := range plan.Files {
		if name != filepath.Base(name) {
			return Prepared{}, fmt.Errorf("%s: config file name %q must not contain a path", spec.Name, name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			return Prepared{}, err
		}
	}
	p := Prepared{Bin: bin, Args: plan.Args, Env: plan.Env, More: plan.More, RawTCP: plan.RawTCP, Tunnel: side.Tunnel, Dir: dir}
	if plan.TunRelay && side.Role == "kharej" && side.TunLocal4 != "" && len(side.Forwards) > 0 {
		p.TunRelay, p.TunIP, p.TunTarget, p.Forwards = true, side.TunLocal4, side.ForwardHost, side.Forwards
	}
	return p, nil
}

// RemoveRun deletes a tunnel's rendered add-on directory (configs and keys
// derived from its secret). Missing is fine; names that are not plain tunnel
// names are refused rather than joined into a path.
func RemoveRun(baseDir, tunnel string) error {
	if !nameRe.MatchString(tunnel) {
		return fmt.Errorf("bad tunnel name %q", tunnel)
	}
	return os.RemoveAll(filepath.Join(baseDir, "run", tunnel))
}

// Exec replaces this process with the add-on so systemd supervises it directly.
func (p Prepared) Exec() error {
	if err := os.Chdir(p.Dir); err != nil {
		return err
	}
	env := append([]string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + p.Dir}, p.Env...)
	if len(p.RawTCP) > 0 {
		// Not exec: this process must survive the tool to remove the rules.
		if err := installRawPorts(p.Tunnel, p.RawTCP); err != nil {
			return err
		}
		err := superviseGroup(p.Bin, append([][]string{p.Args}, p.More...), p.Dir, env)
		if rerr := removeRawPorts(p.Tunnel); rerr != nil && err == nil {
			err = rerr
		}
		return err
	}
	if p.TunRelay {
		// Not exec: this process runs the TUN-address relay for the tool's
		// lifetime instead of replacing the engine.
		stop := startTunRelays(p.TunIP, p.TunTarget, p.Forwards)
		defer stop()
		return superviseGroup(p.Bin, append([][]string{p.Args}, p.More...), p.Dir, env)
	}
	if len(p.More) == 0 {
		return syscall.Exec(p.Bin, append([]string{filepath.Base(p.Bin)}, p.Args...), env)
	}
	return superviseGroup(p.Bin, append([][]string{p.Args}, p.More...), p.Dir, env)
}

// superviseGroup runs one process per argument list and returns when the
// first one exits (or on SIGTERM/SIGINT), after stopping the rest: a partial
// tunnel is worse than a restart by systemd.
func superviseGroup(bin string, argv [][]string, dir string, env []string) error {
	// Pdeathsig fires when the creating OS thread exits, not the process:
	// keep this goroutine on one thread for the group's whole life.
	runtime.LockOSThread()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sig)
	exited := make(chan error, len(argv))
	var cmds []*exec.Cmd
	stop := func(pending int) { // SIGTERM all, SIGKILL after 3s, reap pending
		for _, c := range cmds {
			_ = c.Process.Signal(syscall.SIGTERM)
		}
		t := time.AfterFunc(3*time.Second, func() {
			for _, c := range cmds {
				_ = c.Process.Kill()
			}
		})
		for i := 0; i < pending; i++ {
			<-exited
		}
		t.Stop()
	}
	for _, args := range argv {
		c := exec.Command(bin, args...)
		c.Dir, c.Env, c.Stdout, c.Stderr = dir, env, os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // never outlive the engine
		if err := c.Start(); err != nil {
			stop(len(cmds))
			return err
		}
		cmds = append(cmds, c)
		go func() { exited <- c.Wait() }()
	}
	select {
	case <-sig:
		stop(len(cmds))
		return nil
	case err := <-exited:
		stop(len(cmds) - 1)
		if err == nil {
			err = errors.New("a process exited")
		}
		return fmt.Errorf("add-on group stopped: %w", err)
	}
}
