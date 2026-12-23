// Package node is the server-side half of MeshGate Hub: it enrolls this server
// with a hub, keeps one outbound TLS WebSocket to it, and executes the hub's
// signed, typed operations through an Executor. Tunnels keep running when the
// hub or the connection is down; the node only changes state when told to.
package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/unix"

	"meshgate/pkg/atomicfile"
	"meshgate/pkg/catalog"
	"meshgate/pkg/control"
	"meshgate/pkg/version"
)

// Executor performs operations on this server's tunnels.
type Executor interface {
	Create(tc catalog.TunnelConfig) (control.TunnelResult, error)
	Import(p control.ImportPayload) (control.TunnelResult, error)
	Start(name string) error
	Stop(name string) error
	Remove(name string) error
	Status(name string) ([]control.TunnelStatus, error)
	Test(ctx context.Context, name string) (control.TestResult, error)
}

// Updater is implemented by newer nodes: it downloads the hub's bundle and
// starts the installer. Older nodes leave it unimplemented and the hub shows
// a one-time manual update hint instead.
type Updater interface {
	Update(ctx context.Context) error
}

// SubnetReporter is implemented by nodes that can tell the hub which 10.77.N
// subnets are already used on that server (store and host interfaces).
type SubnetReporter interface {
	UsedSubnets() ([]int, error)
}

// AddressReporter is implemented by nodes that list their addresses and can
// keep a tunnel to one of them.
type AddressReporter interface {
	Addresses() (control.AddressesResult, error)
}

// SpeedTester is implemented by nodes that measure a tunnel's throughput
// (ActSpeed). Older nodes leave it unimplemented.
type SpeedTester interface {
	Speed(ctx context.Context, p control.SpeedPayload) (control.SpeedResult, error)
}

// TrialTester is implemented by nodes with trial probes (control.CapTrial2).
type TrialTester interface {
	TrialTest(ctx context.Context, p control.TestPayload) (control.TestResult, error)
}

// TestRemover is implemented by nodes that check a test tunnel's identity
// before they remove it.
type TestRemover interface {
	RemoveTest(p control.RemoveTestPayload) (control.RemoveTestResult, error)
}

// LiveSpeeder is implemented by nodes that report a running speed test.
type LiveSpeeder interface {
	SpeedLive(ctx context.Context, p control.NamePayload) (control.SpeedLiveResult, error)
}

// SessionEnder is told when the hub connection that gave it work is gone.
type SessionEnder interface {
	EndSession()
}

// errNoSpeed is what an older node answers to a speed test.
var errNoSpeed = errors.New("this server's MeshGate cannot measure tunnel speed yet; update it")

// Identity is this node's enrollment, stored 0600 in <dir>/node.json.
type Identity struct {
	Node       string             `json:"node"`
	Key        ed25519.PrivateKey `json:"key"`
	Hub        string             `json:"hub"`
	CertSHA256 string             `json:"cert"`
	HubKey     ed25519.PublicKey  `json:"hub_key"`
	PublicIP   string             `json:"public_ip,omitempty"`
}

const identityFile = "node.json"

func LoadIdentity(dir string) (Identity, error) {
	var id Identity
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		return id, err
	}
	if err := json.Unmarshal(b, &id); err != nil {
		return id, fmt.Errorf("corrupt %s: %w", identityFile, err)
	}
	if id.Node == "" || len(id.Key) != ed25519.PrivateKeySize || len(id.HubKey) != ed25519.PublicKeySize {
		return id, fmt.Errorf("incomplete %s", identityFile)
	}
	return id, nil
}

// Lock the directory: the inode of node.json changes on every save. Joins
// must acquire this lock before sending the single-use token to the hub.
func lockIdentity(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		d.Close()
		return nil, fmt.Errorf("lock node identity: %w", err)
	}
	return d, nil
}

// The caller holds lockIdentity across enrollment or compare-and-save.
func saveIdentity(dir string, id Identity) error {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, identityFile), b, 0o600)
}

// pinnedDialer accepts only the hub certificate whose SHA-256 matches pin.
func pinnedDialer(pin string) *websocket.Dialer {
	want, _ := hex.DecodeString(pin)
	return &websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
		Proxy:            nil, // never route the control channel through an env proxy
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         control.NodeSNI, // selects the pinned certificate on hubs that also have a public one
			InsecureSkipVerify: true,            // replaced by the exact-certificate pin below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("hub presented no certificate")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if len(want) != 32 || !equal(sum[:], want) {
					return errors.New("hub certificate does not match the pinned fingerprint")
				}
				return nil
			},
		},
	}
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

var _ = x509.Certificate{} // keep crypto/x509 linked for clearer TLS errors

func readFrame(c *websocket.Conn, timeout time.Duration) (control.Frame, error) {
	var f control.Frame
	if timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = c.SetReadDeadline(time.Time{})
	}
	err := c.ReadJSON(&f)
	return f, err
}

// Join enrolls this server with the hub named in token and stores the identity
// in dir. publicIP may be empty; the hub then uses the address it sees.
func Join(ctx context.Context, token, dir, name, publicIP string) (Identity, error) {
	return JoinVia(ctx, token, "", dir, name, publicIP)
}

// JoinVia is Join through another address of the same hub (hubURL, e.g.
// wss://127.0.0.1:8443/v1/node when the hub runs on this server: the public
// address may not loop back behind NAT). The certificate pin still applies.
func JoinVia(ctx context.Context, token, hubURL, dir, name, publicIP string) (Identity, error) {
	j, err := control.ParseJoinToken(token)
	if err != nil {
		return Identity{}, err
	}
	if hubURL != "" {
		if !strings.HasPrefix(hubURL, "wss://") {
			return Identity{}, fmt.Errorf("hub address must start with wss://")
		}
		j.Hub = hubURL
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	c, _, err := pinnedDialer(j.CertSHA256).DialContext(ctx, j.Hub, http.Header{"User-Agent": {"meshgate-node/" + version.Version}})
	if err != nil {
		return Identity{}, fmt.Errorf("connect to hub: %w", err)
	}
	defer c.Close()
	ch, err := readFrame(c, 15*time.Second)
	if err != nil || ch.Type != control.FrameChallenge {
		return Identity{}, fmt.Errorf("hub handshake failed: %v", err)
	}
	lock, err := lockIdentity(dir)
	if err != nil {
		return Identity{}, err
	}
	defer lock.Close()
	if err := c.WriteJSON(control.Frame{Type: control.FrameEnroll, Secret: j.Secret, PubKey: pub, Name: name,
		PublicIP: publicIP, Software: version.Version, Sig: control.SignHello(priv, "enroll", publicIP, ch.Nonce)}); err != nil {
		return Identity{}, err
	}
	w, err := readFrame(c, 15*time.Second)
	if err != nil {
		return Identity{}, fmt.Errorf("hub handshake failed: %w", err)
	}
	if w.Type != control.FrameWelcome || w.Node == "" {
		return Identity{}, fmt.Errorf("hub refused enrollment: %s", w.Error)
	}
	id := Identity{Node: w.Node, Key: priv, Hub: j.Hub, CertSHA256: j.CertSHA256, HubKey: j.HubKey, PublicIP: publicIP}
	return id, saveIdentity(dir, id)
}

// errMoved ends a session after this node saved the hub's new address.
var errMoved = errors.New("the hub moved and this server saved its new address")

// Run keeps the control channel to the hub open until ctx ends, reconnecting
// with backoff. It never returns early because of hub or network failures.
func Run(ctx context.Context, dir string, ex Executor) error {
	id, err := LoadIdentity(dir)
	if err != nil {
		return fmt.Errorf("not joined to a hub (run: meshgate node join <token>): %w", err)
	}
	guard := control.NewGuard()
	var changes lane
	backoff := time.Second
	for {
		// A move saves a new hub address: always dial the saved one.
		if cur, err := LoadIdentity(dir); err == nil {
			id = cur
		}
		start := time.Now()
		err := session(ctx, dir, id, ex, guard, &changes)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errMoved) {
			// Go to the new address soon, but only when it really changed:
			// hubs that point at each other must not make a tight loop.
			if cur, lerr := LoadIdentity(dir); lerr == nil && cur.Hub != id.Hub {
				start, backoff = time.Now(), time.Second
			}
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Printf("hub connection lost (%v); retrying in %s", err, backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// lane runs the operations that change this server one at a time, in the order
// they arrived. It outlives a session, so a change left running by a dropped
// connection still ends before the next one starts.
type lane struct {
	mu   sync.Mutex
	last chan struct{} // closed when the newest operation is over
}

// run queues op and returns at once. An op whose ctx ends first is dropped.
func (l *lane) run(ctx context.Context, op func()) {
	done := make(chan struct{})
	l.mu.Lock()
	prev := l.last
	l.last = done
	l.mu.Unlock()
	go func() {
		defer close(done)
		if prev != nil {
			<-prev
		}
		if ctx.Err() == nil {
			op()
		}
	}()
}

func session(ctx context.Context, dir string, id Identity, ex Executor, guard *control.Guard, changes *lane) error {
	c, _, err := pinnedDialer(id.CertSHA256).DialContext(ctx, id.Hub, http.Header{"User-Agent": {"meshgate-node/" + version.Version}})
	if err != nil {
		return err
	}
	defer c.Close()
	ch, err := readFrame(c, 15*time.Second)
	if err != nil || ch.Type != control.FrameChallenge || len(ch.Nonce) < 16 {
		return fmt.Errorf("bad challenge: %v", err)
	}
	if err := c.WriteJSON(control.Frame{Type: control.FrameHello, Node: id.Node, Software: version.Version,
		PublicIP: id.PublicIP, Sig: control.SignHello(id.Key, id.Node, id.PublicIP, ch.Nonce)}); err != nil {
		return err
	}
	w, err := readFrame(c, 15*time.Second)
	if err != nil {
		return err
	}
	if w.Type == control.FrameMoved {
		// The pinned old hub names its new address. Repoint verifies the new
		// hub independently before saving it, exactly as a manual repoint.
		c.Close()
		return followMove(ctx, dir, w.Hub)
	}
	if w.Type != control.FrameWelcome {
		return fmt.Errorf("hub refused this node: %s", w.Error)
	}
	log.Printf("connected to hub %s as %s", id.Hub, id.Node)

	var wmu sync.Mutex
	send := func(r control.Report) error {
		r.Node = id.Node
		control.SignReport(id.Key, &r)
		wmu.Lock()
		defer wmu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return c.WriteJSON(control.Frame{Type: control.FrameReport, Report: &r})
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-sctx.Done(); _ = c.Close() }()
	// Keepalive: the hub answers pings; a dead path is noticed within ~90 s.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				wmu.Lock()
				err := c.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second))
				wmu.Unlock()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	c.SetPongHandler(func(string) error { return c.SetReadDeadline(time.Now().Add(90 * time.Second)) })

	// First end what the session started, then its responders: a probe still
	// under way could start another one.
	var probes sync.WaitGroup
	defer func() {
		cancel()
		probes.Wait()
		if sx, ok := ex.(SessionEnder); ok {
			sx.EndSession()
		}
	}()
	var moved atomic.Bool
	for {
		f, err := readFrame(c, 90*time.Second)
		if err != nil {
			if moved.Load() {
				return errMoved
			}
			return err
		}
		if f.Type != control.FrameOp || f.Op == nil {
			continue
		}
		op := *f.Op
		if err := guard.Check(id.HubKey, op, id.Node, time.Now()); err != nil {
			log.Printf("rejected operation %q: %v", op.OpID, err)
			_ = send(control.Report{OpID: op.OpID, Error: err.Error()})
			continue
		}
		if moved.Load() {
			// The new address is saved: take no more work from the old hub.
			_ = send(control.Report{OpID: op.OpID, Error: errMoved.Error()})
			continue
		}
		if op.Action == control.ActReach {
			go func() { _ = send(reach(sctx, op)) }()
			continue
		}
		if op.Action == control.ActRepoint {
			go func() {
				r := repoint(sctx, dir, op)
				if r.OK {
					moved.Store(true)
				}
				_ = send(r)
				if r.OK {
					// Wait briefly for the hub to read the answer and close
					// the connection, then reconnect to the new address.
					time.AfterFunc(10*time.Second, cancel)
				}
			}()
			continue
		}
		switch op.Action {
		case control.ActTest, control.ActSpeed, control.ActStatus, control.ActSpeedLive, control.ActAddresses:
			// These change nothing on the server: they must not wait for a
			// deploy of another tunnel.
			probes.Go(func() { _ = send(execute(sctx, ex, op)) })
		case control.ActMetrics:
			// Polled every few seconds: one at a time under its own lock.
			go func() {
				metricsMu.Lock()
				defer metricsMu.Unlock()
				_ = send(execute(sctx, ex, op))
			}()
		default:
			changes.run(sctx, func() { _ = send(execute(sctx, ex, op)) })
		}
	}
}

func execute(ctx context.Context, ex Executor, op control.Envelope) control.Report {
	r := control.Report{OpID: op.OpID}
	fail := func(err error) control.Report { r.Error = err.Error(); return r }
	var result any
	switch op.Action {
	case control.ActCreate:
		var p control.CreatePayload
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return fail(err)
		}
		res, err := ex.Create(p.Tunnel)
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActImport:
		var p control.ImportPayload
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return fail(err)
		}
		res, err := ex.Import(p)
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActRemoveTest:
		rx, ok := ex.(TestRemover)
		if !ok {
			return fail(fmt.Errorf("unsupported action %q", op.Action))
		}
		var p control.RemoveTestPayload
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return fail(err)
		}
		res, err := rx.RemoveTest(p)
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActStart, control.ActStop, control.ActRemove, control.ActStatus:
		var p control.NamePayload
		if len(op.Payload) > 0 {
			if err := json.Unmarshal(op.Payload, &p); err != nil {
				return fail(err)
			}
		}
		var err error
		switch op.Action {
		case control.ActStart:
			err = ex.Start(p.Name)
		case control.ActStop:
			err = ex.Stop(p.Name)
		case control.ActRemove:
			err = ex.Remove(p.Name)
		case control.ActStatus:
			result, err = ex.Status(p.Name)
		}
		if err != nil {
			return fail(err)
		}
	case control.ActTest:
		var p control.TestPayload // an older hub sends only the name
		if len(op.Payload) > 0 {
			if err := json.Unmarshal(op.Payload, &p); err != nil {
				return fail(err)
			}
		}
		limit := 60 * time.Second
		if p.TimeoutMS < 0 || p.TimeoutMS > 60000 {
			return fail(errors.New("test timeout out of range"))
		} else if p.TimeoutMS > 0 {
			limit = time.Duration(p.TimeoutMS) * time.Millisecond
		}
		if p.Mode != "" {
			if _, err := control.TrialMode(p.Mode); err != nil {
				return fail(err)
			}
		}
		tctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		var res control.TestResult
		var err error
		if tx, ok := ex.(TrialTester); ok && p.Mode != "" {
			res, err = tx.TrialTest(tctx, p)
		} else {
			res, err = ex.Test(tctx, p.Name)
		}
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActSpeedLive:
		lx, ok := ex.(LiveSpeeder)
		if !ok {
			return fail(fmt.Errorf("unsupported action %q", op.Action))
		}
		var p control.NamePayload
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return fail(err)
		}
		res, err := lx.SpeedLive(ctx, p)
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActMetrics:
		mx, ok := ex.(MetricsExecutor)
		if !ok {
			return fail(fmt.Errorf("unsupported action %q", op.Action))
		}
		var p control.MetricsRequest
		if len(op.Payload) > 0 {
			if err := json.Unmarshal(op.Payload, &p); err != nil {
				return fail(err)
			}
		}
		mctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		res, err := mx.Metrics(mctx, p)
		cancel()
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActSubnets:
		sx, ok := ex.(SubnetReporter)
		if !ok {
			return fail(fmt.Errorf("unsupported action %q", op.Action))
		}
		used, err := sx.UsedSubnets()
		if err != nil {
			return fail(err)
		}
		result = control.SubnetsResult{Used: used}
	case control.ActAddresses:
		ax, ok := ex.(AddressReporter)
		if !ok {
			return fail(fmt.Errorf("unsupported action %q", op.Action))
		}
		res, err := ax.Addresses()
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActUpdate:
		ux, ok := ex.(Updater)
		if !ok {
			return fail(errors.New("this server runs an older MeshGate; update it once manually, then future updates work from here"))
		}
		if err := ux.Update(ctx); err != nil {
			return fail(err)
		}
		result = map[string]bool{"started": true}
	case control.ActSpeed:
		sx, ok := ex.(SpeedTester)
		if !ok {
			return fail(errNoSpeed)
		}
		var p control.SpeedPayload
		if err := json.Unmarshal(op.Payload, &p); err != nil {
			return fail(err)
		}
		res, err := sx.Speed(ctx, p)
		if err != nil {
			return fail(err)
		}
		result = res
	case control.ActGroupPut, control.ActGroupRemove, control.ActGroupStatus:
		gx, ok := ex.(GroupExecutor)
		if !ok {
			return fail(errNoGroups)
		}
		var err error
		if op.Action == control.ActGroupPut {
			var p control.GroupPayload
			if err := json.Unmarshal(op.Payload, &p); err != nil {
				return fail(err)
			}
			result, err = gx.PutGroup(p.Group)
		} else {
			var p control.NamePayload
			if err := json.Unmarshal(op.Payload, &p); err != nil {
				return fail(err)
			}
			if op.Action == control.ActGroupRemove {
				err = gx.RemoveGroup(p.Name)
			} else {
				result, err = gx.GroupStatus(p.Name)
			}
		}
		if err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("unsupported action %q", op.Action))
	}
	r.OK = true
	if result != nil {
		r.Result = control.MustJSON(result)
	}
	return r
}
