package group

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Config describes one group as the supervisor runs it.
type Config struct {
	Name    string
	Listen  string // host:port bound once for the whole group, e.g. "0.0.0.0:443"
	Policy  Policy
	Members []Member

	// SendProxyProtocol writes a PROXY protocol v2 header before the first byte
	// the member sees, so the Xray panel on the far side logs the real client
	// address instead of the group's loopback address.
	SendProxyProtocol bool

	// ProbeEvery and ProbeTimeout control the active health probe. A standby
	// member carries no traffic, so without an active probe it can never be
	// demoted. ProbeEvery of zero disables it.
	//
	// ProbeTimeout is short on purpose. A healthy backend usually says nothing
	// until the client speaks, so the probe waits only long enough to notice a
	// hang-up; waiting out a long deadline made every healthy member look slow
	// and pushed recovery into tens of seconds. Link death is not this probe's
	// job — LinkProbe reports it directly.
	ProbeEvery   time.Duration
	ProbeTimeout time.Duration
	DialTimeout  time.Duration
	IdleTimeout  time.Duration // UDP flow idle timeout

	// LinkProbe reports whether the member's tunnel currently has an
	// authenticated peer connection. The supervisor supplies
	// tunnel.L4Links(name) > 0 here.
	//
	// This is the difference between guessing and knowing. The connect probe
	// below can only observe that the member's listener behaved like a live
	// chain; LinkProbe says whether the Kharej side is actually connected, so a
	// dead server is demoted without waiting out a probe timeout, and a member
	// whose carrier is up but whose target refuses still fails the connect
	// probe. Both signals must agree before a member is treated as healthy.
	//
	// Nil disables it and leaves the connect probe alone.
	LinkProbe func(name string) (up bool, detail string)

	// Health tunes demotion and recovery. Zero fields take DefaultOptions, so a
	// caller that does not care gets the anti-flap defaults. A long cooldown
	// delays a repaired member rejoining, which is the trade against flapping.
	Health Options

	Logf func(format string, args ...any)
}

func (c *Config) fill() {
	if c.ProbeTimeout <= 0 {
		c.ProbeTimeout = 2 * time.Second
	}
	// An entirely unset Health takes the anti-flap defaults. A partially set one
	// keeps what the caller chose, with New filling the thresholds.
	if c.Health == (Options{}) {
		c.Health = DefaultOptions()
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 5 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 2 * time.Minute
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// Runner owns the listening sockets of one group.
type Runner struct {
	cfg  Config
	bal  *Balancer
	ln   net.Listener
	pc   net.PacketConn
	open atomic.Int64 // live relayed connections

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// Start binds the group's port and serves it until ctx is cancelled or Close is
// called. It returns once the listeners are bound, so a caller can check the
// error before serving.
func Start(ctx context.Context, cfg Config) (*Runner, error) {
	cfg.fill()
	bal, err := New(cfg.Policy, cfg.Members, cfg.Health)
	if err != nil {
		return nil, err
	}
	r := &Runner{cfg: cfg, bal: bal}
	if cfg.LinkProbe != nil {
		for _, m := range bal.Members() {
			up, _ := cfg.LinkProbe(m.Name)
			bal.SetInitialHealth(m.Name, up)
		}
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("group %s: listen tcp %s: %w", cfg.Name, cfg.Listen, err)
	}
	r.ln = ln

	// UDP must share the group's port, so when the caller passes :0 (tests, or
	// an ephemeral choice) the UDP socket is bound to the port TCP actually got.
	// Binding both to a literal :0 would silently give them different ports.
	udpAddr := cfg.Listen
	if host, port, splitErr := net.SplitHostPort(cfg.Listen); splitErr == nil && port == "0" {
		if _, actual, addrErr := net.SplitHostPort(ln.Addr().String()); addrErr == nil {
			udpAddr = net.JoinHostPort(host, actual)
		}
	}

	// UDP is bound best-effort: a TCP-only group is still useful, and the error
	// is reported rather than fatal so one busy port cannot stop the group.
	if pc, uerr := net.ListenPacket("udp", udpAddr); uerr == nil {
		r.pc = pc
	} else {
		cfg.Logf("group %s: udp %s unavailable: %v", cfg.Name, udpAddr, uerr)
	}

	r.wg.Add(1)
	go r.acceptLoop(ctx)

	if r.pc != nil {
		r.wg.Add(1)
		go r.udpLoop(ctx)
	}
	if cfg.ProbeEvery > 0 {
		r.wg.Add(1)
		go r.probeLoop(ctx)
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		<-ctx.Done()
		_ = r.Close()
	}()

	cfg.Logf("group %s listening on %s (%d members, policy %s)",
		cfg.Name, ln.Addr(), len(cfg.Members), cfg.Policy)
	return r, nil
}

// Addr is the bound TCP address.
func (r *Runner) Addr() net.Addr { return r.ln.Addr() }

// Balancer exposes health and selection state to the CLI and the panel.
func (r *Runner) Balancer() *Balancer { return r.bal }

// Close stops the listeners and unblocks the goroutines.
func (r *Runner) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.mu.Unlock()

	err := r.ln.Close()
	if r.pc != nil {
		_ = r.pc.Close()
	}
	return err
}

func (r *Runner) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

var errDrained = errors.New("group: shutting down")

func (r *Runner) acceptLoop(ctx context.Context) {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || r.isClosed() {
				return
			}
			// A transient accept error must not stop the group.
			r.cfg.Logf("group %s: accept: %v", r.cfg.Name, err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.serveTCP(ctx, c)
		}()
	}
}

// serveTCP relays one client connection to the member chosen for it.
func (r *Runner) serveTCP(ctx context.Context, client net.Conn) {
	defer client.Close()
	r.open.Add(1)
	defer r.open.Add(-1)

	key := stickyKey(client)
	member, err := r.bal.Pick(key, time.Now())
	if err != nil {
		// Nothing healthy: fail fast rather than leaving the user hanging.
		r.cfg.Logf("group %s: no healthy member for %s", r.cfg.Name, client.RemoteAddr())
		return
	}

	up, err := r.dialMember(member)
	if err != nil {
		r.bal.Report(member.Name, false, err.Error(), time.Now())
		r.cfg.Logf("group %s: member %s: %v", r.cfg.Name, member.Name, err)
		return
	}
	defer up.Close()

	if r.cfg.SendProxyProtocol {
		if err := writeProxyV2(up, client); err != nil {
			r.bal.Report(member.Name, false, err.Error(), time.Now())
			return
		}
	}

	r.bal.Report(member.Name, true, "", time.Now())
	relay(client, up)
}

func (r *Runner) dialMember(m Member) (net.Conn, error) {
	d := net.Dialer{Timeout: r.cfg.DialTimeout}
	return d.Dial("tcp", m.Addr)
}

// relay copies bytes both ways and honours TCP half-close, which Xray and the
// panels on top of it rely on for graceful connection teardown.
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		closeWrite(b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		closeWrite(a)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func stickyKey(c net.Conn) string {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().String()
	}
	return c.RemoteAddr().String()
}

// probeLoop actively checks every member so a standby can be demoted.
func (r *Runner) probeLoop(ctx context.Context) {
	defer r.wg.Done()
	t := time.NewTicker(r.cfg.ProbeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			var wg sync.WaitGroup
			for _, m := range r.bal.Members() {
				if ctx.Err() != nil {
					break
				}
				wg.Add(1)
				go func(m Member) {
					defer wg.Done()
					ok, detail := r.probe(m)
					r.bal.Report(m.Name, ok, detail, time.Now())
				}(m)
			}
			wg.Wait()
		}
	}
}

// probe decides whether a member can carry traffic.
//
// A bare TCP connect is not enough: the member's local listener accepts even
// when nothing behind it works. So the probe connects and then waits briefly for
// the member to hang up without sending anything. A working backend waits for
// the client to speak first (TLS, HTTP, Xray) and stays silent; a dead target
// closes the stream promptly.
func (r *Runner) probe(m Member) (bool, string) {
	// The tunnel's own view comes first: no authenticated peer means nothing can
	// traverse this member, whatever the local listener does.
	if r.cfg.LinkProbe != nil {
		if up, detail := r.cfg.LinkProbe(m.Name); !up {
			if detail == "" {
				detail = "no authenticated peer"
			}
			return false, detail
		}
	}
	d := net.Dialer{Timeout: r.cfg.DialTimeout}
	c, err := d.Dial("tcp", m.Addr)
	if err != nil {
		return false, err.Error()
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(r.cfg.ProbeTimeout))

	var b [1]byte
	_, err = c.Read(b[:])
	switch {
	case err == nil:
		// The backend spoke unprompted; the path is definitely carrying bytes.
		return true, ""
	case isTimeout(err):
		// No data and no hang-up: the member held the stream open, which is what
		// a healthy backend waiting for a client looks like.
		return true, ""
	default:
		return false, "chain closed without data: " + err.Error()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// udpLoop relays datagrams per client address, keeping each flow on one member.
func (r *Runner) udpLoop(ctx context.Context) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := r.pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || r.isClosed() {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		r.forwardUDP(ctx, src, pkt)
	}
}

// forwardUDP sends one datagram to the member chosen for its client address.
//
// Each datagram opens a short-lived connected socket: that keeps the flow pinned
// to a member without a session table, and replies are relayed back to the
// client from the same socket. It is deliberately simple; a per-flow socket map
// is the next step if UDP volume ever matters.
func (r *Runner) forwardUDP(ctx context.Context, src net.Addr, pkt []byte) {
	member, err := r.bal.Pick(stickyKeyAddr(src), time.Now())
	if err != nil {
		return
	}
	d := net.Dialer{Timeout: r.cfg.DialTimeout}
	c, err := d.Dial("udp", member.Addr)
	if err != nil {
		r.bal.Report(member.Name, false, err.Error(), time.Now())
		return
	}
	defer c.Close()

	if _, err := c.Write(pkt); err != nil {
		r.bal.Report(member.Name, false, err.Error(), time.Now())
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(r.cfg.IdleTimeout))
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		if !isTimeout(err) {
			r.bal.Report(member.Name, false, err.Error(), time.Now())
		}
		return
	}
	r.bal.Report(member.Name, true, "", time.Now())
	if _, err := r.pc.WriteTo(buf[:n], src); err != nil {
		r.cfg.Logf("group %s: udp reply to %s: %v", r.cfg.Name, src, err)
	}
}

func stickyKeyAddr(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().String()
	}
	return a.String()
}

// proxyV2Signature is the fixed 12-byte PROXY protocol v2 preamble.
var proxyV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// writeProxyV2 sends a PROXY protocol v2 header describing client to dst.
// Unsupported address families fall through to LOCAL, which is always valid.
func writeProxyV2(dst io.Writer, client net.Conn) error {
	src, srcErr := netip.ParseAddrPort(client.RemoteAddr().String())
	dstAddr, dstErr := netip.ParseAddrPort(client.LocalAddr().String())
	srcOK := srcErr == nil
	dstOK := dstErr == nil

	var famProto byte
	switch {
	case srcOK && dstOK && src.Addr().Is4() && dstAddr.Addr().Is4():
		famProto = 0x11 // AF_INET, STREAM
	case srcOK && dstOK && src.Addr().Is6() && dstAddr.Addr().Is6():
		famProto = 0x21 // AF_INET6, STREAM
	default:
		hdr := make([]byte, 16)
		copy(hdr, proxyV2Signature)
		hdr[12] = 0x20 // version 2, LOCAL
		hdr[13] = 0x00
		_, err := dst.Write(hdr)
		return err
	}

	addrLen := 4
	if famProto == 0x21 {
		addrLen = 16
	}
	hdr := make([]byte, 16+2*addrLen+4)
	copy(hdr, proxyV2Signature)
	hdr[12] = 0x21 // version 2, PROXY
	hdr[13] = famProto
	binary.BigEndian.PutUint16(hdr[14:], uint16(len(hdr)-16))

	off := 16
	off += copyAddr(hdr[off:], src.Addr())
	off += copyAddr(hdr[off:], dstAddr.Addr())
	binary.BigEndian.PutUint16(hdr[off:], uint16(src.Port()))
	binary.BigEndian.PutUint16(hdr[off+2:], uint16(dstAddr.Port()))

	_, err := dst.Write(hdr)
	return err
}

func copyAddr(dst []byte, a netip.Addr) int {
	if a.Is4() {
		v := a.As4()
		return copy(dst, v[:])
	}
	v := a.As16()
	return copy(dst, v[:])
}

// Stats is a point-in-time view for the CLI and the panel.
type Stats struct {
	Name    string   `json:"name"`
	Listen  string   `json:"listen"`
	Policy  Policy   `json:"policy"`
	Healthy int      `json:"healthy"`
	Open    int64    `json:"open"`
	Members []Status `json:"members"`
}

// Stats renders the running group.
func (r *Runner) Stats() Stats {
	return Stats{
		Name:    r.cfg.Name,
		Listen:  r.ln.Addr().String(),
		Policy:  r.bal.Policy(),
		Healthy: r.bal.Healthy(),
		Open:    r.open.Load(),
		Members: r.bal.Status(),
	}
}

// ParseListen validates a listen address and defaults the host.
func ParseListen(s string) (string, error) {
	if _, _, err := net.SplitHostPort(s); err != nil {
		return "", fmt.Errorf("listen must be host:port, got %q", s)
	}
	return s, nil
}

// parsePort is used by the CLI to accept a bare port.
func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port must be 1-65535, got %q", s)
	}
	return n, nil
}
