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
	// address instead of the group's loopback address. TCP only: the UDP path
	// has no per-flow header, so a UDP-only group cannot carry it.
	SendProxyProtocol bool

	// ProbeEvery and ProbeTimeout control the active health probe. A standby
	// member carries no traffic, so without an active probe it can never be
	// demoted. ProbeEvery of zero disables it.
	//
	// ProbeTimeout is short by default because a healthy backend usually says
	// nothing until the client speaks. When no LinkProbe is supplied the probe is
	// the only link signal, so fill raises the timeout above the tunnel's own
	// carrier wait instead.
	ProbeEvery   time.Duration
	ProbeTimeout time.Duration
	DialTimeout  time.Duration
	IdleTimeout  time.Duration // UDP flow idle timeout

	// LinkProbe reports whether the member's tunnel currently has an
	// authenticated peer connection. The supervisor supplies
	// tunnel.L4Links(name) > 0 here.
	//
	// Both signals must agree before a member is treated as healthy: no peer
	// demotes immediately, and a connected peer does not excuse a target that
	// stopped answering.
	//
	// Nil disables it and leaves the connect probe alone.
	LinkProbe func(name string) (up bool, detail string)

	// Health tunes demotion and recovery. Zero fields take DefaultOptions.
	Health Options

	Logf func(format string, args ...any)
}

func (c *Config) fill() {
	if c.ProbeTimeout <= 0 {
		if c.LinkProbe == nil {
			// No peer check: the probe must outlast the tunnel's carrier wait
			// (pkg/l4 streamWait, 5s) or a dead chain reads as "still open".
			c.ProbeTimeout = 8 * time.Second
		} else {
			c.ProbeTimeout = 2 * time.Second
		}
	}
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
	open atomic.Int64 // live relayed TCP connections

	// ctx is the runner's own lifetime. Close cancels it, so every worker stops
	// even when the caller's context outlives the runner — which is exactly what
	// happens when the supervisor restarts a changed group.
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup

	flowsMu sync.Mutex
	flows   map[string]*udpFlow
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
	rctx, cancel := context.WithCancel(ctx)
	r := &Runner{cfg: cfg, bal: bal, ctx: rctx, cancel: cancel, flows: make(map[string]*udpFlow)}

	// Seed the initial state from the tunnel layer. Only meaningful when
	// LinkProbe exists: a single startup sample with no probe to revise it would
	// pin the group to whatever was true for that one instant, and with probing
	// disabled that pin never moves.
	if cfg.LinkProbe != nil {
		for _, m := range bal.Members() {
			up, _ := cfg.LinkProbe(m.Name)
			bal.SetInitialHealth(m.Name, up)
		}
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("group %s: listen tcp %s: %w", cfg.Name, cfg.Listen, err)
	}
	r.ln = ln

	// UDP must share the group's port, so when the caller passes :0 the UDP
	// socket is bound to the port TCP actually got. Binding both to a literal
	// :0 would silently give them different ports.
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
	go r.acceptLoop()

	if r.pc != nil {
		r.wg.Add(1)
		go r.udpLoop()
	}
	if cfg.ProbeEvery > 0 {
		r.wg.Add(1)
		go r.probeLoop()
	}
	if r.pc != nil {
		r.wg.Add(1)
		go r.reapFlows()
	}
	// A runner must stop when its parent context ends, not only when Close is
	// called directly.
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		<-r.ctx.Done()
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

// Close stops the listeners, cancels every worker and drops the UDP flows, so a
// restarted group does not leave probing goroutines behind.
func (r *Runner) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.mu.Unlock()

	r.cancel()
	err := r.ln.Close()
	if r.pc != nil {
		_ = r.pc.Close()
	}
	r.closeFlows()
	return err
}

// Wait blocks until every runner goroutine has exited.
func (r *Runner) Wait() { r.wg.Wait() }

func (r *Runner) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *Runner) acceptLoop() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil || r.isClosed() {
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
			r.serveTCP(c)
		}()
	}
}

// serveTCP relays one client connection to the member chosen for it.
//
// Health is reported from what actually crossed the tunnel, never from a
// successful dial. A member whose peer is gone still accepts locally, waits for
// a carrier and then closes; counting that as success let every dead session
// erase the probe's failures, so a busy group could never fail over.
func (r *Runner) serveTCP(client net.Conn) {
	defer client.Close()
	r.open.Add(1)
	defer r.open.Add(-1)

	// One member per connection. Retrying another location mid-session would
	// need the client's already-consumed bytes replayed, which breaks a TLS or
	// Xray handshake; a client that loses its connection reconnects and lands on
	// a healthy member because this failure demotes the dead one.
	order := r.memberOrder(stickyKey(client))
	member := order[0]

	up, err := r.dialMember(member)
	if err != nil {
		r.bal.Report(member.Name, false, err.Error(), time.Now())
		r.cfg.Logf("group %s: member %s: %v", r.cfg.Name, member.Name, err)
		return
	}
	defer up.Close()

	if r.cfg.SendProxyProtocol {
		if werr := writeProxyV2(up, client); werr != nil {
			r.bal.Report(member.Name, false, werr.Error(), time.Now())
			return
		}
	}

	fromMember, fromClient := relay(client, up, r.cfg.IdleTimeout)
	if fromMember > 0 {
		// Bytes came back: this member genuinely carried the session.
		r.bal.Report(member.Name, true, "", time.Now())
		return
	}
	detail := "no bytes returned"
	if fromClient == 0 {
		detail = "member closed without data"
	}
	r.bal.Report(member.Name, false, detail, time.Now())
}

// memberOrder returns the members to try for one connection: the picked member
// first, then the rest in configured order.
//
// Failing closed is not acceptable. When every member is demoted there is no
// probe-driven rediscovery path, so a repaired location must stay reachable from
// the data path.
func (r *Runner) memberOrder(key string) []Member {
	all := r.bal.Members()
	picked, err := r.bal.Pick(key, time.Now())
	if err != nil {
		return all
	}
	out := make([]Member, 0, len(all))
	out = append(out, picked)
	for _, m := range all {
		if m.Name != picked.Name {
			out = append(out, m)
		}
	}
	return out
}

func (r *Runner) dialMember(m Member) (net.Conn, error) {
	d := net.Dialer{Timeout: r.cfg.DialTimeout}
	return d.Dial("tcp", m.Addr)
}

// relay copies bytes both ways, honours TCP half-close, and reports how much
// crossed in each direction so the caller can judge whether it worked.
func relay(a, b net.Conn, linger time.Duration) (fromB, fromA int64) {
	type res struct {
		n   int64
		toA bool
	}
	done := make(chan res, 2)
	go func() {
		n, _ := io.Copy(b, a)
		closeWrite(b)
		done <- res{n: n, toA: false}
	}()
	go func() {
		n, _ := io.Copy(a, b)
		closeWrite(a)
		done <- res{n: n, toA: true}
	}()
	first := <-done
	if first.toA {
		fromB = first.n
	} else {
		fromA = first.n
	}
	// The peer may never close the other direction. Give it a bounded window
	// instead of holding two sockets until TCP keepalive gives up.
	if linger <= 0 {
		linger = 30 * time.Second
	}
	if first.toA {
		_ = b.SetReadDeadline(time.Now().Add(linger))
	} else {
		_ = a.SetReadDeadline(time.Now().Add(linger))
	}
	second := <-done
	if second.toA {
		fromB = second.n
	} else {
		fromA = second.n
	}
	return fromB, fromA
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
func (r *Runner) probeLoop() {
	defer r.wg.Done()
	t := time.NewTicker(r.cfg.ProbeEvery)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
			var wg sync.WaitGroup
			for _, m := range r.bal.Members() {
				if r.ctx.Err() != nil {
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

// udpFlow is one client's conversation with one member. Keeping a socket per
// flow is what lets a multi-datagram exchange (QUIC, DTLS) survive, and it keeps
// a reply-less datagram from stalling every other client.
type udpFlow struct {
	member string
	conn   net.Conn
	client net.Addr
	last   atomic.Int64 // unix nanos
}

func (r *Runner) udpLoop() {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := r.pc.ReadFrom(buf)
		if err != nil {
			if r.ctx.Err() != nil || r.isClosed() {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		r.forwardUDP(src, pkt)
	}
}

// forwardUDP hands one datagram to its client's flow, creating the flow on first
// use.
//
// Health is deliberately not reported from here. UDP packets arrive from
// unauthenticated clients, so two stray datagrams from a scanner must not demote
// a member for TCP traffic; the probe and LinkProbe own health.
func (r *Runner) forwardUDP(src net.Addr, pkt []byte) {
	key := flowKey(src)

	r.flowsMu.Lock()
	fl, ok := r.flows[key]
	if !ok {
		member, err := r.bal.Pick(key, time.Now())
		if err != nil {
			r.flowsMu.Unlock()
			return
		}
		d := net.Dialer{Timeout: r.cfg.DialTimeout}
		c, err := d.Dial("udp", member.Addr)
		if err != nil {
			r.flowsMu.Unlock()
			return
		}
		fl = &udpFlow{member: member.Name, conn: c, client: src}
		r.flows[key] = fl
		r.wg.Add(1)
		go r.drainUDPFlow(fl)
	}
	fl.last.Store(time.Now().UnixNano())
	conn := fl.conn
	r.flowsMu.Unlock()

	_ = conn.SetWriteDeadline(time.Now().Add(r.cfg.DialTimeout))
	if _, err := conn.Write(pkt); err != nil {
		r.dropFlow(key)
	}
}

// drainUDPFlow relays replies until the flow goes idle or the runner stops.
func (r *Runner) drainUDPFlow(fl *udpFlow) {
	defer r.wg.Done()
	defer func() { _ = fl.conn.Close() }()
	buf := make([]byte, 65535)
	for {
		if r.ctx.Err() != nil {
			return
		}
		_ = fl.conn.SetReadDeadline(time.Now().Add(r.cfg.IdleTimeout))
		n, err := fl.conn.Read(buf)
		if err != nil {
			return
		}
		if _, err := r.pc.WriteTo(buf[:n], fl.client); err != nil {
			return
		}
	}
}

// reapFlows drops flows that have been idle beyond the timeout.
func (r *Runner) reapFlows() {
	defer r.wg.Done()
	every := r.cfg.IdleTimeout / 2
	if every < time.Second {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-r.cfg.IdleTimeout).UnixNano()
			r.flowsMu.Lock()
			for k, fl := range r.flows {
				if fl.last.Load() < cutoff {
					_ = fl.conn.Close()
					delete(r.flows, k)
				}
			}
			r.flowsMu.Unlock()
		}
	}
}

func (r *Runner) dropFlow(key string) {
	r.flowsMu.Lock()
	if fl, ok := r.flows[key]; ok {
		_ = fl.conn.Close()
		delete(r.flows, key)
	}
	r.flowsMu.Unlock()
}

func (r *Runner) closeFlows() {
	r.flowsMu.Lock()
	for k, fl := range r.flows {
		_ = fl.conn.Close()
		delete(r.flows, k)
	}
	r.flowsMu.Unlock()
}

// flowKey pins a datagram flow to one client socket, not just one address, so
// two clients behind the same NAT keep separate exits.
func flowKey(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().String() + "|" + strconv.Itoa(int(ap.Port()))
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

// ParseListen validates a listen address.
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
