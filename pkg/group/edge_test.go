package group

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// deadTCPAddr returns a loopback address that refuses connections: it was
// bound and then released, so no listener owns the port any more. This is the
// "server is gone before the group even starts" case.
func deadTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a tcp port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release tcp port: %v", err)
	}
	return addr
}

// deadUDPAddr returns a loopback address where nothing answers datagrams.
func deadUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a udp port: %v", err)
	}
	addr := pc.LocalAddr().String()
	if err := pc.Close(); err != nil {
		t.Fatalf("release udp port: %v", err)
	}
	return addr
}

// waitFor polls cond until it holds. Tests in this file must be deterministic
// but the proxy reports health asynchronously, so a bounded poll is the honest
// way to wait for an event that is inherently concurrent.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitGoroutinesAtMost fails if the process keeps more than limit goroutines
// for longer than timeout. The timeout is the settle window: shutdown is
// asynchronous, so a goroutine that exits promptly is not a leak.
func waitGoroutinesAtMost(t *testing.T, limit int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if n := runtime.NumGoroutine(); n <= limit {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine leak: %d goroutines, want <= %d\n%s",
				runtime.NumGoroutine(), limit, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEdgeCloseWhileConnectionsInFlight closes the group with eight live relayed
// connections. Close must be safe (no panic), idempotent, and the accepted
// connections' goroutines must actually exit once the clients go away.
func TestEdgeCloseWhileConnectionsInFlight(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	r, err := Start(ctx, Config{
		Name: "edge-close", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}},
	})
	if err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	addr := r.Addr().String()

	const inflight = 8
	conns := make([]net.Conn, 0, inflight)
	// Cleanup closes the clients first, then the runner, so even a Close that
	// waits for live relays can finish; a shutdown hang cannot wedge the suite.
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
		cancel()
		_ = r.Close()
	})

	for i := 0; i < inflight; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := []byte(fmt.Sprintf("warm-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("conn %d echo = %q, want %q", i, got, msg)
		}
		conns = append(conns, c)
	}

	// Every relay is now idle with an open client and an open member socket.
	// Close must return, not block on the live relays.
	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case cerr := <-closed:
		if cerr != nil {
			t.Fatalf("Close with %d connections in flight: %v", inflight, cerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Close did not return within 3s with %d connections in flight", inflight)
	}
	// Close is idempotent even while relays are still winding down.
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	for _, c := range conns {
		_ = c.Close()
	}
	conns = nil

	// The relays must notice the closed clients and the open count must drain.
	waitFor(t, 3*time.Second, "in-flight relays to drain", func() bool {
		return r.Stats().Open == 0
	})
	waitGoroutinesAtMost(t, base+2, 3*time.Second)
}

// TestEdgeCancelContextStopsServingAndCloseIsIdempotent checks the supervisor
// contract: cancelling the context passed to Start shuts the group down, and a
// subsequent Close (or several, even concurrently) is harmless.
func TestEdgeCancelContextStopsServingAndCloseIsIdempotent(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := Start(ctx, Config{
		Name: "edge-cancel", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := r.Addr().String()

	if err := roundTrip(t, addr, "before-cancel"); err != nil {
		t.Fatalf("before cancel: %v", err)
	}

	cancel()

	// Serving must stop without an explicit Close: new handshakes are refused.
	waitFor(t, 3*time.Second, "listener to stop after context cancel", func() bool {
		c, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if derr != nil {
			return true
		}
		_ = c.Close()
		return false
	})

	// Close after the context already shut things down must not error or panic,
	// and it must be safe when several goroutines race to call it.
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if cerr := r.Close(); cerr != nil {
				errs <- cerr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for cerr := range errs {
		t.Fatalf("concurrent Close after cancel: %v", cerr)
	}

	waitFor(t, 2*time.Second, "relays to drain", func() bool { return r.Stats().Open == 0 })
	waitGoroutinesAtMost(t, base+2, 3*time.Second)
}

// TestEdgeAllMemberAddressesRefuseFromTheStart starts a group whose every member
// is already dead. Start must still bind, each client must fail fast, the failed
// dials must demote every member, and Pick must then report ErrNoHealthyMember.
func TestEdgeAllMemberAddressesRefuseFromTheStart(t *testing.T) {
	deadA := deadTCPAddr(t)
	deadB := deadTCPAddr(t)

	r := startGroup(t, Config{
		Name: "edge-all-dead", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:     []Member{{Name: "a", Addr: deadA}, {Name: "b", Addr: deadB}},
		DialTimeout: 300 * time.Millisecond,
		Health:      Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: 0},
	})
	addr := r.Addr().String()
	if _, port, err := net.SplitHostPort(addr); err != nil || port == "0" || port == "" {
		t.Fatalf("Start did not bind a real port: addr=%q err=%v", addr, err)
	}

	// The listener is bound: the TCP handshake completes even though the group
	// has nowhere to send the connection. The group must close it, not hang.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("group port is not bound: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client read data although every member refuses connections")
	}
	_ = c.Close()

	// Dead dials demote both members; keep offering connections until the
	// balancer has observed enough failures.
	waitFor(t, 3*time.Second, "every member demoted", func() bool {
		_ = roundTrip(t, addr, "nobody-home")
		return r.bal.Healthy() == 0
	})

	if _, err := r.bal.Pick("", time.Now()); !errors.Is(err, ErrNoHealthyMember) {
		t.Fatalf("Pick with all members down = %v, want ErrNoHealthyMember", err)
	}
	if got := r.Stats().Healthy; got != 0 {
		t.Fatalf("Stats().Healthy = %d, want 0", got)
	}

	// With no healthy member the group must fail fast rather than hang.
	start := time.Now()
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial after all members died: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("read data with no healthy member")
	}
	_ = c2.Close()
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("fail-fast took %s, client was left hanging", elapsed)
	}
}

// TestEdgeLargePayloadSurvivesHalfClose pushes 1 MiB through the proxy while
// writing and reading concurrently, then half-closes the client and requires
// the peer's EOF to come back. Any truncation or a missing half-close
// propagation shows up as a short read or a read timeout.
func TestEdgeLargePayloadSurvivesHalfClose(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()

	r := startGroup(t, Config{
		Name: "edge-large", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members: []Member{{Name: "a", Addr: a}},
	})

	c, err := net.DialTimeout("tcp", r.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))

	const size = 1 << 20 // 1 MiB
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*31 + i/251)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, werr := io.Copy(c, bytes.NewReader(payload))
		if werr == nil {
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				werr = cw.CloseWrite()
			}
		}
		writeErr <- werr
	}()

	got := make([]byte, size)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("short read after %d/%d bytes: %v", len(got), size, err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write/half-close: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, first difference at %d",
			len(got), firstDiff(got, payload))
	}

	// Half-close must travel through the proxy: the echo peer sees the FIN,
	// closes, and the group propagates EOF back only after every byte.
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("after half-close read = %v, want EOF", err)
	}
}

func firstDiff(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// TestEdgeManyConcurrentClientsBalance hammers a two-member balance group with
// 50 clients x 20 round trips. Every round trip must succeed under -race and
// both members must carry part of the load.
func TestEdgeManyConcurrentClientsBalance(t *testing.T) {
	a, stopA := echoServer(t)
	defer stopA()
	b, stopB := echoServer(t)
	defer stopB()

	r := startGroup(t, Config{
		Name: "edge-load", Listen: "127.0.0.1:0", Policy: PolicyBalance,
		Members: []Member{{Name: "a", Addr: a}, {Name: "b", Addr: b}},
	})
	addr := r.Addr().String()

	const (
		clients = 50
		rounds  = 20
	)
	var wg sync.WaitGroup
	errCh := make(chan error, clients)

	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				msg := []byte(fmt.Sprintf("client-%02d-round-%02d", i, j))
				c, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					errCh <- fmt.Errorf("client %d round %d dial: %w", i, j, err)
					return
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write(msg); err != nil {
					_ = c.Close()
					errCh <- fmt.Errorf("client %d round %d write: %w", i, j, err)
					return
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(c, got); err != nil {
					_ = c.Close()
					errCh <- fmt.Errorf("client %d round %d read: %w", i, j, err)
					return
				}
				_ = c.Close()
				if !bytes.Equal(got, msg) {
					errCh <- fmt.Errorf("client %d round %d echo = %q, want %q", i, j, got, msg)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent client: %v", err)
	}

	// A two-member balance policy must actually use both exits, and every
	// accepted connection must have been attributed to one of them.
	total := uint64(0)
	for _, st := range r.Stats().Members {
		if st.Connections == 0 {
			t.Fatalf("balance never selected member %q: %+v", st.Name, r.Stats().Members)
		}
		total += st.Connections
	}
	if want := uint64(clients * rounds); total != want {
		t.Fatalf("balancer saw %d connections, want %d", total, want)
	}
}

// TestEdgeStickyEmptyKeyFallsBack proves an empty sticky key (a client address
// the proxy could not parse, or a direct balancer caller) is treated as "no
// affinity" instead of indexing a map with "" or dividing by zero.
func TestEdgeStickyEmptyKeyFallsBack(t *testing.T) {
	b, err := New(PolicySticky, members("a", "b"),
		Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: 0})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	got, err := b.Pick("", t0)
	if err != nil {
		t.Fatalf("Pick with an empty sticky key: %v", err)
	}
	if got.Name != "a" {
		t.Fatalf("empty key picked %q, want failover order to a", got.Name)
	}

	// The fallback must not record an affinity entry under "".
	b.mu.Lock()
	pinned := len(b.pinned)
	b.mu.Unlock()
	if pinned != 0 {
		t.Fatalf("empty key created %d sticky pins", pinned)
	}

	// Empty keys still follow failover when the first member dies.
	b.Report("a", false, "refused", t0)
	got, err = b.Pick("", t0)
	if err != nil {
		t.Fatalf("Pick with empty key after demotion: %v", err)
	}
	if got.Name != "b" {
		t.Fatalf("empty key after demotion picked %q, want b", got.Name)
	}

	// End-to-end: a running sticky group serves normally (its keys are never
	// empty, but this pins the fallback path without a panic in the proxy).
	a, stopA := echoServer(t)
	defer stopA()
	r := startGroup(t, Config{
		Name: "edge-sticky", Listen: "127.0.0.1:0", Policy: PolicySticky,
		Members: []Member{{Name: "a", Addr: a}},
	})
	for i := 0; i < 3; i++ {
		if err := roundTrip(t, r.Addr().String(), fmt.Sprintf("sticky-%d", i)); err != nil {
			t.Fatalf("sticky round trip %d: %v", i, err)
		}
	}
}

// TestEdgeUDPDatagramToDownMemberIsSurvivable sends datagrams to a group whose
// only member has no UDP listener. The relay must swallow the failure, stay up
// for further datagrams, and leave no goroutines behind after Close.
//
// It deliberately does NOT expect the member to be demoted. UDP packets arrive
// from unauthenticated clients, so allowing them to change member health let two
// stray datagrams from a scanner take the whole TCP service off a healthy exit.
// Health is owned by the probe and LinkProbe instead.
func TestEdgeUDPDatagramToDownMemberIsSurvivable(t *testing.T) {
	dead := deadUDPAddr(t)
	base := runtime.NumGoroutine()

	r := startGroup(t, Config{
		Name: "edge-udp-down", Listen: "127.0.0.1:0", Policy: PolicyFailover,
		Members:     []Member{{Name: "a", Addr: dead}},
		IdleTimeout: 200 * time.Millisecond,
		DialTimeout: 300 * time.Millisecond,
		Health:      Options{FailThreshold: 1, RecoverThreshold: 1, Cooldown: -1},
	})
	addr := r.Addr().String()

	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer c.Close()

	for i := 0; i < 2; i++ {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte(fmt.Sprintf("probe-%d", i))); err != nil {
			t.Fatalf("udp write %d: %v", i, err)
		}
	}
	// Nothing can answer: the client must time out, not receive a bogus reply.
	if _, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatal("received a reply from a member with no UDP listener")
	}

	// Datagram failures must not move TCP health.
	if got := r.bal.Healthy(); got != 1 {
		t.Fatalf("UDP datagrams changed member health: healthy = %d, want 1", got)
	}

	// Further datagrams keep flowing into the dead flow without a panic.
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := c.Write([]byte("nobody-home")); err != nil {
		t.Fatalf("udp write after a failed datagram: %v", err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitGoroutinesAtMost(t, base+2, 3*time.Second)
}
