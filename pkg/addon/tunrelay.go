package addon

import (
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// startTunRelays listens on each forward's address on the Kharej-side TUN IP
// and relays TCP and UDP to the meshgate forward target (normally
// 127.0.0.1:target). Backhaul's TUN forwarder sends traffic to the peer's TUN
// address, not to loopback, so this makes TUN tool methods behave like every
// other MeshGate port-forward add-on.
//
// Binding happens after the tool starts: until the TUN interface exists the
// address is not local yet, so each relay retries. If the port is already
// taken on the TUN IP (for example the service listens on 0.0.0.0), the relay
// leaves it alone: traffic already reaches the service directly.
func startTunRelays(ip, host string, forwards []Forward) func() {
	if net.ParseIP(ip) == nil || len(forwards) == 0 {
		return func() {}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, f := range forwards {
		if f.Listen < 1 || f.Listen > 65535 || f.Target < 1 || f.Target > 65535 {
			continue
		}
		listenAddr := net.JoinHostPort(ip, strconv.Itoa(f.Listen))
		targetAddr := net.JoinHostPort(host, strconv.Itoa(f.Target))
		wg.Add(2)
		go func() {
			defer wg.Done()
			relayTCP(listenAddr, targetAddr, stop)
		}()
		go func() {
			defer wg.Done()
			relayUDP(listenAddr, targetAddr, stop)
		}()
	}
	return func() {
		close(stop)
		wg.Wait()
	}
}

func waitBind(stop <-chan struct{}, network, addr string) (net.Listener, net.PacketConn, error) {
	for {
		select {
		case <-stop:
			return nil, nil, errors.New("stopped")
		default:
		}
		if network == "udp" {
			pc, err := net.ListenPacket("udp", addr)
			if err == nil {
				return nil, pc, nil
			}
			if errors.Is(err, syscall.EADDRINUSE) {
				return nil, nil, err
			}
		} else {
			ln, err := net.Listen("tcp", addr)
			if err == nil {
				return ln, nil, nil
			}
			if errors.Is(err, syscall.EADDRINUSE) {
				return nil, nil, err
			}
		}
		select {
		case <-stop:
			return nil, nil, errors.New("stopped")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func relayTCP(listenAddr, targetAddr string, stop <-chan struct{}) {
	ln, _, err := waitBind(stop, "tcp", listenAddr)
	if err != nil || ln == nil {
		return // stopped, or the target already listens on this address
	}
	defer ln.Close()
	go func() {
		<-stop
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			target, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
			if err != nil {
				return
			}
			defer target.Close()
			done := make(chan struct{})
			go func() {
				select {
				case <-stop:
					c.Close()
					target.Close()
				case <-done:
				}
			}()
			defer close(done)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(target, c) }()
			go func() { defer wg.Done(); _, _ = io.Copy(c, target) }()
			wg.Wait()
		}(c)
	}
}

func relayUDP(listenAddr, targetAddr string, stop <-chan struct{}) {
	_, pc, err := waitBind(stop, "udp", listenAddr)
	if err != nil || pc == nil {
		return
	}
	defer pc.Close()
	go func() {
		<-stop
		pc.Close()
	}()
	raddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return
	}
	var mu sync.Mutex
	sessions := map[string]*net.UDPConn{}
	defer func() {
		mu.Lock()
		for _, c := range sessions {
			c.Close()
		}
		mu.Unlock()
	}()
	go func() {
		<-stop
		mu.Lock()
		for _, c := range sessions {
			c.Close()
		}
		mu.Unlock()
	}()
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		key := src.String()
		mu.Lock()
		c := sessions[key]
		mu.Unlock()
		if c == nil {
			rc, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				continue
			}
			mu.Lock()
			sessions[key] = rc
			mu.Unlock()
			go func(rc *net.UDPConn, src net.Addr) {
				rb := make([]byte, 65535)
				for {
					n, err := rc.Read(rb)
					if err != nil {
						return
					}
					_, _ = pc.WriteTo(rb[:n], src)
				}
			}(rc, src)
			c = rc
		}
		_, _ = c.Write(buf[:n])
	}
}
