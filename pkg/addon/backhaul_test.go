package addon

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func backhaulSide(role string) Side {
	return Side{Tunnel: "web", Role: role, Port: 24001, Secret: strings.Repeat("ab", 32), RemoteIP: "203.0.113.1",
		ForwardHost: "127.0.0.1", Forwards: []Forward{{443, 443}, {2053, 8443}}, Profile: "turbo"}
}

func backhaulConfig(t *testing.T, name string, s Side) (string, Plan) {
	t.Helper()
	spec, ok := Lookup(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	p, err := spec.Render(s)
	if err != nil {
		t.Fatalf("%s %s: %v", name, s.Role, err)
	}
	return string(p.Files["backhaul.toml"]), p
}

// Only the public project's release files may be used, for every transport.
func TestBackhaulIsThePublicRelease(t *testing.T) {
	if len(backhaulVariants) != len(BackhaulMethods) {
		t.Fatalf("variants=%d methods=%d", len(backhaulVariants), len(BackhaulMethods))
	}
	public := map[string]bool{"tcp": true, "tcpmux": true, "udp": true, "ws": true, "wss": true, "wsmux": true, "wssmux": true}
	for _, name := range BackhaulMethods {
		spec, _ := Lookup(name)
		if spec.License != "AGPL-3.0" || !public[backhaulVariants[name].transport] {
			t.Errorf("%s: licence %q, transport %q", name, spec.License, backhaulVariants[name].transport)
		}
		for key, a := range spec.Assets {
			if !strings.HasPrefix(a.URL, "https://github.com/Musixal/Backhaul/releases/download/v0.7.2/") {
				t.Errorf("%s %s comes from %s", name, key, a.URL)
			}
		}
	}
}

func TestBackhaulRender(t *testing.T) {
	for _, name := range BackhaulMethods {
		v := backhaulVariants[name]
		srv, p := backhaulConfig(t, name, backhaulSide("iran"))
		cli, _ := backhaulConfig(t, name, backhaulSide("kharej"))
		both := []string{`transport = "` + v.transport + `"`, `token = "` + hex.EncodeToString(derive(strings.Repeat("ab", 32), "backhaul/token")) + `"`, "skip_optz = true"}
		for _, want := range append(both, "[server]\nbind_addr = \"0.0.0.0:24001\"", `ports = [":443=127.0.0.1:443", ":2053=127.0.0.1:8443"]`) {
			if !strings.Contains(srv, want) {
				t.Errorf("%s server lacks %q:\n%s", name, want, srv)
			}
		}
		for _, want := range append(both, "[client]\nremote_addr = \"203.0.113.1:24001\"", "connection_pool = 8") {
			if !strings.Contains(cli, want) {
				t.Errorf("%s client lacks %q:\n%s", name, want, cli)
			}
		}
		if strings.Contains(srv+cli, strings.Repeat("ab", 32)) {
			t.Errorf("%s sends the tunnel secret itself", name)
		}
		for key, want := range map[string]bool{"accept_udp = true": v.acceptUDP, "mux_con": v.mux, "proxy_protocol": v.proxy, "tls_cert": v.tls} {
			if strings.Contains(srv, key) != want {
				t.Errorf("%s server: %q present=%v, want %v", name, key, !want, want)
			}
		}
		if (p.Files["cert.pem"] != nil) != v.tls || (p.Files["key.pem"] != nil) != v.tls {
			t.Errorf("%s: certificate files do not match tls=%v", name, v.tls)
		}
	}
}

func TestBackhaulOptions(t *testing.T) {
	s := backhaulSide("iran")
	if cfg, _ := backhaulConfig(t, "backhaul", s); !strings.Contains(cfg, "channel_size = 4096") || !strings.Contains(cfg, "proxy_protocol = false") {
		t.Errorf("turbo:\n%s", cfg)
	}
	s.Profile, s.RealClientIP = "eco", true
	if cfg, _ := backhaulConfig(t, "backhaul", s); !strings.Contains(cfg, "channel_size = 2048") || !strings.Contains(cfg, "proxy_protocol = true") {
		t.Errorf("eco with the real client IP:\n%s", cfg)
	}
}

func TestBackhaulRefusesWhatItCannotForward(t *testing.T) {
	for _, name := range BackhaulMethods {
		spec, _ := Lookup(name)
		for what, change := range map[string]func(*Side){
			"no forwards":                func(s *Side) { s.Forwards = nil },
			"a forward on the own port":  func(s *Side) { s.Forwards = []Forward{{24001, 443}} },
			"an IPv6 forward host":       func(s *Side) { s.ForwardHost = "2001:db8::1" },
			"a long name (udp only)":     func(s *Side) { s.ForwardHost = strings.Repeat("a", 50) + ".example" },
			"nothing (must be accepted)": func(*Side) {},
		} {
			s := backhaulSide("iran")
			change(&s)
			_, err := spec.Render(s)
			want := !strings.HasPrefix(what, "nothing") && (what != "a long name (udp only)" || name == "backhaul-udp")
			if (err != nil) != want {
				t.Errorf("%s with %s: %v", name, what, err)
			}
		}
	}
}

// Runs both ends of every transport with the real program when
// MESHGATE_TEST_BACKHAUL names it, and sends data through.
func TestBackhaulCarriesData(t *testing.T) {
	bin := os.Getenv("MESHGATE_TEST_BACKHAUL")
	if bin == "" || runtime.GOOS != "linux" {
		t.Skip("MESHGATE_TEST_BACKHAUL is not set")
	}
	for _, name := range BackhaulMethods {
		t.Run(name, func(t *testing.T) {
			v := backhaulVariants[name]
			target := echoServer(t)
			ports := freePorts(t, 2)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var logs bytes.Buffer
			for _, role := range []string{"iran", "kharej"} {
				s := backhaulSide(role)
				s.RemoteIP, s.Port, s.Forwards = "127.0.0.1", ports[0], []Forward{{ports[1], target}}
				_, p := backhaulConfig(t, name, s)
				dir := t.TempDir()
				for f, body := range p.Files {
					if err := os.WriteFile(filepath.Join(dir, f), body, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.CommandContext(ctx, bin, p.Args...)
				out := &bytes.Buffer{}
				cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { cancel(); _ = cmd.Wait(); logs.Write(out.Bytes()); t.Logf("%s", out) }()
			}
			addr := fmt.Sprintf("127.0.0.1:%d", ports[1])
			if v.transport != "udp" {
				if err := roundTrip("tcp", addr, bytes.Repeat([]byte("meshgate"), 128<<10)); err != nil {
					t.Errorf("tcp: %v", err)
				}
			}
			if v.transport == "udp" || v.acceptUDP {
				if err := roundTrip("udp", addr, bytes.Repeat([]byte("g"), 1200)); err != nil {
					t.Errorf("udp: %v", err)
				}
			}
		})
	}
}

// roundTrip retries until the tunnel is up.
func roundTrip(network, addr string, data []byte) error {
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if err = func() error {
			c, err := net.DialTimeout(network, addr, time.Second)
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			go func() { _, _ = c.Write(data) }()
			got := make([]byte, len(data))
			if _, err := io.ReadFull(c, got); err != nil {
				return err
			}
			if !bytes.Equal(got, data) {
				return fmt.Errorf("the data changed on the way")
			}
			return nil
		}(); err == nil {
			return nil
		}
	}
	return err
}

// echoServer echoes TCP and UDP on one loopback port.
func echoServer(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	port := l.Addr().(*net.TCPAddr).Port
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := u.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = u.WriteToUDP(buf[:n], from)
		}
	}()
	return port
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var out []int
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	return out
}
