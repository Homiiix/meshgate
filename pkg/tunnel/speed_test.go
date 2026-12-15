package tunnel

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"meshgate/pkg/catalog"
)

func TestSpeedDialLayer4UsesTheEngineSocketWithTheResponderPort(t *testing.T) {
	old := L4Dir
	L4Dir = t.TempDir()
	t.Cleanup(func() { L4Dir = old })
	dir := filepath.Join(L4Dir, Dev("sp1"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "tg.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err == nil {
			got <- int(binary.BigEndian.Uint16(hdr[:]))
		}
	}()
	dial, err := SpeedDial(catalog.TunnelConfig{Name: "sp1", Role: "iran", Method: "udp"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case p := <-got:
		if p != agentBenchPort {
			t.Fatalf("asked the engine for port %d, want %d", p, agentBenchPort)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("engine socket got no port header")
	}
	if _, err := SpeedDial(catalog.TunnelConfig{Name: "sp1", Role: "kharej", Method: "udp"}); err == nil {
		t.Fatal("Kharej end of an L4 tunnel accepted")
	}
}

func TestSpeedDialLayer3UsesThePeerTunnelIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	old := speedPort
	speedPort = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { speedPort = old })
	dial, err := SpeedDial(catalog.TunnelConfig{Name: "g1", Role: "iran", Method: "gre", TunRemote4: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
