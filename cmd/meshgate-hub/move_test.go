package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/node"
	"meshgate/pkg/version"
)

// moveHub is a running hub that can hand out a move command: it knows its
// key pin and has a software bundle. One joined server runs nodeVersion.
func moveHub(t *testing.T, nodeVersion string) string {
	t.Helper()
	cert, pin, err := func() (tls.Certificate, string, error) {
		dir := t.TempDir()
		return hub.LoadOrCreateCert(dir, []string{"127.0.0.1"})
	}()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := hub.SPKIPin(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	bundle := t.TempDir()
	for _, f := range []string{"install.sh", "SHA256SUMS", "meshgate-kernel.sh", "meshgate-linux-amd64"} {
		if err := os.WriteFile(filepath.Join(bundle, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp("", "mgm")
	if err != nil {
		t.Fatal(err)
	}
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: pin, SPKIPin: spki, BundleDir: bundle})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ln, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	admin := &http.Server{Handler: h.AdminHandler()}
	go func() { _ = admin.Serve(ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); admin.Close(); h.Close(); srv.Close(); os.RemoveAll(dir) })
	old := version.Version
	version.Version = nodeVersion
	t.Cleanup(func() { version.Version = old })
	tok, err := h.NewJoinToken(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nd := t.TempDir()
	id, err := node.Join(ctx, tok, nd, "tehran", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	go node.Run(ctx, nd, &fakeServer{role: "iran", running: map[string]bool{}})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if ns := h.Nodes(); len(ns) == 1 && ns[0].ID == id.Node && ns[0].Online {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("node never came online")
		}
	}
	return dir
}

func TestMoveCommand(t *testing.T) {
	dir := moveHub(t, "2.9.0")
	code, out := mg(t, dir, "move")
	want(t, code, out, 2, "move -to NEW_SERVER")
	code, out = mg(t, dir, "move", "-to", "203.0.113.7")
	want(t, code, out, 1, "tehran (2.9.0)", "Update all servers")
	code, out = mg(t, dir, "move", "-to", "203.0.113.7", "-force")
	want(t, code, out, 0, "Run this as root on the NEW server (203.0.113.7:8443), a fresh server or one of this hub", "curl -fsSk --pinnedpubkey 'sha256//", "/move/", "| sudo bash",
		"Too old to follow on their own", "node repoint 203.0.113.7:8443")
	code, out = mg(t, dir, "move", "-status")
	want(t, code, out, 0, "203.0.113.7:8443", "waiting for the command on the new server")
	code, out = mg(t, dir, "move", "-status", "-json")
	want(t, code, out, 0, `"phase": "pending"`)
	if strings.Contains(out, "/move/") {
		t.Fatal("the command must only be shown when it is created")
	}
	code, out = mg(t, dir, "move", "-cancel")
	want(t, code, out, 0, "Move cancelled")
	code, out = mg(t, dir, "move", "-status")
	want(t, code, out, 0, "No move is pending")
	code, out = mg(t, dir, "move", "-to", "bad host")
	want(t, code, out, 1, "enter the new server's address")
	code, out = mg(t, dir, "move", "-undo")
	want(t, code, out, 1, "not marked as moved")
	if err := os.WriteFile(filepath.Join(dir, "moved.json"), []byte(`{"to":"203.0.113.7:8443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = mg(t, dir, "move", "-undo")
	want(t, code, out, 0, "no longer marked as moved", "systemctl restart meshgate-hub")
	if _, err := os.Stat(filepath.Join(dir, "moved.json")); !os.IsNotExist(err) {
		t.Fatal("undo must remove the marker", err)
	}

	current := moveHub(t, "2.10.0")
	code, out = mg(t, current, "move", "-to", "hub.example.org")
	want(t, code, out, 0, "hub.example.org:8443")
	if strings.Contains(out, "Too old") {
		t.Fatal(out)
	}
}

func TestMoveListenAnswersTheCheck(t *testing.T) {
	if code := moveListen([]string{":0", "not-hex"}); code != 2 {
		t.Fatal("bad token accepted", code)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	old := moveListenFor
	moveListenFor = 2 * time.Second
	defer func() { moveListenFor = old }()
	done := make(chan int)
	go func() { done <- moveListen([]string{addr, "00112233445566778899aabbccddeeff"}) }()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var body string
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if resp, err := c.Get("https://" + addr + "/meshgate-move-check"); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			break
		}
	}
	sum := sha256.Sum256([]byte("00112233445566778899aabbccddeeff"))
	if body != hex.EncodeToString(sum[:]) {
		t.Fatalf("the listener must serve only the token's hash, got %q", body)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal("exit", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the listener must stop on its own")
	}
}

// The move script hands the check token to move-listen on stdin: a command
// line is readable by every user on the server.
func TestMoveListenReadsTheTokenFromStdin(t *testing.T) {
	const tok = "00112233445566778899aabbccddeeff"
	f, err := os.CreateTemp(t.TempDir(), "token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	oldIn := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = oldIn }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	old := moveListenFor
	moveListenFor = 2 * time.Second
	defer func() { moveListenFor = old }()
	done := make(chan int)
	go func() { done <- moveListen([]string{addr}) }()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var body string
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if resp, err := c.Get("https://" + addr + "/meshgate-move-check"); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			break
		}
	}
	sum := sha256.Sum256([]byte(tok))
	if body != hex.EncodeToString(sum[:]) {
		t.Fatalf("the listener must serve the hash of the token from stdin, got %q", body)
	}
	if code := <-done; code != 0 {
		t.Fatal("exit", code)
	}
}
