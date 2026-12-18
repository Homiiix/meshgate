package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"meshgate/pkg/control"
)

func TestRepointPreservesConcurrentJoin(t *testing.T) {
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
	id := Identity{Node: "old", Key: nodeKey, HubKey: pub, Hub: "wss://old.test:8443/v1/node"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		nonce := make([]byte, 32)
		rand.Read(nonce)
		if err := c.WriteJSON(control.Frame{Type: control.FrameChallenge, Nonce: nonce}); err != nil {
			t.Error(err)
			return
		}
		var req control.Frame
		if err := c.ReadJSON(&req); err != nil {
			t.Error(err)
			return
		}
		newer, err := LoadIdentity(dir)
		if err != nil {
			t.Error(err)
			return
		}
		newer.Node = "new"
		if err := saveIdentity(dir, newer); err != nil {
			t.Error(err)
			return
		}
		if err := c.WriteJSON(control.Frame{Type: control.FrameProbe, Node: req.Node, Sig: control.SignHello(key, req.Node, "proof", append(nonce, req.Nonce...))}); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	id.CertSHA256 = hex.EncodeToString(sum[:])
	if err := saveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	if err := Repoint(context.Background(), dir, srv.Listener.Addr().String()); err == nil || !strings.Contains(err.Error(), "node identity changed") {
		t.Errorf("expected stale identity rejection, got %v", err)
	}
	got, err := LoadIdentity(dir)
	if err != nil || got.Node != "new" || got.Hub != id.Hub {
		t.Fatal("overwrote concurrent join", err)
	}
}
