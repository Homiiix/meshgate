package hub_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// With a public certificate in place, nodes still get (and pin) the hub's own
// certificate, while a browser-like client gets the public one.
func TestNodesStillPinTheHubCertificateNextToAPublicOne(t *testing.T) {
	self, _ := hub.SelfSignedCert([]string{"127.0.0.1"})
	other, _ := hub.SelfSignedCert([]string{"127.0.0.1"}) // stands in for the Let's Encrypt one
	sum := sha256.Sum256(self.Certificate[0])
	h, err := hub.New(hub.Options{Dir: t.TempDir(), CertSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	cm, err := hub.NewCertManager(self, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cm.SetPublicForTest(other)
	// Like meshgate-hub: only GetCertificate (httptest.StartTLS would add a
	// default certificate that Go serves to clients without SNI).
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.Listener = tls.NewListener(srv.Listener, &tls.Config{GetCertificate: cm.GetCertificate, NextProtos: []string{"h2", "http/1.1"}})
	srv.Start()
	t.Cleanup(func() { h.Close(); srv.Close() })
	addr := srv.Listener.Addr().String()
	h.SetPublicURL("wss://" + addr + "/v1/node")

	tok, _ := h.NewJoinToken(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := node.Join(ctx, tok, t.TempDir(), "n1", ""); err != nil {
		t.Fatalf("node join next to a public certificate: %v", err)
	}
	// A browser (ALPN h2/http1.1) is served the public certificate.
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, ForceAttemptHTTP2: true}
	resp, err := (&http.Client{Transport: tr}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	want := sha256.Sum256(other.Certificate[0])
	if got != want {
		t.Fatal("browser did not get the public certificate")
	}
}
