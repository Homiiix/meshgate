package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestNodesGetThePinnedCertificateBrowsersThePublicOne(t *testing.T) {
	self, _ := SelfSignedCert([]string{"203.0.113.7"})
	m, err := NewCertManager(self, "203.0.113.7", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub := &tls.Certificate{Certificate: [][]byte{[]byte("public")}, Leaf: &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}}
	m.pub = pub
	for _, tc := range []struct {
		name  string
		hello tls.ClientHelloInfo
		node  bool
	}{
		{"new node (SNI)", tls.ClientHelloInfo{ServerName: NodeSNI}, true},
		{"older node: no SNI, no ALPN", tls.ClientHelloInfo{}, true},
		{"browser by IP: ALPN, no SNI", tls.ClientHelloInfo{SupportedProtos: []string{"h2", "http/1.1"}}, false},
		{"curl install command", tls.ClientHelloInfo{SupportedProtos: []string{"h2", "http/1.1"}}, false},
	} {
		got, _ := m.GetCertificate(&tc.hello)
		if (got == &m.self) != tc.node {
			t.Fatalf("%s: got the %s certificate", tc.name, map[bool]string{true: "pinned", false: "public"}[got == &m.self])
		}
	}
	// An expired public certificate is never served.
	pub.Leaf.NotAfter = time.Now().Add(-time.Minute)
	if got, _ := m.GetCertificate(&tls.ClientHelloInfo{SupportedProtos: []string{"h2"}}); got != &m.self {
		t.Fatal("expired public certificate served")
	}
}

func TestRenewHalfwayThroughASixDayCertificate(t *testing.T) {
	nb := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(160 * time.Hour)}
	if got := renewAt(leaf); !got.Equal(nb.Add(80 * time.Hour)) {
		t.Fatalf("renew at %v", got)
	}
}

func TestNoPublicCertificateWithoutAnIP(t *testing.T) {
	self, _ := SelfSignedCert(nil)
	m, err := NewCertManager(self, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	m.Run(ctx) // returns at once
	if m.Status().Mode != "self-signed" {
		t.Fatal(m.Status())
	}
	if _, err := NewCertManager(self, "hub.example", t.TempDir()); err == nil {
		t.Fatal("a name is not an IP")
	}
}

// End to end against Pebble (Let's Encrypt's test CA) when it is installed:
//
//	MESHGATE_PEBBLE=/path/to/pebble MESHGATE_PEBBLE_SRC=/path/to/pebble/source go test ./pkg/hub -run Pebble
func TestPublicIPCertificateFromPebble(t *testing.T) {
	bin, src := os.Getenv("MESHGATE_PEBBLE"), os.Getenv("MESHGATE_PEBBLE_SRC")
	if bin == "" || src == "" {
		t.Skip("set MESHGATE_PEBBLE and MESHGATE_PEBBLE_SRC to run against Pebble")
	}
	httpPort := freePort(t)
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"certificate": filepath.Join(src, "test/certs/localhost/cert.pem"), "privateKey": filepath.Join(src, "test/certs/localhost/key.pem"),
		"httpPort": httpPort, "tlsPort": freePort(t), "keyAlgorithm": "ecdsa",
		"profiles": map[string]any{"default": map[string]any{"validityPeriod": 7776000}, "shortlived": map[string]any{"validityPeriod": 518400}},
	}}
	cf := filepath.Join(t.TempDir(), "pebble.json")
	b, _ := json.Marshal(cfg)
	_ = os.WriteFile(cf, b, 0o600)
	cmd := exec.Command(bin, "-config", cf)
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:14000"); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Pebble's own directory uses a test CA.
	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer func() { http.DefaultTransport = old }()

	self, _ := SelfSignedCert([]string{"127.0.0.1"})
	dir := t.TempDir()
	m, err := NewCertManager(self, "127.0.0.1", dir)
	if err != nil {
		t.Fatal(err)
	}
	m.Directory, m.HTTPAddr = "https://127.0.0.1:14000/dir", "127.0.0.1:"+strconv.Itoa(httpPort)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := m.Obtain(ctx); err != nil {
		t.Fatalf("obtain: %v", err)
	}
	st := m.Status()
	if st.Mode != "letsencrypt" || time.Until(st.Expires) > 7*24*time.Hour || time.Until(st.Expires) < 5*24*time.Hour {
		t.Fatalf("status %+v (want a ~6-day certificate)", st)
	}
	got, _ := m.GetCertificate(&tls.ClientHelloInfo{SupportedProtos: []string{"h2"}})
	if got == &m.self || !got.Leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatal("browsers do not get the issued certificate")
	}
	// Same key as the pinned certificate: the install command's pin holds.
	a, _ := SPKIPin(got.Certificate[0])
	bpin, _ := SPKIPin(self.Certificate[0])
	if a != bpin {
		t.Fatal("public certificate uses another key")
	}
	// A restart reuses the stored chain without asking the CA.
	m2, _ := NewCertManager(self, "127.0.0.1", dir)
	if m2.Status().Mode != "letsencrypt" {
		t.Fatal("cached certificate not reused")
	}
	// The responder on the http port is gone once the order is done.
	if c, err := net.Dial("tcp", m.HTTPAddr); err == nil {
		c.Close()
		t.Fatal("port 80 responder still listening")
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
