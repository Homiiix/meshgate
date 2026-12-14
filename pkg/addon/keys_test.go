package addon

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

// Both servers render the key material independently from the shared secret;
// it must come out byte-identical and verify, and differ for another secret.
func TestDerivedKeyMaterialMatchesAcrossSides(t *testing.T) {
	sec := strings.Repeat("ab", 32)
	for _, ecdsaLeaf := range []bool{false, true} {
		a, err := pinnedCertWith(sec, "x", ecdsaLeaf)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pinnedCertWith(sec, "x", ecdsaLeaf)
		if !bytes.Equal(a.CertPEM, b.CertPEM) || !bytes.Equal(a.CAPEM, b.CAPEM) || !bytes.Equal(a.KeyPEM, b.KeyPEM) {
			t.Fatalf("ecdsaLeaf=%v: two renders differ", ecdsaLeaf)
		}
		pair, err := tls.X509KeyPair(a.CertPEM, a.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(b.CAPEM)
		leaf, _ := x509.ParseCertificate(pair.Certificate[0])
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: a.ServerName}); err != nil {
			t.Fatalf("ecdsaLeaf=%v: served cert does not verify against the peer's CA: %v", ecdsaLeaf, err)
		}
		other, _ := pinnedCertWith(strings.Repeat("cd", 32), "x", ecdsaLeaf)
		pool2 := x509.NewCertPool()
		pool2.AppendCertsFromPEM(other.CAPEM)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool2, DNSName: a.ServerName}); err == nil {
			t.Fatalf("ecdsaLeaf=%v: cert verified under another secret's CA", ecdsaLeaf)
		}
	}
	p1, pub1, _ := noiseKeys(sec, "rathole")
	_, pub2, _ := noiseKeys(sec, "rathole")
	if raw, _ := base64.StdEncoding.DecodeString(p1); len(raw) != 32 || pub1 != pub2 {
		t.Fatal("noise keys not deterministic 32-byte keys")
	}
	_, fp1, _ := sshHostKey(sec, "chisel")
	_, fp2, _ := sshHostKey(strings.Repeat("cd", 32), "chisel")
	if fp1 == fp2 || len(fp1) != 44 {
		t.Fatalf("ssh fingerprints %q %q", fp1, fp2)
	}
}

// Secrets must not appear on the command line (`ps` shows argv to every user).
func TestAddonSecretsStayOutOfArgv(t *testing.T) {
	sec := strings.Repeat("5e", 32)
	for _, name := range Names() {
		spec, _ := Lookup(name)
		for _, role := range []string{"iran", "kharej"} {
			p, err := spec.Render(Side{Tunnel: "t", Role: role, LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", Port: 3000,
				Secret: sec, Forwards: []Forward{{443, 443}}, ForwardHost: "127.0.0.1", SNI: "www.example.com"})
			if err != nil {
				t.Fatalf("%s/%s: %v", name, role, err)
			}
			if strings.Contains(strings.Join(p.Args, " "), sec[:16]) {
				t.Errorf("%s/%s puts the secret in argv: %v", name, role, p.Args)
			}
		}
	}
}
