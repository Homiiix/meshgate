package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func op(node string, now time.Time) Envelope {
	return Envelope{V: Version, Node: node, OpID: NewID(), Action: ActStatus,
		Expires: now.Add(time.Minute).UnixMilli(), Payload: json.RawMessage(`{"name":"t1"}`)}
}

func TestSignedEnvelopeVerifies(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	Sign(priv, &e)
	g := NewGuard()
	if err := g.Check(pub, e, "n1", now); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
}

func TestTamperedPayloadRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	Sign(priv, &e)
	e.Payload = json.RawMessage(`{"name":"evil"}`)
	if err := NewGuard().Check(pub, e, "n1", now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestWrongKeyRejected(t *testing.T) {
	_, priv := keys(t)
	other, _ := keys(t)
	now := time.Now()
	e := op("n1", now)
	Sign(priv, &e)
	if err := NewGuard().Check(other, e, "n1", now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestReplayRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	Sign(priv, &e)
	g := NewGuard()
	if err := g.Check(pub, e, "n1", now); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(pub, e, "n1", now); !errors.Is(err, ErrReplay) {
		t.Fatalf("got %v, want ErrReplay", err)
	}
}

func TestExpiredRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	Sign(priv, &e)
	if err := NewGuard().Check(pub, e, "n1", now.Add(2*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v", err)
	}
}

func TestTooFarFutureExpiryRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	e.Expires = now.Add(time.Hour).UnixMilli()
	Sign(priv, &e)
	if err := NewGuard().Check(pub, e, "n1", now); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v", err)
	}
}

func TestEnvelopeForOtherNodeRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n2", now)
	Sign(priv, &e)
	if err := NewGuard().Check(pub, e, "n1", now); !errors.Is(err, ErrWrongNode) {
		t.Fatalf("got %v", err)
	}
}

func TestUnknownVersionRejected(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	e := op("n1", now)
	e.V = 99
	Sign(priv, &e)
	if err := NewGuard().Check(pub, e, "n1", now); !errors.Is(err, ErrVersion) {
		t.Fatalf("got %v", err)
	}
}

func TestGuardPrunesExpiredIDs(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now()
	g := NewGuard()
	for i := 0; i < 100; i++ {
		e := op("n1", now)
		Sign(priv, &e)
		_ = g.Check(pub, e, "n1", now)
	}
	e := op("n1", now.Add(10*time.Minute))
	Sign(priv, &e)
	_ = g.Check(pub, e, "n1", now.Add(10*time.Minute))
	if g.Len() != 1 {
		t.Fatalf("guard kept %d ids, want 1", g.Len())
	}
}

func TestReportSignature(t *testing.T) {
	pub, priv := keys(t)
	r := Report{OpID: "x", Node: "n1", OK: true, Result: json.RawMessage(`{"a":1}`)}
	SignReport(priv, &r)
	if err := VerifyReport(pub, r); err != nil {
		t.Fatal(err)
	}
	r.OK = false
	if err := VerifyReport(pub, r); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestHelloSignatureIsDomainSeparated(t *testing.T) {
	pub, priv := keys(t)
	nonce := []byte("0123456789abcdef0123456789abcdef")
	sig := SignHello(priv, "n1", "203.0.113.7", nonce)
	if !VerifyHello(pub, "n1", "203.0.113.7", nonce, sig) {
		t.Fatal("valid hello rejected")
	}
	if VerifyHello(pub, "n2", "203.0.113.7", nonce, sig) {
		t.Fatal("hello accepted for another node id")
	}
	// The reported public IP is what the peer dials: it must be signed.
	if VerifyHello(pub, "n1", "198.51.100.66", nonce, sig) {
		t.Fatal("hello accepted with a substituted public IP")
	}
	// Fields are length-prefixed: shifting bytes between them must not verify.
	if VerifyHello(pub, "n1203.0.113.7", "", nonce, sig) {
		t.Fatal("hello fields are ambiguous")
	}
	if ed25519.Verify(pub, nonce, sig) {
		t.Fatal("hello signature not domain separated")
	}
}

func TestJoinTokenRoundTrip(t *testing.T) {
	pub, _ := keys(t)
	j := JoinToken{Hub: "wss://1.2.3.4:8443/v1/node", Secret: "s3cr3t", CertSHA256: strings.Repeat("ab", 32), HubKey: pub}
	s, err := j.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "mgjoin1.") || strings.ContainsAny(s, " '\"$`") {
		t.Fatalf("token not shell safe: %q", s)
	}
	got, err := ParseJoinToken(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hub != j.Hub || got.Secret != j.Secret || got.CertSHA256 != j.CertSHA256 || !got.HubKey.Equal(pub) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestJoinTokenRejectsBadInput(t *testing.T) {
	for _, s := range []string{"", "mgjoin1.", "mgjoin1.!!!", "other.abc", "mgjoin1." + strings.Repeat("A", 5000)} {
		if _, err := ParseJoinToken(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	pub, _ := keys(t)
	bad := []JoinToken{
		{Hub: "http://x/v1/node", Secret: "s", CertSHA256: strings.Repeat("ab", 32), HubKey: pub},
		{Hub: "wss://x/v1/node", Secret: "", CertSHA256: strings.Repeat("ab", 32), HubKey: pub},
		{Hub: "wss://x/v1/node", Secret: "s", CertSHA256: "short", HubKey: pub},
		{Hub: "wss://x/v1/node", Secret: "s", CertSHA256: strings.Repeat("ab", 32), HubKey: pub[:5]},
	}
	for _, j := range bad {
		s, _ := j.Encode()
		if _, err := ParseJoinToken(s); err == nil {
			t.Fatalf("accepted invalid token %+v", j)
		}
	}
}
