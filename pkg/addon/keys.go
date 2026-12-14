package addon

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"time"

	"golang.org/x/crypto/ssh"
)

// Keys are derived from the tunnel secret, so both servers compute the same
// pins without a key exchange: whoever lacks the secret can neither pass the
// tools' authentication nor impersonate either side.

func derive(secret, label string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("meshgate/addon/" + label))
	return m.Sum(nil)
}

// PinnedCert is TLS material for the two sides. CAPEM is the trust anchor the
// dialer uses; CertPEM/KeyPEM are what the listener serves. Every byte is
// derived from the secret (Ed25519 signing is deterministic), so both servers
// render identical files.
type PinnedCert struct {
	CertPEM, KeyPEM, CAPEM []byte
	SHA256                 string // hex SHA-256 of the served (leaf) certificate
	ServerName             string
}

// pinnedCert is one self-signed Ed25519 certificate (leaf == CA).
func pinnedCert(secret, label string) (PinnedCert, error) {
	return pinnedCertWith(secret, label, false)
}

// pinnedCertECDSA serves a P-256 leaf, for TLS stacks that do not offer
// Ed25519 handshake signatures (quic-go in hysteria). The leaf is signed by
// the deterministic Ed25519 CA, so its bytes are still identical on both sides.
func pinnedCertECDSA(secret, label string) (PinnedCert, error) {
	return pinnedCertWith(secret, label, true)
}

func pinnedCertWith(secret, label string, ecdsaLeaf bool) (PinnedCert, error) {
	caKey := ed25519.NewKeyFromSeed(derive(secret, label+"/tls"))
	const name = "meshgate.internal"
	notBefore, notAfter := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2124, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	// The reader is unused for Ed25519; signatures are deterministic.
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return PinnedCert{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafDER, leafKey := caDER, crypto.Signer(caKey)
	if ecdsaLeaf {
		k, err := p256FromSeed(derive(secret, label+"/tls-p256"))
		if err != nil {
			return PinnedCert{}, err
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			return PinnedCert{}, err
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: name + " server"},
			DNSNames:     []string{name},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if leafDER, err = x509.CreateCertificate(rand.Reader, leaf, caCert, k.Public(), caKey); err != nil {
			return PinnedCert{}, err
		}
		leafKey = k
	}
	kder, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return PinnedCert{}, err
	}
	sum := sha256.Sum256(leafDER)
	return PinnedCert{
		CertPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		KeyPEM:     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}),
		CAPEM:      caPEM,
		SHA256:     hex.EncodeToString(sum[:]),
		ServerName: name,
	}, nil
}

// p256FromSeed maps 32 seed bytes to a valid P-256 private key (scalar in
// [1, n-1]) deterministically.
func p256FromSeed(seed []byte) (*ecdsa.PrivateKey, error) {
	n := elliptic.P256().Params().N
	d := new(big.Int).SetBytes(seed)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
}

// noiseKeys returns base64 X25519 private and public keys (rathole's Noise transport).
func noiseKeys(secret, label string) (priv, pub string, err error) {
	k, err := ecdh.X25519().NewPrivateKey(derive(secret, label+"/noise"))
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// sshHostKey returns an OpenSSH PEM Ed25519 host key and chisel's fingerprint
// of it (base64 SHA-256 of the public key, without the "SHA256:" prefix).
func sshHostKey(secret, label string) (keyPEM []byte, fingerprint string, err error) {
	key := ed25519.NewKeyFromSeed(derive(secret, label+"/ssh"))
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, "", err
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(pub.Marshal())
	return pem.EncodeToMemory(blk), base64.StdEncoding.EncodeToString(sum[:]), nil
}
