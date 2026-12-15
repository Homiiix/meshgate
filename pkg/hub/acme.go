package hub

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"meshgate/pkg/control"
)

// A browser-trusted certificate for the hub's public IP address, from Let's
// Encrypt (IP certificates are 6-day "shortlived" certificates, validated
// over HTTP on port 80). The dashboard then opens without a certificate
// warning.
//
// Nodes keep using the pinned self-signed certificate: every node dials with
// the SNI NodeSNI (older nodes send neither SNI nor ALPN, which no browser or
// curl does) and gets the self-signed certificate. The public certificate
// uses the same private key, so the one-line install's public-key pin holds
// for both.

// NodeSNI is the TLS server name nodes send so the hub hands them the pinned
// certificate.
const NodeSNI = control.NodeSNI

const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// CertStatus is shown on the dashboard.
type CertStatus struct {
	Mode     string    `json:"mode"` // "self-signed" or "letsencrypt"
	Issuer   string    `json:"issuer,omitempty"`
	Expires  time.Time `json:"expires,omitzero"`
	Renewed  time.Time `json:"renewed,omitzero"`
	Error    string    `json:"error,omitempty"`
	Pending  bool      `json:"pending,omitempty"`
	ForIP    string    `json:"ip,omitempty"`
	NextTry  time.Time `json:"next_try,omitzero"`
	Disabled bool      `json:"-"`
}

// CertManager serves the right certificate per connection and keeps the
// public one renewed.
type CertManager struct {
	self      tls.Certificate // pinned by nodes
	key       crypto.Signer   // shared with the public certificate
	ip        string
	dir       string // state: account key and the issued chain
	Directory string // ACME directory URL (default Let's Encrypt)
	HTTPAddr  string // where the http-01 responder listens (default ":80")
	Profile   string // ACME profile (default "shortlived")

	mu     sync.RWMutex
	pub    *tls.Certificate
	status CertStatus
}

// NewCertManager uses self for nodes; with ip == "" it never asks for a
// public certificate.
func NewCertManager(self tls.Certificate, ip, dir string) (*CertManager, error) {
	key, ok := self.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("hub key cannot sign")
	}
	m := &CertManager{self: self, key: key, ip: ip, dir: filepath.Join(dir, "acme"), Directory: LetsEncrypt, HTTPAddr: ":80", Profile: "shortlived"}
	m.status = CertStatus{Mode: "self-signed", ForIP: ip}
	if ip == "" {
		m.status.Disabled = true
	} else if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("public certificate: %q is not an IP address", ip)
	}
	m.loadCached()
	return m, nil
}

func isNodeHello(h *tls.ClientHelloInfo) bool {
	return h.ServerName == NodeSNI || (h.ServerName == "" && len(h.SupportedProtos) == 0)
}

// GetCertificate is the hub listener's tls.Config.GetCertificate.
func (m *CertManager) GetCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !isNodeHello(h) {
		m.mu.RLock()
		pub := m.pub
		m.mu.RUnlock()
		if pub != nil && time.Now().Before(pub.Leaf.NotAfter) {
			return pub, nil
		}
	}
	return &m.self, nil
}

// Status reports what browsers get.
func (m *CertManager) Status() CertStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

func (m *CertManager) chainPath() string { return filepath.Join(m.dir, "cert.pem") }

// loadCached uses a still-valid chain from an earlier run (same key, same IP).
func (m *CertManager) loadCached() {
	if m.ip == "" {
		return
	}
	b, err := os.ReadFile(m.chainPath())
	if err != nil {
		return
	}
	if c, err := m.certFromPEM(b); err == nil {
		m.setPublic(c, time.Time{})
	}
}

func (m *CertManager) certFromPEM(b []byte) (*tls.Certificate, error) {
	var chain [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			chain = append(chain, blk.Bytes)
		}
	}
	return m.certFromDER(chain)
}

func (m *CertManager) certFromDER(chain [][]byte) (*tls.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if now := time.Now(); now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("certificate not valid now")
	}
	ipOK := false
	for _, a := range leaf.IPAddresses {
		if a.Equal(net.ParseIP(m.ip)) {
			ipOK = true
		}
	}
	if !ipOK {
		return nil, fmt.Errorf("certificate is not for %s", m.ip)
	}
	pub, ok := m.key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return nil, errors.New("certificate is for another key")
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: m.key, Leaf: leaf}, nil
}

func (m *CertManager) setPublic(c *tls.Certificate, renewed time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pub = c
	m.status.Mode, m.status.Expires, m.status.Error, m.status.Pending, m.status.NextTry = "letsencrypt", c.Leaf.NotAfter, "", false, time.Time{}
	m.status.Issuer = c.Leaf.Issuer.CommonName
	if !renewed.IsZero() {
		m.status.Renewed = renewed
	}
}

// renewAt is halfway through the certificate's life (3 days for a 6-day one).
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
}

// Run keeps the public certificate valid until ctx ends.
func (m *CertManager) Run(ctx context.Context) {
	if m.ip == "" {
		return
	}
	backoff := 10 * time.Minute
	for {
		m.mu.RLock()
		pub := m.pub
		m.mu.RUnlock()
		wait := time.Duration(0)
		if pub != nil {
			wait = time.Until(renewAt(pub.Leaf))
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		m.mu.Lock()
		m.status.Pending = true
		m.mu.Unlock()
		octx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := m.Obtain(octx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			backoff = 10 * time.Minute
			log.Printf("public certificate for %s issued, valid until %s", m.ip, m.Status().Expires.Format(time.RFC3339))
			continue
		}
		next := time.Now().Add(backoff)
		m.mu.Lock()
		m.status.Pending, m.status.Error, m.status.NextTry = false, err.Error(), next
		m.mu.Unlock()
		log.Printf("public certificate for %s: %v (next try %s)", m.ip, err, next.Format(time.Kitchen))
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 6*time.Hour)
	}
}

func (m *CertManager) accountKey() (crypto.Signer, error) {
	p := filepath.Join(m.dir, "account.key")
	if b, err := os.ReadFile(p); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("corrupt %s", p)
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return nil, err
	}
	return k, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

// httpResponder answers http-01 challenges while an order is validated.
type httpResponder struct {
	mu   sync.Mutex
	resp map[string]string // path -> body
}

func (r *httpResponder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	body, ok := r.resp[req.URL.Path]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(body))
}

// Obtain asks the CA for a certificate now and starts using it.
func (m *CertManager) Obtain(ctx context.Context) error {
	ak, err := m.accountKey()
	if err != nil {
		return fmt.Errorf("account key: %w", err)
	}
	cl := &acme.Client{Key: ak, DirectoryURL: m.Directory, UserAgent: "meshgate-hub"}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("register with the certificate authority: %w", err)
	}
	var opts []acme.OrderOption
	if m.Profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(m.Profile)))
	}
	order, err := cl.AuthorizeOrder(ctx, acme.IPIDs(m.ip), opts...)
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	// Answer the http-01 challenges on port 80 only for as long as needed.
	rsp := &httpResponder{resp: map[string]string{}}
	var srv *http.Server
	defer func() {
		if srv != nil {
			_ = srv.Close()
		}
	}()
	for _, zurl := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, zurl)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				chal = c
			}
		}
		if chal == nil {
			return errors.New("the certificate authority offered no http-01 challenge")
		}
		body, err := cl.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		rsp.mu.Lock()
		rsp.resp[cl.HTTP01ChallengePath(chal.Token)] = body
		rsp.mu.Unlock()
		if srv == nil {
			ln, err := net.Listen("tcp", m.HTTPAddr)
			if err != nil {
				return fmt.Errorf("port %s must be free for the certificate check (%v); stop the program using it or open it in the firewall", strings.TrimPrefix(m.HTTPAddr, ":"), err)
			}
			srv = &http.Server{Handler: rsp, ReadHeaderTimeout: 10 * time.Second}
			go func() { _ = srv.Serve(ln) }()
		}
		if _, err := cl.Accept(ctx, chal); err != nil {
			return fmt.Errorf("accept challenge: %w", err)
		}
		if _, err := cl.WaitAuthorization(ctx, zurl); err != nil {
			return fmt.Errorf("the certificate authority could not reach http://%s%s/ (open TCP port 80 to the internet): %w", m.ip, portSuffix(m.HTTPAddr), err)
		}
	}
	ready, err := cl.WaitOrder(ctx, order.URI)
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	if ready.URI == "" {
		ready.URI = order.URI // a GET answer carries no Location
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP(m.ip)}}, m.key)
	if err != nil {
		return err
	}
	der, _, err := cl.CreateCertFromOrder(ctx, ready, csr, true)
	if err != nil {
		return fmt.Errorf("issue: %w", err)
	}
	c, err := m.certFromDER(der)
	if err != nil {
		return fmt.Errorf("issued certificate unusable: %w", err)
	}
	var pemOut []byte
	for _, d := range der {
		pemOut = append(pemOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	if err := os.MkdirAll(m.dir, 0o700); err == nil {
		_ = os.WriteFile(m.chainPath(), pemOut, 0o600)
	}
	m.setPublic(c, time.Now())
	return nil
}

func portSuffix(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "80" {
		return ":" + p
	}
	return ""
}

// SetCertManager lets the dashboard show the certificate state.
func (h *Hub) SetCertManager(m *CertManager) { h.certs = m }

// CertStatus is what browsers are served.
func (h *Hub) CertStatus() CertStatus {
	if h.certs == nil {
		return CertStatus{Mode: "self-signed"}
	}
	return h.certs.Status()
}
