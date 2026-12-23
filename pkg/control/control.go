// Package control defines the hub <-> node control protocol: signed, expiring,
// replay-protected operation envelopes, signed reports, the node hello
// signature and the join token. It has no network code.
//
// Trust model: the node pins the hub's TLS certificate (SHA-256) and the hub's
// Ed25519 command key from the join token. Every operation is signed by the
// hub key, bound to one node id, expires within MaxTTL, and is accepted once.
// Nodes sign their reports and hellos with their own Ed25519 identity.
package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Version is the protocol version carried in every envelope.
const Version = 1

// NodeSNI is the TLS server name a node sends to the hub, so a hub that also
// has a public (browser) certificate hands the node its pinned certificate.
// ".invalid" never resolves.
const NodeSNI = "node.meshgate.invalid"

// MaxTTL bounds how far in the future an operation may expire. It also bounds
// how long the replay guard must remember an op id.
const MaxTTL = 5 * time.Minute

// Actions a hub may ask a node to perform. There is deliberately no generic
// "exec": a node only runs these typed operations.
const (
	ActCreate = "create" // create + start the Iran side from a TunnelConfig; returns the setup link
	ActImport = "import" // import + start the Kharej side from a setup link
	ActStart  = "start"
	ActStop   = "stop"
	ActRemove = "remove"
	ActStatus = "status" // report one tunnel's (or all tunnels') state
	ActTest   = "test"   // probe the tunnel end to end

	// ActRemoveTest removes a test tunnel, but only if it still is one and no
	// other tunnel loses its encryption with it. Payload RemoveTestPayload;
	// result RemoveTestResult. A node that cannot check refuses the action.
	ActRemoveTest = "remove-test"

	// Groups: one public port on this (Iran) server served by several member
	// tunnels, with failover. Payload GroupPayload / NamePayload.
	ActGroupPut    = "group-put"    // create or replace a group; returns the stored group
	ActGroupRemove = "group-remove" // remove a group, members go back to standalone
	ActGroupStatus = "group-status" // live member health of a group

	// ActMetrics reports host usage and every tunnel's traffic counters, with
	// latency for the tunnels named in MetricsRequest.Ping. Read-only: the
	// node answers it next to a running deploy instead of queueing behind it.
	ActMetrics = "metrics"

	// ActUpdate downloads the hub's MeshGate bundle, verifies the TLS pin and
	// starts the installer in a separate transient systemd unit. The node
	// answers "started" before restarting its own meshgate-node service.
	ActUpdate = "update"

	// ActSubnets reports every 10.77.N subnet in use on this server: tunnels
	// in the MeshGate store and any 10.77 address already on a host interface.
	// The hub uses both servers' sets before deploying a pair so its chosen
	// subnet index is free on both ends.
	ActSubnets = "subnets"

	// ActSpeed measures a tunnel's throughput from its Iran end: it sends a
	// SpeedPayload.Bytes upload to the Kharej server through the tunnel, then
	// downloads as much back. Payload SpeedPayload; result SpeedResult.
	ActSpeed = "speed"

	// ActSpeedLive reads the running speed test's latest rates and this
	// server's load. Payload NamePayload; result SpeedLiveResult. Read-only.
	ActSpeedLive = "speed-live"

	// ActRepoint moves the node to the hub's new address (RepointPayload).
	// The node checks that address on its own (pinned certificate, a proof
	// of the hub key and its own enrollment) before saving it, answers, and
	// reconnects there once the hub closes this connection.
	ActRepoint = "repoint"

	// ActReach asks the node whether it can reach a new hub address before
	// a move (ReachPayload). The node fetches the check path there over TLS
	// without verifying it (a throwaway listener answers) and returns what
	// it read as a JSON string. Nothing changes on the node.
	ActReach = "reach"

	// ActAddresses lists the IPv4 addresses of this server (AddressesResult).
	// A node that answers it can also keep a tunnel to one of them
	// (TunnelConfig.PinIPs, ImportPayload.LocalIP). Read-only.
	ActAddresses = "addresses"
)

var (
	ErrBadSignature = errors.New("control: bad signature")
	ErrExpired      = errors.New("control: operation expired or expiry out of range")
	ErrReplay       = errors.New("control: operation already seen")
	ErrWrongNode    = errors.New("control: operation addressed to another node")
	ErrVersion      = errors.New("control: unsupported protocol version")
)

// Envelope is one hub -> node operation.
type Envelope struct {
	V        int             `json:"v"`
	Node     string          `json:"node"`
	OpID     string          `json:"op"`
	PairID   string          `json:"pair,omitempty"`
	Revision int             `json:"rev,omitempty"`
	Action   string          `json:"action"`
	Expires  int64           `json:"exp"` // unix milliseconds
	Payload  json.RawMessage `json:"payload,omitempty"`
	Sig      []byte          `json:"sig,omitempty"`
}

func (e Envelope) signingBytes() []byte {
	e.Sig = nil
	b, _ := json.Marshal(e)
	return append([]byte("meshgate/op/v1\x00"), b...)
}

// Sign sets e.Sig with the hub's command key.
func Sign(priv ed25519.PrivateKey, e *Envelope) {
	e.Sig = ed25519.Sign(priv, e.signingBytes())
}

// Guard verifies envelopes and remembers accepted op ids until they expire.
type Guard struct {
	mu   sync.Mutex
	seen map[string]int64 // op id -> expiry (unix ms)
}

func NewGuard() *Guard { return &Guard{seen: map[string]int64{}} }

// Len reports how many op ids the guard currently remembers.
func (g *Guard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}

// Check accepts e only if it is signed by hubKey, addressed to node, unexpired,
// not expiring further than MaxTTL ahead, and not seen before.
func (g *Guard) Check(hubKey ed25519.PublicKey, e Envelope, node string, now time.Time) error {
	if e.V != Version {
		return ErrVersion
	}
	if len(e.Sig) != ed25519.SignatureSize || !ed25519.Verify(hubKey, e.signingBytes(), e.Sig) {
		return ErrBadSignature
	}
	if e.Node != node {
		return ErrWrongNode
	}
	ms := now.UnixMilli()
	if e.Expires <= ms || e.Expires > now.Add(MaxTTL).UnixMilli() {
		return ErrExpired
	}
	if e.OpID == "" {
		return ErrBadSignature
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, exp := range g.seen {
		if exp <= ms {
			delete(g.seen, id)
		}
	}
	if _, dup := g.seen[e.OpID]; dup {
		return ErrReplay
	}
	g.seen[e.OpID] = e.Expires
	return nil
}

// Report is a node -> hub answer to one operation (or an unsolicited status
// push when OpID is empty).
type Report struct {
	OpID   string          `json:"op,omitempty"`
	Node   string          `json:"node"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Sig    []byte          `json:"sig,omitempty"`
}

func (r Report) signingBytes() []byte {
	r.Sig = nil
	b, _ := json.Marshal(r)
	return append([]byte("meshgate/report/v1\x00"), b...)
}

func SignReport(priv ed25519.PrivateKey, r *Report) { r.Sig = ed25519.Sign(priv, r.signingBytes()) }

func VerifyReport(pub ed25519.PublicKey, r Report) error {
	if len(r.Sig) != ed25519.SignatureSize || !ed25519.Verify(pub, r.signingBytes(), r.Sig) {
		return ErrBadSignature
	}
	return nil
}

// helloBytes is unambiguous: every variable field is length-prefixed. The
// public IP the node reports is signed too, since the hub uses it as the
// address the peer server dials.
func helloBytes(node, publicIP string, nonce []byte) []byte {
	var b bytes.Buffer
	b.WriteString("meshgate/hello/v2\x00")
	for _, f := range [][]byte{[]byte(node), []byte(publicIP), nonce} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		b.Write(n[:])
		b.Write(f)
	}
	return b.Bytes()
}

// SignHello proves possession of the node key for the hub's challenge nonce
// and binds the public IP the node reports.
func SignHello(priv ed25519.PrivateKey, node, publicIP string, nonce []byte) []byte {
	return ed25519.Sign(priv, helloBytes(node, publicIP, nonce))
}

func VerifyHello(pub ed25519.PublicKey, node, publicIP string, nonce, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(pub, helloBytes(node, publicIP, nonce), sig)
}

// NewID returns a random 128-bit hex id.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// JoinToken is everything a fresh node needs to enroll with a hub securely.
// It is printed by the hub as part of a one-line command, so it is shell-safe.
type JoinToken struct {
	Hub        string            `json:"hub"`    // wss://host:port/v1/node
	Secret     string            `json:"secret"` // single-use enrollment secret
	CertSHA256 string            `json:"cert"`   // hex SHA-256 of the hub's TLS leaf certificate
	HubKey     ed25519.PublicKey `json:"key"`    // hub command-signing key
}

const joinPrefix = "mgjoin1."

func (j JoinToken) Encode() (string, error) {
	b, err := json.Marshal(j)
	if err != nil {
		return "", err
	}
	return joinPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func ParseJoinToken(s string) (JoinToken, error) {
	s = strings.Trim(strings.TrimSpace(s), "'\"")
	if !strings.HasPrefix(s, joinPrefix) || len(s) > 2048 {
		return JoinToken{}, errors.New("not a MeshGate join token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(joinPrefix):])
	if err != nil {
		return JoinToken{}, fmt.Errorf("corrupt join token: %w", err)
	}
	var j JoinToken
	if err := json.Unmarshal(raw, &j); err != nil {
		return JoinToken{}, fmt.Errorf("corrupt join token: %w", err)
	}
	u, err := url.Parse(j.Hub)
	if err != nil || u.Scheme != "wss" || u.Host == "" {
		return JoinToken{}, errors.New("join token: hub must be a wss:// URL")
	}
	if c, err := hex.DecodeString(j.CertSHA256); err != nil || len(c) != 32 {
		return JoinToken{}, errors.New("join token: bad certificate fingerprint")
	}
	if j.Secret == "" || len(j.HubKey) != ed25519.PublicKeySize {
		return JoinToken{}, errors.New("join token: missing secret or hub key")
	}
	return j, nil
}
