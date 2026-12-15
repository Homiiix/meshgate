package control

import (
	"encoding/json"

	"meshgate/pkg/catalog"
)

// Frame is one WebSocket message on the hub <-> node channel.
//
// Handshake: hub -> {challenge,nonce}; node -> {hello,node,sig} for a known
// node or {enroll,secret,pubkey,name} for a new one; hub -> {welcome,node} or
// {error}. After that the hub sends {op} frames and the node answers with
// {report} frames; the node may also push unsolicited {report} status frames.
type Frame struct {
	Type     string    `json:"type"`
	Nonce    []byte    `json:"nonce,omitempty"`
	Node     string    `json:"node,omitempty"`
	Sig      []byte    `json:"sig,omitempty"`
	Secret   string    `json:"secret,omitempty"`
	PubKey   []byte    `json:"pubkey,omitempty"`
	Name     string    `json:"name,omitempty"`
	PublicIP string    `json:"public_ip,omitempty"`
	Software string    `json:"software,omitempty"`
	Error    string    `json:"error,omitempty"`
	Op       *Envelope `json:"op,omitempty"`
	Report   *Report   `json:"report,omitempty"`
}

const (
	FrameChallenge = "challenge"
	FrameHello     = "hello"
	FrameEnroll    = "enroll"
	FrameWelcome   = "welcome"
	FrameError     = "error"
	FrameOp        = "op"
	FrameReport    = "report"
)

// CreatePayload asks a node to create and start a tunnel from a config the hub
// prepared. Empty fields are filled with the node's local defaults exactly as
// the node's own panel would (local IP, MTU, index, token, tunnel addresses).
type CreatePayload struct {
	Tunnel catalog.TunnelConfig `json:"tunnel"`
}

// ImportPayload asks a node to import a peer's setup link and start it.
// RemoteIP, when set, replaces the peer address in the link: the hub knows each
// server's public address, while a link carries the peer's interface address,
// which is private on 1:1 NAT hosts.
type ImportPayload struct {
	Link     string `json:"link"`
	Name     string `json:"name,omitempty"`
	RemoteIP string `json:"remote_ip,omitempty"`
}

// NamePayload addresses one tunnel by its local name ("" = all, for status).
type NamePayload struct {
	Name string `json:"name"`
}

// GroupPayload carries a group whose members are tunnel names on the node.
type GroupPayload struct {
	Group catalog.Group `json:"group"`
}

// TunnelResult answers create and import.
type TunnelResult struct {
	Name       string `json:"name"`
	Link       string `json:"link,omitempty"` // setup link for the peer (create only)
	Started    bool   `json:"started"`
	StartError string `json:"start_error,omitempty"`
}

// TunnelStatus is one tunnel's observed state on a node.
type TunnelStatus struct {
	Name    string `json:"name"`
	Method  string `json:"method"`
	Role    string `json:"role"`
	Service string `json:"service"` // systemd ActiveState
	LinkUp  bool   `json:"link_up"`
	Up      bool   `json:"up"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// SubnetsResult lists the 10.77.N subnet indices in use on a node.
type SubnetsResult struct {
	Used []int `json:"used"`
}

// TestResult is an end-to-end probe across a tunnel from one side.
type TestResult struct {
	Name   string  `json:"name"`
	OK     bool    `json:"ok"`
	RTTms  float64 `json:"rtt_ms"`
	Loss   float64 `json:"loss_pct"`
	Detail string  `json:"detail,omitempty"`
}

// MustJSON marshals v; it panics only on programmer error (unmarshalable types).
func MustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
