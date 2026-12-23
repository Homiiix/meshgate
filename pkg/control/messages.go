package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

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
	Hub      string    `json:"hub,omitempty"` // moved: the hub's new HOST:PORT
	Op       *Envelope `json:"op,omitempty"`
	Report   *Report   `json:"report,omitempty"`
}

const (
	FrameChallenge = "challenge"
	FrameHello     = "hello"
	FrameProbe     = "probe" // mutual identity check only; never registers a session
	FrameEnroll    = "enroll"
	FrameWelcome   = "welcome"
	FrameError     = "error"
	FrameOp        = "op"
	FrameReport    = "report"
	// FrameMoved answers a valid hello on a hub that moved: Hub names the
	// new address. Error explains it to nodes that predate this frame.
	FrameMoved = "moved"
)

// RepointPayload names the address (HOST:PORT) of the moved hub.
type RepointPayload struct {
	Addr string `json:"addr"`
}

// ReachPayload names the new hub address (HOST:PORT) a node should test.
type ReachPayload struct {
	Addr string `json:"addr"`
}

// ReachPath is where a server taking over the hub answers the check.
const ReachPath = "/meshgate-move-check"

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
	// LocalIP, when set, replaces this server's own address in the link: the
	// address behind the public one that the peer uses.
	LocalIP string `json:"local_ip,omitempty"`
	// Fresh refuses the import if a tunnel with this name exists, instead of
	// replacing it. Older nodes ignore it.
	Fresh bool `json:"fresh,omitempty"`
}

// NamePayload addresses one tunnel by its local name ("" = all, for status).
type NamePayload struct {
	Name string `json:"name"`
}

// RemoveTestPayload names a test tunnel to remove. ID is the TestID of the
// secret the hub gave it; empty if the owner asked for the removal. Method,
// if set, is the method it must have.
type RemoveTestPayload struct {
	Name   string `json:"name"`
	ID     string `json:"id,omitempty"`
	Method string `json:"method,omitempty"`
}

// RemoveTestResult: the test tunnel is gone. Kept says why a tunnel with its
// name was left alone: it is another one, or the owner took it over.
type RemoveTestResult struct {
	Kept string `json:"kept,omitempty"`
}

// TestID identifies a test tunnel on both servers. It is derived from the
// tunnel's random secret, so no other tunnel has it, and does not reveal the
// secret.
func TestID(token string) string {
	sum := sha256.Sum256([]byte("meshgate-test-tunnel|" + strings.ToLower(token)))
	return hex.EncodeToString(sum[:])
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
	PortIP     string `json:"port_ip,omitempty"` // the only IP that offers the ports, if one was asked for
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
	// Only in the answer to ActStatus: what the hub needs to see whether this
	// tunnel and another one would disturb each other. Older nodes send none.
	BackupMethod string   `json:"backup_method,omitempty"`
	Peers        []string `json:"peers,omitempty"` // addresses of the far end
}

// AddressesResult lists the IPv4 addresses on a node's network interfaces,
// the one it reaches the internet from first.
type AddressesResult struct {
	Local  []string `json:"local"`
	PortIP bool     `json:"port_ip,omitempty"` // knows TunnelConfig.PortIP
}

// SubnetsResult lists the 10.77.N subnet indices in use on a node.
type SubnetsResult struct {
	Used []int `json:"used"`
}

// SpeedPayload asks the Iran end of tunnel Name to move Bytes each way,
// taking at most Seconds per direction. With a Plan the node measures time
// windows instead; Bytes and Seconds stay filled in for older nodes.
type SpeedPayload struct {
	Name    string     `json:"name"`
	Bytes   int64      `json:"bytes"`
	Seconds int        `json:"seconds"`
	Plan    *SpeedPlan `json:"plan,omitempty"`
}

// SpeedResult is a tunnel's measured throughput. Up is Iran → Kharej, Down is
// Kharej → Iran. A direction that did not finish within the time limit
// reports the rate of what it moved and Complete=false.
type SpeedResult struct {
	UpMbps    float64 `json:"up_mbps"`
	DownMbps  float64 `json:"down_mbps"`
	UpBytes   int64   `json:"up_bytes"`
	DownBytes int64   `json:"down_bytes"`
	Complete  bool    `json:"complete"`
	// Measured: at least one direction got a rate, even 0 (streams open,
	// nothing moved). False when the test could not run at all.
	Measured bool   `json:"measured"`
	Detail   string `json:"detail,omitempty"` // why a direction could not be measured

	// Planned tests only: UpMbps and DownMbps are then the sustained rate.
	UpPeakMbps      float64 `json:"up_peak_mbps,omitempty"`
	DownPeakMbps    float64 `json:"down_peak_mbps,omitempty"`
	UpStreams       int     `json:"up_streams,omitempty"`
	DownStreams     int     `json:"down_streams,omitempty"`
	HostLimited     bool    `json:"host_limited,omitempty"`
	HostLimitReason string  `json:"host_limit_reason,omitempty"`
}

// SpeedLiveResult answers ActSpeedLive. The rates are only known on the
// server that runs the test (the Iran end); Load is this server's own.
type SpeedLiveResult struct {
	Running  bool     `json:"running"`
	UpMbps   float64  `json:"up_mbps"`
	DownMbps float64  `json:"down_mbps"`
	Load     HostLoad `json:"load"`
}

// TestPayload is NamePayload for ActTest plus a trial mode. With a Mode the
// node retries until the tunnel answers or TimeoutMS (1 to 60000) passes.
type TestPayload struct {
	Name      string `json:"name"`
	Mode      string `json:"mode,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

// TestResult is an end-to-end probe across a tunnel from one side.
type TestResult struct {
	Name   string  `json:"name"`
	OK     bool    `json:"ok"`
	RTTms  float64 `json:"rtt_ms"`
	Loss   float64 `json:"loss_pct"`
	Detail string  `json:"detail,omitempty"`
	// Trial probes only.
	JitterMs *float64 `json:"jitter_ms,omitempty"` // nil = unavailable
	MTU      int      `json:"mtu,omitempty"`       // path MTU inside the tunnel, bytes
}

// MustJSON marshals v; it panics only on programmer error (unmarshalable types).
func MustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
