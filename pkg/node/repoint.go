package node

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
)

var hubHost = lazyre.New(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

// Repoint changes only the endpoint, not the enrollment or either trust pin.
// A real hello would disconnect an existing control session during the check.
func Repoint(ctx context.Context, dir, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	p, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil || p == 0 || (!hubHost.MatchString(host) && net.ParseIP(host) == nil) {
		return errors.New("expected host:port, for example hub.example.org:8443 or [2001:db8::1]:8443")
	}
	id, err := LoadIdentity(dir)
	if err != nil {
		return err
	}
	endpoint := "wss://" + net.JoinHostPort(host, port) + "/v1/node"
	c, _, err := pinnedDialer(id.CertSHA256).DialContext(ctx, endpoint, nil)
	if err != nil {
		return fmt.Errorf("connect to new hub: %w", err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetReadLimit(4096)
	ch, err := readFrame(c, 10*time.Second)
	if err != nil || ch.Type != control.FrameChallenge || len(ch.Nonce) != 32 {
		return errors.New("invalid hub challenge")
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	// Bind both proofs to both fresh challenges. A 64-byte challenge cannot
	// double as an ordinary hello, which always signs the hub's 32 bytes.
	both := append(ch.Nonce, nonce...)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err = c.WriteJSON(control.Frame{Type: control.FrameProbe, Node: id.Node, Nonce: nonce, Sig: control.SignHello(id.Key, id.Node, "probe", both)}); err != nil {
		return err
	}
	reply, err := readFrame(c, 10*time.Second)
	if err != nil {
		return err
	}
	if reply.Type == control.FrameError && reply.Error != "" {
		return fmt.Errorf("hub did not confirm enrollment (%.200s); check backup date and hub version", reply.Error)
	}
	if reply.Type != control.FrameProbe || reply.Node != id.Node {
		return errors.New("hub did not confirm enrollment; check backup date and hub version")
	}
	if !control.VerifyHello(id.HubKey, id.Node, "proof", both, reply.Sig) {
		return errors.New("hub signing key does not match this node")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := lockIdentity(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := LoadIdentity(dir)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, id) {
		return errors.New("node identity changed during check; retry")
	}
	id.Hub = endpoint
	return saveIdentity(dir, id)
}

// repoint answers ActRepoint: the hub that moved asks this node to verify
// and save its new address. Nothing changes unless that check passes.
func repoint(ctx context.Context, dir string, op control.Envelope) control.Report {
	r := control.Report{OpID: op.OpID}
	var p control.RepointPayload
	if err := json.Unmarshal(op.Payload, &p); err != nil {
		r.Error = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := Repoint(ctx, dir, p.Addr); err != nil {
		r.Error = "cannot use the new hub at " + p.Addr + ": " + err.Error()
		return r
	}
	r.OK = true
	return r
}

// followMove handles a moved old hub that a node reached after the move,
// for example because it was offline at the time.
func followMove(ctx context.Context, dir, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := Repoint(ctx, dir, addr); err != nil {
		return fmt.Errorf("the hub moved to %s, but this server cannot use it yet: %w", addr, err)
	}
	log.Printf("the hub moved to %s; this server saved the new address", addr)
	return errMoved
}

// reach answers ActReach: can this server open the new hub address? The
// server there runs a throwaway listener, so its certificate is not
// checked; the hub compares the answer with what it gave that listener.
func reach(ctx context.Context, op control.Envelope) control.Report {
	r := control.Report{OpID: op.OpID}
	var p control.ReachPayload
	if err := json.Unmarshal(op.Payload, &p); err != nil {
		r.Error = err.Error()
		return r
	}
	host, port, err := net.SplitHostPort(p.Addr)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 || (!hubHost.MatchString(host) && net.ParseIP(host) == nil) {
		r.Error = "bad address"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port)+control.ReachPath, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	resp, err := c.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil || resp.StatusCode != http.StatusOK {
		r.Error = "unexpected answer " + resp.Status
		return r
	}
	r.Result, _ = json.Marshal(strings.TrimSpace(string(b)))
	r.OK = true
	return r
}
