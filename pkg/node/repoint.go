package node

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"time"

	"meshgate/pkg/control"
)

var hubHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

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
