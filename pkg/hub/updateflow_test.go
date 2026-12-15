package hub_test

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// restartHub starts a second hub over the same state directory (what a
// `systemctl restart meshgate-hub` during an update does) and returns a
// client for it that keeps the browser's cookies.
func restartHub(t *testing.T, r *rig, c *client) (*hub.Hub, *client) {
	t.Helper()
	h2, err := hub.New(hub.Options{Dir: r.hub.Dir(), CertSHA256: r.hub.CertSHA256()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h2.Handler())
	srv.TLS = &tls.Config{Certificates: r.srv.TLS.Certificates}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	hc := srv.Client()
	hc.Jar = c.hc.Jar // same host (127.0.0.1): the browser sends the same cookie
	return h2, &client{t: t, base: srv.URL, hc: hc, csrf: c.csrf}
}

// Updating the hub's own server restarts meshgate-hub; the owner must stay
// signed in (the dashboard used to throw them back to the login page).
func TestSessionSurvivesHubRestart(t *testing.T) {
	r := newRig(t)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	_, c2 := restartHub(t, r, c)
	if code, out := c2.do("GET", "/api/state", nil, nil); code != 200 {
		t.Fatalf("state after hub restart: %d %v", code, out)
	}
	// The CSRF token from before the restart still works for writes.
	if code, out := c2.do("POST", "/api/logout", nil, nil); code != 200 {
		t.Fatalf("write after hub restart: %d %v", code, out)
	}
	if code, _ := c2.do("GET", "/api/state", nil, nil); code != 401 {
		t.Fatalf("logout did not end the session: %d", code)
	}
}

func TestPasswordChangeEndsSessionsAcrossRestart(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword(pw)
	c := r.client()
	c.login(pw)
	if err := r.hub.SetPassword("another long password"); err != nil {
		t.Fatal(err)
	}
	_, c2 := restartHub(t, r, c)
	if code, _ := c2.do("GET", "/api/state", nil, nil); code != 401 {
		t.Fatalf("old session valid after password change + restart: %d", code)
	}
}

// blockingUpdate is a node whose Update never answers, like the real
// installer restarting meshgate-node: the process dies before it replies.
type blockingUpdate struct {
	*fakeExec
	never chan struct{}
}

func (b blockingUpdate) Update(context.Context) error { <-b.never; return nil }

// joinRestartable joins a node whose process can be "restarted".
func joinRestartable(t *testing.T, r *rig, name, ip string, ex node.Executor) (id string, restart func(node.Executor)) {
	t.Helper()
	tok, err := r.hub.NewJoinToken(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ident, err := node.Join(r.ctx, tok, dir, name, ip)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(r.ctx)
	go node.Run(ctx, dir, ex)
	r.waitOnline(ident)
	return ident.Node, func(next node.Executor) {
		cancel()
		waitFor(t, func() bool { n, _ := findNode(r.hub.Nodes(), ident.Node); return !n.Online })
		ctx, cancel = context.WithCancel(r.ctx)
		go node.Run(ctx, dir, next)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// The installer restarts meshgate-node, which drops the connection before the
// node answers: that is the update going ahead, not a failure.
func TestNodeUpdateConnectionDropIsNotAFailure(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	id, restart := joinRestartable(t, r, "tehran", "10.0.0.1", blockingUpdate{newExec("iran"), never})
	if err := r.hub.StartNodeUpdate(id); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	restart(newExec("iran"))
	time.Sleep(300 * time.Millisecond)
	n, _ := findNode(r.hub.Nodes(), id)
	if n.UpdateError != "" && !strings.Contains(n.UpdateError, "still runs") {
		t.Fatalf("connection drop reported as failure: %+v", n)
	}
}

// When the server comes back on the same version the update changed
// nothing: say so instead of spinning "Updating…" and then going quiet.
func TestNodeUpdateSameVersionIsReported(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	ex := &updateExec{fakeExec: newExec("iran")}
	id, restart := joinRestartable(t, r, "tehran", "10.0.0.1", ex)
	if err := r.hub.StartNodeUpdate(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return ex.count() == 1 })
	restart(ex) // the installer restarted meshgate-node: same binary version
	waitFor(t, func() bool {
		n, _ := findNode(r.hub.Nodes(), id)
		return n.Online && !n.Updating && strings.Contains(n.UpdateError, "still runs")
	})
}

// No reconnect with a new version in time: show an error with where to
// look, rather than silently dropping the spinner.
func TestNodeUpdateWithoutResultTimesOutWithHint(t *testing.T) {
	defer hub.SetUpdateResultWindow(300 * time.Millisecond)()
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	ex := &updateExec{fakeExec: newExec("iran")}
	id := r.join("tehran", "10.0.0.1", ex)
	if err := r.hub.StartNodeUpdate(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		n, _ := findNode(r.hub.Nodes(), id)
		return !n.Updating && strings.Contains(n.UpdateError, "journalctl")
	})
}
