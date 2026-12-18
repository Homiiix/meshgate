package hub_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

func startMoveHub(t *testing.T, dir string) *rig {
	t.Helper()
	cert, pin, err := hub.LoadOrCreateCert(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := hub.New(hub.Options{Dir: dir, CertSHA256: pin})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")
	ctx, cancel := context.WithCancel(t.Context())
	stop := func() { cancel(); h.Close(); srv.Close() }
	t.Cleanup(stop)
	return &rig{t: t, hub: h, srv: srv, ctx: ctx, stop: stop}
}

func TestContendedIdentityLockDoesNotConsumeJoin(t *testing.T) {
	r := startMoveHub(t, t.TempDir())
	dir := t.TempDir()
	token := func() string {
		tok, err := r.hub.NewJoinToken(time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	original, err := node.Join(r.ctx, token(), dir, "original", "")
	if err != nil {
		t.Fatal(err)
	}
	// Model a repoint holding the identity lock across compare and fsync.
	lk, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Close()
	if err := unix.Flock(int(lk.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	oneUse := token()
	first, err := node.Join(r.ctx, oneUse, dir, "replacement", "")
	if unlock := unix.Flock(int(lk.Fd()), unix.LOCK_UN); unlock != nil {
		t.Fatal(unlock)
	}
	if err == nil || !strings.Contains(err.Error(), "lock node identity") || first.Node != "" {
		t.Error("expected contention before enrollment", err)
	}
	local, err := node.LoadIdentity(dir)
	if err != nil || !reflect.DeepEqual(local, original) || len(r.hub.Nodes()) != 1 {
		t.Error("failed join changed the local or remote enrollment", err)
	}
	if _, err := node.Join(r.ctx, oneUse, dir, "replacement", ""); err != nil {
		t.Fatal("could not reuse the token after unlock", err)
	}
}

func TestHubMoveAndRollback(t *testing.T) {
	oldDir, nd := t.TempDir(), t.TempDir()
	old := startMoveHub(t, oldDir)
	if err := old.hub.SetPassword("test dashboard"); err != nil {
		t.Fatal(err)
	}
	join := func(dir string) node.Identity {
		tok, err := old.hub.NewJoinToken(time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		id, err := node.Join(old.ctx, tok, dir, "existing", "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := join(nd)
	file, dest := filepath.Join(t.TempDir(), "move.mgb"), filepath.Join(t.TempDir(), "hub")
	const phrase = "move test phrase"
	if _, err := hub.CreateBackup(oldDir, file, phrase); err != nil {
		t.Fatal(err)
	}
	late := t.TempDir()
	join(late)
	old.stop()
	if _, err := hub.ReadBackup(file, phrase, dest); err != nil {
		t.Fatal(err)
	}
	target := startMoveHub(t, dest)
	addr := target.srv.Listener.Addr().String()
	reject := func(dir, addr, reason string) {
		t.Helper()
		path := filepath.Join(dir, "node.json")
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = node.Repoint(t.Context(), dir, addr); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("%q: want %q; got %v", addr, reason, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatal("failed probe changed node file")
		}
	}
	for _, bad := range []string{"ws://localhost:80", "user@host:80", "host:0", "host:65536", "host:1/path", ":123", "[::1]:-1"} {
		reject(nd, bad, "host:port")
	}
	reject(nd, old.srv.Listener.Addr().String(), "connect")
	reject(nd, newRig(t).srv.Listener.Addr().String(), "fingerprint")
	reject(late, addr, "enrollment")
	// Same pinned TLS, but a different command-signing key must not pass.
	wrong := id
	wrong.HubKey = bytes.Repeat([]byte{7}, len(id.HubKey))
	raw, _ := json.Marshal(wrong)
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "node.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	reject(badDir, addr, "signing")
	for _, r := range []*rig{target, nil} {
		if r == nil {
			r = startMoveHub(t, oldDir)
		}
		host := r.srv.Listener.Addr().String()
		if err := node.Repoint(r.ctx, nd, host); err != nil {
			t.Fatal(err)
		}
		got, err := node.LoadIdentity(nd)
		id.Hub = "wss://" + host + "/v1/node"
		if err != nil || !reflect.DeepEqual(got, id) {
			t.Fatal("identity changed beyond URL", err)
		}
		if r.hub.Nodes()[0].Online {
			t.Fatal("probe registered a live node")
		}
		go node.Run(r.ctx, nd, newExec("iran"))
		r.waitOnline(id)
		if _, err := r.hub.Call(r.ctx, id.Node, "", control.ActStatus, control.NamePayload{}); err != nil {
			t.Fatal("signed status failed", err)
		}
		r.stop()
	}
}
