package hub_test

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/control"
	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// updateExec is a fake node that supports the new Update action.
type updateExec struct {
	*fakeExec
	mu    sync.Mutex
	calls int
	err   error
}

func (u *updateExec) Update(context.Context) error {
	u.mu.Lock()
	u.calls++
	err := u.err
	u.mu.Unlock()
	return err
}

func (u *updateExec) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func updateBundleDir(t *testing.T) string {
	t.Helper()
	b := t.TempDir()
	for name, body := range map[string]string{
		"install.sh": "#!/bin/sh\necho install\n", "SHA256SUMS": "x\n", "meshgate-kernel.sh": "k\n",
		"meshgate-linux-amd64": "bin", "meshgate-engine-linux-amd64": "eng",
	} {
		if err := os.WriteFile(filepath.Join(b, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func TestNodeRenameAndConnectionStatusViaAPI(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	a := r.join("tehran", "10.0.0.1", newExec("iran"))
	b := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, st := c.do("GET", "/api/state", nil, nil)
	if code != 200 {
		t.Fatalf("state: %d", code)
	}
	for _, raw := range st["nodes"].([]any) {
		n := raw.(map[string]any)
		if n["online"] != true {
			t.Fatalf("connected node not reported online: %v", n)
		}
	}
	if code, out := c.do("PUT", "/api/nodes/"+a, map[string]any{"name": "  IR-main  "}, nil); code != 200 {
		t.Fatalf("rename: %d %v", code, out)
	}
	na, _ := findNode(r.hub.Nodes(), a)
	if na.Name != "IR-main" || na.Address != "10.0.0.1" {
		t.Fatalf("rename changed the wrong fields: %+v", na)
	}
	if code, _ := c.do("PUT", "/api/nodes/"+b, map[string]any{"name": "ir-main"}, nil); code != 400 {
		t.Fatalf("duplicate name accepted: %d", code)
	}
	if code, _ := c.do("PUT", "/api/nodes/"+a, map[string]any{"name": "   "}, nil); code != 400 {
		t.Fatalf("empty name accepted: %d", code)
	}
	if code, _ := c.do("PUT", "/api/nodes/"+a, map[string]any{"address": "203.0.113.9"}, nil); code != 200 {
		t.Fatalf("address update: %d", code)
	}
	na, _ = findNode(r.hub.Nodes(), a)
	if na.Name != "IR-main" || na.Address != "203.0.113.9" {
		t.Fatalf("address update lost the name: %+v", na)
	}
}

func findNode(nodes []hub.NodeView, id string) (hub.NodeView, bool) {
	for _, n := range nodes {
		if n.ID == id {
			return n, true
		}
	}
	return hub.NodeView{}, false
}

func TestNodeUpdateButtonCallsNodeAndShowsUpdating(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	ex := &updateExec{fakeExec: newExec("iran")}
	id := r.join("tehran", "10.0.0.1", ex)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	c.login(pw)
	if code, out := c.do("POST", "/api/nodes/"+id+"/update", nil, nil); code != 202 {
		t.Fatalf("update: %d %v", code, out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n, ok := findNode(r.hub.Nodes(), id); ok && n.Updating && ex.count() == 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	n, _ := findNode(r.hub.Nodes(), id)
	t.Fatalf("update not started: node=%+v calls=%d", n, ex.count())
}

func TestNodeUpdateShowsFailureAndOlderNodeHint(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	ex := &updateExec{fakeExec: newExec("iran"), err: errors.New("disk full")}
	id := r.join("tehran", "10.0.0.1", ex)
	old := r.join("frankfurt", "10.0.0.2", newExec("kharej"))
	if err := r.hub.StartNodeUpdate(id); err != nil {
		t.Fatal(err)
	}
	if err := r.hub.StartNodeUpdate(old); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a, _ := findNode(r.hub.Nodes(), id)
		b, _ := findNode(r.hub.Nodes(), old)
		if a.UpdateError == "disk full" && strings.Contains(b.UpdateError, "older MeshGate") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	a, _ := findNode(r.hub.Nodes(), id)
	b, _ := findNode(r.hub.Nodes(), old)
	t.Fatalf("errors not shown: a=%+v b=%+v", a, b)
}

func TestNodeUpdateRefusesOfflineNode(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	tok, _ := r.hub.NewJoinToken(time.Minute)
	id, err := node.Join(r.ctx, tok, t.TempDir(), "offline", "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.hub.StartNodeUpdate(id.Node); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("offline update: %v", err)
	}
}

func TestUpdateBundleNeedsEnrolledNodeSignature(t *testing.T) {
	bundle := updateBundleDir(t)
	for _, name := range []string{"hub.mgb", "meshgate-linux-arm64"} {
		if err := os.WriteFile(filepath.Join(bundle, name), []byte("MGB1private"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := rigWith(t, hub.Options{BundleDir: bundle})
	tok, _ := r.hub.NewJoinToken(time.Minute)
	dir := t.TempDir()
	id, err := node.Join(r.ctx, tok, dir, "upd", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	url := r.srv.URL + "/v1/node/update-bundle"
	if resp, err := r.srv.Client().Get(url); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned update bundle fetch: resp=%v err=%v", resp, err)
	}
	req, _ := http.NewRequest("GET", url, nil)
	now := time.Now().Unix()
	req.Header.Set("X-MG-Node", id.Node)
	req.Header.Set("X-MG-Time", strconv.FormatInt(now, 10))
	req.Header.Set("X-MG-Sig", base64.StdEncoding.EncodeToString(control.SignFetch(id.Key, id.Node, control.UpdateBundleTag, now)))
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("signed update bundle fetch: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	for {
		entry, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(entry.Name, ".mgb") || strings.HasSuffix(entry.Name, "arm64") {
			t.Errorf("backup served as %s", entry.Name)
		}
		count++
	}
	if count != 5 {
		t.Fatalf("got %d entries", count)
	}
}
