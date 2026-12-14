package hub_test

// Reviewer probes for the add-on mirror (commit 60adba0).

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/control"
	"meshgate/pkg/node"
)

// mirrorRig enrolls a node and returns it, so probes can sign fetch requests.
func mirrorRig(t *testing.T) (*rig, node.Identity) {
	t.Helper()
	r := newRig(t)
	tok, err := r.hub.NewJoinToken(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, err := node.Join(r.ctx, tok, dir, "addon-node", "10.0.0.9")
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	go node.Run(r.ctx, dir, newExec("iran"))
	return r, id
}

func shaOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fetchAddon issues a correctly signed mirror request for sha.
func fetchAddon(t *testing.T, r *rig, id node.Identity, sha string, timeout time.Duration) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest("GET", r.srv.URL+"/v1/addons/"+sha, nil)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	req.Header.Set("X-MG-Node", id.Node)
	req.Header.Set("X-MG-Time", strconv.FormatInt(now, 10))
	req.Header.Set("X-MG-Sig", base64.StdEncoding.EncodeToString(control.SignFetch(id.Key, id.Node, sha, now)))
	hc := r.srv.Client()
	hc.Timeout = timeout
	return hc.Do(req)
}

// BUG (low-medium, availability): mirrorMu is a package-level mutex held across
// the whole upstream download (5-minute timeout). One node asking for a slow or
// stalled release blocks every other node's add-on fetch, and Prepare runs at
// engine start-up, so an unrelated tunnel fails to start.
func TestReviewMirrorSerializesUnrelatedDownloads(t *testing.T) {
	r, id := mirrorRig(t)

	slowEntered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/slow") {
			select {
			case slowEntered <- struct{}{}:
			default:
			}
			<-release
			_, _ = w.Write([]byte("slow-body"))
			return
		}
		_, _ = w.Write([]byte("fast-body"))
	}))
	defer up.Close()
	defer unblock() // before Close: httptest.Server.Close waits for the blocked handler

	addon.Register(addon.Spec{Name: "reviewmirror-serial", Assets: map[string]addon.Asset{
		"linux/amd64": {URL: up.URL + "/slow", SHA256: shaOf("slow-body"), Format: addon.FormatRaw},
		"linux/arm64": {URL: up.URL + "/fast", SHA256: shaOf("fast-body"), Format: addon.FormatRaw},
	}})
	shaSlow, shaFast := shaOf("slow-body"), shaOf("fast-body")

	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		if resp, err := fetchAddon(t, r, id, shaSlow, 20*time.Second); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-slowEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("hub never started the slow upstream download")
	}

	start := time.Now()
	resp, err := fetchAddon(t, r, id, shaFast, 2*time.Second)
	if err != nil {
		t.Fatalf("a pinned add-on unrelated to the in-flight download could not be fetched after %s: %v", time.Since(start), err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second add-on fetch: %d", resp.StatusCode)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("second add-on fetch took %s behind an unrelated download", d)
	}
	unblock()
	<-slowDone
}

// Documentation probe: the fetch signature carries only a unix timestamp, so a
// captured header set is accepted again inside the 5-minute skew window. The
// impact is bounded (the mirror only serves compiled-in pins, and those releases
// are public), so this is reported as a note rather than a defect.
func TestReviewFetchSignatureIsReplayable(t *testing.T) {
	r, id := mirrorRig(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write([]byte("replay-body"))
	}))
	defer up.Close()
	sha := shaOf("replay-body")
	addon.Register(addon.Spec{Name: "reviewmirror-replay", Assets: map[string]addon.Asset{
		"linux/amd64": {URL: up.URL + "/x", SHA256: sha, Format: addon.FormatRaw},
	}})

	req, err := http.NewRequest("GET", r.srv.URL+"/v1/addons/"+sha, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	req.Header.Set("X-MG-Node", id.Node)
	req.Header.Set("X-MG-Time", strconv.FormatInt(now, 10))
	req.Header.Set("X-MG-Sig", base64.StdEncoding.EncodeToString(control.SignFetch(id.Key, id.Node, sha, now)))
	for i := 0; i < 2; i++ {
		resp, err := r.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d with the same signature: %d", i+1, resp.StatusCode)
		}
	}
	t.Log("the same signed header set was served twice inside the skew window")
}

// Control probe: the mirror must not fetch anything outside the compiled-in
// pins, and must not read files out of the state dir. Expected to pass.
func TestReviewMirrorOnlyServesPinnedAssets(t *testing.T) {
	r, id := mirrorRig(t)

	for _, sha := range []string{
		strings.Repeat("ab", 32),       // well-formed, not pinned
		"../../hub.json",               // traversal attempt
		strings.Repeat("ab", 31) + "/", // not hex
	} {
		resp, err := fetchAddon(t, r, id, sha, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 8)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("sha %q served %d bytes", sha, n)
		}
		if strings.Contains(string(body[:n]), "owner") || strings.Contains(string(body[:n]), "{\"") {
			t.Fatalf("sha %q leaked state file content: %q", sha, body[:n])
		}
	}
}
