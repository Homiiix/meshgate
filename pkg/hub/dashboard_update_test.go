package hub_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/version"
)

func TestHubVersionEndpointReportsAndCachesUpdate(t *testing.T) {
	calls := 0
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) {
		calls++
		return "v9.9.9", "https://github.com/Homiiix/meshgate/releases/tag/v9.9.9", nil
	})()
	r := newRig(t)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, out := c.do("GET", "/api/version", nil, nil)
	if code != 200 || out["current"] != version.Version || out["latest"] != "9.9.9" || out["update_available"] != true || out["url"] == nil {
		t.Fatalf("version status: %d %v", code, out)
	}
	if calls != 1 {
		t.Fatalf("version check calls = %d, want 1", calls)
	}
	if code, _ := c.do("GET", "/api/version", nil, nil); code != 200 || calls != 1 {
		t.Fatalf("cached version check: code=%d calls=%d", code, calls)
	}
	if code, _ := c.do("GET", "/api/version?refresh=1", nil, nil); code != 200 || calls != 2 {
		t.Fatalf("forced version check: code=%d calls=%d", code, calls)
	}
}

func TestHubVersionEndpointReportsCheckError(t *testing.T) {
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) {
		return "", "", errors.New("github unreachable")
	})()
	r := newRig(t)
	_ = r.hub.SetPassword(pw)
	c := r.client()
	c.login(pw)
	code, out := c.do("GET", "/api/version", nil, nil)
	if code != 200 || out["update_available"] != false {
		t.Fatalf("version error status: %d %v", code, out)
	}
	if msg, _ := out["error"].(string); msg == "" || !strings.Contains(msg, "github unreachable") {
		t.Fatalf("version error not reported: %v", out)
	}
}

func TestHubUpdateEndpointStartsAndReportsStatus(t *testing.T) {
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) {
		return "v9.9.9", "https://github.com/Homiiix/meshgate/releases/tag/v9.9.9", nil
	})()
	started := 0
	var gotSlug string
	logPath := filepath.Join(t.TempDir(), "hub-update.log")
	running := false
	defer hub.SetHubUpdateForTest(func(slug string) error {
		started++
		gotSlug = slug
		return nil
	}, func() bool { return running }, logPath)()
	r := newRig(t)
	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, out := c.do("POST", "/api/hub/update", nil, nil)
	if code != 202 || out["started"] != true || out["from"] != version.Version || out["latest"] != "9.9.9" {
		t.Fatalf("start hub update: %d %v", code, out)
	}
	if started != 1 || gotSlug != version.RepoSlug {
		t.Fatalf("launcher calls=%d slug=%q", started, gotSlug)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("update log was not prepared: %v", err)
	}
	if code, out := c.do("GET", "/api/hub/update", nil, nil); code != 200 || out["running"] == true || out["done"] == true {
		t.Fatalf("initial update status: %d %v", code, out)
	}

	// The installer's last line is the result; the hub may have restarted since.
	if err := os.WriteFile(logPath, []byte("Updating MeshGate Hub\nverify\n== updated: 9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = c.do("GET", "/api/hub/update", nil, nil)
	if code != 200 || out["done"] != true || out["ok"] != true || out["disk_version"] != "9.9.9" {
		t.Fatalf("success status: %d %v", code, out)
	}
	if err := os.WriteFile(logPath, []byte("MESHGATE_FAILURE restart-service 9.9.9 meshgate-hub.service\n== update failed (exit 1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = c.do("GET", "/api/hub/update", nil, nil)
	if code != 200 || out["done"] != true || out["ok"] != false || out["stage"] != "restart-service" || out["disk_version"] != "9.9.9" || out["failed_service"] != "meshgate-hub.service" {
		t.Fatalf("failure status: %d %v", code, out)
	}

	running = true
	code, out = c.do("GET", "/api/hub/update", nil, nil)
	if code != 200 || out["running"] != true || out["done"] != false {
		t.Fatalf("running status: %d %v", code, out)
	}
	code, out = c.do("POST", "/api/hub/update", nil, nil)
	if code != 409 || started != 1 || !strings.Contains(errText(out), "already running") {
		t.Fatalf("second start while running: %d %v started=%d", code, out, started)
	}
}

func TestHubUpdateEndpointRefusesWhenUpToDate(t *testing.T) {
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) {
		return "v" + version.Version, "", nil
	})()
	started := 0
	defer hub.SetHubUpdateForTest(func(string) error { started++; return nil }, func() bool { return false }, filepath.Join(t.TempDir(), "log"))()
	r := newRig(t)
	_ = r.hub.SetPassword(pw)
	c := r.client()
	c.login(pw)
	code, out := c.do("POST", "/api/hub/update", nil, nil)
	if code != 409 || started != 0 || !strings.Contains(errText(out), "already the latest version") {
		t.Fatalf("up-to-date start: %d %v started=%d", code, out, started)
	}
}

func TestHubUpdateEndpointReportsCheckFailure(t *testing.T) {
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) {
		return "", "", errors.New("github unreachable")
	})()
	started := 0
	defer hub.SetHubUpdateForTest(func(string) error { started++; return nil }, func() bool { return false }, filepath.Join(t.TempDir(), "log"))()
	r := newRig(t)
	_ = r.hub.SetPassword(pw)
	c := r.client()
	c.login(pw)
	code, out := c.do("POST", "/api/hub/update", nil, nil)
	if code != 503 || started != 0 || !strings.Contains(errText(out), "cannot check for updates") {
		t.Fatalf("failed check start: %d %v started=%d", code, out, started)
	}
}

func errText(out map[string]any) string {
	msg, _ := out["error"].(string)
	return msg
}

func TestNodeUpdateAllStartsOnlyOutdatedOnlineServers(t *testing.T) {
	r := rigWith(t, hub.Options{BundleDir: updateBundleDir(t)})
	oldVer := version.Version
	version.Version = "2.4.0"
	oldEx := &updateExec{fakeExec: newExec("iran")}
	oldID := r.join("old", "10.0.0.1", oldEx)
	version.Version = "9.9.9"
	newEx := &updateExec{fakeExec: newExec("kharej")}
	newID := r.join("newer", "10.0.0.2", newEx)
	version.Version = oldVer
	curEx := &updateExec{fakeExec: newExec("kharej")}
	curID := r.join("current", "10.0.0.3", curEx)

	if err := r.hub.SetPassword(pw); err != nil {
		t.Fatal(err)
	}
	c := r.client()
	if code := c.login(pw); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, out := c.do("POST", "/api/nodes/update-all", nil, nil)
	if code != 202 {
		t.Fatalf("update all: %d %v", code, out)
	}
	started := stringSet(out["started"])
	if len(started) != 1 || !started[oldID] {
		t.Fatalf("started = %v, want only %s", out["started"], oldID)
	}
	skipped := stringSet(out["skipped"])
	if !skipped[curID] || !skipped[newID] {
		t.Fatalf("skipped = %v, want current %s and newer %s", out["skipped"], curID, newID)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && oldEx.count() != 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if oldEx.count() != 1 || curEx.count() != 0 || newEx.count() != 0 {
		t.Fatalf("update calls old=%d current=%d newer=%d", oldEx.count(), curEx.count(), newEx.count())
	}
}

func TestNodeUpdateAllNeedsBundle(t *testing.T) {
	r := newRig(t)
	_ = r.hub.SetPassword(pw)
	c := r.client()
	c.login(pw)
	code, out := c.do("POST", "/api/nodes/update-all", nil, nil)
	if code != 409 || !strings.Contains(errText(out), "no update package") {
		t.Fatalf("update all without bundle: %d %v", code, out)
	}
}

func stringSet(v any) map[string]bool {
	out := map[string]bool{}
	arr, _ := v.([]any)
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out[s] = true
		}
	}
	return out
}
