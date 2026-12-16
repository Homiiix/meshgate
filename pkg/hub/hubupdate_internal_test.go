package hub

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewerVersionAndNodeNeedsUpdate(t *testing.T) {
	cases := []struct {
		latest, current string
		newer           bool
	}{
		{"2.5.0", "2.4.1", true},
		{"v2.5.0", "2.4.1", true},
		{"2.4.1", "2.4.1", false},
		{"2.4.0", "2.4.1", false},
		{"2.5.0", "2.5.0-rc1", true},
		{"2.5.0-rc1", "2.5.0", false},
		{"2.5.0-rc2", "2.5.0-rc1", true},
		{"bad", "2.4.1", false},
	}
	for _, tc := range cases {
		if got := newerVersion(tc.latest, tc.current); got != tc.newer {
			t.Errorf("newerVersion(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.newer)
		}
	}
	needs := []struct {
		software, hub string
		want          bool
	}{
		{"2.4.1", "2.4.1", false},
		{"2.4.0", "2.4.1", true},
		{"", "2.4.1", true},
		{"2.5.0", "2.4.1", false}, // never downgrade a newer server
		{"2.5.0-rc1", "2.5.0", true},
		{"2.5.0", "2.5.0-rc1", false},
	}
	for _, tc := range needs {
		if got := nodeNeedsUpdate(tc.software, tc.hub); got != tc.want {
			t.Errorf("nodeNeedsUpdate(%q, %q) = %v, want %v", tc.software, tc.hub, got, tc.want)
		}
	}
}

func TestHubUpdateScriptIsValidAndRunsHubInstaller(t *testing.T) {
	script := hubUpdateScript("Owner/repo")
	for _, want := range []string{
		"https://raw.githubusercontent.com/Owner/repo/main/install.sh",
		`MESHGATE_REPO="Owner/repo" MESHGATE_NO_MENU=1 bash "$f" --hub`,
		"/usr/local/bin/meshgate-hub version",
		hubUpdateOK,
		hubUpdateFailed,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("update script lacks %q:\n%s", want, script)
		}
	}
	p := filepath.Join(t.TempDir(), "update.sh")
	if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", "-n", p).CombinedOutput(); err != nil {
		t.Fatalf("update script is not valid bash: %v\n%s", err, out)
	}
}

func TestReadHubUpdateStatusLogs(t *testing.T) {
	oldRunning, oldLog := hubUpdateRunning, hubUpdateLog
	defer func() { hubUpdateRunning, hubUpdateLog = oldRunning, oldLog }()
	logPath := filepath.Join(t.TempDir(), "hub-update.log")
	hubUpdateLog = logPath

	hubUpdateRunning = func() bool { return true }
	if st := ReadHubUpdateStatus(); !st.Running || st.Done {
		t.Fatalf("running status: %+v", st)
	}
	hubUpdateRunning = func() bool { return false }
	if err := os.WriteFile(logPath, []byte("work\n== updated: 2.5.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := ReadHubUpdateStatus(); !st.Done || !st.OK || st.DiskVersion != "2.5.0" {
		t.Fatalf("success status: %+v", st)
	}
	if err := os.WriteFile(logPath, []byte("MESHGATE_FAILURE restart-service 2.4.1 meshgate-hub.service\n== update failed (exit 1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := ReadHubUpdateStatus(); !st.Done || st.OK || st.Stage != "restart-service" || st.DiskVersion != "2.4.1" || st.FailedService != "meshgate-hub.service" {
		t.Fatalf("failure status: %+v", st)
	}
}
