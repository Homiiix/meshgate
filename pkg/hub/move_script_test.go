package hub_test

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"meshgate/pkg/hub"
)

// testMoveScript is a served move script with fixed values.
func testMoveScript() string {
	return hub.MoveScriptForTest("https://198.51.100.1:8443", "sha256//pin", strings.Repeat("ab", 32), "c0de",
		"203.0.113.7:8443", strings.Repeat("0", 64), []string{"amd64"})
}

// shellFunc cuts the function NAME out of a served script.
func shellFunc(t *testing.T, script, name string) string {
	t.Helper()
	i := strings.Index(script, "\n"+name+"() {")
	if i < 0 {
		t.Fatalf("no %s() in the script", name)
	}
	rest := script[i+1:]
	if line := rest[:strings.Index(rest, "\n")]; strings.HasSuffix(line, "}") {
		return line + "\n"
	}
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		t.Fatalf("%s() has no end", name)
	}
	return rest[:end+3]
}

// shellLine returns the script line that starts with prefix.
func shellLine(t *testing.T, script, prefix string) string {
	t.Helper()
	for _, l := range strings.Split(script, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l + "\n"
		}
	}
	t.Fatalf("no %s line in the script", prefix)
	return ""
}

// runShell runs body under the script's shell options and returns its
// output and exit code.
func runShell(t *testing.T, env []string, body string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+body)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return string(out), ee.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return string(out), 0
}

// A move onto one of the hub's own servers that does not happen must never
// tell the owner to Uninstall MeshGate there: that also removes the server's
// tunnels and its place in the hub. Only the hub copy goes.
func TestMoveScriptRetryHintKeepsTunnelsOnOwnServer(t *testing.T) {
	s := testMoveScript()
	parts := shellLine(t, s, "HUBRM=") + shellFunc(t, s, "die") + shellFunc(t, s, "again") + shellFunc(t, s, "outcome")
	for _, tc := range []struct {
		onto, code, stage string
		fail              bool
		want, never       string
	}{
		{"1", "409", "cancelled", true, "remove only the stopped hub copy", "Uninstall"},
		{"1", "404", "cancelled", true, "the old hub keeps control", "Uninstall"},
		{"0", "409", "cancelled", true, "Uninstall", "remove only"},
		{"0", "404", "cancelled", true, "nothing moved", ""},
		{"1", "200", "done", false, "", "✗"},
		{"1", "410", "done", false, "", "✗"},
		{"1", "000", "unknown", true, "could not get the result", "Uninstall"},
	} {
		out, rc := runShell(t, nil, "ONTO="+tc.onto+"\nSTAGE=\n"+parts+"trap 'echo \"STAGE=$STAGE\"' EXIT\noutcome "+tc.code+"\n")
		if (rc != 0) != tc.fail || !strings.Contains(out, "STAGE="+tc.stage+"\n") || !strings.Contains(out, tc.want) ||
			(tc.never != "" && strings.Contains(out, tc.never)) {
			t.Errorf("ONTO=%s, /switch answered %s: rc=%d\n%s", tc.onto, tc.code, rc, out)
		}
	}
	hubrm := shellLine(t, s, "HUBRM=")
	if !strings.Contains(hubrm, "rm -rf /etc/meshgate-hub ") || strings.Contains(hubrm, "/etc/meshgate ") ||
		strings.Contains(hubrm, "/usr/local/bin/meshgate ") || strings.Contains(hubrm, "meshgate-node") {
		t.Fatalf("the hub-only removal touches more than the hub: %s", hubrm)
	}
}

// The check token unlocks the hub's settings and the move code names the
// move: neither may appear on a command line, which every user on the new
// server can read while the script waits.
func TestMoveScriptKeepsSecretsOffCommandLines(t *testing.T) {
	s := testMoveScript()
	bin := t.TempDir()
	fake := "#!/bin/bash\nprintf '%s\\n' \"$@\" > \"$ARGV_OUT\"\n" +
		"while [ $# -gt 0 ]; do if [ \"$1\" = -K ]; then cp \"$2\" \"$RC_OUT\"; fi; shift; done\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	priv := t.TempDir()
	parts := shellLine(t, s, "HUB=") + shellLine(t, s, "PIN=") + shellLine(t, s, "CODE=") + shellFunc(t, s, "call")
	env := []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "ARGV_OUT=" + filepath.Join(bin, "argv"), "RC_OUT=" + filepath.Join(bin, "rc")}
	if out, rc := runShell(t, env, "T="+priv+"\n"+parts+"call /state \"X-Move-Check: 5ec2e7\" -X POST --max-time 1\n"); rc != 0 {
		t.Fatal(rc, out)
	}
	argv, _ := os.ReadFile(filepath.Join(bin, "argv"))
	cfg, _ := os.ReadFile(filepath.Join(bin, "rc"))
	if strings.Contains(string(argv), "5ec2e7") || strings.Contains(string(argv), "c0de") {
		t.Fatalf("a secret is on curl's command line:\n%s", argv)
	}
	if !strings.Contains(string(cfg), `url = "https://198.51.100.1:8443/move/c0de/state"`) ||
		!strings.Contains(string(cfg), `header = "X-Move-Check: 5ec2e7"`) {
		t.Fatalf("the request must come from the private config file:\n%s", cfg)
	}
	// The token reaches move-listen and /check through a file, /state
	// through the config above, and nothing else.
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "$R") && !strings.HasPrefix(l, `R="$(`) && l != `printf '%s' "$R" > "$T/r"` &&
			!strings.HasPrefix(l, `code="$(call /state "X-Move-Check: $R" `) {
			t.Errorf("the check token is used outside a private file: %s", l)
		}
	}
	if !strings.Contains(s, `move-listen ":$PORT" < "$T/r" &`) || !strings.Contains(s, `--data-binary "@$T/r"`) {
		t.Fatal("move-listen and /check must read the token from the private file")
	}
}

// An old hub that restarts while paused no longer knows the move. Nothing
// moved (a switch records itself first), so it answers 404 and stays in
// control; the script then stops the hub it started.
func TestMoveSwitchAfterOldHubRestartTellsScriptNothingMoved(t *testing.T) {
	e := newMoveEnv(t)
	code := e.start(false)
	session, _ := e.checkAndFreeze(code)
	again, err := hub.New(hub.Options{Dir: e.dir, CertSHA256: e.pin})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	srv := httptest.NewUnstartedServer(again.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{e.cert}}
	srv.StartTLS()
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/move/"+code+"/switch", nil)
	req.Header.Set("X-Move-Session", session)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a restarted old hub must answer 404 so the script stops the new hub: %d", resp.StatusCode)
	}
	if _, ok := again.MovedTo(); ok {
		t.Fatal("nothing moved, so the restarted hub is not retired")
	}
	if err := again.TryWork(); err != nil {
		t.Fatal("the restarted hub is in control and accepts changes:", err)
	}
}

// A hub update restarts the hub: it must not start while a move is pending,
// paused or switching.
func TestHubUpdateRefusedWhileMoving(t *testing.T) {
	defer hub.SetFetchLatestReleaseForTest(func() (string, string, error) { return "v99.0.0", "", nil })()
	started := 0
	defer hub.SetHubUpdateForTest(func(string) error { started++; return nil }, func() bool { return false }, filepath.Join(t.TempDir(), "log"))()
	e := newMoveEnv(t)
	e.start(false)
	if _, err := e.a.hub.StartHubUpdate(); err == nil || !strings.Contains(err.Error(), "being moved") || started != 0 {
		t.Fatalf("no update while a move is pending: %v started=%d", err, started)
	}
	if err := e.a.hub.CancelMove(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.hub.StartHubUpdate(); err != nil || started != 1 {
		t.Fatalf("once the move is cancelled the update starts: %v started=%d", err, started)
	}
}
