package hub_test

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/version"
)

// addServerRun is one run of the "Add server" script on a stand-in server.
// The fake installers and the fake meshgate binary append what they were
// asked to do to $MG_TEST_LOG.
type addServerRun struct {
	log     string // what ran, in order, one step per line
	out     string // the script's output
	err     error
	ghHits  int64 // requests to the fake GitHub
	hubHits int64 // bundle downloads from the hub
}

// Fake release installers.
const (
	ghInstallOK       = "#!/bin/bash\necho \"github $MESHGATE_VERSION $MESHGATE_REPO\" >> \"$MG_TEST_LOG\"\n"
	ghDownloadFails   = "#!/bin/bash\necho 'download failed: meshgate-linux-amd64' >&2\necho 'MESHGATE_FAILURE prepare-assets unknown -' >&2\nexit 1\n"
	ghInstallingFails = "#!/bin/bash\necho github-partial >> \"$MG_TEST_LOG\"\necho 'MESHGATE_FAILURE restart-service 2.3.9 meshgate-node' >&2\nexit 1\n"
)

func sumsFor(installer string) string {
	x := sha256.Sum256([]byte(installer))
	return hex.EncodeToString(x[:]) + "  install.sh\n"
}

// runAddServer publishes a fake GitHub release vHubVersion (ghInstall as its
// install.sh, sums as its SHA256SUMS; ghInstall "" means no such release),
// runs the hub's install script and reports what it did.
func runAddServer(t *testing.T, hubVersion, ghInstall, sums string) addServerRun {
	t.Helper()
	for _, c := range []string{"bash", "curl", "sha256sum", "tar", "awk"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skipf("%s not installed", c)
		}
	}
	work := t.TempDir()
	logf := filepath.Join(work, "ran.log")

	// The hub's own copy: its installer only records that it ran.
	bundle := t.TempDir()
	for name, body := range map[string]string{
		"install.sh": "#!/bin/bash\necho hub-bundle >> \"$MG_TEST_LOG\"\n", "SHA256SUMS": "x\n", "meshgate-kernel.sh": "k\n",
		"meshgate-linux-amd64": "bin", "meshgate-linux-arm64": "bin", "meshgate-linux-armv7": "bin",
	} {
		if err := os.WriteFile(filepath.Join(bundle, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var run addServerRun
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&run.ghHits, 1)
		prefix := "/" + version.RepoSlug + "/releases/download/v" + hubVersion + "/"
		file, ok := strings.CutPrefix(r.URL.Path, prefix)
		switch {
		case !ok || ghInstall == "":
			http.NotFound(w, r)
		case file == "install.sh":
			fmt.Fprint(w, ghInstall)
		case file == "SHA256SUMS":
			fmt.Fprint(w, sums)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	defer hub.SetGitHubBase(gh.URL)()
	oldVer := version.Version
	version.Version = hubVersion
	defer func() { version.Version = oldVer }()

	cert, _ := hub.SelfSignedCert([]string{"127.0.0.1"})
	certSum := sha256.Sum256(cert.Certificate[0])
	pin, _ := hub.SPKIPin(cert.Certificate[0])
	h, err := hub.New(hub.Options{Dir: t.TempDir(), CertSHA256: hex.EncodeToString(certSum[:]), SPKIPin: pin, BundleDir: bundle})
	if err != nil {
		t.Fatal(err)
	}
	inner := h.Handler()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/bundle.tar.gz") {
			atomic.AddInt64(&run.hubHits, 1)
		}
		inner.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer func() { h.Close(); srv.Close() }()
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")

	tok, err := h.NewJoinToken(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`--pinnedpubkey '(\S+)' (\S+) \| sudo bash$`).FindStringSubmatch(h.InstallCommand(tok))
	if m == nil {
		t.Fatalf("install command: %q", h.InstallCommand(tok))
	}
	script, err := exec.Command("curl", "-fsSk", "--pinnedpubkey", m[1], m[2]).Output()
	if err != nil {
		t.Fatalf("fetch script: %v", err)
	}
	// Stand-ins for root and for the installed meshgate binary.
	fake := filepath.Join(work, "meshgate")
	if err := os.WriteFile(fake, []byte("#!/bin/bash\n[ \"$2\" = join ] && echo \"join $3\" >> \"$MG_TEST_LOG\"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(script), "/usr/local/bin/meshgate", fake)
	s = strings.Replace(s, `[ "$(id -u)" = 0 ]`, `true`, 1)
	cmd := exec.Command("bash", "-c", s)
	cmd.Env = append(os.Environ(), "MG_TEST_LOG="+logf)
	out, err := cmd.CombinedOutput()
	b, _ := os.ReadFile(logf)
	run.log = strings.ReplaceAll(strings.TrimSpace(string(b)), tok, "TOKEN")
	run.out, run.err = string(out), err
	return run
}

func wantRun(t *testing.T, r addServerRun, log string, ok bool) {
	t.Helper()
	if r.log != log || (r.err == nil) != ok {
		t.Fatalf("ran:\n%s\nwant:\n%s\nerr=%v output:\n%s", r.log, log, r.err, r.out)
	}
}

// The user's report: Add server installed MeshGate from the hub, not GitHub.
// It installs the hub's own version from its GitHub release and never
// downloads the hub's copy.
func TestAddServerInstallsTheHubsVersionFromGitHub(t *testing.T) {
	r := runAddServer(t, "9.8.7", ghInstallOK, sumsFor(ghInstallOK))
	wantRun(t, r, "github v9.8.7 "+version.RepoSlug+"\njoin TOKEN", true)
	if r.hubHits != 0 {
		t.Fatalf("downloaded the hub's copy %d times", r.hubHits)
	}
	if !strings.Contains(r.out, "from GitHub") {
		t.Fatalf("output does not say where MeshGate came from:\n%s", r.out)
	}
}

// Iran servers often cannot reach GitHub: then the hub's copy is used.
func TestAddServerFallsBackToTheHubWithoutGitHub(t *testing.T) {
	for name, c := range map[string]struct{ install, sums string }{
		"no such release":     {"", ""},
		"checksum mismatch":   {ghInstallOK, sumsFor("something else")},
		"not in SHA256SUMS":   {ghInstallOK, sumsFor(ghInstallOK)[:64] + "  other.sh\n"},
		"big download failed": {ghDownloadFails, sumsFor(ghDownloadFails)},
	} {
		t.Run(name, func(t *testing.T) {
			r := runAddServer(t, "9.8.7", c.install, c.sums)
			wantRun(t, r, "hub-bundle\njoin TOKEN", true)
			if r.ghHits == 0 || r.hubHits != 1 {
				t.Fatalf("github requests %d, hub downloads %d", r.ghHits, r.hubHits)
			}
			if !strings.Contains(r.out, "from the hub instead") {
				t.Fatalf("output does not explain the fallback:\n%s", r.out)
			}
		})
	}
}

// A failure after the GitHub installer started changing the server is
// reported, not papered over by installing the hub's copy on top.
func TestAddServerStopsWhenTheGitHubInstallFails(t *testing.T) {
	r := runAddServer(t, "9.8.7", ghInstallingFails, sumsFor(ghInstallingFails))
	wantRun(t, r, "github-partial", false)
	if r.hubHits != 0 {
		t.Fatal("installed the hub's copy over a failed install")
	}
}

// A hub on a build that is not published (an -rc) hands out its own copy and
// does not ask GitHub for a release that does not exist.
func TestAddServerUsesTheHubCopyForUnpublishedBuilds(t *testing.T) {
	r := runAddServer(t, "9.8.7-rc1", ghInstallOK, sumsFor(ghInstallOK))
	wantRun(t, r, "hub-bundle\njoin TOKEN", true)
	if r.ghHits != 0 {
		t.Fatalf("asked GitHub %d times for an unpublished build", r.ghHits)
	}
}
