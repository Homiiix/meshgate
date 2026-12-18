package hub_test

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/hub"
	"meshgate/pkg/node"
)

// The one-line install: a server with only curl fetches the script and the
// bundle from the hub, pinned to the hub's key, with a single-use code.
func TestOneLineInstallServesScriptAndBundlePinned(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	cert, err := hub.SelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	pin, err := hub.SPKIPin(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	bundle := t.TempDir()
	for name, body := range map[string]string{
		"install.sh": "#!/bin/sh\n", "SHA256SUMS": "x\n", "meshgate-kernel.sh": "k\n",
		"meshgate-linux-amd64": "bin", "meshgate-engine-linux-amd64": "eng", "meshgate-hub.service": "[Unit]\n",
		"meshgate-linux-arm64": "MGB1private backup", "hub.mgb": "private backup", "snapshot": "archive without extension",
	} {
		if err := os.WriteFile(filepath.Join(bundle, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Mkdir(filepath.Join(bundle, "subdir"), 0o700) // never served
	_ = os.Symlink("/etc/shadow", filepath.Join(bundle, "evil"))
	h, err := hub.New(hub.Options{Dir: t.TempDir(), CertSHA256: hex.EncodeToString(sum[:]), SPKIPin: pin, BundleDir: bundle})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(func() { h.Close(); srv.Close() })
	h.SetPublicURL("wss://" + srv.Listener.Addr().String() + "/v1/node")

	tok, err := h.NewJoinToken(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cmd := h.InstallCommand(tok)
	m := regexp.MustCompile(`^curl -fsSk --pinnedpubkey '(sha256//[A-Za-z0-9+/=]+)' (https://[0-9.:]+/install/[A-Za-z0-9_-]+) \| sudo bash$`).FindStringSubmatch(cmd)
	if m == nil {
		t.Fatalf("install command: %q", cmd)
	}
	curl := func(pin, url string) (string, error) {
		out, err := exec.Command("curl", "-fsSk", "--pinnedpubkey", pin, url).Output()
		return string(out), err
	}
	script, err := curl(m[1], m[2])
	if err != nil {
		t.Fatalf("fetch script: %v", err)
	}
	if !strings.Contains(script, tok) || !strings.Contains(script, `main "$@"`) || !strings.Contains(script, `ARCHS='amd64'`) {
		t.Fatal("missing token or incorrect list of bundle architectures")
	}
	if out, err := exec.Command("bash", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("script does not parse: %v %s", err, out)
	}
	// The EXIT trap runs after main returns: a variable local to main is
	// unbound there under set -u ("T: unbound variable" on a real server).
	if regexp.MustCompile(`local T[;=\s]`).MatchString(script) || !strings.Contains(script, `"${T:-}"`) {
		t.Fatal("temp dir variable must not be local to main")
	}
	// A different key is refused by curl itself.
	other, _ := hub.SelfSignedCert([]string{"127.0.0.1"})
	otherPin, _ := hub.SPKIPin(other.Certificate[0])
	if _, err := curl(otherPin, m[2]); err == nil {
		t.Fatal("curl accepted a hub with another key")
	}
	// The bundle: only regular files, under meshgate-offline/.
	raw, err := exec.Command("curl", "-fsSk", "--pinnedpubkey", m[1], m[2]+"/bundle.tar.gz").Output()
	if err != nil {
		t.Fatalf("fetch bundle: %v", err)
	}
	gz, err := gzip.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hd.Name)
	}
	got := strings.Join(names, " ")
	if !strings.Contains(got, "meshgate-offline/meshgate-linux-amd64") || strings.Contains(got, "evil") || strings.Contains(got, "subdir") || len(names) != 6 {
		t.Fatalf("bundle entries: %s", got)
	}
	// Wrong code: nothing served.
	if out, err := curl(m[1], m[2][:strings.LastIndex(m[2], "/")]+"/AAAAAAAAAAAAAAAAAAAA"); err == nil || strings.Contains(out, "mgjoin1") {
		t.Fatalf("unknown code served: %v %q", err, out)
	}
	// Used code: nothing served.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := node.Join(ctx, tok, t.TempDir(), "x", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := curl(m[1], m[2]+"/bundle.tar.gz"); err == nil {
		t.Fatal("bundle served for a used code")
	}
}

func TestNoInstallCommandWithoutABundle(t *testing.T) {
	cert, _ := hub.SelfSignedCert([]string{"127.0.0.1"})
	pin, _ := hub.SPKIPin(cert.Certificate[0])
	h, err := hub.New(hub.Options{Dir: t.TempDir(), CertSHA256: "00", SPKIPin: pin, PublicURL: "wss://192.0.2.1:8443/v1/node"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tok, _ := h.NewJoinToken(time.Hour)
	if c := h.InstallCommand(tok); c != "" {
		t.Fatalf("no bundle, but a command: %q", c)
	}
}
