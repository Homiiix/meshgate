package node

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/control"
)

func bundleTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestExtractUpdateBundleRejectsTraversalAndLinks(t *testing.T) {
	bad := map[string][]byte{
		"escape": bundleTar(t, map[string]string{"meshgate-offline/../../evil": "x"}),
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "meshgate-offline/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	_ = gz.Close()
	bad["symlink"] = buf.Bytes()
	for name, raw := range bad {
		dir := t.TempDir()
		if err := extractUpdateBundle(bytes.NewReader(raw), dir); err == nil {
			t.Fatalf("%s: unsafe archive accepted", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
			t.Fatalf("%s: wrote outside the bundle", name)
		}
	}
	good := bundleTar(t, map[string]string{"meshgate-offline/install.sh": "echo hi\n", "meshgate-offline/SHA256SUMS": "x\n"})
	dir := t.TempDir()
	if err := extractUpdateBundle(bytes.NewReader(good), dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "meshgate-offline", "install.sh")); err != nil || string(b) != "echo hi\n" {
		t.Fatalf("extract: %q %v", b, err)
	}
}

func TestTunnelExecutorUpdateDownloadsPinnedBundleAndStartsDetachedInstaller(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle := bundleTar(t, map[string]string{
		"meshgate-offline/install.sh": "#!/bin/sh\n",
		"meshgate-offline/SHA256SUMS": "x\n",
	})
	dir := t.TempDir()
	id := Identity{Node: "n1", Key: priv, Hub: "", CertSHA256: "", HubKey: pub}
	var gotRunner string
	var script []byte
	var sawSig bool
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/node/update-bundle" {
			http.NotFound(w, r)
			return
		}
		ts, _ := strconv.ParseInt(r.Header.Get("X-MG-Time"), 10, 64)
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-MG-Sig"))
		if r.Header.Get("X-MG-Node") == id.Node && control.VerifyFetch(pub, id.Node, control.UpdateBundleTag, ts, sig, time.Now()) {
			sawSig = true
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(bundle)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	id.CertSHA256 = hex.EncodeToString(sum[:])
	id.Hub = "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/node"
	if err := saveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	orig := updateSystemdRun
	t.Cleanup(func() { updateSystemdRun = orig })
	updateSystemdRun = func(args ...string) ([]byte, error) {
		gotRunner = args[len(args)-1]
		b, err := os.ReadFile(filepath.Join(filepath.Dir(gotRunner), "meshgate-offline", "install.sh"))
		if err != nil || string(b) != "#!/bin/sh\n" {
			t.Errorf("install.sh missing: %q %v", b, err)
		}
		script, err = os.ReadFile(gotRunner)
		go func() { _ = exec.Command("/bin/bash", gotRunner).Run() }()
		return nil, err
	}
	// NewTLSServer uses its own self-signed certificate; the pinned client
	// checks VerifyConnection against the pin rather than the system roots.
	ex := &TunnelExecutor{StoreDir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ex.Update(ctx); err != nil {
		t.Fatal(err)
	}
	if !sawSig {
		t.Fatal("node did not send a valid signed fetch proof")
	}
	if gotRunner == "" {
		t.Fatal("installer was not started")
	}
	if !strings.Contains(string(script), "MESHGATE_NO_MENU=1") || !strings.Contains(string(script), `rm -rf -- "$D"`) {
		t.Fatalf("runner script wrong: %q", script)
	}
	if _, err := os.Stat(filepath.Dir(gotRunner)); !os.IsNotExist(err) {
		t.Fatalf("runner left its bundle behind: %v", err)
	}
}

func TestTunnelExecutorUpdateReportsInstallerFailure(t *testing.T) {
	for _, tc := range []struct {
		name, install string
		wantErr       string
	}{
		{"ok", "#!/bin/sh\necho installed\n", ""},
		{"fails", "#!/bin/sh\necho 'MESHGATE_FAILURE verify-assets 2.3.5 -' >&2\nexit 3\n", "MESHGATE_FAILURE verify-assets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, srv := updateHub(t, map[string]string{
				"meshgate-offline/install.sh": tc.install,
				"meshgate-offline/SHA256SUMS": "x\n",
			})
			defer srv.Close()
			orig := updateSystemdRun
			t.Cleanup(func() { updateSystemdRun = orig })
			// Run the generated runner for real, like the transient unit would.
			updateSystemdRun = func(args ...string) ([]byte, error) {
				go func() { _ = exec.Command("/bin/bash", args[len(args)-1]).Run() }()
				return nil, nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := (&TunnelExecutor{StoreDir: dir}).Update(ctx)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("successful install reported: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "exit 3")) {
				t.Fatalf("failed install not reported with its output: %v", err)
			}
		})
	}
}

// updateHub serves bundle files as the hub's update bundle to a joined store.
func updateHub(t *testing.T, files map[string]string) (string, *httptest.Server) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	bundle := bundleTar(t, files)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(bundle)
	}))
	sum := sha256.Sum256(srv.Certificate().Raw)
	dir := t.TempDir()
	id := Identity{Node: "n1", Key: priv, Hub: "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/node", CertSHA256: hex.EncodeToString(sum[:]), HubKey: pub}
	if err := saveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	return dir, srv
}

func TestTunnelExecutorUpdateRefusesWrongHubCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bad"))
	}))
	defer srv.Close()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer other.Close()
	sum := sha256.Sum256(other.Certificate().Raw)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	id := Identity{Node: "n1", Key: priv, Hub: "wss://" + strings.TrimPrefix(srv.URL, "https://") + "/v1/node", CertSHA256: hex.EncodeToString(sum[:]), HubKey: pub}
	if err := saveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	if err := (&TunnelExecutor{StoreDir: dir}).Update(context.Background()); err == nil {
		t.Fatal("update accepted a hub certificate with the wrong pin")
	}
}
