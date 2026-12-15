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
		return nil, nil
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
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(gotRunner), "meshgate-offline", "install.sh")); err != nil || string(b) != "#!/bin/sh\n" {
		t.Fatalf("install.sh missing: %q %v", b, err)
	}
	script, err := os.ReadFile(gotRunner)
	if err != nil || !strings.Contains(string(script), "MESHGATE_NO_MENU=1") || !strings.Contains(string(script), "trap 'rm -rf") {
		t.Fatalf("runner script wrong: %q %v", script, err)
	}
	_ = os.RemoveAll(filepath.Dir(gotRunner))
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
