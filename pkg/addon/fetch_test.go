package addon

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tgz(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "README", Mode: 0o644, Size: 2})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(name)
	_, _ = w.Write(body)
	_ = zw.Close()
	return buf.Bytes()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func serve(t *testing.T, files map[string][]byte) (*httptest.Server, *int) {
	hits := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func TestEnsureExtractsVerifiedMemberAndCaches(t *testing.T) {
	bin := []byte("#!/bin/sh\necho rathole\n")
	arc := tgz(t, "rathole-x/rathole", bin)
	srv, hits := serve(t, map[string][]byte{"/r.tgz": arc})
	a := Asset{URL: srv.URL + "/r.tgz", SHA256: sum(arc), Member: "rathole-x/rathole", Format: FormatTarGz}
	dir := t.TempDir()
	p, err := Ensure(context.Background(), dir, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if !bytes.Equal(got, bin) || st.Mode().Perm()&0o100 == 0 {
		t.Fatalf("installed %q mode %v", got, st.Mode())
	}
	if _, err := Ensure(context.Background(), dir, a, nil); err != nil || *hits != 1 {
		t.Fatalf("second Ensure re-downloaded (hits=%d, err=%v)", *hits, err)
	}
}

func TestEnsureRejectsChecksumMismatch(t *testing.T) {
	arc := tgz(t, "x", []byte("evil"))
	srv, _ := serve(t, map[string][]byte{"/r.tgz": arc})
	a := Asset{URL: srv.URL + "/r.tgz", SHA256: strings.Repeat("0", 64), Member: "x", Format: FormatTarGz}
	dir := t.TempDir()
	if _, err := Ensure(context.Background(), dir, a, nil); !errors.Is(err, ErrChecksum) {
		t.Fatalf("got %v, want ErrChecksum", err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range left {
		if st, _ := os.Stat(f); st != nil && !st.IsDir() {
			t.Fatalf("unverified file left in cache: %s", f)
		}
	}
}

func TestEnsureTriesMirrorFirstThenUpstream(t *testing.T) {
	bin := []byte("BIN")
	arc := zipOf(t, "sub/phantun_server", bin)
	up, upHits := serve(t, map[string][]byte{"/p.zip": arc})
	a := Asset{URL: up.URL + "/p.zip", SHA256: sum(arc), Member: "sub/phantun_server", Format: FormatZip}
	// A mirror that serves garbage must not poison the install; upstream wins.
	bad := func(ctx context.Context, a Asset) ([]byte, error) { return []byte("garbage"), nil }
	p, err := Ensure(context.Background(), t.TempDir(), a, []Fetcher{bad})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, bin) || *upHits != 1 {
		t.Fatalf("got %q, upstream hits %d", b, *upHits)
	}
	// A good mirror means upstream is never contacted.
	good := func(ctx context.Context, x Asset) ([]byte, error) { return arc, nil }
	if _, err := Ensure(context.Background(), t.TempDir(), a, []Fetcher{good}); err != nil || *upHits != 1 {
		t.Fatalf("upstream contacted although the mirror had it (hits=%d err=%v)", *upHits, err)
	}
}

func TestEnsureRawBinaryAndMissingMember(t *testing.T) {
	bin := []byte("RAW")
	srv, _ := serve(t, map[string][]byte{"/b": bin, "/t.tgz": tgz(t, "other", bin)})
	p, err := Ensure(context.Background(), t.TempDir(), Asset{URL: srv.URL + "/b", SHA256: sum(bin), Format: FormatRaw}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, bin) {
		t.Fatal("raw binary mismatch")
	}
	arc := tgz(t, "other", bin)
	if _, err := Ensure(context.Background(), t.TempDir(), Asset{URL: srv.URL + "/t.tgz", SHA256: sum(arc), Member: "wanted", Format: FormatTarGz}, nil); err == nil {
		t.Fatal("missing archive member accepted")
	}
}

func TestEnsureRefusesOversizedDownload(t *testing.T) {
	big := bytes.Repeat([]byte{0}, 2<<20)
	srv, _ := serve(t, map[string][]byte{"/big": big})
	old := MaxDownload
	MaxDownload = 1 << 20
	defer func() { MaxDownload = old }()
	if _, err := Ensure(context.Background(), t.TempDir(), Asset{URL: srv.URL + "/big", SHA256: sum(big), Format: FormatRaw}, nil); err == nil {
		t.Fatal("oversized download accepted")
	}
}
