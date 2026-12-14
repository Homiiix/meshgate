package hub_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/node"
)

// A node behind a filter that blocks GitHub gets add-ons through the hub; the
// hub fetches each pinned asset once and only serves enrolled nodes.
func TestNodeFetchesPinnedAddonThroughHub(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho ok\n")
	_ = tw.WriteHeader(&tar.Header{Name: "tool", Mode: 0o755, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	arc := buf.Bytes()
	s := sha256.Sum256(arc)
	sha := hex.EncodeToString(s[:])

	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; _, _ = w.Write(arc) }))
	defer upstream.Close()
	a := addon.Asset{URL: upstream.URL + "/tool.tgz", SHA256: sha, Member: "tool", Format: addon.FormatTarGz}
	addon.Register(addon.Spec{Name: "mirror-test", Assets: map[string]addon.Asset{runtime.GOOS + "/" + runtime.GOARCH: a},
		Render: func(addon.Side) (addon.Plan, error) { return addon.Plan{}, nil }})

	r := newRig(t)
	tok, _ := r.hub.NewJoinToken(time.Minute)
	dir := t.TempDir()
	if _, err := node.Join(r.ctx, tok, dir, "iran", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	fetch, ok := node.HubFetcher(dir)
	if !ok {
		t.Fatal("joined node has no hub fetcher")
	}
	// Upstream unreachable from the node: only the hub mirror is offered.
	noUpstream := a
	noUpstream.URL = "http://127.0.0.1:1/blocked"
	for i := 0; i < 2; i++ {
		p, err := addon.Ensure(context.Background(), t.TempDir(), noUpstream, []addon.Fetcher{fetch})
		if err != nil {
			t.Fatalf("fetch %d through hub: %v", i, err)
		}
		if got, _ := os.ReadFile(p); !bytes.Equal(got, body) {
			t.Fatal("wrong binary")
		}
	}
	if hits != 1 {
		t.Fatalf("hub fetched upstream %d times, want 1 (cache)", hits)
	}

	// Not enrolled / not pinned / unsigned requests are refused.
	for _, path := range []string{"/v1/addons/" + sha, "/v1/addons/" + strings.Repeat("0", 64)} {
		resp, err := r.srv.Client().Get(r.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unsigned GET %s: %d, want 403", path, resp.StatusCode)
		}
	}
	unpinned := addon.Asset{SHA256: strings.Repeat("1", 64)}
	if _, err := fetch(context.Background(), unpinned); err == nil {
		t.Fatal("hub served an asset that is not pinned")
	}
}
