package hub

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"meshgate/pkg/addon"
	"meshgate/pkg/atomicfile"
	"meshgate/pkg/control"
	"meshgate/pkg/lazyre"
)

var shaRe = lazyre.New(`^[0-9a-f]{64}$`)

// mirrorLocks holds one mutex per asset hash: N nodes asking for the same
// asset cost one upstream fetch, and a slow download never blocks others.
var mirrorLocks sync.Map

// pinnedAsset finds a registered add-on asset with this hash. The mirror never
// fetches anything that is not pinned in the binary.
func pinnedAsset(sha string) (addon.Asset, bool) {
	for _, n := range addon.Names() {
		s, _ := addon.Lookup(n)
		for _, a := range s.Assets {
			if a.SHA256 == sha {
				return a, true
			}
		}
	}
	return addon.Asset{}, false
}

// serveAddon streams a pinned add-on release file to an enrolled node.
// Headers: X-MG-Node, X-MG-Time (unix), X-MG-Sig (base64 Ed25519).
func (h *Hub) serveAddon(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	nodeID := r.Header.Get("X-MG-Node")
	ts, _ := strconv.ParseInt(r.Header.Get("X-MG-Time"), 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-MG-Sig"))
	n, ok := h.node(nodeID)
	if !shaRe.MatchString(sha) || !ok || !control.VerifyFetch(n.PubKey, nodeID, sha, ts, sig, time.Now()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	a, ok := pinnedAsset(sha)
	if !ok {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(h.opt.Dir, "addons", sha)
	if _, err := os.Stat(path); err != nil {
		if err := h.fetchToMirror(r.Context(), sha, a, path); err != nil {
			http.Error(w, "hub could not fetch this add-on: "+err.Error(), http.StatusBadGateway)
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, path)
}

// fetchToMirror downloads and verifies one pinned asset into the cache, at
// most once at a time per hash. The deferred unlock keeps the asset fetchable
// even if this panics (net/http recovers handler panics).
func (h *Hub) fetchToMirror(ctx context.Context, sha string, a addon.Asset, path string) error {
	v, _ := mirrorLocks.LoadOrStore(sha, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if len(a.Embedded) > 0 {
		raw, err := addon.Verify(a, a.Embedded)
		if err != nil {
			return err
		}
		return atomicfile.Write(path, raw, 0o600)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".fetch-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	err = addon.UpstreamTo(ctx, a, f)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}
