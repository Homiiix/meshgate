package hub

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/control"
)

// StartNodeUpdate asks a node to update itself from the hub's offline bundle.
// The node verifies the same pinned TLS certificate, downloads and verifies the
// bundle, and starts the installer in a detached transient systemd unit so the
// restart of meshgate-node does not kill the update.
func (h *Hub) StartNodeUpdate(id string) error {
	n, ok := h.node(id)
	if !ok {
		return fmt.Errorf("unknown node %q", id)
	}
	if _, archs := h.bundleInfo(); len(archs) == 0 {
		return errors.New("this hub has no update package; reinstall the hub from the offline bundle so it can update servers")
	}
	h.cmu.Lock()
	_, online := h.conns[id]
	h.cmu.Unlock()
	if !online {
		return fmt.Errorf("%s is offline; connect it before updating", n.Name)
	}
	h.umu.Lock()
	if old := h.updates[id]; old != nil && old.Err == "" && time.Since(old.Started) < 2*time.Minute {
		h.umu.Unlock()
		return fmt.Errorf("%s is already updating", n.Name)
	}
	h.updates[id] = &nodeUpdate{Started: time.Now(), From: n.Software}
	h.umu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if _, err := h.Call(ctx, id, "", control.ActUpdate, nil); err != nil {
			msg := err.Error()
			if strings.Contains(msg, "unsupported action") {
				msg = "this server runs an older MeshGate; update it once manually, then future updates work from here"
			}
			h.umu.Lock()
			if u := h.updates[id]; u != nil {
				u.Err = msg
				u.Started = time.Now()
			}
			h.umu.Unlock()
		}
	}()
	return nil
}

// clearNodeUpdate remembers that a node reported a new version.
func (h *Hub) clearNodeUpdate(id, software string) {
	h.umu.Lock()
	defer h.umu.Unlock()
	if u := h.updates[id]; u != nil && software != "" && software != u.From {
		delete(h.updates, id)
	}
}

// serveUpdateBundle streams the hub's current offline bundle to an enrolled
// node that signs its request with the node's Ed25519 identity. It uses the
// same pinned TLS certificate and signed-fetch proof as add-on mirror requests.
func (h *Hub) serveUpdateBundle(w http.ResponseWriter, r *http.Request) {
	nodeID := r.Header.Get("X-MG-Node")
	ts, _ := strconv.ParseInt(r.Header.Get("X-MG-Time"), 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-MG-Sig"))
	n, ok := h.node(nodeID)
	if !ok || !control.VerifyFetch(n.PubKey, nodeID, control.UpdateBundleTag, ts, sig, time.Now()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	files, archs := h.bundleInfo()
	if len(archs) == 0 {
		http.Error(w, "this hub has no MeshGate bundle", http.StatusServiceUnavailable)
		return
	}
	h.writeBundle(w, files)
}
