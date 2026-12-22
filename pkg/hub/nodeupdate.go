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
	"meshgate/pkg/version"
)

// updateResultWindow is how long after the installer starts the hub waits for
// the node to reconnect on a new version before it reports no result.
var updateResultWindow = 3 * time.Minute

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
	c, online := h.conns[id]
	h.cmu.Unlock()
	if !online {
		return fmt.Errorf("%s is offline; connect it before updating", n.Name)
	}
	// An update holds the server's one-operation-at-a-time lock for minutes:
	// every create, test and removal of a running trial would time out.
	h.tmu.Lock()
	busy := h.job != nil && h.job.running && (h.job.plan.req.Iran == id || h.job.plan.req.Kharej == id)
	h.tmu.Unlock()
	if busy {
		return fmt.Errorf("a test is running on %s; update it when the test is over (or stop the test)", n.Name)
	}
	h.umu.Lock()
	if old := h.updates[id]; old != nil {
		if busy, _ := old.status(time.Now()); busy {
			h.umu.Unlock()
			return fmt.Errorf("%s is already updating", n.Name)
		}
	}
	u := &nodeUpdate{Started: time.Now(), From: n.Software, session: c, tooOld: c.tooOld()}
	h.updates[id] = u
	h.umu.Unlock()

	h.holdWork() // a move waits until the server took the update
	go func() {
		defer h.endWork()
		ctx, cancel := context.WithTimeout(context.Background(), updateCallLimit)
		defer cancel()
		_, err := h.Call(ctx, id, "", control.ActUpdate, nil)
		h.umu.Lock()
		defer h.umu.Unlock()
		if h.updates[id] != u {
			return // finished already (the node came back on a new version)
		}
		// The installer restarts meshgate-node, which can drop the connection
		// before the node answers: that is the update going ahead.
		if err == nil || errors.Is(err, errConnLost) {
			u.Launched = time.Now()
			return
		}
		msg := err.Error()
		if strings.Contains(msg, "unsupported action") {
			msg = "this server runs an older MeshGate; update it once manually, then future updates work from here"
		}
		u.Err, u.Started = msg, time.Now()
	}()
	return nil
}

// UpdateAllResult says what a bulk server update started.
type UpdateAllResult struct {
	Started []string          `json:"started"`           // server ids the hub is updating
	Skipped []string          `json:"skipped,omitempty"` // server ids already current, newer, offline or updating
	Failed  map[string]string `json:"failed,omitempty"`  // server id -> why its update did not start
}

// StartAllNodeUpdates asks every online server older than the hub's version
// to update itself from the hub's bundle. Each server updates on its own; one
// failure does not stop the others.
func (h *Hub) StartAllNodeUpdates() (UpdateAllResult, error) {
	if _, archs := h.bundleInfo(); len(archs) == 0 {
		return UpdateAllResult{}, errors.New("this hub has no update package; reinstall the hub from the offline bundle so it can update servers")
	}
	var res UpdateAllResult
	for _, n := range h.Nodes() {
		if !n.Online || n.Updating || !nodeNeedsUpdate(n.Software, version.Version) && !(n.CannotTest && n.Software == version.Version) {
			res.Skipped = append(res.Skipped, n.ID)
			continue
		}
		if err := h.StartNodeUpdate(n.ID); err != nil {
			if res.Failed == nil {
				res.Failed = map[string]string{}
			}
			res.Failed[n.ID] = err.Error()
			continue
		}
		res.Started = append(res.Started, n.ID)
	}
	return res, nil
}

// nodeNeedsUpdate reports whether a server runs an older MeshGate than the
// hub (or its version is unknown). A newer server is never downgraded.
func nodeNeedsUpdate(software, hubVersion string) bool {
	if software == hubVersion {
		return false
	}
	if software == "" {
		return true
	}
	return !newerVersion(software, hubVersion)
}

// updateCallLimit bounds the node's download, check and installer run.
const updateCallLimit = 10 * time.Minute

// status reports whether the update is still running, or the error to show.
// Once the installer has started and no new version arrived within
// updateResultWindow, it becomes an error. h.umu is held.
func (u *nodeUpdate) status(now time.Time) (updating bool, errMsg string) {
	if u.Err == "" && !u.Launched.IsZero() && now.Sub(u.Launched) >= updateResultWindow {
		u.Err = fmt.Sprintf("no new version reported within %v of starting the installer; on the server run: journalctl -u 'meshgate-update-*'", updateResultWindow)
		u.Started = now
	}
	if u.Err != "" {
		if now.Sub(u.Started) < 5*time.Minute {
			return false, u.Err
		}
		return false, ""
	}
	return true, ""
}

// clearNodeUpdate runs when a node connects: a new version ends the update;
// the same version after the installer started means it changed nothing.
func (h *Hub) clearNodeUpdate(id, software string) {
	h.umu.Lock()
	defer h.umu.Unlock()
	u := h.updates[id]
	if u == nil || software == "" {
		return
	}
	if software != u.From {
		delete(h.updates, id)
		return
	}
	if !u.tooOld { // else what the server supports now decides, see settleNodeUpdate
		u.sameVersion()
	}
}

// sameVersion ends an update that changed nothing. h.umu is held.
func (u *nodeUpdate) sameVersion() {
	if u.Err == "" && !u.Launched.IsZero() {
		u.Err = fmt.Sprintf("the server restarted but still runs %s: the hub's update package is that version too, or the installer failed (on the server run: journalctl -u 'meshgate-update-*'). Update the hub first to get a newer version.", u.From)
		u.Started = time.Now()
	}
}

// settleNodeUpdate runs when a server said what it supports. An update of one
// that could not run tests may bring that without a new version string.
func (h *Hub) settleNodeUpdate(id string, c *conn) {
	h.umu.Lock()
	defer h.umu.Unlock()
	u := h.updates[id]
	switch {
	case u == nil || !u.tooOld || c == u.session:
	case c.tooOld():
		u.sameVersion()
	default:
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
