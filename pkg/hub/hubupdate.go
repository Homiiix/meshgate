package hub

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"meshgate/pkg/lazyre"
	"meshgate/pkg/version"
)

// One-click hub update: the dashboard starts the installer in a transient
// systemd unit of its own, so the installer survives the restart of the hub
// it replaces. The result stays in the log after the hub is back.

const (
	hubUpdateUnit   = "meshgate-hub-update"
	hubUpdateOK     = "== updated:"
	hubUpdateFailed = "== update failed"
)

// hubUpdateLog is where the installer's output goes; a variable for tests.
var hubUpdateLog = "/var/log/meshgate-hub-update.log"

var repoSlugRe = lazyre.New(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// hubUpdateScript downloads the installer of slug and runs it with --hub,
// writing everything to hubUpdateLog and ending with a line that says how it
// went. install.sh keeps the existing hub state, login and servers.
func hubUpdateScript(slug string) string {
	installer := "https://raw.githubusercontent.com/" + slug + "/main/install.sh"
	return fmt.Sprintf(`exec >%s 2>&1
echo "Updating MeshGate Hub %s from github.com/%s"
f=
stage=prepare-installer
finish_update() {
  rc=$?
  if test -n "$f"; then rm -f -- "$f"; fi
  if test "$rc" -ne 0; then
    if ! grep -q "^MESHGATE_FAILURE " %s; then
      disk=$(/usr/local/bin/meshgate-hub version 2>/dev/null | awk '{print $2; exit}')
      echo "MESHGATE_FAILURE $stage ${disk:-unknown} -"
    fi
    echo "%s (exit $rc)"
  fi
}
trap finish_update EXIT
f=$(mktemp) || exit $?
stage=download-installer
if curl -fsSL --connect-timeout 15 --retry 2 %q -o "$f" && test -s "$f"; then
  stage=run-installer
  if MESHGATE_REPO=%q MESHGATE_NO_MENU=1 bash "$f" --hub; then
    echo "%s $(/usr/local/bin/meshgate-hub version 2>/dev/null | awk '{print $2}')"
    exit 0
  else rc=$?; fi
else rc=$?; fi
exit "$rc"
`, hubUpdateLog, version.Version, slug, hubUpdateLog, hubUpdateFailed, installer, slug, hubUpdateOK)
}

// hubUpdateRunning reports whether the update unit is still at work.
var hubUpdateRunning = func() bool {
	out, _ := exec.Command("systemctl", "is-active", hubUpdateUnit+".service").Output()
	s := strings.TrimSpace(string(out))
	return s == "active" || s == "activating"
}

// startHubUpdateRun launches the update unit. --collect drops the unit once
// it ends, so the next update can reuse the name; the result stays in the log.
var startHubUpdateRun = func(slug string) error {
	_ = exec.Command("systemctl", "reset-failed", hubUpdateUnit+".service").Run()
	cmd := exec.Command("systemd-run", "--unit="+hubUpdateUnit, "--collect", "--quiet",
		"--property=Type=oneshot", "--property=TimeoutStartSec=15min", "/bin/bash", "-c", hubUpdateScript(slug))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HubUpdateStatus is the state of the last hub self-update, read from its
// systemd unit and log so it survives the hub restart.
type HubUpdateStatus struct {
	Running       bool      `json:"running"`
	Done          bool      `json:"done"`
	OK            bool      `json:"ok"`
	Log           string    `json:"log"`
	Stage         string    `json:"stage,omitempty"`
	DiskVersion   string    `json:"disk_version,omitempty"`
	FailedService string    `json:"failed_service,omitempty"`
	When          time.Time `json:"when,omitempty"`
}

func logTailWindow(b []byte) []byte {
	if len(b) > 16<<10 {
		return b[len(b)-(16<<10):]
	}
	return b
}

// ReadHubUpdateStatus reads the state of the last update from its unit and log.
func ReadHubUpdateStatus() HubUpdateStatus {
	b, err := os.ReadFile(hubUpdateLog)
	st := HubUpdateStatus{Running: hubUpdateRunning(), Log: string(logTailWindow(b))}
	if err == nil {
		if fi, serr := os.Stat(hubUpdateLog); serr == nil {
			st.When = fi.ModTime()
		}
	}
	if st.Running {
		return st
	}
	last := strings.TrimSpace(st.Log)
	if i := strings.LastIndexByte(last, '\n'); i >= 0 {
		last = last[i+1:]
	}
	st.OK = strings.HasPrefix(last, hubUpdateOK)
	st.Done = st.OK || strings.HasPrefix(last, hubUpdateFailed)
	if st.OK {
		st.DiskVersion = strings.TrimSpace(strings.TrimPrefix(last, hubUpdateOK))
	}
	if st.Done && !st.OK {
		for _, line := range strings.Split(st.Log, "\n") {
			f := strings.Fields(line)
			if len(f) == 4 && f[0] == "MESHGATE_FAILURE" {
				st.Stage, st.DiskVersion = f[1], f[2]
				if f[3] != "-" {
					st.FailedService = f[3]
				}
			}
		}
	}
	return st
}

var (
	errHubUpdateCheck  = errors.New("cannot check for updates")
	errHubUpdateLaunch = errors.New("could not start the update")
	errHubMoving       = errors.New("this hub is being moved to another server; update it when the move is done or cancelled (meshgate-hub move -cancel)")
)

// StartHubUpdate starts updating the hub to the latest GitHub release. The
// installer runs in its own transient unit and restarts the hub when done.
func (h *Hub) StartHubUpdate() (VersionStatus, error) {
	h.hubuMu.Lock()
	defer h.hubuMu.Unlock()
	if hubUpdateRunning() {
		return VersionStatus{}, errors.New("a hub update is already running")
	}
	vs := h.VersionStatus(false)
	if !vs.UpdateAvailable && time.Since(vs.CheckedAt) > time.Minute {
		vs = h.VersionStatus(true)
	}
	if vs.Error != "" {
		return vs, fmt.Errorf("%w: %s", errHubUpdateCheck, vs.Error)
	}
	if !vs.UpdateAvailable {
		return vs, fmt.Errorf("MeshGate %s is already the latest version", vs.Current)
	}
	if !repoSlugRe.MatchString(version.RepoSlug) {
		return vs, fmt.Errorf("%w: invalid repository name", errHubUpdateLaunch)
	}
	if err := os.WriteFile(hubUpdateLog, nil, 0o600); err != nil {
		return vs, fmt.Errorf("%w: %v", errHubUpdateLaunch, err)
	}
	// Checked right before the launch: an update must never restart this
	// hub while a move is pending, paused or switching.
	h.mu.Lock()
	h.expireMoveLocked(time.Now())
	moving := h.move != nil
	h.mu.Unlock()
	if moving {
		return vs, errHubMoving
	}
	if err := startHubUpdateRun(version.RepoSlug); err != nil {
		return vs, fmt.Errorf("%w: %v", errHubUpdateLaunch, err)
	}
	return vs, nil
}
