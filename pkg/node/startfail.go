package node

import (
	"os/exec"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// journalTail returns the unit's log lines since a moment (a variable for tests).
var journalTail = func(unit string, since time.Time) string {
	out, _ := exec.Command("journalctl", "-u", unit, "--since", "@"+strconv.FormatInt(since.Unix()-1, 10),
		"-n", "60", "-o", "cat", "--no-pager").Output()
	return string(out)
}

// failureMarkers find the line that explains a failed start, most specific
// first. Lines from systemd itself ("Failed with result", "Failed to start")
// only repeat the generic error and are skipped.
var failureMarkers = []string{"error:", "rtnetlink answers", "fatal", "address already in use", "permission denied", "no such file", "failed to", "cannot "}

// startFailure turns systemd's generic "Job ... failed" into the reason the
// helper or engine logged during this start attempt (e.g. "wireguard-tools is
// not installed; run: ..."), so the dashboard shows something actionable.
func startFailure(tc catalog.TunnelConfig, err error, since time.Time) string {
	msg := err.Error()
	lines := strings.Split(journalTail(tunnel.Unit(tc), since), "\n")
	for _, mark := range failureMarkers {
		for i := len(lines) - 1; i >= 0; i-- {
			l := strings.TrimSpace(lines[i])
			low := strings.ToLower(l)
			if strings.HasPrefix(low, "failed to start") || strings.Contains(low, "failed with result") || strings.Contains(low, ".service:") {
				continue
			}
			j := strings.Index(low, mark)
			if j < 0 {
				continue
			}
			reason := l
			if mark == "error:" {
				reason = strings.TrimSpace(l[j+len(mark):])
			}
			if reason != "" {
				return reason + " (" + msg + ")"
			}
		}
	}
	return msg
}
