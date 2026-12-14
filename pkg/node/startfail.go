package node

import (
	"os/exec"
	"strings"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// journalTail returns the unit's recent log lines (a variable for tests).
var journalTail = func(unit string) string {
	out, _ := exec.Command("journalctl", "-u", unit, "-n", "40", "-o", "cat", "--no-pager").Output()
	return string(out)
}

// startFailure turns systemd's generic "Job ... failed" into the reason the
// helper or engine logged (e.g. "wireguard-tools is not installed; run: ..."),
// so the dashboard shows something the owner can act on.
func startFailure(tc catalog.TunnelConfig, err error) string {
	msg := err.Error()
	lines := strings.Split(journalTail(tunnel.Unit(tc)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		low := strings.ToLower(l)
		if j := strings.Index(low, "error:"); j >= 0 {
			if reason := strings.TrimSpace(l[j+len("error:"):]); reason != "" {
				return reason + " (" + msg + ")"
			}
		}
	}
	return msg
}
