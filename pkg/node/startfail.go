package node

import (
	"bufio"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

// journalLine is one log record of a tunnel unit.
type journalLine struct {
	At    time.Time
	Ident string // SYSLOG_IDENTIFIER: which program wrote it
	Msg   string
}

// journalTail returns the unit's records from shortly before since (a
// variable for tests); startFailure filters them precisely.
var journalTail = func(unit string, since time.Time) []journalLine {
	out, _ := exec.Command("journalctl", "-u", unit, "--since", "@"+strconv.FormatInt(since.Unix()-1, 10),
		"-n", "80", "-o", "json", "--no-pager").Output()
	var lines []journalLine
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var r struct {
			TS    string `json:"__REALTIME_TIMESTAMP"`
			Ident string `json:"SYSLOG_IDENTIFIER"`
			Msg   any    `json:"MESSAGE"` // a byte array when not valid UTF-8
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		us, _ := strconv.ParseInt(r.TS, 10, 64)
		msg, _ := r.Msg.(string)
		lines = append(lines, journalLine{At: time.UnixMicro(us), Ident: r.Ident, Msg: msg})
	}
	return lines
}

// Only MeshGate's own programs are quoted. A third-party add-on can print its
// config on a bad-config error (xray echoes JSON holding the tunnel UUID and
// REALITY key), and the reason lands in hub.json and on the dashboard.
var trustedIdents = map[string]bool{"meshgate-kernel": true, "meshgate-engine": true, "meshgate": true}

// failureMarkers find the line that explains a failed start, most specific first.
var failureMarkers = []string{"error:", "rtnetlink answers", "fatal", "address already in use", "permission denied", "no such file", "failed to", "cannot "}

const maxReason = 240

// startFailure turns systemd's generic "Job ... failed" into the reason
// MeshGate's helper or engine logged during this start attempt (e.g.
// "wireguard-tools is not installed; run: ..."), so the dashboard shows
// something actionable.
func startFailure(tc catalog.TunnelConfig, err error, since time.Time) string {
	msg := err.Error()
	// An add-on runs as a child of the engine and writes into the same log
	// stream, so no filter can tell its output from ours, and tools print
	// credentials on config errors. Point at the log instead of quoting it.
	if isAddon(tc) {
		return msg + " (details: journalctl -u " + tunnel.Unit(tc) + ")"
	}
	lines := journalTail(tunnel.Unit(tc), since)
	for _, mark := range failureMarkers {
		for i := len(lines) - 1; i >= 0; i-- {
			l := lines[i]
			if l.At.Before(since) || !trustedIdents[l.Ident] { // earlier attempts; other programs
				continue
			}
			text := strings.TrimSpace(l.Msg)
			low := strings.ToLower(text)
			j := strings.Index(low, mark)
			if j < 0 || len(low) != len(text) { // case-folding changed offsets: skip rather than mis-slice
				continue
			}
			reason := text
			if mark == "error:" {
				reason = strings.TrimSpace(text[j+len(mark):])
			}
			if k := strings.IndexByte(reason, '{'); k >= 0 { // never quote structured config
				reason = strings.TrimSpace(reason[:k])
			}
			if len(reason) > maxReason {
				reason = reason[:maxReason] + "…"
			}
			if reason != "" {
				return reason + " (" + msg + ")"
			}
		}
	}
	return msg
}
