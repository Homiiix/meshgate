package hub

import (
	"encoding/json"
	"strings"
	"testing"
)

// The dashboard formats rtt_ms and loss_pct with toFixed: a missing field
// crashed the whole results table (seen live: "25/29 work" and no rows).
func TestTrialResultAlwaysCarriesLatencyAndLoss(t *testing.T) {
	b, _ := json.Marshal(TrialResult{Method: "gre", OK: true, RTTms: 69.4})
	if !strings.Contains(string(b), `"loss_pct":0`) {
		t.Fatalf("zero loss must be sent: %s", b)
	}
	b, _ = json.Marshal(TrialResult{Method: "ipip", Error: "x"})
	if !strings.Contains(string(b), `"rtt_ms":0`) {
		t.Fatalf("a failed method must still carry rtt_ms: %s", b)
	}
}
