package hub

import (
	"strings"
	"testing"
)

func TestRecommendPicksADifferentFamilyAndPrefersEncryptedBackup(t *testing.T) {
	rs := []TrialResult{
		{Method: "gre", OK: true, RTTms: 69},        // kernel L3, not encrypted
		{Method: "gretap", OK: true, RTTms: 70},     // kernel L2, not encrypted
		{Method: "vxlan", OK: true, RTTms: 71},      // kernel L2
		{Method: "wss", OK: true, RTTms: 72},        // reverse L4, encrypted
		{Method: "ipip", Error: "probe failed"},     // failed: never recommended
		{Method: "xfrm-ipsec", OK: true, RTTms: 75}, // kernel L3 (same family as gre)
	}
	rec := recommend(RankTrial(rs))
	if rec.Primary != "gre" {
		t.Fatalf("primary = %s", rec.Primary)
	}
	if rec.Backup != "wss" {
		t.Fatalf("backup = %s, want the best encrypted method of another family", rec.Backup)
	}
	if rec.BackupBuiltIn {
		t.Fatal("wss (port forward) cannot be gre's in-place backup")
	}
	if !strings.Contains(strings.Join(rec.Why, " "), "second tunnel") {
		t.Fatalf("why: %v", rec.Why)
	}

	// Encrypted primary: the best other-family method, built in when compatible.
	rec = recommend(RankTrial([]TrialResult{{Method: "xfrm-ipsec", OK: true, RTTms: 70}, {Method: "gre", OK: true, RTTms: 71}, {Method: "vxlan", OK: true, RTTms: 72}}))
	if rec.Primary != "xfrm-ipsec" || rec.Backup != "vxlan" || !rec.BackupBuiltIn {
		t.Fatalf("%+v", rec)
	}

	// Only one family works: no independent backup, said plainly.
	rec = recommend(RankTrial([]TrialResult{{Method: "gre", OK: true, RTTms: 70}, {Method: "xfrm-ipsec", OK: true, RTTms: 71}}))
	if rec.Backup != "" || !strings.Contains(strings.Join(rec.Why, " "), "no independent backup") {
		t.Fatalf("%+v", rec)
	}
}

func TestRankTrialBreaksTiesByName(t *testing.T) {
	r := RankTrial([]TrialResult{{Method: "wss", OK: true, RTTms: 70}, {Method: "tcp", OK: true, RTTms: 70}})
	if r[0].Method != "tcp" {
		t.Fatalf("%v", r)
	}
}
