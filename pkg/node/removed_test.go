package node

import (
	"context"
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

func TestTestSaysThatTheMethodWasRemoved(t *testing.T) {
	ex := addonExec(t, catalog.TunnelConfig{Name: "t", Role: "iran", Method: "backhaul-anytls", RemoteIP: "203.0.113.1", Port: 24001, Ports: []string{"443"}})
	res, err := ex.Test(context.Background(), "t")
	if err != nil || res.OK || !strings.Contains(res.Detail, "removed in MeshGate 2.14.0") {
		t.Fatalf("%+v %v", res, err)
	}
	reason, action := catalog.ExplainFailure("backhaul-anytls", "tunnel is up but the end-to-end probe failed: "+res.Detail)
	if strings.Contains(action, "filtered") || !strings.Contains(reason, "backhaul-anytls") || !strings.Contains(action, "choose another method") {
		t.Errorf("%q / %q", reason, action)
	}
}
