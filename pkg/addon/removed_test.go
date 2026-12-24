package addon

import (
	"context"
	"strings"
	"testing"
)

// The engine logs this error for a tunnel saved by an older version.
func TestPrepareExplainsARemovedMethod(t *testing.T) {
	_, err := Prepare(context.Background(), map[string]string{"KIND": "backhaul-anytls", "NAME": "old", "ADDON": "1"}, t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "removed in MeshGate 2.14.0") {
		t.Fatal(err)
	}
}
