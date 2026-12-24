package catalog

import (
	"strings"
	"testing"
)

func TestRemovedMethodsAreGoneAndExplained(t *testing.T) {
	for name := range removedMethods {
		if _, ok := LookupMethod(name); ok {
			t.Errorf("%s is still in the catalog", name)
		}
		if err := UnknownMethodError(name); !strings.Contains(err.Error(), "removed in MeshGate 2.14.0") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := UnknownMethodError("nope"); err.Error() != `unknown method "nope"` {
		t.Error(err)
	}
}
