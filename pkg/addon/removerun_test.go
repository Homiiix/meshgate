package addon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveRunDeletesDerivedKeysAndRefusesPaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run", "web")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host.key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRun(base, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("run dir still present: %v", err)
	}
	if err := RemoveRun(base, "web"); err != nil {
		t.Fatalf("removing an absent dir: %v", err)
	}
	for _, bad := range []string{"", "..", "../x", "a/b", "."} {
		if err := RemoveRun(base, bad); err == nil {
			t.Errorf("RemoveRun accepted %q", bad)
		}
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatalf("base dir damaged: %v", err)
	}
}
