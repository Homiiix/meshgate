package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCreatesWithPermAndReplaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	if err := Write(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "two" || st.Mode().Perm() != 0o600 {
		t.Fatalf("got %q %v", b, st.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".x.json.tmp*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
