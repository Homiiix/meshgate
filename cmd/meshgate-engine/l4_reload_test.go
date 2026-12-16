package main

import (
	"os"
	"path/filepath"
	"testing"

	"meshgate/pkg/l4"
)

func TestReloadProfileMovesCellToEnvTier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l4-reload.env")
	write := func(profile string) {
		t.Helper()
		content := "NAME=\"rl\"\nDEV=\"ct-rl\"\nROLE=\"iran\"\nKIND=\"wsmux\"\nLOCAL_IP=\"198.51.100.1\"\nREMOTE_IP=\"203.0.113.1\"\nPORT=\"24011\"\nFORWARDS=\"40000\"\nPROFILE=\"" + profile + "\"\nSECRET=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("eco")
	cell := l4.NewProfileCell("eco")
	reloadProfile(path, cell) // unchanged env keeps the tier
	if cell.Get() != "eco" {
		t.Fatalf("cell = %q, want eco", cell.Get())
	}
	write("hyper")
	reloadProfile(path, cell)
	if cell.Get() != "hyper" {
		t.Fatalf("cell = %q, want hyper after reload", cell.Get())
	}
	// A broken env file must leave the running tier untouched.
	if err := os.WriteFile(path, []byte("KIND=\"bogus\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadProfile(path, cell)
	if cell.Get() != "hyper" {
		t.Fatalf("cell = %q after invalid env, want hyper", cell.Get())
	}
}
