package main

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"meshgate/pkg/l4"
)

func writeReloadEnv(t *testing.T, path, profile string) {
	t.Helper()
	content := "NAME=\"rl\"\nDEV=\"ct-rl\"\nROLE=\"iran\"\nKIND=\"wsmux\"\nLOCAL_IP=\"198.51.100.1\"\nREMOTE_IP=\"203.0.113.1\"\nPORT=\"24011\"\nFORWARDS=\"40000\"\nPROFILE=\"" + profile + "\"\nSECRET=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReloadProfileMovesCellToEnvTier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l4-reload.env")
	writeReloadEnv(t, path, "eco")
	cell := l4.NewProfileCell("eco")
	reloadProfile(path, cell) // unchanged env keeps the tier
	if cell.Get() != "eco" {
		t.Fatalf("cell = %q, want eco", cell.Get())
	}
	writeReloadEnv(t, path, "hyper")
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

// The engine's SIGHUP handler is what the agent's AUTO tier switch relies on:
// the carrier cell must follow the env file without a restart.
func TestWatchProfileReloadFollowsSignal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l4-sighup.env")
	writeReloadEnv(t, path, "eco")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	carrier := l4.Config{}
	stop := watchProfileReload(ctx, config{profile: "eco", cfgPath: path}, &carrier)
	if carrier.LiveProfile == nil || carrier.LiveProfile.Get() != "eco" {
		t.Fatalf("carrier cell = %v, want eco", carrier.LiveProfile)
	}
	writeReloadEnv(t, path, "turbo")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for carrier.LiveProfile.Get() != "turbo" {
		if time.Now().After(deadline) {
			t.Fatalf("cell = %q after SIGHUP, want turbo", carrier.LiveProfile.Get())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
}
