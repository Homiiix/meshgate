package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshgate/pkg/hub"
)

func TestBackupCLI(t *testing.T) {
	dir := t.TempDir()
	_, pin, err := hub.LoadOrCreateCert(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := hub.New(hub.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err = h.SetPassword("test dashboard"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "move file.mgb")
	dest := filepath.Join(t.TempDir(), "restored")
	const phrase = "unique fixture string"
	cmd := func(pass string, exit int, args ...string) string {
		t.Helper()
		r, w, _ := os.Pipe()
		defer r.Close()
		w.WriteString(pass)
		w.Close()
		prev := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = prev }()
		code, out := mg(t, dir, args...)
		want(t, code, out, exit)
		if strings.Contains(out, phrase) || strings.Contains(out, "hub_key_seed") {
			t.Fatal("secret in CLI output")
		}
		return out
	}
	cmd("", 2, "backup")
	cmd("", 1, "backup", file)
	cmd(phrase+"\n", 1, "backup", file, "-yes")
	cmd(phrase+"\nwrong repeat\n", 1, "backup", file)
	for _, args := range [][]string{{"backup", file}, {"backup-verify", file}, {"restore", file, "-dir", dest}} {
		out := cmd(phrase+"\n"+phrase+"\n", 0, append(args, "-json")...)
		var info hub.BackupInfo
		if err := json.Unmarshal([]byte(out), &info); err != nil || info.CertSHA256 != pin {
			t.Fatal(out, err)
		}
	}
	cmd(phrase+"\n", 1, "restore", file, "-dir", dest, "-yes")
	cmd("wrong passphrase\n", 1, "backup-verify", file)
	cmd(phrase+"\n", 2, "restore", file, "-dir", "")
	// Never restore into an inherited MESHGATE_HUB_DIR, even if it is unused.
	dir = filepath.Join(t.TempDir(), "default")
	cmd(phrase+"\n", 2, "restore", file)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("created implicit destination")
	}
	if _, err := os.Stat(filepath.Join(dest, "hub.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"help", "__complete"} {
		out := cmd("", 0, name)
		want(t, 0, out, 0, "backup-verify", "restore")
	}
}
