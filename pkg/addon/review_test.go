package addon

// Reviewer probes for the add-on framework (commits 60adba0/ef6ba9a/bab380f).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

// BUG (low, defence in depth): SideFromEnv validates role, secret length and
// port, but not the fields that are interpolated raw into the rendered tool
// configs (ForwardHost, LocalIP, RemoteIP, Tunnel). tunnel.Normalize does check
// them today, so no path reaches here with a hostile value — but the add-on
// entry point is what writes config files as root, and any value that reaches
// it unescaped turns into TOML/YAML structure.
func TestReviewRenderedConfigsRejectHostileForwardHost(t *testing.T) {
	const marker = "review-injected"
	env := map[string]string{
		"KIND":    "rathole",
		"NAME":    "web",
		"ROLE":    "kharej",
		"LOCAL_IP": "198.51.100.2", "REMOTE_IP": "203.0.113.1",
		"PORT":    "7000",
		"SECRET":  strings.Repeat("ab", 32),
		"FORWARDS": "443",
		// Not an IP: tunnel.Normalize refuses this, SideFromEnv does not.
		"FORWARD_HOST": "127.0.0.1\"\n[client.services." + marker + "]\ntoken = \"pwned",
	}
	side, err := SideFromEnv(env, t.TempDir())
	if err != nil {
		return // rejecting it is the fix we want
	}
	spec, ok := Lookup("rathole")
	if !ok {
		t.Fatal("rathole not registered")
	}
	plan, err := spec.Render(side)
	if err != nil {
		return
	}
	for name, body := range plan.Files {
		if strings.Contains(string(body), marker) {
			t.Fatalf("%s: hostile FORWARD_HOST became TOML structure:\n%s", name, body)
		}
	}
}

// Same class, the other direction: the peer address is interpolated into gost's
// YAML. Normalize validates it as an IP; SideFromEnv does not.
func TestReviewRenderedConfigsRejectHostileRemoteIP(t *testing.T) {
	const marker = "review-injected"
	env := map[string]string{
		"KIND":    "gost",
		"NAME":    "web",
		"ROLE":    "kharej",
		"LOCAL_IP": "198.51.100.2",
		"REMOTE_IP": "203.0.113.1\"\n      " + marker + ": \"x",
		"PORT":    "7000",
		"SECRET":  strings.Repeat("ab", 32),
		"FORWARDS": "443",
	}
	side, err := SideFromEnv(env, t.TempDir())
	if err != nil {
		return
	}
	spec, ok := Lookup("gost")
	if !ok {
		t.Fatal("gost not registered")
	}
	plan, err := spec.Render(side)
	if err != nil {
		return
	}
	for name, body := range plan.Files {
		if strings.Contains(string(body), marker) {
			t.Fatalf("%s: hostile REMOTE_IP became YAML structure:\n%s", name, body)
		}
	}
}

// BUG (low): readLimited bounds the bytes handed back, but for tar.gz it is
// applied per member — every member *skipped* on the way to the wanted one is
// decompressed without any budget. A pinned archive can therefore expand
// without bound (CPU/time), which is what the download limit is supposed to
// prevent.
func TestReviewTarGzSkippedMembersUnbounded(t *testing.T) {
	old := MaxDownload
	MaxDownload = 1024
	defer func() { MaxDownload = old }()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	noise := make([]byte, 8<<20) // 8 MiB of data we never ask for
	if err := tw.WriteHeader(&tar.Header{Name: "noise", Mode: 0o644, Size: int64(len(noise)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(noise); err != nil {
		t.Fatal(err)
	}
	want := []byte("#!/bin/sh\ntrue\n")
	if err := tw.WriteHeader(&tar.Header{Name: "tool", Mode: 0o755, Size: int64(len(want)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	a := Asset{URL: "https://example.invalid/x.tar.gz", SHA256: strings.Repeat("ab", 32), Member: "tool", Format: FormatTarGz}
	got, err := extract(a, buf.Bytes())
	if err == nil {
		t.Fatalf("extract decompressed %d bytes of unrequested members (limit %d) and returned %q without error",
			len(noise), MaxDownload, string(got))
	}
}

// Control probe: the archive member name must never become a path. Expected to
// pass — extraction returns bytes and the caller derives the file name from the
// pin, so "../x" can only fail to match.
func TestReviewArchiveMemberIsNotUsedAsPath(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("evil")
	if err := tw.WriteHeader(&tar.Header{Name: "../../etc/passwd", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()

	a := Asset{URL: "x", SHA256: strings.Repeat("cd", 32), Member: "../../etc/passwd", Format: FormatTarGz}
	if _, err := extract(a, buf.Bytes()); err != nil {
		return // refusing traversal outright is fine
	}
	for _, p := range []string{BinPath(t.TempDir(), a)} {
		if strings.Contains(p, "..") {
			t.Fatalf("archive member escaped into the cache path: %s", p)
		}
	}
}

// Control probe: an unknown/duplicate KIND must not render anything.
func TestReviewUnknownKindRejected(t *testing.T) {
	_, err := Prepare(t.Context(), map[string]string{"KIND": "definitely-not-registered", "NAME": "x"}, t.TempDir(), nil)
	if err == nil {
		t.Fatal("Prepare accepted an unregistered add-on kind")
	}
	_ = fmt.Sprint(err)
}
