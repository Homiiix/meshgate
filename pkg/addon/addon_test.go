package addon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseForwards(t *testing.T) {
	got, err := ParseForwards("443 2053=8443")
	if err != nil || len(got) != 2 || got[0] != (Forward{443, 443}) || got[1] != (Forward{2053, 8443}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"0", "70000", "a=b", "443=0"} {
		if _, err := ParseForwards(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPrepareRendersFilesPrivatelyAndPinsBinary(t *testing.T) {
	bin := []byte("#!/bin/sh\n")
	srv, _ := serve(t, map[string][]byte{"/fake": bin})
	name := "fake-addon-test"
	Register(Spec{Name: name, Version: "1.0", Topology: Reverse,
		Assets: map[string]Asset{runtime.GOOS + "/" + runtime.GOARCH: {URL: srv.URL + "/fake", SHA256: sum(bin), Format: FormatRaw}},
		Render: func(s Side) (Plan, error) {
			return Plan{Files: map[string][]byte{"c.toml": []byte("secret=" + s.Secret)}, Args: []string{"-c", "c.toml", s.Role}}, nil
		}})
	defer delete(registry, name)
	base := t.TempDir()
	env := map[string]string{"KIND": name, "NAME": "web", "ROLE": "iran", "PORT": "24001", "REMOTE_IP": "192.0.2.2",
		"SECRET": strings.Repeat("ab", 32), "FORWARDS": "443"}
	pr, err := Prepare(context.Background(), env, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pr.Bin, filepath.Join(base, "bin")) || strings.Join(pr.Args, " ") != "-c c.toml iran" || pr.Dir != filepath.Join(base, "run", "web") {
		t.Fatalf("prepared %+v", pr)
	}
	cfg := filepath.Join(base, "run", "web", "c.toml")
	st, err := os.Stat(cfg)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config %v %v", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(cfg)); d.Mode().Perm() != 0o700 {
		t.Fatalf("run dir mode %v", d.Mode())
	}
	// A tunnel name that could escape the run directory is refused outright.
	env["NAME"] = "../../etc"
	if _, err := Prepare(context.Background(), env, base, nil); err == nil {
		t.Fatal("Prepare accepted a path-traversal tunnel name")
	}
}

func TestSideFromEnvValidation(t *testing.T) {
	ok := map[string]string{"NAME": "t1", "REMOTE_IP": "192.0.2.2", "ROLE": "kharej", "PORT": "1", "SECRET": strings.Repeat("a", 64)}
	if s, err := SideFromEnv(ok, "/d"); err != nil || s.ForwardHost != "127.0.0.1" || s.Iran() {
		t.Fatalf("%+v %v", s, err)
	}
	for _, k := range []string{"NAME", "REMOTE_IP", "ROLE", "PORT", "SECRET"} {
		bad := map[string]string{}
		for kk, v := range ok {
			bad[kk] = v
		}
		bad[k] = ""
		if _, err := SideFromEnv(bad, "/d"); err == nil {
			t.Errorf("accepted env without %s", k)
		}
	}
}
