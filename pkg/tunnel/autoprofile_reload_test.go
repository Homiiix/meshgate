package tunnel

import (
	"strings"
	"testing"

	"meshgate/pkg/catalog"
)

// AUTO tier switches must reach a running tunnel: layer-4 engine tunnels reload
// their profile in place (SIGHUP) so active connections survive, while other
// engine carriers keep the restart, and kernel tunnels scale txqueuelen live.
func TestApplyAutoProfileReloadsL4EngineWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldRun := FailoverDir, Run
	oldProfile := ProfileDir
	ProfileDir = t.TempDir()
	t.Cleanup(func() { ProfileDir, FailoverDir, Run = oldProfile, oldDir, oldRun })
	FailoverDir = t.TempDir()
	var calls []string
	Run = func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}

	for i, tc := range []struct {
		method string
		want   string // prefix of the expected command; "" means none
		deny   string
	}{
		{method: "wsmux", want: "systemctl kill -s HUP meshgate-engine@", deny: "restart"},
		{method: "stealth-tcp", want: "systemctl restart meshgate-engine@", deny: "HUP"},
		{method: "gre", want: "ip link set dev ", deny: "systemctl"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			calls = nil
			st, err := catalog.LoadStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg := iranTunnel(tc.method, "203.0.113.1")
			cfg.Name = "au" + string(rune('1'+i))
			cfg.Profile = catalog.ProfileAuto
			if err := Create(st, &cfg); err != nil {
				t.Fatal(err)
			}
			if err := ApplyAutoProfile(dir, cfg, catalog.ProfileTurbo); err != nil {
				t.Fatal(err)
			}
			if got := LiveProfile(cfg); got != catalog.ProfileTurbo {
				t.Fatalf("live profile = %q, want %q", got, catalog.ProfileTurbo)
			}
			env, err := ParseEnv(EnvPath(dir, cfg.Name))
			if err != nil || env["PROFILE"] != catalog.ProfileTurbo {
				t.Fatalf("env PROFILE = %q (%v), want %q", env["PROFILE"], err, catalog.ProfileTurbo)
			}
			var matched bool
			for _, c := range calls {
				if strings.Contains(c, tc.deny) && tc.deny != "" {
					t.Fatalf("unexpected command %q", c)
				}
				if tc.want != "" && strings.HasPrefix(c, tc.want) {
					matched = true
				}
			}
			if tc.want != "" && !matched {
				t.Fatalf("no command with prefix %q in %v", tc.want, calls)
			}
		})
	}
}
