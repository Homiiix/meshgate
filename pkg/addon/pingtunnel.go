package addon

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
)

// pingtunnel (MIT): TCP/UDP carried inside ICMP echo, for links where TCP and
// UDP are filtered but ping passes. Direct: Iran's clients send ICMP to the
// Kharej server, which connects to the target. pingtunnel handles one target
// and one protocol per process, so Iran runs a client per forward per
// protocol (Plan.More). Traffic is encrypted with a key from the password.
// Upstream publishes no checksums: pinned to the assets downloaded 2026-12-14.
func init() {
	const v = "3.1"
	Register(Spec{Name: "pingtunnel", Title: "pingtunnel (TCP/UDP inside ICMP ping)", Version: v, License: "MIT", Topology: Direct,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("esrrhs/pingtunnel", v, "pingtunnel_linux_amd64.zip"),
				SHA256: "1688cbf062f9173c7810292d0bea80c86839dbe0a8afbbe7711d0c2b38888332", Member: "pingtunnel", Format: FormatZip},
			"linux/arm64": {URL: gh("esrrhs/pingtunnel", v, "pingtunnel_linux_arm64.zip"),
				SHA256: "acab6a364aa0ef5155dda97e2462b57ec91022fb58843cb5a93f893f70488c30", Member: "pingtunnel", Format: FormatZip},
		},
		Render: renderPingtunnel,
	})
}

func renderPingtunnel(s Side) (Plan, error) {
	if err := needForwards(s, "pingtunnel"); err != nil {
		return Plan{}, err
	}
	files := map[string][]byte{}
	put := func(name string, cfg map[string]any) error {
		b, err := json.Marshal(cfg)
		files[name] = b
		return err
	}
	if !s.Iran() {
		if err := put("server.json", map[string]any{"type": "server", "password": s.Secret, "encrypt": "chacha20", "loglevel": "warn"}); err != nil {
			return Plan{}, err
		}
		return Plan{Files: files, Args: []string{"-c", "server.json"}}, nil
	}
	var procs [][]string
	for _, f := range s.Forwards {
		for _, udp := range []bool{false, true} {
			name := fmt.Sprintf("client-%d-%s.json", f.Listen, map[bool]string{false: "tcp", true: "udp"}[udp])
			err := put(name, map[string]any{"type": "client", "listen": net.JoinHostPort("0.0.0.0", strconv.Itoa(f.Listen)),
				"server": s.RemoteIP, "target": net.JoinHostPort(s.ForwardHost, strconv.Itoa(f.Target)),
				"udp": udp, "password": s.Secret, "encrypt": "chacha20", "loglevel": "warn"})
			if err != nil {
				return Plan{}, err
			}
			procs = append(procs, []string{"-c", name})
		}
	}
	return Plan{Files: files, Args: procs[0], More: procs[1:]}, nil
}
