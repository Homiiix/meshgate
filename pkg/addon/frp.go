package addon

import (
	"fmt"
	"strings"
)

// frp (github.com/fatedier/frp, Apache-2.0). Reverse: frpc on Kharej dials
// frps on Iran, which opens the user-facing ports. The control connection
// uses TLS and token auth; frps only allows the ports this tunnel forwards.
func init() {
	const v = "0.72.1"
	base := "https://github.com/fatedier/frp/releases/download/v" + v + "/frp_" + v + "_linux_"
	amd := Asset{URL: base + "amd64.tar.gz", SHA256: "2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394", Format: FormatTarGz}
	arm := Asset{URL: base + "arm64.tar.gz", SHA256: "3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d", Format: FormatTarGz}
	member := func(a Asset, arch, bin string) Asset { a.Member = "frp_" + v + "_linux_" + arch + "/" + bin; return a }
	Register(Spec{
		Name: "frp", Title: "frp (fast reverse proxy)", Version: v, License: "Apache-2.0", Topology: Reverse,
		Assets: map[string]Asset{
			"linux/amd64:iran": member(amd, "amd64", "frps"), "linux/amd64:kharej": member(amd, "amd64", "frpc"),
			"linux/arm64:iran": member(arm, "arm64", "frps"), "linux/arm64:kharej": member(arm, "arm64", "frpc"),
		},
		Render: renderFRP,
	})
}

func renderFRP(s Side) (Plan, error) {
	if len(s.Forwards) == 0 {
		return Plan{}, fmt.Errorf("frp needs at least one forwarded port")
	}
	var b strings.Builder
	if s.Iran() {
		fmt.Fprintf(&b, "bindAddr = \"0.0.0.0\"\nbindPort = %d\n", s.Port)
		fmt.Fprintf(&b, "auth.method = \"token\"\nauth.token = %q\n", s.Secret)
		b.WriteString("transport.tls.force = true\nlog.to = \"console\"\nlog.level = \"warn\"\n")
		b.WriteString("allowPorts = [")
		for i, f := range s.Forwards {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "{ single = %d }", f.Listen)
		}
		b.WriteString("]\n")
		return Plan{Files: map[string][]byte{"frps.toml": []byte(b.String())}, Args: []string{"-c", "frps.toml"}}, nil
	}
	fmt.Fprintf(&b, "serverAddr = %q\nserverPort = %d\n", s.RemoteIP, s.Port)
	fmt.Fprintf(&b, "auth.method = \"token\"\nauth.token = %q\n", s.Secret)
	b.WriteString("transport.tls.enable = true\nloginFailExit = false\nlog.to = \"console\"\nlog.level = \"warn\"\n")
	for _, f := range s.Forwards {
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&b, "\n[[proxies]]\nname = \"%s-%s-%d\"\ntype = %q\nlocalIP = %q\nlocalPort = %d\nremotePort = %d\n",
				s.Tunnel, proto, f.Listen, proto, s.ForwardHost, f.Target, f.Listen)
		}
	}
	return Plan{Files: map[string][]byte{"frpc.toml": []byte(b.String())}, Args: []string{"-c", "frpc.toml"}}, nil
}
