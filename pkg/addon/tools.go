package addon

import (
	"encoding/hex"
	"fmt"
	"strings"
)

func gh(repo, tag, file string) string {
	return "https://github.com/" + repo + "/releases/download/" + tag + "/" + file
}

func needForwards(s Side, tool string) error {
	if len(s.Forwards) == 0 {
		return fmt.Errorf("%s needs at least one forwarded port", tool)
	}
	return nil
}

// forwardsOutside refuses forwarded ports inside the range a tool reserves for
// its own links (two listeners on one port would fail at start, far from the cause).
func forwardsOutside(s Side, tool string, lo, hi int) error {
	if !s.Iran() {
		return nil // only Iran listens on forwarded ports
	}
	for _, f := range s.Forwards {
		if f.Listen >= lo && f.Listen <= hi {
			return fmt.Errorf("forwarded port %d is inside %d..%d, which %s reserves for its own links; pick another tunnel port or forward", f.Listen, lo, hi, tool)
		}
	}
	return nil
}

func init() {
	// rathole (Apache-2.0). Reverse; Noise NK transport with keys from the secret.
	// Upstream publishes no checksums: pinned to the assets downloaded 2026-12-14.
	Register(Spec{
		Name: "rathole", Title: "rathole (Rust reverse tunnel, Noise-encrypted)", Version: "0.5.0", License: "Apache-2.0", Topology: Reverse,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("rathole-org/rathole", "v0.5.0", "rathole-x86_64-unknown-linux-gnu.zip"),
				SHA256: "3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e", Member: "rathole", Format: FormatZip},
			"linux/arm64": {URL: gh("rathole-org/rathole", "v0.5.0", "rathole-aarch64-unknown-linux-musl.zip"),
				SHA256: "fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564", Member: "rathole", Format: FormatZip},
		},
		Render: renderRathole,
	})
	// chisel (MIT). Reverse; SSH over WebSocket, host key pinned by fingerprint.
	Register(Spec{
		Name: "chisel", Title: "chisel (SSH over WebSocket, reverse)", Version: "1.12.0", License: "MIT", Topology: Reverse,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("jpillora/chisel", "v1.12.0", "chisel_1.12.0_linux_amd64.gz"),
				SHA256: "f3f180f1d93aa72cce4e6386f98cc06569a0146fbd65eb4423cf83e6434bcfe6", Format: FormatGz},
			"linux/arm64": {URL: gh("jpillora/chisel", "v1.12.0", "chisel_1.12.0_linux_arm64.gz"),
				SHA256: "2ec6152cd2c74fe0146d4d79e4e7aa174521368c56e433d55e023a92ea404ec3", Format: FormatGz},
		},
		Render: renderChisel,
	})
	// gost v3 (MIT). Reverse relay over TLS with a pinned certificate.
	Register(Spec{
		Name: "gost", Title: "gost v3 (relay+TLS, reverse)", Version: "3.3.3", License: "MIT", Topology: Reverse,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("go-gost/gost", "v3.3.3", "gost_3.3.3_linux_amd64.tar.gz"),
				SHA256: "f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666", Member: "gost", Format: FormatTarGz},
			"linux/arm64": {URL: gh("go-gost/gost", "v3.3.3", "gost_3.3.3_linux_arm64.tar.gz"),
				SHA256: "4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab", Member: "gost", Format: FormatTarGz},
		},
		Render: renderGost,
	})
	// hysteria2 (MIT). Direct: Iran dials Kharej over QUIC (UDP), pinned certificate.
	Register(Spec{
		Name: "hysteria2", Title: "Hysteria 2 (QUIC, Brutal congestion control)", Version: "2.14.0", License: "MIT", Topology: Direct,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("apernet/hysteria", "app%2Fv2.14.0", "hysteria-linux-amd64"),
				SHA256: "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2", Format: FormatRaw},
			"linux/arm64": {URL: gh("apernet/hysteria", "app%2Fv2.14.0", "hysteria-linux-arm64"),
				SHA256: "e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab", Format: FormatRaw},
		},
		Render: renderHysteria,
	})
}

func renderRathole(s Side) (Plan, error) {
	if err := needForwards(s, "rathole"); err != nil {
		return Plan{}, err
	}
	priv, pub, err := noiseKeys(s.Secret, "rathole")
	if err != nil {
		return Plan{}, err
	}
	var b strings.Builder
	if s.Iran() {
		fmt.Fprintf(&b, "[server]\nbind_addr = \"0.0.0.0:%d\"\n\n[server.transport]\ntype = \"noise\"\n\n[server.transport.noise]\nlocal_private_key = %q\n", s.Port, priv)
	} else {
		fmt.Fprintf(&b, "[client]\nremote_addr = %q\n\n[client.transport]\ntype = \"noise\"\n\n[client.transport.noise]\nremote_public_key = %q\n",
			fmt.Sprintf("%s:%d", s.RemoteIP, s.Port), pub)
	}
	for _, f := range s.Forwards {
		for _, proto := range []string{"tcp", "udp"} {
			name := fmt.Sprintf("%s_%d", proto, f.Listen)
			if s.Iran() {
				fmt.Fprintf(&b, "\n[server.services.%s]\ntype = %q\ntoken = %q\nbind_addr = \"0.0.0.0:%d\"\n", name, proto, s.Secret, f.Listen)
			} else {
				fmt.Fprintf(&b, "\n[client.services.%s]\ntype = %q\ntoken = %q\nlocal_addr = \"%s:%d\"\n", name, proto, s.Secret, s.ForwardHost, f.Target)
			}
		}
	}
	mode := "--client"
	if s.Iran() {
		mode = "--server"
	}
	return Plan{Files: map[string][]byte{"rathole.toml": []byte(b.String())}, Args: []string{mode, "rathole.toml"}}, nil
}

func renderChisel(s Side) (Plan, error) {
	if err := needForwards(s, "chisel"); err != nil {
		return Plan{}, err
	}
	key, fp, err := sshHostKey(s.Secret, "chisel")
	if err != nil {
		return Plan{}, err
	}
	auth := "AUTH=meshgate:" + s.Secret // chisel reads AUTH from the environment
	if s.Iran() {
		return Plan{Files: map[string][]byte{"host.key": key},
			Args: []string{"server", "--host", "0.0.0.0", "--port", fmt.Sprint(s.Port), "--reverse", "--keyfile", "host.key"},
			Env:  []string{auth}}, nil
	}
	args := []string{"client", "--fingerprint", fp, "--keepalive", "25s", fmt.Sprintf("http://%s:%d", s.RemoteIP, s.Port)}
	for _, f := range s.Forwards {
		args = append(args,
			fmt.Sprintf("R:0.0.0.0:%d:%s:%d", f.Listen, s.ForwardHost, f.Target),
			fmt.Sprintf("R:0.0.0.0:%d:%s:%d/udp", f.Listen, s.ForwardHost, f.Target))
	}
	return Plan{Args: args, Env: []string{auth}}, nil
}

func renderGost(s Side) (Plan, error) {
	if err := needForwards(s, "gost"); err != nil {
		return Plan{}, err
	}
	c, err := pinnedCert(s.Secret, "gost")
	if err != nil {
		return Plan{}, err
	}
	var b strings.Builder
	files := map[string][]byte{"cert.pem": c.CertPEM}
	if s.Iran() {
		files["key.pem"] = c.KeyPEM
		fmt.Fprintf(&b, `services:
- name: relay
  addr: ":%d"
  handler:
    type: relay
    auth: {username: meshgate, password: %q}
    metadata: {bind: true}
  listener:
    type: tls
    tls: {certFile: cert.pem, keyFile: key.pem}
`, s.Port, s.Secret)
	} else {
		b.WriteString("services:\n")
		for _, f := range s.Forwards {
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&b, `- name: r%s-%d
  addr: ":%d"
  handler: {type: r%s}
  listener: {type: r%s, chain: iran}
  forwarder:
    nodes: [{name: target, addr: "%s:%d"}]
`, proto, f.Listen, f.Listen, proto, proto, s.ForwardHost, f.Target)
			}
		}
		fmt.Fprintf(&b, `chains:
- name: iran
  hops:
  - name: hop
    nodes:
    - name: iran
      addr: "%s:%d"
      connector:
        type: relay
        auth: {username: meshgate, password: %q}
      dialer:
        type: tls
        tls: {secure: true, serverName: %q, caFile: cert.pem}
`, s.RemoteIP, s.Port, s.Secret, c.ServerName)
	}
	files["gost.yaml"] = []byte(b.String())
	return Plan{Files: files, Args: []string{"-C", "gost.yaml"}}, nil
}

func renderHysteria(s Side) (Plan, error) {
	if err := needForwards(s, "hysteria2"); err != nil {
		return Plan{}, err
	}
	c, err := pinnedCertECDSA(s.Secret, "hysteria2")
	if err != nil {
		return Plan{}, err
	}
	env := []string{"HYSTERIA_DISABLE_UPDATE_CHECK=1"}
	// Salamander obfuscation makes every packet look random, so DPI that
	// blocks unknown QUIC handshakes (common in Iran) has nothing to match.
	obfs := fmt.Sprintf("obfs:\n  type: salamander\n  salamander:\n    password: %q\n", hex.EncodeToString(derive(s.Secret, "hysteria2/obfs")[:16]))
	var b strings.Builder
	b.WriteString(obfs)
	if !s.Iran() { // Kharej is the QUIC server
		fmt.Fprintf(&b, "listen: \":%d\"\ntls:\n  cert: cert.pem\n  key: key.pem\nauth:\n  type: password\n  password: %q\n", s.Port, s.Secret)
		return Plan{Files: map[string][]byte{"cert.pem": c.CertPEM, "key.pem": c.KeyPEM, "config.yaml": []byte(b.String())},
			Args: []string{"server", "-c", "config.yaml"}, Env: env}, nil
	}
	fmt.Fprintf(&b, "server: \"%s:%d\"\nauth: %q\ntls:\n  sni: %q\n  ca: ca.pem\n", s.RemoteIP, s.Port, s.Secret, c.ServerName)
	b.WriteString("tcpForwarding:\n")
	for _, f := range s.Forwards {
		fmt.Fprintf(&b, "  - listen: \"0.0.0.0:%d\"\n    remote: \"%s:%d\"\n", f.Listen, s.ForwardHost, f.Target)
	}
	b.WriteString("udpForwarding:\n")
	for _, f := range s.Forwards {
		fmt.Fprintf(&b, "  - listen: \"0.0.0.0:%d\"\n    remote: \"%s:%d\"\n    timeout: 60s\n", f.Listen, s.ForwardHost, f.Target)
	}
	return Plan{Files: map[string][]byte{"ca.pem": c.CAPEM, "config.yaml": []byte(b.String())},
		Args: []string{"client", "-c", "config.yaml"}, Env: env}, nil
}
