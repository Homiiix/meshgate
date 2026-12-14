package addon

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

// Xray-core (MPL-2.0) VLESS reverse tunnel: Kharej dials Iran and registers
// itself through a VLESS user carrying "reverse"; Iran's "tunnel" inbounds
// route each forwarded port into that connection, and Kharej's freedom outbound
// delivers it to the service. Both default outbounds are blackhole, so neither
// side is ever an open proxy.
func init() {
	const v = "26.11.9"
	assets := map[string]Asset{
		"linux/amd64": {URL: gh("XTLS/Xray-core", "v"+v, "Xray-linux-64.zip"),
			SHA256: "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", Member: "xray", Format: FormatZip},
		"linux/arm64": {URL: gh("XTLS/Xray-core", "v"+v, "Xray-linux-arm64-v8a.zip"),
			SHA256: "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", Member: "xray", Format: FormatZip},
	}
	Register(Spec{Name: "xray", Title: "Xray VLESS + Vision + TLS (reverse)", Version: v, License: "MPL-2.0", Topology: Reverse,
		Assets: assets, Render: renderXray(false)})
	Register(Spec{Name: "xray-reality", Title: "Xray VLESS + Vision + REALITY (reverse)", Version: v, License: "MPL-2.0", Topology: Reverse,
		Assets: assets, Render: renderXray(true)})
}

type obj = map[string]any

// xrayUUID is a version-4-shaped UUID derived from the secret.
func xrayUUID(secret string) string {
	b := derive(secret, "xray/uuid")[:16]
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// realityKeys returns Xray's base64url X25519 private/public key and a short id.
func realityKeys(secret string) (priv, pub, shortID string, err error) {
	k, err := ecdh.X25519().NewPrivateKey(derive(secret, "xray/reality"))
	if err != nil {
		return "", "", "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(k.Bytes()), enc.EncodeToString(k.PublicKey().Bytes()),
		hex.EncodeToString(derive(secret, "xray/shortid")[:8]), nil
}

func renderXray(reality bool) func(Side) (Plan, error) {
	return func(s Side) (Plan, error) {
		if err := needForwards(s, "xray"); err != nil {
			return Plan{}, err
		}
		if reality && s.SNI == "" {
			return Plan{}, errors.New("xray-reality needs SNI: a TLS 1.3 website reachable from the Iran server (its handshake is borrowed)")
		}
		// Kharej's egress allowlist is by IP; a hostname would silently widen it.
		if net.ParseIP(s.ForwardHost) == nil {
			return Plan{}, fmt.Errorf("xray needs an IP address as forward host, got %q", s.ForwardHost)
		}
		id := xrayUUID(s.Secret)
		files := map[string][]byte{}
		var stream obj
		if reality {
			priv, pub, sid, err := realityKeys(s.Secret)
			if err != nil {
				return Plan{}, err
			}
			if s.Iran() {
				stream = obj{"network": "raw", "security": "reality", "realitySettings": obj{
					"target": net.JoinHostPort(s.SNI, "443"), "serverNames": []string{s.SNI}, "privateKey": priv, "shortIds": []string{sid}}}
			} else {
				stream = obj{"network": "raw", "security": "reality", "realitySettings": obj{
					"serverName": s.SNI, "fingerprint": "chrome", "password": pub, "shortId": sid}}
			}
		} else {
			c, err := pinnedCertECDSA(s.Secret, "xray")
			if err != nil {
				return Plan{}, err
			}
			if s.Iran() {
				// Absolute paths: Xray resolves relative ones against its binary's directory.
				files["cert.pem"], files["key.pem"] = c.CertPEM, c.KeyPEM
				stream = obj{"network": "raw", "security": "tls", "tlsSettings": obj{"minVersion": "1.3",
					"certificates": []obj{{"certificateFile": filepath.Join(s.Dir, "cert.pem"), "keyFile": filepath.Join(s.Dir, "key.pem")}}}}
			} else {
				stream = obj{"network": "raw", "security": "tls", "tlsSettings": obj{"minVersion": "1.3",
					"serverName": c.ServerName, "fingerprint": "chrome", "pinnedPeerCertSha256": c.SHA256}}
			}
		}

		cfg := obj{"log": obj{"loglevel": "warning"}}
		if s.Iran() {
			inbounds := []obj{{"tag": "bridge", "listen": "0.0.0.0", "port": s.Port, "protocol": "vless",
				"settings": obj{"decryption": "none", "clients": []obj{{"id": id, "flow": "xtls-rprx-vision",
					"reverse": obj{"tag": "to-kharej"}}}},
				"streamSettings": stream}}
			var tags []string
			for _, f := range s.Forwards {
				tag := fmt.Sprintf("fw-%d", f.Listen)
				tags = append(tags, tag)
				inbounds = append(inbounds, obj{"tag": tag, "listen": "0.0.0.0", "port": f.Listen, "protocol": "tunnel",
					"settings": obj{"address": s.ForwardHost, "port": f.Target, "network": "tcp,udp"}})
			}
			cfg["inbounds"] = inbounds
			cfg["routing"] = obj{"rules": []obj{{"inboundTag": tags, "outboundTag": "to-kharej"}}}
			cfg["outbounds"] = []obj{{"tag": "block", "protocol": "blackhole"}}
		} else {
			var ports []string
			for _, f := range s.Forwards {
				ports = append(ports, fmt.Sprint(f.Target))
			}
			allow := obj{"action": "allow", "network": "tcp,udp", "port": strings.Join(ports, ","), "ip": []string{s.ForwardHost}}
			cfg["routing"] = obj{"rules": []obj{{"inboundTag": []string{"from-iran"}, "outboundTag": "service"}}}
			cfg["outbounds"] = []obj{
				{"tag": "block", "protocol": "blackhole"},
				{"tag": "service", "protocol": "freedom", "settings": obj{"finalRules": []obj{allow, {"action": "block"}}}},
				{"tag": "bridge", "protocol": "vless", "settings": obj{"address": s.RemoteIP, "port": s.Port, "id": id,
					"flow": "xtls-rprx-vision", "encryption": "none", "reverse": obj{"tag": "from-iran"}},
					"streamSettings": stream},
			}
		}
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return Plan{}, err
		}
		files["config.json"] = b
		return Plan{Files: files, Args: []string{"run", "-c", "config.json"}}, nil
	}
}
