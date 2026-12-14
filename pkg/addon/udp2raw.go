package addon

import (
	"fmt"
	"net"
	"strconv"
)

// udp2raw (MIT): wraps UDP in fake-TCP packets (raw sockets), for links that
// throttle or drop UDP. UDP only, so it suits WireGuard, OpenVPN-UDP, games.
// Direct: Iran's clients dial the Kharej server. One forward per process
// (Plan.More), each on its own raw port Port+i with a fixed client source port,
// so the nftables exemption (Plan.RawTCP) matches exactly on both sides.
// Options go in a 0600 --conf-file: the key never appears in argv.
// Upstream publishes no checksums: pinned to the assets downloaded 2026-12-14.
func init() {
	const v = "20261129.0"
	Register(Spec{Name: "udp2raw", Title: "udp2raw (UDP inside fake TCP)", Version: v, License: "MIT", Topology: Direct,
		Assets: map[string]Asset{
			"linux/amd64": {URL: gh("wangyu-/udp2raw", v, "udp2raw_amd64.tar.gz"),
				SHA256: "78ae0506693d628083bcb0c34d1d6cf22ccc5c2dfb4a569c73aaefe6538378e8", Member: "udp2raw_amd64", Format: FormatTarGz},
			"linux/arm64": {URL: gh("wangyu-/udp2raw", v, "udp2raw_arm64.tar.gz"),
				SHA256: "404398c46831e273a306759706da68bde6687fc878a6233a879871812f04e714", Member: "udp2raw_arm64", Format: FormatTarGz},
		},
		Render: renderUdp2raw,
	})
}

func renderUdp2raw(s Side) (Plan, error) {
	if err := needForwards(s, "udp2raw"); err != nil {
		return Plan{}, err
	}
	if s.Port+len(s.Forwards)-1 > 65535 {
		return Plan{}, fmt.Errorf("udp2raw uses ports %d..%d; pick a lower tunnel port", s.Port, s.Port+len(s.Forwards)-1)
	}
	if err := forwardsOutside(s, "udp2raw", s.Port, s.Port+len(s.Forwards)-1); err != nil {
		return Plan{}, err
	}
	files := map[string][]byte{}
	var procs [][]string
	var raw []int
	for i, f := range s.Forwards {
		rawPort := s.Port + i
		raw = append(raw, rawPort)
		common := fmt.Sprintf("-k %s\n--raw-mode faketcp\n--cipher-mode aes128cbc\n--auth-mode hmac_sha1\n--log-level 3\n--disable-color\n", s.Secret)
		var conf string
		if s.Iran() {
			conf = fmt.Sprintf("-c\n-l %s\n-r %s\n--source-port %d\n",
				net.JoinHostPort("0.0.0.0", strconv.Itoa(f.Listen)), net.JoinHostPort(s.RemoteIP, strconv.Itoa(rawPort)), rawPort)
		} else {
			conf = fmt.Sprintf("-s\n-l %s\n-r %s\n",
				net.JoinHostPort("0.0.0.0", strconv.Itoa(rawPort)), net.JoinHostPort(s.ForwardHost, strconv.Itoa(f.Target)))
		}
		name := fmt.Sprintf("udp2raw-%d.conf", rawPort)
		files[name] = []byte(conf + common)
		procs = append(procs, []string{"--conf-file", name})
	}
	return Plan{Files: files, Args: procs[0], More: procs[1:], RawTCP: raw}, nil
}
