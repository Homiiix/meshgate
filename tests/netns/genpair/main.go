// genpair builds a real Iran/Kharej tunnel pair for the netns test matrix with
// the production code path the hub uses: Save on the Iran store, encode the
// setup link, Import it on the Kharej store. It writes
// <dir>/{iran,kharej}/tunnels/t1.env and prints shell assignments for the
// probe (engine needed, tunnel addresses).
//
// Test-only: it bypasses the "Legacy" creation gate on purpose so hidden
// methods can be re-validated before they are offered again.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"meshgate/pkg/addon"
	"meshgate/pkg/catalog"
	"meshgate/pkg/tunnel"
)

func main() {
	method := flag.String("method", "gre", "tunnel method")
	dir := flag.String("dir", "", "work directory")
	iranIP := flag.String("iran", "192.0.2.1", "Iran underlay address")
	kharejIP := flag.String("kharej", "192.0.2.2", "Kharej underlay address")
	reverse := flag.Bool("reverse", false, "reverse (frp+) mode")
	list := flag.Bool("list", false, "print every method that creates a tunnel interface, then exit")
	ports := flag.String("ports", "", "forwarded ports for L4/add-on methods, e.g. \"2053=8443 443\"")
	sni := flag.String("sni", "", "SNI for methods that take one (xray-reality)")
	greKeyed := flag.Bool("gre-keyed", false, "key a plain GRE as when another keyless GRE joins the same servers")
	pin := flag.Bool("pin", false, "keep the tunnel to exactly the two underlay addresses")
	portIP := flag.String("port-ip", "", "offer the forwarded ports on this Iran address only")
	listPin := flag.Bool("list-pin", false, "print every method that can be pinned and forwards IPv4 ports, then exit")
	profile := flag.String("profile", "", "performance profile")
	prefetch := flag.Bool("prefetch", false, "download and verify add-on binaries into each side's store (needs internet)")
	flag.Parse()
	if *list {
		for _, m := range catalog.Methods {
			if !m.L4() {
				fmt.Println(m.Name)
			}
		}
		return
	}
	if *listPin {
		for _, m := range catalog.Methods {
			if catalog.PinsIPs(m.Name) && !tunnel.IPv6Only(m.Name) {
				fmt.Println(m.Name)
			}
		}
		return
	}
	if *dir == "" {
		fail(fmt.Errorf("-dir required"))
	}
	m, ok := catalog.LookupMethod(*method)
	if !ok {
		fail(fmt.Errorf("unknown method %q", *method))
	}
	iranDir, kharejDir := filepath.Join(*dir, "iran"), filepath.Join(*dir, "kharej")
	for _, d := range []string{iranDir, kharejDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			fail(err)
		}
	}
	ist, err := catalog.LoadStore(iranDir)
	if err != nil {
		fail(err)
	}
	tc := catalog.TunnelConfig{Name: "t1", Role: "iran", Method: m.Name, LocalIP: *iranIP, RemoteIP: *kharejIP, MTU: 1400, Reverse: *reverse,
		Ports: strings.Fields(*ports), SNI: *sni, GREKeyed: *greKeyed, PinIPs: *pin, PortIP: *portIP, Profile: *profile}
	if err := tunnel.Save(ist, &tc); err != nil {
		fail(fmt.Errorf("iran save: %w", err))
	}
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		fail(err)
	}
	kc, err := catalog.DecodeSetupLink(link)
	if err != nil {
		fail(fmt.Errorf("decode link: %w", err))
	}
	kc.LocalIP, kc.RemoteIP = *kharejIP, *iranIP
	kst, err := catalog.LoadStore(kharejDir)
	if err != nil {
		fail(err)
	}
	if err := tunnel.Import(kst, &kc); err != nil {
		fail(fmt.Errorf("kharej import: %w", err))
	}
	if *prefetch && m.Addon() {
		for _, side := range []struct{ dir, role string }{{iranDir, "iran"}, {kharejDir, "kharej"}} {
			spec, _ := addon.Lookup(m.Name)
			a, err := spec.AssetFor(runtime.GOOS, runtime.GOARCH, side.role)
			if err != nil {
				fail(err)
			}
			if _, err := addon.Ensure(context.Background(), filepath.Join(side.dir, "addons", "bin"), a, nil); err != nil {
				fail(fmt.Errorf("prefetch %s: %w", side.role, err))
			}
		}
	}
	engine := 0
	if m.Userspace || ((tc.Reverse || tc.Carrier) && m.Name != "wireguard") {
		engine = 1
	}
	// Probe target: IPv4 inside when the method carries it, else the IPv6 carrier.
	fmt.Printf("ENGINE=%d\nIRAN_TUN=%s\nKHAREJ_TUN=%s\nIRAN_TUN6=%s\nKHAREJ_TUN6=%s\n",
		engine, tc.TunLocal4, kc.TunLocal4, tc.CarrierLocal6, kc.CarrierLocal6)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "genpair:", err)
	os.Exit(1)
}
