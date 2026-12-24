package catalog

import (
	"fmt"
	"strings"
)

// removedMethods ran a closed-source build of Backhaul that MeshGate may not
// distribute; 2.14.0 removed them. A tunnel saved by an older version can
// still name one: it no longer starts, but can be listed, edited and removed.
var removedMethods = map[string]bool{
	"backhaul-anytls": true, "backhaul-xtcpmux": true, "backhaul-xwsmux": true, "backhaul-tun": true,
	"backhaul-ipx-icmp": true, "backhaul-ipx-ipip": true, "backhaul-ipx-udp": true,
	"backhaul-ipx-tcp": true, "backhaul-ipx-gre": true, "backhaul-ipx-bip": true,
}

// RemovedMethod reports whether an older version offered the method. All of
// them were add-ons run by the engine.
func RemovedMethod(name string) bool {
	return removedMethods[strings.ToLower(strings.TrimSpace(name))]
}

// UnknownMethodError is the error for a method LookupMethod does not find.
func UnknownMethodError(name string) error {
	if RemovedMethod(name) {
		return fmt.Errorf("method %q was removed in MeshGate 2.14.0; choose another one, for example backhaul-wssmux", name)
	}
	return fmt.Errorf("unknown method %q", name)
}
