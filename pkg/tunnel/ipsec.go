package tunnel

import (
	"net"
	"os"
	"path/filepath"
	"time"

	"meshgate/pkg/catalog"
)

// Setting up or removing xfrm-ipsec or vti deletes the policy that encrypts GRE
// between the two addresses, whichever tunnel it belongs to (ipsec_down in
// meshgate-kernel). Another xfrm-ipsec tunnel would go on in plain GRE.

// ipsecLockWait is how long a change waits for another one to finish.
const ipsecLockWait = 30 * time.Second

// lockIPsec keeps every MeshGate process on this server from saving a tunnel
// that uses IPsec until unlock. Who looks for such tunnels under the lock and
// then removes one knows that no other appears in between.
func lockIPsec(storeDir string) (unlock func(), err error) {
	dir := EnvDir(storeDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(ipsecLockWait); ; time.Sleep(50 * time.Millisecond) {
		unlock, err = lockFile(filepath.Join(dir, ".ipsec.lock"))
		if err != errBusy || time.Now().After(deadline) {
			return unlock, err
		}
	}
}

func usesIPsec(tc catalog.TunnelConfig) bool {
	return catalog.UsesIPsec(tc.Method) || catalog.UsesIPsec(tc.BackupMethod)
}

// LosesIPsec names a tunnel whose encryption removing tc would delete; "" if
// there is none. A stopped tunnel counts, and so does an automatic backup:
// either may start at any time.
func LosesIPsec(tc catalog.TunnelConfig, all []catalog.TunnelConfig) string {
	if !usesIPsec(tc) {
		return ""
	}
	for _, o := range all {
		if o.Name != tc.Name && (o.Method == "xfrm-ipsec" || o.BackupMethod == "xfrm-ipsec") && samePeer(tc, o) {
			return o.Name
		}
	}
	return ""
}

// samePeer reports whether two tunnels may go to the same address. One that is
// not known counts as the same.
func samePeer(a, b catalog.TunnelConfig) bool {
	for i := range a.PathCount() {
		for j := range b.PathCount() {
			_, x := a.PathIPs(i)
			_, y := b.PathIPs(j)
			p, q := net.ParseIP(x), net.ParseIP(y)
			if p == nil || q == nil || p.IsUnspecified() || q.IsUnspecified() || p.Equal(q) {
				return true
			}
		}
	}
	return false
}
