package control

import (
	"crypto/ed25519"
	"strconv"
	"time"
)

// Add-on downloads from the hub mirror are authorized per request: the node
// signs (node id, asset hash, unix time). The hub accepts signatures from
// enrolled nodes within FetchSkew of its clock.
const FetchSkew = 5 * time.Minute

// UpdateBundleTag is the signed-fetch tag a node uses to download the hub's
// MeshGate update bundle (the same node signature as add-on mirror fetches).
const UpdateBundleTag = "meshgate-update-bundle"

func fetchBytes(node, sha string, unix int64) []byte {
	return []byte("meshgate/fetch/v1\x00" + node + "\x00" + sha + "\x00" + strconv.FormatInt(unix, 10))
}

func SignFetch(priv ed25519.PrivateKey, node, sha string, unix int64) []byte {
	return ed25519.Sign(priv, fetchBytes(node, sha, unix))
}

func VerifyFetch(pub ed25519.PublicKey, node, sha string, unix int64, sig []byte, now time.Time) bool {
	d := now.Sub(time.Unix(unix, 0))
	if d > FetchSkew || d < -FetchSkew {
		return false
	}
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(pub, fetchBytes(node, sha, unix), sig)
}
