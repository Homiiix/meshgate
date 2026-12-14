package catalog

// UsesVNI reports whether the method identifies its tunnel by a VXLAN/GENEVE
// network identifier (derived from the shared secret, identical on both sides).
func UsesVNI(method string) bool {
	switch method {
	case "vxlan", "geneve", "vxlan6", "geneve6":
		return true
	}
	return false
}

// UsesIPsec reports whether the method needs kernel IPsec SAs in its env file.
func UsesIPsec(method string) bool {
	switch method {
	case "xfrm-ipsec", "vti", "vti6":
		return true
	}
	return false
}
