package sso

import (
	"net/netip"
	"testing"
)

// The guard on every IdP call refuses the ranges the webhook guard always
// refused: NAT64 of the metadata address, "this network", IETF
// assignments, benchmarking and reserved blocks.
func TestPublicAddr_RefusesSpecialRanges(t *testing.T) {
	for _, s := range []string{"64:ff9b::a9fe:a9fe", "0.1.2.3", "192.0.0.8", "198.18.0.1", "240.0.0.1", "2002:a00:5::1"} {
		if PublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("PublicAddr(%s) = true", s)
		}
	}
}
