package agentauth

import (
	"net/netip"
	"testing"
)

// The JWKS guard refuses the ranges the webhook guard always refused:
// NAT64 of the metadata address, "this network", IETF assignments,
// benchmarking and reserved blocks, at registration and at the dial.
func TestJWKSGuard_RefusesSpecialRanges(t *testing.T) {
	for _, s := range []string{"64:ff9b::a9fe:a9fe", "0.1.2.3", "192.0.0.8", "198.18.0.1", "240.0.0.1", "2002:a00:5::1"} {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("publicAddr(%s) = true", s)
		}
		host := s
		if netip.MustParseAddr(s).Is6() {
			host = "[" + s + "]"
		}
		if validJWKSURL("https://" + host + "/jwks.json") {
			t.Errorf("validJWKSURL accepted %s", s)
		}
		if refusePrivate(host+":443") == nil {
			t.Errorf("the dial guard accepted %s", s)
		}
	}
}
