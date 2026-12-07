package auth

import (
	"errors"
	"net/netip"
	"testing"
)

// PublicAddr refuses every range a server-side fetch must not reach, the
// union the fetchers used to keep each on their own (agentauth and sso
// missed NAT64 and the reserved blocks), and accepts public unicast.
func TestPublicAddr_Ranges(t *testing.T) {
	refused := []string{
		"127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "240.0.0.1", "255.255.255.255", "224.0.0.1",
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "100::1",
		"2001::1", "2001:db8::1", "2002:a00:5::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
	}
	for _, s := range refused {
		if PublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s accepted", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "8.8.8.8", "2606:4700::6810:84e5", "::ffff:8.8.8.8"} {
		if !PublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
	if PublicAddr(netip.Addr{}) {
		t.Error("the zero address accepted")
	}
}

// DialPublicOnly refuses a non-public address after resolution and lets a
// public one through.
func TestDialPublicOnly(t *testing.T) {
	for _, a := range []string{"127.0.0.1:443", "[64:ff9b::a9fe:a9fe]:80", "169.254.169.254:80", "nonsense"} {
		if err := DialPublicOnly("tcp", a, nil); !errors.Is(err, ErrNonPublicAddress) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if err := DialPublicOnly("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("public: %v", err)
	}
}
