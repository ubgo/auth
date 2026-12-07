package auth

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// The one SSRF address guard every fetcher of the library and its plugins
// uses: webhook delivery, back-channel logout, JWKS, CIMD and discovery
// documents, SAML metadata. A URL one of them fetches is often chosen by
// someone outside the app (a client's registration, a host's key URL, an
// IdP's metadata), and the request leaves from inside the app's network, so
// without a guard "https://169.254.169.254/latest/meta-data/" or
// "http://10.0.0.5:6379" is a way to make the app talk to its own
// infrastructure. One list, so a range added for one fetcher (NAT64 that
// maps to the metadata address, a reserved block) protects all of them.

// nonPublicPrefixes are the special-purpose ranges (RFC 6890 and its
// updates) netip's own predicates do not cover.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT, often internal
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and the broadcast address
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64: maps to any IPv4, private included
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments (Teredo among them)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4: embeds any IPv4, private included
}

// PublicAddr reports whether ip is a public unicast address a server-side
// fetch may reach: not loopback, private (RFC 1918, fc00::/7), link-local
// (169.254.0.0/16, which holds the cloud metadata address, and fe80::/10),
// multicast, unspecified, carrier-grade NAT, NAT64 or 6to4 (which embed any
// IPv4 address), or another special-purpose range. An IPv4 address written
// as IPv6 (::ffff:10.0.0.1) is judged as the IPv4 one.
//
//ds:def id=core-publicaddr-3vk8qm2n owner=@khanakia stability=stable
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() || ip.IsLinkLocalMulticast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ErrNonPublicAddress is what DialPublicOnly answers for an address that is
// not PublicAddr; the wrapped error names the address.
var ErrNonPublicAddress = errors.New("auth: refused to connect to a non-public address")

// DialPublicOnly is a net.Dialer Control hook that refuses every address
// PublicAddr refuses. It runs after DNS resolution with the address about
// to be connected, so a name that resolves to 169.254.169.254, or flips to
// 127.0.0.1 between a check and the connect (DNS rebinding), is refused at
// the connect. A client using it should also refuse redirects and use no
// proxy from the environment (a proxy would be the address dialled).
//
//ds:def id=core-dialpubliconly-8nw2kq5t owner=@khanakia stability=stable
func DialPublicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrNonPublicAddress, address)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !PublicAddr(ip) {
		return fmt.Errorf("%w: %s", ErrNonPublicAddress, host)
	}
	return nil
}
