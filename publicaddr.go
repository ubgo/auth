package auth

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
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

// ErrUnguardableTransport is what PublicOnlyClient answers for a client whose
// transport it cannot guard: a RoundTripper other than *http.Transport (the
// dial is out of its reach), or an *http.Transport with DialTLSContext or
// DialTLS set (an https connection would be made without its dialer).
var ErrUnguardableTransport = errors.New("auth: the client's transport cannot be guarded: give an *http.Transport without its own TLS dialer, or none")

// publicDialTimeout and publicDialKeepAlive are the guarded dialer's
// settings, the ones http.DefaultTransport uses.
const (
	publicDialTimeout   = 30 * time.Second
	publicDialKeepAlive = 30 * time.Second
)

// PublicOnlyClient returns a copy of hc whose every connection is checked by
// DialPublicOnly after DNS resolution, so the client reaches public
// addresses only: a host that names or resolves to loopback, a private
// range, the cloud metadata address 169.254.169.254 or any other address
// PublicAddr refuses fails at the connect with ErrNonPublicAddress, before a
// byte is sent, on every connection (a name that changes its answer, DNS
// rebinding, included) and on every redirect hop the client follows. The
// copy takes no proxy from the environment (the proxy would be the address
// dialled). hc's timeout, redirect policy, cookie jar and TLS settings are
// kept; hc itself is never changed. A nil hc is a zero client (no timeout:
// set one on the result).
//
// The transport is a clone of hc's *http.Transport, or of
// http.DefaultTransport when it has none, with its DialContext replaced. A
// client whose transport is another RoundTripper, or sets its own TLS
// dialer, cannot be guarded and gets ErrUnguardableTransport.
//
//ds:def id=core-publiconlyclient-7kq2wn5m owner=@khanakia stability=stable
func PublicOnlyClient(hc *http.Client) (*http.Client, error) {
	c := http.Client{}
	if hc != nil {
		c = *hc
	}
	var tr *http.Transport
	switch t := c.Transport.(type) {
	case nil:
		tr = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		if t.DialTLSContext != nil || t.DialTLS != nil { //nolint:staticcheck // DialTLS is deprecated but still honoured by net/http
			return nil, ErrUnguardableTransport
		}
		tr = t.Clone()
	default:
		return nil, fmt.Errorf("%w (%T)", ErrUnguardableTransport, c.Transport)
	}
	tr.Proxy = nil
	tr.Dial = nil //nolint:staticcheck // cleared so only the guarded DialContext is used
	tr.DialContext = (&net.Dialer{Timeout: publicDialTimeout, KeepAlive: publicDialKeepAlive, Control: DialPublicOnly}).DialContext
	c.Transport = tr
	return &c, nil
}
