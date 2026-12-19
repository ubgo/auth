package apikey

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// Columns of the per-key address allowlist and the last address a key was
// used from (schema generation 3).
const (
	// ColAllowedCIDRs is the networks a key may be used from, CIDRs
	// separated by spaces, or NULL for any address.
	//ds:def id=colallowedcidrs-7kq3wx9n owner=@khanakia stability=stable
	ColAllowedCIDRs = "allowed_cidrs"
	// ColLastUsedIP is the client address of the key's last recorded use,
	// or NULL before one was recorded.
	//ds:def id=collastusedip-4vm8qk2x owner=@khanakia stability=stable
	ColLastUsedIP = "last_used_ip"
)

// Typed columns of schema generation 3.
var (
	KeyAllowedCIDRs = sqlb.Col[*string](TableKey, ColAllowedCIDRs)
	KeyLastUsedIP   = sqlb.Col[*string](TableKey, ColLastUsedIP)
)

// MaxAllowedCIDRs is the most entries one key's allowlist holds: far above
// the handful of servers a service runs on, and a bound on what a client
// can store per key. A longer list is ErrBadCIDR.
//
//ds:def id=maxallowedcidrs-9wx2kq7m owner=@khanakia stability=stable
const MaxAllowedCIDRs = 100

// Limits of the allowlist.
const (
	// cidrSeparator joins the entries in ColAllowedCIDRs; a normalised
	// CIDR holds no space.
	cidrSeparator = " "
	// maxCIDREcho is how many characters of a refused entry ErrBadCIDR's
	// message repeats, so a huge value is not echoed back whole.
	maxCIDREcho = 64
	// ipv4In6Bits is the length of the ::ffff:0:0/96 prefix an
	// IPv4-in-IPv6 range is written under.
	ipv4In6Bits = 96
)

// Refusals of the allowlist.
var (
	// ErrBadCIDR is an allowedCidrs entry that is neither a CIDR nor an
	// address, or a list longer than MaxAllowedCIDRs. The answer's message
	// names the entry (errors.Is matches this value).
	//ds:def id=errbadcidr-3nk8wq5v owner=@khanakia stability=stable
	ErrBadCIDR = auth.NewError("apikey.bad_cidr", http.StatusBadRequest, "An allowed address or range is not valid.")
	// ErrIPNotAllowed is a key used from an address outside its allowlist,
	// or from an address that is not known (no request client, or one that
	// does not parse) while the key has a list. It is always this error,
	// under DistinctErrors or not: whoever presents the key holds a valid
	// key, so the reason gives nothing away, as with a rate limit.
	//ds:def id=erripnotallowed-6xq2mv8k owner=@khanakia stability=stable
	ErrIPNotAllowed = auth.NewError("apikey.ip_not_allowed", http.StatusForbidden, "This API key cannot be used from this address.")
)

// clientIPKey carries the address WithClientIP set.
type clientIPKey struct{}

// WithClientIP sets the client address a key is checked against when the app
// verifies a key outside a transport (its own middleware calling Verify,
// VerifyFor or VerifyPermissions). It wins over the address of the request
// in ctx (auth.RequestClient), which a transport such as authhttp sets under
// its trusted-proxy rules. Pass the address the app's own proxy rules found,
// such as authhttp.ClientIPResolver's.
//
//ds:def id=withclientip-8kv3qx2n owner=@khanakia stability=stable
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// clientAddr is the address of the caller in ctx: WithClientIP's value when
// set, else the request client's. ok is false when neither is known or the
// value is no address.
func clientAddr(ctx context.Context) (netip.Addr, bool) {
	ip, set := ctx.Value(clientIPKey{}).(string)
	if !set {
		c, ok := auth.RequestClient(ctx)
		if !ok {
			return netip.Addr{}, false
		}
		ip = c.IP
	}
	return parseClientAddr(ip)
}

// parseClientAddr reads an address, with or without a port, without its
// IPv4-in-IPv6 mapping or zone.
func parseClientAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// badCIDR is ErrBadCIDR naming entry.
func badCIDR(entry string) error {
	return &auth.Error{Code: ErrBadCIDR.Code, Status: ErrBadCIDR.Status,
		Message: fmt.Sprintf("%q is not an address or an address range.", auth.TruncateRunes(entry, maxCIDREcho))}
}

// normalizeCIDRs checks and normalises an allowlist: each entry a CIDR or a
// single address (stored as /32 or /128), masked, IPv4-in-IPv6 unmapped,
// sorted and de-duplicated. An empty list is nil (any address).
func normalizeCIDRs(in []string) ([]string, error) {
	if len(in) > MaxAllowedCIDRs {
		return nil, &auth.Error{Code: ErrBadCIDR.Code, Status: ErrBadCIDR.Status,
			Message: fmt.Sprintf("A key allows at most %d addresses or ranges.", MaxAllowedCIDRs)}
	}
	out := make([]string, 0, len(in))
	for _, e := range in {
		p, ok := parseCIDR(strings.TrimSpace(e))
		if !ok {
			return nil, badCIDR(e)
		}
		out = append(out, p.String())
	}
	if len(out) == 0 {
		return nil, nil
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// parseCIDR reads one entry as a masked prefix.
func parseCIDR(s string) (netip.Prefix, bool) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < ipv4In6Bits {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-ipv4In6Bits)
	}
	return p.Masked(), true
}

// cidrColumn is the stored form of a normalised list: NULL when empty.
func cidrColumn(cidrs []string) *string {
	if len(cidrs) == 0 {
		return nil
	}
	s := strings.Join(cidrs, cidrSeparator)
	return &s
}

// splitCIDRs reads the stored form back, never nil.
func splitCIDRs(col *string) []string {
	if col == nil || *col == "" {
		return []string{}
	}
	return strings.Split(*col, cidrSeparator)
}

// checkAddress applies a key's allowlist to the caller's address ip (known
// false when there is none): nil for a key without a list, or an address
// inside it; ErrIPNotAllowed otherwise, an unknown address included (fail
// closed).
func checkAddress(cidrs []string, ip netip.Addr, known bool) error {
	if len(cidrs) == 0 {
		return nil
	}
	if !known {
		return ErrIPNotAllowed
	}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip) {
			return nil
		}
	}
	return ErrIPNotAllowed
}
