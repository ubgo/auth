package authhttp_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/ubgo/auth/authhttp"
)

// swapSet is a ProxySet whose one network can be replaced at run time.
type swapSet struct{ p atomic.Pointer[netip.Prefix] }

func (s *swapSet) Contains(ip netip.Addr) bool { return s.p.Load().Contains(ip) }

func (s *swapSet) set(cidr string) {
	p := netip.MustParsePrefix(cidr)
	s.p.Store(&p)
}

// TestTrustedProxySet: the set is asked per request, for the client address
// and the forwarded host; a change to it applies to the next request; an
// address outside it keeps its connection address however it forges the
// headers; it combines with TrustedProxies.
func TestTrustedProxySet(t *testing.T) {
	s := &swapSet{}
	s.set("192.0.2.0/24")
	opts := []authhttp.Option{authhttp.TrustedProxySet(s)}
	resolve := authhttp.ClientIPResolver(opts...)
	req := func(remote string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("X-Forwarded-Host", "public.example.com")
		return r
	}
	if got := resolve(req("192.0.2.5:443")); got != "203.0.113.7" {
		t.Fatalf("from the set: client = %q", got)
	}
	if got := authhttp.RequestOf(req("192.0.2.5:443"), opts...).Host; got != "public.example.com" {
		t.Fatalf("from the set: host = %q", got)
	}
	if got := resolve(req("[::ffff:192.0.2.5]:443")); got != "203.0.113.7" {
		t.Fatalf("a mapped address from the set: client = %q", got)
	}
	if got := resolve(req("198.51.100.1:443")); got != "198.51.100.1" {
		t.Fatalf("outside the set: client = %q", got)
	}
	if got := authhttp.RequestOf(req("198.51.100.1:443"), opts...).Host; got != "example.com" {
		t.Fatalf("outside the set: host = %q", got)
	}
	s.set("198.51.100.0/24")
	if got := resolve(req("198.51.100.1:443")); got != "203.0.113.7" {
		t.Fatalf("after the set changed: client = %q", got)
	}
	if got := resolve(req("192.0.2.5:443")); got != "192.0.2.5" {
		t.Fatalf("a network the set dropped: client = %q", got)
	}
	both := authhttp.ClientIPResolver(authhttp.TrustedProxySet(s), authhttp.TrustedProxies("10.0.0.0/8"))
	if got := both(req("10.1.1.1:443")); got != "203.0.113.7" {
		t.Fatalf("TrustedProxies beside a set: client = %q", got)
	}
	if got := both(req("198.51.100.1:443")); got != "203.0.113.7" {
		t.Fatalf("the set beside TrustedProxies: client = %q", got)
	}
	// IPv6.
	s.set("2001:db8:1::/48")
	r := req("[2001:db8:1::5]:443")
	r.Header.Set("X-Forwarded-For", "2001:db8:2::9")
	if got := resolve(r); got != "2001:db8:2::9" {
		t.Fatalf("v6: client = %q", got)
	}
}

// TestClientIPResolver_MatchesRequestOf: the resolver gives the address the
// handler records, under the same options.
func TestClientIPResolver_MatchesRequestOf(t *testing.T) {
	opts := []authhttp.Option{authhttp.TrustedProxies("10.0.0.0/8"), authhttp.ClientIPHeaders("X-Real-IP")}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.2:80"
	r.Header.Set("X-Real-IP", "203.0.113.9")
	if got, want := authhttp.ClientIPResolver(opts...)(r), authhttp.RequestOf(r, opts...).Client.IP; got != want || got != "203.0.113.9" {
		t.Fatalf("resolver %q, RequestOf %q", got, want)
	}
	if got := authhttp.ClientIPResolver()(r); got != "10.0.0.2" {
		t.Fatalf("no options: %q", got)
	}
}
