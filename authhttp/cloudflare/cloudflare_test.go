package cloudflare_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/authhttp/cloudflare"
)

// Addresses used below: edgeV4 and edgeV6 lie in Cloudflare's embedded
// ranges; the others are documentation addresses no Cloudflare range holds.
const (
	edgeV4    = "173.245.48.10"
	edgeV6    = "2606:4700::1"
	visitorV4 = "203.0.113.7"
	visitorV6 = "2001:db8::7"
	forged    = "198.51.100.66"
	localHost = "127.0.0.1"
)

// request is a GET from remote with headers set.
func request(remote string, headers map[string][]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for k, vs := range headers {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	return r
}

func hostPort(ip string) string {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), 443).String()
}

// TestOptions_DirectFromCloudflare: with the app reached by Cloudflare
// directly, CF-Connecting-IP is believed from a Cloudflare address (IPv4 and
// IPv6) and ignored from any other, which then is the client itself.
func TestOptions_DirectFromCloudflare(t *testing.T) {
	resolve := authhttp.ClientIPResolver(cloudflare.New().Options()...)
	cases := []struct {
		name, remote, header, want string
	}{
		{"cloudflare v4 passes the visitor", edgeV4, visitorV4, visitorV4},
		{"cloudflare v6 passes a v6 visitor", edgeV6, visitorV6, visitorV6},
		{"a direct client's forged header is ignored", visitorV4, forged, visitorV4},
		{"a direct v6 client's forged header is ignored", visitorV6, forged, visitorV6},
		{"cloudflare with a header that is no address", edgeV4, "not-an-ip", edgeV4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := request(hostPort(c.remote), map[string][]string{cloudflare.HeaderConnectingIP: {c.header}})
			if got := resolve(r); got != c.want {
				t.Fatalf("client = %q, want %q", got, c.want)
			}
		})
	}
}

// TestClientIP_BehindLocalProxy: client, Cloudflare, a local proxy, the
// app. The edge is the hop the local proxy appended; a forged
// CF-Connecting-IP from a non-Cloudflare edge is ignored, and a forged
// X-Forwarded-For entry left of the real hop is never used.
func TestClientIP_BehindLocalProxy(t *testing.T) {
	resolve := authhttp.ClientIPResolver(cloudflare.New().Options(localHost)...)
	cases := []struct {
		name string
		xff  []string
		cf   string
		want string
	}{
		{"through cloudflare", []string{edgeV4}, visitorV4, visitorV4},
		{"through cloudflare, v6 edge", []string{edgeV6}, visitorV6, visitorV6},
		{"straight to the local proxy with a forged header", []string{visitorV4}, forged, visitorV4},
		{"a forged cloudflare entry left of the real hop", []string{edgeV4 + ", " + visitorV4}, forged, visitorV4},
		{"a forged entry left of cloudflare is not read", []string{forged + ", " + edgeV4}, visitorV4, visitorV4},
		{"two header lines, the last hop wins", []string{forged, edgeV4}, visitorV4, visitorV4},
		{"no forwarded hop: the local proxy itself", nil, forged, localHost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := request(hostPort(localHost), map[string][]string{"X-Forwarded-For": c.xff, cloudflare.HeaderConnectingIP: {c.cf}})
			if got := resolve(r); got != c.want {
				t.Fatalf("client = %q, want %q", got, c.want)
			}
		})
	}
	// A visitor reaching the app itself, around the local proxy, with
	// forged headers is seen at its own address.
	r := request(hostPort(visitorV4), map[string][]string{"X-Forwarded-For": {edgeV4}, cloudflare.HeaderConnectingIP: {forged}})
	if got := resolve(r); got != visitorV4 {
		t.Fatalf("around the local proxy: client = %q, want %q", got, visitorV4)
	}
}

// TestClientIP_ChainedLocalProxies: two local hops are both skipped.
func TestClientIP_ChainedLocalProxies(t *testing.T) {
	f := cloudflare.ClientIP(cloudflare.New(), "127.0.0.1", "10.0.0.0/8")
	r := request(hostPort(localHost), map[string][]string{"X-Forwarded-For": {forged + ", " + edgeV4 + ", 10.1.2.3"}, cloudflare.HeaderConnectingIP: {visitorV4}})
	if got := f(r); got != visitorV4 {
		t.Fatalf("client = %q, want %q", got, visitorV4)
	}
}

// listServer serves the v4 and v6 lists from the bodies it holds.
func listServer(t *testing.T, v4, v6 *atomic.Value, status *atomic.Int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	serve := func(v *atomic.Value) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if s := status.Load(); s != 0 {
				w.WriteHeader(int(s))
				return
			}
			_, _ = fmt.Fprint(w, v.Load().(string))
		}
	}
	mux.HandleFunc("/ips-v4", serve(v4))
	mux.HandleFunc("/ips-v6", serve(v6))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestRefresh_ReplacesAndKeeps: a refresh replaces the set; an empty, bad
// or failing answer keeps the one in use.
func TestRefresh_ReplacesAndKeeps(t *testing.T) {
	var v4, v6 atomic.Value
	var status atomic.Int32
	v4.Store("# test list\n203.0.113.0/24\n")
	v6.Store("2001:db8::/32\n")
	srv := listServer(t, &v4, &v6, &status)
	cf := cloudflare.New(cloudflare.WithURLs(srv.URL+"/ips-v4", srv.URL+"/ips-v6"), cloudflare.WithHTTPClient(srv.Client()))
	in := func(ip string) bool { return cf.Contains(netip.MustParseAddr(ip)) }
	if !in(edgeV4) || in(visitorV4) {
		t.Fatal("New does not start from the embedded ranges")
	}
	ctx := context.Background()
	if err := cf.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if in(edgeV4) || !in(visitorV4) || !in(visitorV6) || !in("::ffff:"+visitorV4) {
		t.Fatalf("after Refresh the set is %v", cf.Ranges())
	}
	want := cf.Ranges()
	bad := []struct {
		name, v4 string
		status   int32
		err      error
	}{
		{"empty list", "\n# nothing\n", 0, cloudflare.ErrEmptyList},
		{"unparseable line", "203.0.113.0/24\n<html>\n", 0, cloudflare.ErrBadRange},
		{"server error", "", http.StatusBadGateway, nil},
	}
	for _, b := range bad {
		v4.Store(b.v4)
		status.Store(b.status)
		err := cf.Refresh(ctx)
		if err == nil || (b.err != nil && !errors.Is(err, b.err)) {
			t.Fatalf("%s: Refresh = %v, want %v", b.name, err, b.err)
		}
		if got := cf.Ranges(); !slices.Equal(got, want) {
			t.Fatalf("%s: the set changed to %v", b.name, got)
		}
	}
	// A refused refresh keeps the old set in use by the resolver too.
	resolve := authhttp.ClientIPResolver(cf.Options()...)
	r := request(hostPort(visitorV4), map[string][]string{cloudflare.HeaderConnectingIP: {forged}})
	if got := resolve(r); got != forged {
		t.Fatalf("a range from the refreshed set: client = %q, want %q", got, forged)
	}
}

// TestSet: Set replaces the set and refuses a bad or empty list.
func TestSet(t *testing.T) {
	cf := cloudflare.New()
	if err := cf.Set([]string{"198.51.100.1", "2001:db8::/48"}); err != nil {
		t.Fatal(err)
	}
	if got := cf.Ranges(); !slices.Equal(got, []string{"198.51.100.1/32", "2001:db8::/48"}) {
		t.Fatalf("Ranges = %v", got)
	}
	if err := cf.Set(nil); !errors.Is(err, cloudflare.ErrEmptyList) {
		t.Fatalf("Set(nil) = %v", err)
	}
	if err := cf.Set([]string{"nope"}); !errors.Is(err, cloudflare.ErrBadRange) {
		t.Fatalf("Set(bad) = %v", err)
	}
	if len(cf.Ranges()) != 2 {
		t.Fatal("a refused Set changed the set")
	}
	if len(cloudflare.DefaultRanges()) == 0 {
		t.Fatal("no default ranges")
	}
}

// TestRun_RefreshesUntilDone: Run refreshes at once and returns when its
// context ends.
func TestRun_RefreshesUntilDone(t *testing.T) {
	var v4, v6 atomic.Value
	var status atomic.Int32
	v4.Store("203.0.113.0/24\n")
	v6.Store("2001:db8::/32\n")
	srv := listServer(t, &v4, &v6, &status)
	cf := cloudflare.New(cloudflare.WithURLs(srv.URL+"/ips-v4", srv.URL+"/ips-v6"), cloudflare.WithLogger(nil), cloudflare.WithHTTPClient(nil), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cf.Run(ctx, 0); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !cf.Contains(netip.MustParseAddr(visitorV4)) {
		if time.Now().After(deadline) {
			t.Fatal("Run did not refresh")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
}

// TestOptions_BadLocalProxyPanics: a local proxy that does not parse stops
// the start-up, like authhttp.TrustedProxies.
func TestOptions_BadLocalProxyPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	cloudflare.New().Options("not-a-network")
}
