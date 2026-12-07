package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
)

// TestSSRF_InternalAddressesAreRefused: every URL that reaches the app's own
// network is refused before a byte is sent, whether it names the address,
// writes an IPv4 address as IPv6 or NAT64, or is a name that resolves to
// loopback. The server below would answer if anything reached it.
//
//ds:def id=testssrfguard-internaladdressesarerefused-5nw8kq2v owner=@khanakia stability=stable
func TestSSRF_InternalAddressesAreRefused(t *testing.T) {
	reached := false
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	t.Cleanup(local.Close)
	_, localPort, _ := strings.Cut(strings.TrimPrefix(local.URL, "http://"), ":")

	client := newPublicClient()
	for _, u := range []string{
		local.URL,                       // 127.0.0.1
		"http://localhost:" + localPort, // a name that resolves to loopback
		"http://169.254.169.254/latest/meta-data/",     // the cloud metadata address
		"http://10.0.0.5:6379/",                        // a private service
		"http://[::ffff:10.0.0.5]/",                    // the same, written as IPv6
		"http://[64:ff9b::a9fe:a9fe]/latest/meta-data", // NAT64 to 169.254.169.254
		"http://100.64.0.1/",                           // carrier-grade NAT
		"http://[fd00::1]/",                            // IPv6 unique local
	} {
		_, err := fetchPicture(context.Background(), client, u)
		if !errors.Is(err, auth.ErrNonPublicAddress) {
			t.Errorf("%s: %v, want auth.ErrNonPublicAddress", u, err)
		}
	}
	if reached {
		t.Fatal("a refused fetch reached the local server")
	}
}

// TestSSRF_PublicAddr: the one list, as a function, for an app that checks
// an address it already has (a URL typed into a settings form, before it is
// saved). A check at save time is a convenience; the dial guard is the
// defence, since a name can resolve anywhere later.
//
//ds:def id=testssrfguard-publicaddr-2kv9wm4q owner=@khanakia stability=stable
func TestSSRF_PublicAddr(t *testing.T) {
	for addr, public := range map[string]bool{
		"93.184.215.14":      true,
		"2606:4700::6810":    true,
		"127.0.0.1":          false,
		"10.1.2.3":           false,
		"192.168.1.1":        false,
		"169.254.169.254":    false,
		"::1":                false,
		"::ffff:10.0.0.5":    false,
		"64:ff9b::a9fe:a9fe": false,
		"2002:a00:5::1":      false, // 6to4 embedding 10.0.0.5
	} {
		if got := auth.PublicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("PublicAddr(%s) = %v, want %v", addr, got, public)
		}
	}
	if err := auth.DialPublicOnly("tcp", "93.184.215.14:443", nil); err != nil {
		t.Fatalf("a public address must pass the dial guard: %v", err)
	}
}

// TestSSRF_RedirectsAndSizeAreBounded: with the address check off (the
// development client), a redirect is still refused and an answer over the
// cap is not read.
//
//ds:def id=testssrfguard-redirectsandsize-7qm4wn3k owner=@khanakia stability=stable
func TestSSRF_RedirectsAndSizeAreBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/huge":
			_, _ = w.Write(make([]byte, maxPictureBytes+1))
		default:
			_, _ = w.Write([]byte("picture"))
		}
	}))
	t.Cleanup(srv.Close)
	dev := newDevClient()

	if _, err := fetchPicture(context.Background(), dev, srv.URL+"/moved"); !errors.Is(err, errRedirect) {
		t.Errorf("redirect: %v, want errRedirect", err)
	}
	if _, err := fetchPicture(context.Background(), dev, srv.URL+"/huge"); !errors.Is(err, errTooLarge) {
		t.Errorf("huge: %v, want errTooLarge", err)
	}
	if _, err := fetchPicture(context.Background(), dev, "file:///etc/passwd"); !errors.Is(err, errScheme) {
		t.Errorf("file URL: %v, want errScheme", err)
	}
	if body, err := fetchPicture(context.Background(), dev, srv.URL+"/"); err != nil || string(body) != "picture" {
		t.Fatalf("the development client = %q, %v", body, err)
	}
}

// TestSSRF_TheRouteAnswersOneMessage: the app's route refuses an internal
// URL with the same answer as any failed fetch.
func TestSSRF_TheRouteAnswersOneMessage(t *testing.T) {
	e := authtest.New(t, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin { return plugins(e.Mail) }))
	b := e.Browser(newHandler(e.Auth, newPublicClient()))
	b.Post("/auth/password/sign-up", map[string]string{"identifier": "alice@example.com", "password": "correct horse battery"}).Expect(http.StatusOK)

	internal := b.Post("/picture-from-url", map[string]string{"url": "http://169.254.169.254/latest/meta-data/"}).Expect(http.StatusBadRequest)
	missing := b.Post("/picture-from-url", map[string]string{"url": "ftp://example.com/a.png"}).Expect(http.StatusBadRequest)
	if string(internal.Body) != string(missing.Body) {
		t.Fatalf("the answers differ: %q and %q", internal.Body, missing.Body)
	}
}
