package authui

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/ubgo/auth/plugin/magiclink"
)

// TestRender_PagesAreNotCachedOrFramed: every page goes through render,
// and render marks it no-store and X-Frame-Options DENY beside its CSP. The
// settings page lists one person's sessions with their addresses and the
// reset page holds a reset token in a hidden field: neither may be served
// again from a shared cache or the back/forward cache on a shared computer,
// nor framed by another site. A form shown again with its error is a
// rendered page too.
func TestRender_PagesAreNotCachedOrFramed(t *testing.T) {
	h := Handler(uiAuth(t, nil, uiEmail(), uiPassword(), magiclink.New()))
	check := func(what string, hd http.Header) {
		t.Helper()
		if hd.Get(headerCacheControl) != "no-store" || hd.Get(headerFrameOptions) != "DENY" || hd.Get(headerCSP) != pageCSP {
			t.Errorf("%s: Cache-Control %q, X-Frame-Options %q, CSP %q", what, hd.Get(headerCacheControl), hd.Get(headerFrameOptions), hd.Get(headerCSP))
		}
	}
	for _, path := range []string{PathLogin, PathSignup, PathForgot, PathReset + "?token=t-1", PathVerify + "?token=t-2", PathMagic + "?token=t-3", PathTwoFactor + "?token=t4"} {
		check("GET "+path, serve(h, http.MethodGet, path, nil).Header())
	}
	rec := serve(h, http.MethodPost, PathLogin, url.Values{fieldIdentifier: {"a@example.com"}, fieldPassword: {"wrong"}})
	check("POST "+PathLogin, rec.Header())
}
