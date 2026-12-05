package oauthdev

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth/plugin/oauth"
)

// TestMount_PagesAndRedirectURIFollow: with Mount and AuthPrefix the
// provider's authorize and token URLs, the public request shapes, the pages
// served and the one redirect URI accepted all move to the given paths;
// without them everything stays where it was (Path is PathPrefix).
func TestMount_PagesAndRedirectURIFollow(t *testing.T) {
	plain, err := New(testBase, Development(true))
	if err != nil {
		t.Fatal(err)
	}
	if plain.Path() != PathPrefix || plain.RedirectURI() != testBase+oauth.DefaultMountPrefix+"/oauth/dev/callback" {
		t.Fatalf("defaults: path %q, redirect URI %q", plain.Path(), plain.RedirectURI())
	}

	i, err := New(testBase, Development(true), Mount("/-/dev/oauth"), AuthPrefix("/-/auth"), BackendURL("http://127.0.0.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	if i.Path() != "/-/dev/oauth" {
		t.Fatalf("path = %q", i.Path())
	}
	p := i.Provider().(*oauth.OAuth2)
	if p.AuthURL != testBase+"/-/dev/oauth/authorize" || p.TokenURL != "http://127.0.0.1:8080/-/dev/oauth/token" {
		t.Fatalf("URLs = %s %s", p.AuthURL, p.TokenURL)
	}
	redirect := testBase + "/-/auth/oauth/dev/callback"
	if i.RedirectURI() != redirect {
		t.Fatalf("redirect URI = %s", i.RedirectURI())
	}
	want := []string{"GET /-/dev/oauth/authorize", "GET /-/dev/oauth/approve", "POST /-/dev/oauth/token"}
	for n, pub := range i.Public() {
		if pub.Pattern != want[n] {
			t.Fatalf("public entry %d = %+v, want %s", n, pub, want[n])
		}
	}

	get := func(target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		i.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		return rec
	}
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "state": {"s1"}}
	if rec := get("/-/dev/oauth/authorize?" + q.Encode()); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-persona="alice"`) {
		t.Fatalf("authorize at the mount = %d %s", rec.Code, rec.Body.String())
	}
	q.Set("persona", "alice")
	rec := get("/-/dev/oauth/approve?" + q.Encode())
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || !strings.HasPrefix(loc, redirect+"?") {
		t.Fatalf("approve at the mount = %d %q", rec.Code, loc)
	}
	// The old places answer nothing, and the default callback is not
	// accepted any more.
	if rec := get("/dev/oauth/authorize?" + q.Encode()); rec.Code != http.StatusNotFound {
		t.Fatalf("the default path still serves: %d", rec.Code)
	}
	q.Set("redirect_uri", testBase+"/auth/oauth/dev/callback")
	if rec := get("/-/dev/oauth/authorize?" + q.Encode()); rec.Code != http.StatusBadRequest {
		t.Fatalf("the default callback was accepted at another mount: %d", rec.Code)
	}
}

// TestMount_Refusals: a Mount path or an AuthPrefix that is no plain path
// starting with "/" and not ending with one is refused with ErrPath, naming
// the option.
func TestMount_Refusals(t *testing.T) {
	for _, bad := range []string{"", "/", "dev/oauth", "/dev/oauth/", "/dev?x", "/dev#x", "/dev oauth", "/dev\toauth"} {
		if i, err := New(testBase, Development(true), Mount(bad)); !errors.Is(err, ErrPath) || i != nil || !strings.Contains(err.Error(), "oauthdev.Mount") {
			t.Errorf("Mount(%q): %v %v, want ErrPath naming the option", bad, i, err)
		}
		if i, err := New(testBase, Development(true), AuthPrefix(bad)); !errors.Is(err, ErrPath) || i != nil || !strings.Contains(err.Error(), "oauthdev.AuthPrefix") {
			t.Errorf("AuthPrefix(%q): %v %v, want ErrPath naming the option", bad, i, err)
		}
	}
}
