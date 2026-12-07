package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestParseOwnedDomains: entries are cleaned the way an operator writes
// them (case, spaces, a leading "@", a trailing dot, commas, repeats) and
// anything that is not a plain ASCII host name is refused, naming it, so a
// domain that could never match an address never leaves that domain
// unchecked.
func TestParseOwnedDomains(t *testing.T) {
	got, err := ParseOwnedDomains(" Example.COM ", "@example.org.", "example.com,  eu.example.com ,", "", "xn--exmple-cua.example")
	want := []string{"example.com", "example.org", "eu.example.com", "xn--exmple-cua.example"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ParseOwnedDomains = %q, %v; want %q", got, err, want)
	}
	if got, err := ParseOwnedDomains(); err != nil || len(got) != 0 {
		t.Fatalf("no entries = %q, %v", got, err)
	}
	for _, bad := range []string{
		"localhost", "*.example.com", "alice@example.com", "https://example.com", "exämple.com", "example..com",
		"-example.com", "example-.com", "exa mple.com", "example.com/", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 127) + "com",
	} {
		if _, err := ParseOwnedDomains("example.com", bad); !errors.Is(err, ErrOwnedDomainEntry) {
			t.Errorf("%q: %v, want ErrOwnedDomainEntry", bad, err)
		}
	}
}

// TestOwnedDomainOf_Matrix: the rule itself. An address at an owned domain
// passes only with the hd claim of that same domain; another hd (another
// owned domain's included) or none is refused; any other address is not
// checked; a subdomain is not its parent; a domain that is not plain ASCII
// is refused because it cannot be compared safely.
func TestOwnedDomainOf_Matrix(t *testing.T) {
	owned := []string{"example.com", "example.org"}
	cases := []struct {
		email, hd string
		domain    string
		refused   bool
	}{
		{"alice@example.com", "example.com", "example.com", false},
		{" ALICE@Example.COM ", "EXAMPLE.com.", "example.com", false},
		{"alice@example.com.", "example.com", "example.com", false},
		{"olivia@example.org", "example.org", "example.org", false},
		{"bob@example.com", "", "example.com", true},
		{"bob@example.com", "example.org", "example.com", true},
		{"bob@example.com", "evil.example", "example.com", true},
		{"bob@example.org", "example.com", "example.org", true},
		{"a@b@example.com", "", "example.com", true},
		{"carol@partner.example", "", "", false},
		{"carol@partner.example", "partner.example", "", false},
		{"dave@gmail.com", "", "", false},
		{"eve@eu.example.com", "", "", false},
		{"eve@example.com.evil.example", "", "", false},
		{"mallory@exämple.com", "", "exämple.com", true},
		{"", "", "", false},
		{"no-address", "", "", false},
		{"trailing@", "", "", false},
	}
	for _, c := range cases {
		domain, refused := ownedDomainOf(owned, c.email, c.hd)
		if domain != c.domain || refused != c.refused {
			t.Errorf("%q hd %q: (%q, %v), want (%q, %v)", c.email, c.hd, domain, refused, c.domain, c.refused)
		}
	}
	if _, refused := ownedDomainOf(nil, "bob@example.com", ""); refused {
		t.Fatal("no owned domains refused an address")
	}
}

// TestGoogleProfileOwned: the userinfo reader holds the owned domains'
// addresses to their Workspace and lets every other address through; a
// broken owned list refuses every profile rather than skip the check.
func TestGoogleProfileOwned(t *testing.T) {
	srv := providerServer(t, map[string]http.HandlerFunc{
		"/member":   answer(http.StatusOK, `{"sub":"1","email":"alice@example.com","email_verified":true,"hd":"example.com"}`),
		"/personal": answer(http.StatusOK, `{"sub":"2","email":"bob@example.com","email_verified":true}`),
		"/other":    answer(http.StatusOK, `{"sub":"3","email":"bob@example.com","email_verified":true,"hd":"example.org"}`),
		"/partner":  answer(http.StatusOK, `{"sub":"4","email":"carol@partner.example","email_verified":true}`),
	})
	ctx := context.Background()
	at := func(path string) (Profile, error) {
		return GoogleProfileOwned(srv.URL+path, "Example.com", "example.org")(ctx, srv.Client(), "at")
	}
	if p, err := at("/member"); err != nil || p.Subject != "1" {
		t.Fatalf("a Workspace account of the domain: %+v %v", p, err)
	}
	for _, path := range []string{"/personal", "/other"} {
		_, err := at(path)
		if !errors.Is(err, ErrOwnedDomain) || !errors.Is(err, ErrExchange) || errors.Is(err, ErrHostedDomain) {
			t.Fatalf("%s: %v, want ErrOwnedDomain", path, err)
		}
		if exchangeFailure(err) != ErrNotWorkspaceAccount {
			t.Fatalf("%s is answered %v", path, exchangeFailure(err))
		}
	}
	if p, err := at("/partner"); err != nil || p.Subject != "4" {
		t.Fatalf("a partner's address: %+v %v", p, err)
	}
	if p, err := GoogleProfileOwned(srv.URL+"/personal")(ctx, srv.Client(), "at"); err != nil || p.Subject != "2" {
		t.Fatalf("no owned domains: %+v %v", p, err)
	}
	_, err := GoogleProfileOwned(srv.URL+"/partner", "*.example.com")(ctx, srv.Client(), "at")
	if !errors.Is(err, ErrOwnedDomainEntry) || !errors.Is(err, ErrExchange) || exchangeFailure(err) != ErrProviderFailed {
		t.Fatalf("a broken owned list: %v", err)
	}
	// The hosted-domain reader keeps its own refusal and code.
	if _, err := GoogleProfileFor(srv.URL+"/personal", "example.com")(ctx, srv.Client(), "at"); !errors.Is(err, ErrHostedDomain) || exchangeFailure(err) != ErrNotInHostedDomain {
		t.Fatalf("hosted domain: %v", err)
	}
}

// TestGoogleOwnedDomains_PresetAndSettings: the preset keeps the account
// chooser open (no hd on the authorization URL), FromSettings builds it
// from OwnedDomains, and the settings that cannot hold refuse to start: a
// broken entry, owned domains beside a hosted domain, owned domains on an
// OIDC issuer.
func TestGoogleOwnedDomains_PresetAndSettings(t *testing.T) {
	g := GoogleOwnedDomains("c", "s", "example.com")
	u, err := url.Parse(g.AuthCodeURL("st", "ch", "https://app.example.com/cb"))
	if err != nil || u.Query().Has("hd") || g.AuthParams.Get("hd") != "" {
		t.Fatalf("authorization URL %v (%v) carries hd", u, err)
	}
	if g.ID != "google" || g.FetchProfile == nil {
		t.Fatalf("preset = %+v", g)
	}
	// A broken owned list fails closed: the preset's reader refuses before
	// it asks Google anything, rather than sign in unchecked.
	noCall := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("the reader called %s", r.URL)
		return nil, errors.New("no call expected")
	})}
	if _, err := GoogleOwnedDomains("c", "s", "example.com", "*.example.com").FetchProfile(context.Background(), noCall, "at"); !errors.Is(err, ErrOwnedDomainEntry) {
		t.Fatalf("a broken owned list: %v", err)
	}
	provs, err := FromSettings(Settings{Kind: KindGoogle, ClientID: "c", ClientSecret: "sec-value", OwnedDomains: " example.com, example.org "})
	if err != nil || len(provs) != 1 || provs[0].(*OAuth2).AuthParams.Get("hd") != "" || provs[0].(*OAuth2).Icon != IconGoogle {
		t.Fatalf("FromSettings with OwnedDomains: %v", err)
	}
	for name, s := range map[string]Settings{
		"broken entry":    {Kind: KindGoogle, ClientID: "c", ClientSecret: "sec-value", OwnedDomains: "*.example.com"},
		"both":            {Kind: KindGoogle, ClientID: "c", ClientSecret: "sec-value", HostedDomain: "example.com", OwnedDomains: "example.org"},
		"OIDC with owned": {Kind: KindOIDC, Issuer: "https://id.example.com", ClientID: "c", ClientSecret: "sec-value", OwnedDomains: "example.com"},
	} {
		if _, err := FromSettings(s); !errors.Is(err, ErrSettings) || strings.Contains(err.Error(), "sec-value") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestGoogleIDTokens_OwnedDomains: the ID-token path holds the same rule:
// an address at an owned domain needs its Workspace's hd claim, any other
// address is checked as before, and a broken owned list is refused by
// ValidateProvider and, if a provider skipped that, refuses every token.
func TestGoogleIDTokens_OwnedDomains(t *testing.T) {
	cfg := GoogleIDTokensOwned([]string{"example.com"}, "ios-1")
	if cfg.JWKSURL != GoogleJWKSURL || !slices.Equal(cfg.OwnedDomains, []string{"example.com"}) || !slices.Equal(cfg.Audiences, []string{"ios-1"}) {
		t.Fatalf("config = %+v", cfg)
	}
	g := Google("web", "s")
	g.IDToken = GoogleIDTokensOwned([]string{"*.example.com"})
	if err := ValidateProvider(g); !errors.Is(err, ErrIDTokenConfig) || !errors.Is(err, ErrOwnedDomainEntry) {
		t.Fatalf("a broken owned list: %v", err)
	}

	e := newIDTokenEnv(t)
	e.v.cfg.OwnedDomains = []string{"Example.com", "example.org"}
	verify := func(over map[string]any) (idTokenClaims, error) {
		return e.v.verify(context.Background(), e.hc, e.keys.sign(t, algES256, kidEC, e.claims(over)), "")
	}
	if c, err := verify(map[string]any{"email": "alice@example.com", "hd": "example.com"}); err != nil || c.Email != "alice@example.com" {
		t.Fatalf("a Workspace account of the domain: %v", err)
	}
	for _, hd := range []any{nil, "example.org", "evil.example"} {
		over := map[string]any{"email": "bob@example.com"}
		if hd != nil {
			over["hd"] = hd
		}
		_, err := verify(over)
		var r *workspaceRefusal
		if !errors.Is(err, ErrOwnedDomain) || errors.Is(err, ErrIDTokenInvalid) || !errors.As(err, &r) || r.rule != WorkspaceRuleOwnedDomain || r.required != "example.com" || r.profile.Email != "bob@example.com" {
			t.Fatalf("hd %v: %v", hd, err)
		}
	}
	if _, err := verify(map[string]any{"email": "carol@partner.example"}); err != nil {
		t.Fatalf("a partner's address: %v", err)
	}
	e.v.cfg.OwnedDomains = []string{"*.example.com"}
	if _, err := verify(map[string]any{"email": "carol@partner.example"}); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("a broken owned list let a token through: %v", err)
	}
	// A hosted-domain refusal keeps answering ErrIDTokenInvalid and now
	// carries the refused profile for OnWorkspaceRefused.
	e.v.cfg.OwnedDomains = nil
	e.v.cfg.HostedDomain = "example.com"
	_, err := verify(map[string]any{"email": "bob@example.com"})
	var r *workspaceRefusal
	if !errors.Is(err, ErrIDTokenInvalid) || !errors.As(err, &r) || r.rule != WorkspaceRuleHostedDomain || r.required != "example.com" {
		t.Fatalf("hosted domain on the ID-token path: %v", err)
	}
}

// roundTripperFunc is an http.RoundTripper from a function.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
