package integration

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
)

// allowProfile builds a provider profile for the allow-list tests; hd, when
// set, is the Google Workspace claim.
func allowProfile(subject, email string, verified bool, hd string) oauth.Profile {
	p := oauth.Profile{Subject: subject, Email: email, EmailVerified: verified}
	if hd != "" {
		raw, _ := json.Marshal(hd)
		p.Claims = map[string]json.RawMessage{"hd": raw}
	}
	return p
}

// allowTry runs one sign-in flow of provider in a fresh browser and returns
// its result and error.
func allowTry(a *auth.Auth, provider string) (*tokensBrowser, oauth.CallbackResult, error) {
	b := &tokensBrowser{a: a}
	if err := b.start(provider, oauth.StartRequest{}); err != nil {
		return b, oauth.CallbackResult{}, err
	}
	res, err := b.finish(provider)
	return b, res, err
}

// TestOAuthAllowList_WhoMaySignIn: with AllowList a provider profile signs
// up only when the provider vouches for an address on the list (a listed
// domain in any case and with a leading "@", a listed address), never an
// unverified, missing, malformed, other-domain or subdomain address; the
// refusal is oauth.email_not_allowed (403) carrying the contact, and nothing
// was written (the same provider account signs up afterwards as new).
func TestOAuthAllowList_WhoMaySignIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		corp := &tokensProvider{name: "corp"}
		rule := oauth.Allow{Domains: []string{" Example.com", "@example.org", ""}, Emails: []string{"Guest@Other.test"}, Contact: "it@example.com"}
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(corp), oauth.AllowList(rule)))
		for _, c := range []struct {
			name string
			prof oauth.Profile
			want bool
		}{
			{"listed domain, any case", allowProfile("s1", "ann@EXAMPLE.com", true, ""), true},
			{"second domain written with @", allowProfile("s2", "ann@example.org", true, ""), true},
			{"listed address", allowProfile("s3", "guest@other.test", true, ""), true},
			{"other domain", allowProfile("s4", "ann@example.net", true, ""), false},
			{"another address of a listed address's domain", allowProfile("s5", "other@other.test", true, ""), false},
			{"a subdomain is not its parent", allowProfile("s6", "ann@eu.example.com", true, ""), false},
			{"unverified address", allowProfile("s7", "bea@example.com", false, ""), false},
			{"no address", allowProfile("s8", "", true, ""), false},
			{"malformed address", allowProfile("s9", "example.com@", true, ""), false},
		} {
			corp.profile = c.prof
			_, res, err := allowTry(a, "corp")
			if c.want {
				if err != nil || !res.Created {
					t.Fatalf("%s: %+v %v, want a new user", c.name, res, err)
				}
				continue
			}
			if !errors.Is(err, oauth.ErrEmailNotAllowed) {
				t.Fatalf("%s: %v, want oauth.email_not_allowed", c.name, err)
			}
			info := auth.ErrorOf(err)
			if info.Code != oauth.CodeEmailNotAllowed || info.Status != http.StatusForbidden || info.Message != rule.RefusalMessage() || !strings.Contains(info.Message, "Ask it@example.com") {
				t.Fatalf("%s: refusal = %+v", c.name, info)
			}
		}
		// Nothing was written for a refused profile: the same provider
		// account, once its address is one the list admits, is a new user.
		corp.profile = allowProfile("s4", "ann4@example.com", true, "")
		if _, res, err := allowTry(a, "corp"); err != nil || !res.Created {
			t.Fatalf("a refused account left something behind: %+v %v", res, err)
		}
	})
}

// TestOAuthAllowList_EverySignInIsHeld: the list is applied at every
// sign-in, not only the first (a user admitted yesterday is refused once the
// list no longer names them, and no session is issued), at a link from a
// signed-in session, and at a re-authentication.
func TestOAuthAllowList_EverySignInIsHeld(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		corp := &tokensProvider{name: "corp", profile: allowProfile("s1", "ann@example.com", true, "")}
		side := &tokensProvider{name: "side", profile: allowProfile("x1", "ann@elsewhere.test", true, "")}
		open := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(corp, side), oauth.AllowList(oauth.Allow{Domains: []string{"example.com", "elsewhere.test"}})))
		if _, res, err := allowTry(open, "corp"); err != nil || !res.Created {
			t.Fatalf("first sign-in: %+v %v", res, err)
		}

		// The same database, a list that names only example.org now.
		closed := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(corp, side), oauth.AllowList(oauth.Allow{Domains: []string{"example.org"}})))
		b, res, err := allowTry(closed, "corp")
		if !errors.Is(err, oauth.ErrEmailNotAllowed) || res.Token != "" || b.session != "" {
			t.Fatalf("sign-in of a user the list no longer names: %+v %v", res, err)
		}

		// Link: Ann is signed in (through the open instance, same
		// database); linking a provider account the list does not admit is
		// refused, and admitted once the list names its domain.
		b, _ = tokensSignIn(t, open, "corp")
		linker := &tokensBrowser{a: closed, session: b.session}
		tokensMust(t, linker.start("side", oauth.StartRequest{Link: oauth.LinkFlag}))
		if _, err := linker.finish("side"); !errors.Is(err, oauth.ErrEmailNotAllowed) {
			t.Fatalf("link of an account the list does not admit: %v", err)
		}
		linker = &tokensBrowser{a: open, session: b.session}
		if res := tokensLink(t, linker, "side"); !res.Linked {
			t.Fatalf("link of an admitted account: %+v", res)
		}

		// Re-authentication with the linked account is held to the list
		// too, and leaves the session as it was.
		re := &tokensBrowser{a: closed, session: b.session}
		if _, err := re.reauthStart(oauth.ReauthenticateRequest{Provider: "corp"}); err != nil {
			t.Fatal(err)
		}
		if _, issued, err := re.reauthFinish("corp"); !errors.Is(err, oauth.ErrEmailNotAllowed) || issued {
			t.Fatalf("re-authentication of an account the list does not admit: issued=%v %v", issued, err)
		}
	})
}

// TestOAuthAllowList_HostedDomainExemptAndAnyone: with exactly one domain
// and no address a Google account must belong to that Workspace (its hd
// claim), which no other provider is asked for and an address on the list
// switches off; an exempt provider is never held to the list; Anyone admits
// an unverified address of any domain.
func TestOAuthAllowList_HostedDomainExemptAndAnyone(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		google := &tokensProvider{name: "google"}
		corp := &tokensProvider{name: "corp"}
		dev := &tokensProvider{name: "dev"}
		one := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(google, corp, dev), oauth.AllowList(oauth.Allow{Domains: []string{"example.com"}, Exempt: []string{"dev"}})))
		for _, c := range []struct {
			name     string
			provider *tokensProvider
			prof     oauth.Profile
			want     bool
		}{
			{"google in the workspace", google, allowProfile("g1", "ann@example.com", true, "Example.com"), true},
			{"google personal account with the domain's address", google, allowProfile("g2", "bea@example.com", true, ""), false},
			{"google account of another workspace", google, allowProfile("g3", "cy@example.com", true, "evil.test"), false},
			{"another provider needs no hd claim", corp, allowProfile("c1", "dee@example.com", true, ""), true},
			{"an exempt provider is not held to the list", dev, allowProfile("d1", "eve@anywhere.test", false, ""), true},
		} {
			c.provider.profile = c.prof
			_, res, err := allowTry(one, c.provider.name)
			if c.want != (err == nil && res.Created) || (!c.want && !errors.Is(err, oauth.ErrEmailNotAllowed)) {
				t.Fatalf("%s: %+v %v, want admitted=%v", c.name, res, err, c.want)
			}
		}

		mixed := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(google), oauth.AllowList(oauth.Allow{Domains: []string{"example.com"}, Emails: []string{"guest@other.test"}})))
		google.profile = allowProfile("g4", "fay@example.com", true, "")
		if _, res, err := allowTry(mixed, "google"); err != nil || !res.Created {
			t.Fatalf("an address on the list switches the Workspace rule off: %+v %v", res, err)
		}

		anyone := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(google), oauth.AllowList(oauth.Allow{Anyone: true, Domains: []string{"example.com"}})))
		google.profile = allowProfile("g5", "x@any.test", false, "")
		if _, res, err := allowTry(anyone, "google"); err != nil || !res.Created {
			t.Fatalf("Anyone: %+v %v", res, err)
		}
	})
}

// TestOAuthAllowList_RefusedAtNew: auth.New refuses a list that names nobody
// while a provider is held to it, naming the option, and a second AllowList;
// it starts when a domain or an address is listed, when Anyone says so, when
// every provider is exempt, and in development, where the empty list then
// admits nobody.
func TestOAuthAllowList_RefusedAtNew(t *testing.T) {
	e := newFaultEnv(t)
	build := func(opts ...oauth.Option) (*auth.Auth, error) {
		corp := &tokensProvider{name: "corp", profile: allowProfile("s1", "ann@example.com", true, "")}
		dev := &tokensProvider{name: "dev"}
		return auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), oauth.New(append([]oauth.Option{oauth.WithProviders(corp, dev)}, opts...)...)))
	}
	for name, rule := range map[string]oauth.Allow{
		"the zero rule":           {},
		"only a contact":          {Contact: "it@example.com"},
		"only blank entries":      {Domains: []string{" ", "@"}, Emails: []string{""}},
		"one provider not exempt": {Exempt: []string{"dev"}},
	} {
		_, err := build(oauth.AllowList(rule))
		if !errors.Is(err, oauth.ErrAllowNobody) || !strings.Contains(err.Error(), "oauth.AllowList") || !strings.Contains(err.Error(), `"corp"`) {
			t.Fatalf("%s: %v, want ErrAllowNobody naming the option and the provider", name, err)
		}
	}
	if _, err := build(oauth.AllowList(oauth.Allow{Domains: []string{"example.com"}}), oauth.AllowList(oauth.Allow{Anyone: true})); !errors.Is(err, oauth.ErrAllowListTwice) {
		t.Fatalf("two lists: %v", err)
	}
	for name, rule := range map[string]oauth.Allow{
		"a domain":              {Domains: []string{"example.com"}},
		"an address":            {Emails: []string{"ann@example.com"}},
		"anyone":                {Anyone: true},
		"every provider exempt": {Exempt: []string{"corp", "dev"}},
		"development":           {Development: true},
	} {
		a, err := build(oauth.AllowList(rule))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = a.Close()
	}
	// Development with nobody named starts and admits nobody.
	corp := &tokensProvider{name: "corp", profile: allowProfile("s1", "ann@example.com", true, "")}
	a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(corp), oauth.AllowList(oauth.Allow{Development: true})))
	if _, _, err := allowTry(a, "corp"); !errors.Is(err, oauth.ErrEmailNotAllowed) {
		t.Fatalf("development, nobody named: %v", err)
	}
}

// TestOAuthAllowList_GoogleAccountChooserAndErrorPage: a list that pins one
// Workspace narrows Google's account chooser to it (hd on the authorization
// URL) and leaves an hd the app set itself alone; a list that pins none adds
// nothing. Over HTTP with ErrorURL, a refused callback lands on the app's
// sign-in page with ?error=oauth.email_not_allowed and sets no session.
func TestOAuthAllowList_GoogleAccountChooserAndErrorPage(t *testing.T) {
	e := newFaultEnv(t)
	hdOf := func(g *oauth.OAuth2, rule oauth.Allow) string {
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(g), oauth.AllowList(rule)))
		b := &tokensBrowser{a: a}
		res, err := tokensInvoke[oauth.StartResult](b.ctx(), a, oauth.StartEndpoint("google"), oauth.StartRequest{})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(res.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("hd")
	}
	if got := hdOf(oauth.Google("id", "secret"), oauth.Allow{Domains: []string{"Example.com"}}); got != "example.com" {
		t.Fatalf("one domain: hd = %q", got)
	}
	if got := hdOf(oauth.Google("id", "secret"), oauth.Allow{Domains: []string{"example.com", "example.org"}}); got != "" {
		t.Fatalf("two domains: hd = %q, want none", got)
	}
	if got := hdOf(oauth.Google("id", "secret"), oauth.Allow{Domains: []string{"example.com"}, Emails: []string{"guest@other.test"}}); got != "" {
		t.Fatalf("a domain and an address: hd = %q, want none", got)
	}
	own := oauth.Google("id", "secret")
	own.AuthParams = url.Values{"hd": {"mine.example"}, "prompt": {"select_account"}}
	if got := hdOf(own, oauth.Allow{Domains: []string{"example.com"}}); got != "mine.example" || own.AuthParams.Get("prompt") != "select_account" {
		t.Fatalf("the app's own hd: %q %v", got, own.AuthParams)
	}

	fake := newFakeProvider(t)
	fake.profile = oauth.Profile{Subject: "f1", Email: "mallory@example.net", EmailVerified: true}
	var web *app
	a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(fake.provider()), oauth.ErrorURL("/sign-in"),
		oauth.CallbackURL(func(p string) string { return web.srv.URL + "/auth/oauth/" + p + "/callback" }),
		oauth.AllowList(oauth.Allow{Domains: []string{"example.com"}})))
	web = newApp(t, a)
	res, loc := oauthRoundTrip(t, web, "/auth/oauth/fake/start")
	if res.StatusCode != http.StatusFound || loc != "/sign-in?error="+oauth.CodeEmailNotAllowed {
		t.Fatalf("refused callback: %d %q", res.StatusCode, loc)
	}
	for _, c := range res.Cookies() {
		if c.Name == authhttp.CookieName && c.Value != "" {
			t.Fatal("a refused callback set a session cookie")
		}
	}
	if res := web.get(t, "/app/me"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after a refused callback /app/me = %d", res.StatusCode)
	}
}
