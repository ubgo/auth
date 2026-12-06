package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
)

// fakeGoogle answers Google's token and userinfo endpoints for whichever
// account the test names, so a GoogleWorkspace provider runs unchanged
// against it through a transport that sends every request here.
type fakeGoogle struct {
	mu      sync.Mutex
	account map[string]any
	srv     *httptest.Server
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	g := &fakeGoogle{}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, "/userinfo"):
			g.mu.Lock()
			defer g.mu.Unlock()
			_ = json.NewEncoder(w).Encode(g.account)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGoogle) set(account map[string]any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.account = account
}

// client sends every request to the fake, whatever host it names.
func (g *fakeGoogle) client() *http.Client {
	target, _ := url.Parse(g.srv.URL)
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host, r.Host = target.Scheme, target.Host, target.Host
		return http.DefaultTransport.RoundTrip(r)
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestOAuthGoogleWorkspace_DomainFromARunTimeSetting: a provider source
// builds GoogleWorkspace from the app's current domain setting. A member of
// the domain signs in; a personal Google account whose verified address is
// at the domain is refused with its own code; a change of the setting
// applies to the next sign-in without a restart; no domain admits every
// account.
func TestOAuthGoogleWorkspace_DomainFromARunTimeSetting(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		fake := newFakeGoogle(t)
		var mu sync.Mutex
		domain := "acme.example"
		src := oauth.ProviderSourceFunc(func(context.Context, string) (oauth.Provider, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			return oauth.GoogleWorkspace("client", "secret", domain), true, nil
		})
		op := oauth.New(oauth.WithProviderSource(src, "google"), oauth.WithHTTPClient(fake.client()))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		member := map[string]any{"sub": "g-member", "email": "alice@acme.example", "email_verified": true, "hd": "acme.example"}
		personal := map[string]any{"sub": "g-personal", "email": "bob@acme.example", "email_verified": true}

		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("google", oauth.StartRequest{}))
		fake.set(member)
		if res, err := b.finish("google"); err != nil || !res.Created {
			t.Fatalf("a member of the domain: %+v, %v", res, err)
		}

		fake.set(personal)
		pb := &tokensBrowser{a: a}
		tokensMust(t, pb.start("google", oauth.StartRequest{}))
		_, err := pb.finish("google")
		if !errors.Is(err, oauth.ErrNotInHostedDomain) || auth.ErrorOf(err).Code != "oauth.hosted_domain" || auth.ErrorOf(err).Status != http.StatusForbidden {
			t.Fatalf("a personal account with the domain's address: %v", err)
		}

		// The setting changes while the app runs.
		mu.Lock()
		domain = "widgets.example"
		mu.Unlock()
		fake.set(member)
		mb := &tokensBrowser{a: a}
		tokensMust(t, mb.start("google", oauth.StartRequest{}))
		if _, err := mb.finish("google"); !errors.Is(err, oauth.ErrNotInHostedDomain) {
			t.Fatalf("a member of the old domain after the change: %v", err)
		}

		mu.Lock()
		domain = ""
		mu.Unlock()
		fake.set(personal)
		nb := &tokensBrowser{a: a}
		tokensMust(t, nb.start("google", oauth.StartRequest{}))
		if _, err := nb.finish("google"); err != nil {
			t.Fatalf("no domain admits a personal account: %v", err)
		}
	})
}

// TestOAuthGoogleWorkspace_HintAndSettings: the preset narrows the account
// chooser (hd on the authorization URL, lower-cased), an empty domain is
// plain Google, FromSettings builds it from HostedDomain, and an OIDC
// provider with a hosted domain is refused rather than silently unchecked.
func TestOAuthGoogleWorkspace_HintAndSettings(t *testing.T) {
	g := oauth.GoogleWorkspace("c", "s", " Acme.Example ")
	u, err := url.Parse(g.AuthCodeURL("st", "ch", "https://app.example.com/cb"))
	if err != nil || u.Query().Get("hd") != "acme.example" {
		t.Fatalf("authorization URL %v (%v) lacks hd=acme.example", u, err)
	}
	if plain := oauth.GoogleWorkspace("c", "s", ""); plain.AuthParams.Get("hd") != "" {
		t.Fatalf("no domain set hd=%q", plain.AuthParams.Get("hd"))
	}
	provs, err := oauth.FromSettings(oauth.Settings{Kind: oauth.KindGoogle, ClientID: "c", ClientSecret: settingsSecret, HostedDomain: "acme.example"})
	if err != nil || provs[0].(*oauth.OAuth2).AuthParams.Get("hd") != "acme.example" {
		t.Fatalf("FromSettings with HostedDomain: %v", err)
	}
	_, err = oauth.FromSettings(oauth.Settings{Kind: oauth.KindOIDC, Issuer: "https://id.example.com", ClientID: "c", ClientSecret: settingsSecret, HostedDomain: "acme.example"})
	if !errors.Is(err, oauth.ErrSettings) || strings.Contains(err.Error(), settingsSecret) {
		t.Fatalf("OIDC with a hosted domain: %v", err)
	}
}
