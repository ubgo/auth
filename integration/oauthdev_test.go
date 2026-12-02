package integration

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
)

// TestOAuthDev_SignsInThroughTheRealFlow: the development stand-in signs a
// persona in through the oauth plugin's own start, callback and code
// exchange, behind a gate that lists the stand-in's pages. The user gets the
// persona's address as a verified identity and an account stored under the
// provider "dev" with the subject "dev|<key>"; the same persona is the same
// user at the next sign-in; an AllowList that names somebody else does not
// hold the stand-in when it is exempt.
func TestOAuthDev_SignsInThroughTheRealFlow(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var h http.Handler
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(srv.Close)
		back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(back.Close)

		dev, err := oauthdev.New(srv.URL, oauthdev.Development(true), oauthdev.BackendURL(back.URL))
		if err != nil {
			t.Fatal(err)
		}
		op := oauth.New(oauth.WithProviders(dev.Provider()), oauth.AllowList(oauth.Allow{Domains: []string{"example.org"}, Exempt: []string{oauthdev.ProviderID}}))
		a, err := auth.New(e.withDB(), auth.WithBaseURL(srv.URL), auth.WithClock(e.clock.Now), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)), auth.WithPlugins(e.emailPlugin(), op))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		if _, err := a.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		opts := []authhttp.Option{authhttp.Prefix("/auth")}
		mux := http.NewServeMux()
		mux.Handle("/auth/", authhttp.Handler(a, opts...))
		mux.Handle(oauthdev.PathPrefix+"/", dev)
		gate, err := authhttp.Gate(a, append(dev.Public(),
			authhttp.Public{Pattern: "GET /auth/oauth/{provider}/start", Reason: "sign-in start"},
			authhttp.Public{Pattern: "GET /auth/oauth/{provider}/callback", Reason: "the provider's redirect back"},
		), opts...)
		if err != nil {
			t.Fatal(err)
		}
		h = gate(mux)

		signIn := func(persona string) string {
			jar, _ := cookiejar.New(nil)
			client := *srv.Client()
			client.Jar = jar
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			hop := func(target string, want int) *http.Response {
				res, err := client.Get(target)
				if err != nil {
					t.Fatal(err)
				}
				body := readAll(t, res)
				if res.StatusCode != want {
					t.Fatalf("GET %s = %d %s, want %d", target, res.StatusCode, body, want)
				}
				return res
			}
			consent := hop(srv.URL+"/auth/oauth/dev/start", http.StatusFound).Header.Get("Location")
			if !strings.HasPrefix(consent, srv.URL+"/dev/oauth/authorize?") {
				t.Fatalf("the start sent the browser to %s", consent)
			}
			hop(consent, http.StatusOK)
			u, _ := url.Parse(consent)
			approve := url.Values{"persona": {persona}, "state": u.Query()["state"], "redirect_uri": u.Query()["redirect_uri"]}
			callback := hop(srv.URL+"/dev/oauth/approve?"+approve.Encode(), http.StatusFound).Header.Get("Location")
			hop(callback, http.StatusFound)
			idn, err := a.FindIdentity(context.Background(), email.KindEmail, persona+"@example.com", false)
			if err != nil {
				t.Fatalf("no identity for %s: %v", persona, err)
			}
			if idn.VerifiedAt == nil {
				t.Fatalf("%s's address is not verified", persona)
			}
			return idn.UserID
		}
		alice := signIn("alice")
		if again := signIn("alice"); again != alice {
			t.Fatalf("alice is another user at her second sign-in: %s, then %s", alice, again)
		}
		if bob := signIn("bob"); bob == alice {
			t.Fatal("bob signed in as alice")
		}
		accs := must[[]oauth.Account](t)(op.Accounts(context.Background(), alice))
		if len(accs) != 1 || accs[0].Provider != "dev" || accs[0].Subject != "dev|alice" {
			t.Fatalf("alice's accounts = %+v", accs)
		}
	})
}
