package oauthdev

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
)

const testBase = "https://app.example.com"

// TestNew_OnlyInDevelopment: the stand-in is built only for an app that
// states it runs in development; with no statement, or Development(false)
// anywhere after a true, New refuses with ErrNotDevelopment, which names the
// option.
func TestNew_OnlyInDevelopment(t *testing.T) {
	for name, opts := range map[string][]Option{
		"no statement":         nil,
		"false":                {Development(false)},
		"true then false":      {Development(true), Development(false)},
		"other options only":   {Personas(DefaultPersonas()...), BackendURL("http://127.0.0.1:1")},
		"a nil option, no yes": {nil},
	} {
		if i, err := New(testBase, opts...); !errors.Is(err, ErrNotDevelopment) || i != nil || !strings.Contains(err.Error(), "oauthdev.Development") {
			t.Errorf("%s: %v %v, want ErrNotDevelopment naming the option", name, i, err)
		}
	}
	if _, err := New(testBase, Development(true)); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"", "app.example.com", "ftp://app.example.com", "https://app.example.com/app", "https://app.example.com?x=1", "https://", "https:"} {
		if _, err := New(base, Development(true)); !errors.Is(err, ErrBaseURL) {
			t.Errorf("base URL %q: %v, want ErrBaseURL", base, err)
		}
	}
}

// TestPersonas: the default people are alice, bob, carol and erin at
// example.com, a fresh slice each call; Personas replaces them; an empty
// list, a persona without a key or an address and a key used twice are
// refused naming the option.
func TestPersonas(t *testing.T) {
	want := []Persona{
		{Key: "alice", Name: "Alice Example", Email: "alice@example.com"},
		{Key: "bob", Name: "Bob Example", Email: "bob@example.com"},
		{Key: "carol", Name: "Carol Example", Email: "carol@example.com"},
		{Key: "erin", Name: "Erin Example", Email: "erin@example.com"},
	}
	got := DefaultPersonas()
	if len(got) != len(want) {
		t.Fatalf("default personas = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("persona %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	got[0].Key = "changed"
	if DefaultPersonas()[0].Key != "alice" {
		t.Fatal("DefaultPersonas must return a fresh slice")
	}
	for name, list := range map[string][]Persona{
		"nobody":          {},
		"no key":          {{Name: "X", Email: "x@example.com"}},
		"no address":      {{Key: "x", Name: "X"}},
		"the zero person": {{}},
		"a key twice":     {{Key: "x", Email: "x@example.com"}, {Key: "x", Email: "y@example.com"}},
	} {
		if _, err := New(testBase, Development(true), Personas(list...)); err == nil || !strings.Contains(err.Error(), "oauthdev.Personas") {
			t.Errorf("%s: %v, want a refusal naming oauthdev.Personas", name, err)
		}
	}
	i, err := New(testBase, Development(true), Personas(Persona{Key: "dana", Name: "Dana Example", Email: "dana@example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(i, http.MethodGet, PathPrefix+"/authorize?"+url.Values{"client_id": {client}, "redirect_uri": {i.RedirectURI()}, "state": {"s"}}.Encode(), "")
	if body := rec.Body.String(); !strings.Contains(body, `data-persona="dana"`) || strings.Contains(body, `data-persona="alice"`) {
		t.Fatalf("the consent page of a custom list: %s", body)
	}
}

// serve sends one request to the stand-in's pages.
func serve(i *Issuer, method, target, form string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, testBase+target, strings.NewReader(form))
	if form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	i.ServeHTTP(rec, req)
	return rec
}

// TestProvider_NamesAndAddresses: the provider is named "dev", shown as a
// development stand-in with the generic mark, sends the browser to the
// consent page on the base URL and exchanges the code on the backend URL
// (the base URL unless BackendURL names another); the only redirect URI it
// accepts is the app's own callback for it; its three request shapes for a
// gate's public list each carry a reason.
func TestProvider_NamesAndAddresses(t *testing.T) {
	i, err := New(testBase+"/", Development(true), BackendURL(" http://127.0.0.1:8080/ "))
	if err != nil {
		t.Fatal(err)
	}
	p := i.Provider().(*oauth.OAuth2)
	if ProviderID != "dev" || SubjectPrefix != "dev|" || PathPrefix != "/dev/oauth" {
		t.Fatal("the provider name, the subject prefix and the path prefix are stored or registered; they must not change")
	}
	if p.Name() != ProviderID || p.Label() != DisplayName || p.Describe() != (oauth.Description{Icon: oauth.IconSSO, Development: true}) {
		t.Fatalf("provider = %s %q %+v", p.Name(), p.Label(), p.Describe())
	}
	if p.AuthURL != testBase+"/dev/oauth/authorize" || p.TokenURL != "http://127.0.0.1:8080/dev/oauth/token" {
		t.Fatalf("URLs = %s %s", p.AuthURL, p.TokenURL)
	}
	if err := oauth.ValidateProvider(p); err != nil {
		t.Fatal(err)
	}
	if i.RedirectURI() != testBase+"/auth/oauth/dev/callback" {
		t.Fatalf("redirect URI = %s", i.RedirectURI())
	}
	same, err := New(testBase, Development(true), BackendURL(""))
	if err != nil {
		t.Fatal(err)
	}
	if tokenURL := same.Provider().(*oauth.OAuth2).TokenURL; tokenURL != testBase+"/dev/oauth/token" {
		t.Fatalf("token URL without a backend URL = %s", tokenURL)
	}
	want := []string{"GET /dev/oauth/authorize", "GET /dev/oauth/approve", "POST /dev/oauth/token"}
	public := i.Public()
	if len(public) != len(want) {
		t.Fatalf("public = %+v", public)
	}
	for n, p := range public {
		if p.Pattern != want[n] || strings.TrimSpace(p.Reason) == "" {
			t.Fatalf("public entry %d = %+v", n, p)
		}
	}
	var _ []authhttp.Public = public
}

// TestServeHTTP_ConsentCodeAndToken walks the stand-in's pages as the oauth
// plugin and a browser do: the consent page lists the personas and carries
// the state; approving one redirects to the app's callback with a code and
// the state; the code is exchanged once for a token that answers that
// persona's profile, verified, under the "dev|" subject. Every other request
// is refused: another client, another redirect URI, an unknown persona, a
// spent or unknown code, an unknown token, a wrong method, an unknown page.
func TestServeHTTP_ConsentCodeAndToken(t *testing.T) {
	i, err := New(testBase, Development(true))
	if err != nil {
		t.Fatal(err)
	}
	ok := url.Values{"client_id": {client}, "redirect_uri": {i.RedirectURI()}, "state": {`st"<ate`}}
	rec := serve(i, http.MethodGet, PathPrefix+"/authorize?"+ok.Encode(), "")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `data-persona="alice"`) || !strings.Contains(body, `data-persona="erin"`) || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("consent page = %d %s", rec.Code, body)
	}
	if strings.Contains(body, `st"<ate`) || !strings.Contains(body, "st&#34;&lt;ate") {
		t.Fatal("the state must be escaped on the consent page")
	}

	approve := url.Values{"persona": {"bob"}, "redirect_uri": {i.RedirectURI()}, "state": {"s1"}}
	rec = serve(i, http.MethodGet, PathPrefix+"/approve?"+approve.Encode(), "")
	back, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound || !strings.HasPrefix(back.String(), i.RedirectURI()+"?") || back.Query().Get("state") != "s1" || back.Query().Get("code") == "" {
		t.Fatalf("approve = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	code := back.Query().Get("code")

	rec = serve(i, http.MethodPost, PathPrefix+"/token", url.Values{"code": {code}}.Encode())
	var tok tokenAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil || rec.Code != http.StatusOK || tok.AccessToken == "" || tok.TokenType != "Bearer" || tok.ExpiresIn <= 0 {
		t.Fatalf("token = %d %s", rec.Code, rec.Body.String())
	}
	prof, err := i.profile(context.Background(), nil, tok.AccessToken)
	if err != nil || prof.Subject != "dev|bob" || prof.Email != "bob@example.com" || !prof.EmailVerified || prof.Name != "Bob Example" {
		t.Fatalf("profile = %+v %v", prof, err)
	}
	if _, err := i.profile(context.Background(), nil, "never-issued"); err == nil {
		t.Fatal("a token the stand-in never issued answered a profile")
	}

	with := func(base url.Values, k, v string) string {
		out := url.Values{}
		for key, vals := range base {
			out[key] = vals
		}
		out.Set(k, v)
		return out.Encode()
	}
	for name, c := range map[string]struct {
		method, target, form string
		status               int
	}{
		"the code a second time":               {http.MethodPost, PathPrefix + "/token", url.Values{"code": {code}}.Encode(), http.StatusBadRequest},
		"an unknown code":                      {http.MethodPost, PathPrefix + "/token", url.Values{"code": {"nope"}}.Encode(), http.StatusBadRequest},
		"no code":                              {http.MethodPost, PathPrefix + "/token", "", http.StatusBadRequest},
		"authorize for another client":         {http.MethodGet, PathPrefix + "/authorize?" + with(ok, "client_id", "someone-else"), "", http.StatusBadRequest},
		"authorize to another site":            {http.MethodGet, PathPrefix + "/authorize?" + with(ok, "redirect_uri", "https://evil.example/cb"), "", http.StatusBadRequest},
		"authorize to another path of the app": {http.MethodGet, PathPrefix + "/authorize?" + with(ok, "redirect_uri", testBase+"/elsewhere"), "", http.StatusBadRequest},
		"approve to another site":              {http.MethodGet, PathPrefix + "/approve?" + with(approve, "redirect_uri", "https://evil.example/cb"), "", http.StatusBadRequest},
		"approve of an unknown persona":        {http.MethodGet, PathPrefix + "/approve?" + with(approve, "persona", "mallory"), "", http.StatusBadRequest},
		"approve of nobody":                    {http.MethodGet, PathPrefix + "/approve?" + with(approve, "persona", ""), "", http.StatusBadRequest},
		"POST to the consent page":             {http.MethodPost, PathPrefix + "/authorize?" + ok.Encode(), "", http.StatusMethodNotAllowed},
		"POST to approve":                      {http.MethodPost, PathPrefix + "/approve?" + approve.Encode(), "", http.StatusMethodNotAllowed},
		"GET of the token endpoint":            {http.MethodGet, PathPrefix + "/token", "", http.StatusMethodNotAllowed},
		"an unknown page":                      {http.MethodGet, PathPrefix + "/userinfo", "", http.StatusNotFound},
		"the prefix alone":                     {http.MethodGet, PathPrefix, "", http.StatusNotFound},
		"a page outside the prefix":            {http.MethodGet, "/authorize", "", http.StatusNotFound},
	} {
		if rec := serve(i, c.method, c.target, c.form); rec.Code != c.status {
			t.Errorf("%s: %d, want %d", name, rec.Code, c.status)
		}
	}
}
