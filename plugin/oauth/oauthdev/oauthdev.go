// Package oauthdev is a stand-in OAuth 2.0 provider an app serves itself in
// development, so the whole provider sign-in path (start, redirect to the
// provider, consent, code, token exchange, profile, callback, session) runs
// end to end on a laptop and in browser tests with no client registered
// anywhere. Its consent page lists a few made-up people; a click signs in as
// one.
//
// It approves whoever clicks. It is therefore DEVELOPMENT ONLY and guarded:
// New refuses to build it unless the app states it runs in development
// (Development(true)), and an app must derive that statement from its own
// environment setting, never write it as a constant. Its accounts are stored
// under the provider name "dev", so they can never collide with a real
// provider's accounts in the same database.
//
// For tests of a Provider implementation use oauthtest instead; this package
// is for running an app.
package oauthdev

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
)

// The fixed names of the stand-in.
//
//ds:def id=oauthdev-names-6wq3nk8x owner=@khanakia stability=stable
const (
	// ProviderID is the stand-in's provider name and route segment
	// (/auth/oauth/dev/start), and the name its accounts are stored under.
	// Deliberately not a real provider's name.
	ProviderID = "dev"
	// PathPrefix is where the stand-in's three pages live on the app
	// unless Mount names another place: mount the Issuer at
	// (*Issuer).Path() + "/", which is PathPrefix + "/" by default.
	PathPrefix = "/dev/oauth"
	// DisplayName is the stand-in's name on a sign-in button.
	DisplayName = "Dev sign-in"
	// SubjectPrefix starts every subject the stand-in issues: a persona's
	// account is stored as SubjectPrefix + its Key.
	SubjectPrefix = "dev|"
)

// The stand-in's own pages, relative to its path (PathPrefix or Mount's).
const (
	pathAuthorize = "/authorize"
	pathApprove   = "/approve"
	pathToken     = "/token"
)

// client is the client id and secret the plugin presents to the stand-in;
// it accepts no other. Not a secret: the stand-in protects nothing.
const client = "oauthdev"

// Persona is someone the stand-in can sign in as.
//
//ds:def id=oauthdev-persona-3nk8wq5x owner=@khanakia stability=stable
type Persona struct {
	// Key identifies the persona: it is the rest of the account's subject
	// and the value of the consent button's data-persona attribute, which a
	// browser test clicks. It must not change once accounts exist.
	Key string
	// Name is the display name of the profile.
	Name string
	// Email is the address of the profile, always reported as verified.
	Email string
}

// DefaultPersonas are the people on the consent page unless Personas names
// others: alice, bob, carol and erin at example.com. A fresh slice each
// call.
//
//ds:def id=oauthdev-defaultpersonas-8wk2nq4x owner=@khanakia stability=stable
func DefaultPersonas() []Persona {
	return []Persona{
		{Key: "alice", Name: "Alice Example", Email: "alice@example.com"},
		{Key: "bob", Name: "Bob Example", Email: "bob@example.com"},
		{Key: "carol", Name: "Carol Example", Email: "carol@example.com"},
		{Key: "erin", Name: "Erin Example", Email: "erin@example.com"},
	}
}

// Issuer is the stand-in: the provider to give the oauth plugin (Provider)
// and the pages to mount on the app (ServeHTTP). It holds its codes and
// tokens in memory; a restart forgets them, which only cancels sign-ins in
// flight.
type Issuer struct {
	baseURL    string
	backendURL string
	// path is where the stand-in's pages live (Mount, else PathPrefix);
	// authPrefix is where the app mounts the oauth plugin (AuthPrefix, else
	// oauth.DefaultMountPrefix), for RedirectURI.
	path        string
	authPrefix  string
	development bool
	personas    []Persona
	optErrs     []error

	mu     sync.Mutex
	codes  map[string]Persona
	tokens map[string]Persona
}

// Option configures the stand-in; pass options to New.
type Option func(*Issuer)

// Development is the app's statement of whether it runs in development.
// New builds the stand-in only for Development(true) and refuses with
// ErrNotDevelopment otherwise, so the value must come from the app's own
// environment setting: oauthdev.Development(cfg.Env == "dev").
//
//ds:def id=oauthdev-development-5nq8wk2x owner=@khanakia stability=stable
func Development(on bool) Option { return func(i *Issuer) { i.development = on } }

// Personas replaces DefaultPersonas with the people the consent page lists.
// New refuses an empty list, a persona without a Key or an Email, and a Key
// used twice.
//
//ds:def id=oauthdev-personas-2wq7nk9x owner=@khanakia stability=stable
func Personas(list ...Persona) Option {
	return func(i *Issuer) {
		if len(list) == 0 {
			i.optErrs = append(i.optErrs, errors.New("oauthdev.Personas: no persona given"))
			return
		}
		seen := map[string]bool{}
		for _, p := range list {
			if p.Key == "" || p.Email == "" {
				i.optErrs = append(i.optErrs, errors.New("oauthdev.Personas: a persona needs a Key and an Email"))
				return
			}
			if seen[p.Key] {
				i.optErrs = append(i.optErrs, fmt.Errorf("oauthdev.Personas: the key %q is used twice", p.Key))
				return
			}
			seen[p.Key] = true
		}
		i.personas = append([]Persona(nil), list...)
	}
}

// BackendURL is where the app itself reaches its own server for the token
// exchange, when that is not the base URL: an app behind a development proxy
// whose public name the server cannot resolve passes its listen address
// ("http://127.0.0.1:8080"). Empty keeps the base URL.
//
//ds:def id=oauthdev-backendurl-9kq3wn6x owner=@khanakia stability=stable
func BackendURL(u string) Option {
	return func(i *Issuer) { i.backendURL = strings.TrimSuffix(strings.TrimSpace(u), "/") }
}

// Mount moves the stand-in's pages from PathPrefix to path: an app whose
// top-level paths belong to someone else, such as one that keeps every page
// of its own under "/-/", mounts them at "/-/dev/oauth". The provider's
// authorize and token URLs, Public and ServeHTTP follow it; mount the Issuer
// at Path() + "/". path must start with "/" and may not end with one or be
// "/" alone; New refuses anything else with an error wrapping ErrPath.
//
//ds:def id=oauthdev-mount-nd7aegpp owner=@khanakia stability=stable
func Mount(path string) Option { return func(i *Issuer) { i.path = path } }

// AuthPrefix is where the app mounts the oauth plugin's handler (the value
// it gives authhttp.Prefix and oauth.MountPrefix), when that is not
// oauth.DefaultMountPrefix: the only redirect URI the stand-in accepts
// (RedirectURI) is the base URL + prefix + "/oauth/dev/callback". New
// refuses a prefix that is no path, as Mount does.
//
//ds:def id=oauthdev-authprefix-fgygywpe owner=@khanakia stability=stable
func AuthPrefix(prefix string) Option { return func(i *Issuer) { i.authPrefix = prefix } }

// ErrPath wraps New's refusal of a Mount path or an AuthPrefix that is not
// a plain path starting with "/" and not ending with one.
var ErrPath = errors.New("oauthdev: a path must start with \"/\" and not end with one, such as \"/dev/oauth\", with no query, fragment, space or control character")

// checkPath is the rule of Mount and AuthPrefix, the same as
// oauth.MountPrefix's.
func checkPath(option, path string) error {
	if !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") || strings.ContainsAny(path, "?#") ||
		strings.IndexFunc(path, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return fmt.Errorf("%w: %s(%q)", ErrPath, option, path)
	}
	return nil
}

// ErrNotDevelopment is New's refusal to build the stand-in for an app that
// has not said it runs in development: a provider that approves whoever
// clicks must never exist anywhere else.
var ErrNotDevelopment = errors.New("oauthdev: the stand-in provider approves anyone, so it is built only for an app that states it runs in development: pass oauthdev.Development(true) from the app's own environment setting")

// ErrBaseURL is New's refusal of a base URL that is not an http(s) origin.
var ErrBaseURL = errors.New("oauthdev: the base URL must be the app's http(s) origin, such as http://localhost:8080")

// New builds the stand-in for the app at baseURL, the browser-facing origin
// given to auth.WithBaseURL: the consent page is reached through it, and the
// only redirect URI the stand-in accepts is this origin's callback for
// ProviderID.
//
// It refuses with ErrNotDevelopment unless Development(true) is among the
// options, with ErrBaseURL for a base URL that is not an origin, with an
// error naming the option for a bad Personas list, and with ErrPath for a
// bad Mount or AuthPrefix.
//
//ds:def id=oauthdev-new-4wk9nq3x owner=@khanakia stability=stable
func New(baseURL string, opts ...Option) (*Issuer, error) {
	i := &Issuer{codes: map[string]Persona{}, tokens: map[string]Persona{}, personas: DefaultPersonas(),
		path: PathPrefix, authPrefix: oauth.DefaultMountPrefix}
	for _, o := range opts {
		if o != nil {
			o(i)
		}
	}
	if !i.development {
		return nil, ErrNotDevelopment
	}
	if err := errors.Join(i.optErrs...); err != nil {
		return nil, err
	}
	if err := errors.Join(checkPath("oauthdev.Mount", i.path), checkPath("oauthdev.AuthPrefix", i.authPrefix)); err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrBaseURL
	}
	i.baseURL = base
	if i.backendURL == "" {
		i.backendURL = base
	}
	return i, nil
}

// Provider is the provider to pass to oauth.WithProviders, after the real
// ones so its button comes last. It is named ProviderID, shown as
// DisplayName with oauth.IconSSO, and marked Development in the providers
// list, so a sign-in page can show it apart or hide it in a production
// build.
//
//ds:def id=oauthdev-provider-7nk2wq5x owner=@khanakia stability=stable
func (i *Issuer) Provider() oauth.Provider {
	return &oauth.OAuth2{
		ID:           ProviderID,
		DisplayName:  DisplayName,
		Icon:         oauth.IconSSO,
		Development:  true,
		ClientID:     client,
		ClientSecret: client,
		AuthURL:      i.baseURL + i.path + pathAuthorize,
		TokenURL:     i.backendURL + i.path + pathToken,
		Scopes:       []string{"openid", "profile", "email"},
		FetchProfile: i.profile,
	}
}

// RedirectURI is the only redirect URI the stand-in accepts: the app's own
// callback for ProviderID on the base URL, under oauth.DefaultMountPrefix or
// AuthPrefix's prefix. An app that moves its other
// providers' callbacks with oauth.CallbackOrigin keeps the stand-in on the
// base URL: oauth.CallbackOrigin(origin, oauthdev.ProviderID).
func (i *Issuer) RedirectURI() string {
	return i.baseURL + i.authPrefix + "/" + oauth.PluginName + "/" + ProviderID + "/callback"
}

// Path is where the stand-in's pages live: PathPrefix, or Mount's path.
// Mount the Issuer at Path() + "/".
//
//ds:def id=oauthdev-issuer-path-vxanww8f owner=@khanakia stability=stable
func (i *Issuer) Path() string { return i.path }

// Public are the stand-in's three request shapes for authhttp.Gate's public
// list, each with its reason: the consent page and its approval are opened
// before any session exists, and the token exchange is made by the oauth
// plugin itself, server to server.
//
//ds:def id=oauthdev-public-3wq8nk6x owner=@khanakia stability=stable
func (i *Issuer) Public() []authhttp.Public {
	return []authhttp.Public{
		{Pattern: http.MethodGet + " " + i.path + pathAuthorize, Reason: "development stand-in provider: its account picker, shown before any session exists"},
		{Pattern: http.MethodGet + " " + i.path + pathApprove, Reason: "development stand-in provider: issues the code and redirects to the app's own callback"},
		{Pattern: http.MethodPost + " " + i.path + pathToken, Reason: "development stand-in provider: the server-to-server code exchange made by the oauth plugin itself"},
	}
}

// errUnknownToken is the stand-in's answer to an access token it never
// issued.
var errUnknownToken = errors.New("oauthdev: unknown access token")

// profile answers the person behind an access token.
func (i *Issuer) profile(_ context.Context, _ *http.Client, accessToken string) (oauth.Profile, error) {
	i.mu.Lock()
	p, ok := i.tokens[accessToken]
	i.mu.Unlock()
	if !ok {
		return oauth.Profile{}, errUnknownToken
	}
	return oauth.Profile{Subject: SubjectPrefix + p.Key, Email: p.Email, EmailVerified: true, Name: p.Name}, nil
}

// consentPage is the stand-in's account picker.
var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dev sign-in</title>
<style>
body{font:13px system-ui,sans-serif;background:#f4f4f5;color:#18181b;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:#fff;border:1px solid #e4e4e7;border-radius:8px;padding:16px;width:min(320px,90vw)}
h1{font-size:14px;margin:0 0 4px}p{color:#71717a;margin:0 0 12px}
button{display:block;width:100%;text-align:left;padding:6px 8px;margin:4px 0;border:1px solid #e4e4e7;border-radius:6px;background:#fff;font:inherit;cursor:pointer}
button:hover{background:#f4f4f5}small{color:#71717a}
@media (prefers-color-scheme:dark){body{background:#09090b;color:#fafafa}main,button{background:#18181b;border-color:#27272a;color:#fafafa}button:hover{background:#27272a}}
</style>
<main>
<h1>Dev sign-in (a stand-in for a real provider)</h1>
<p>Development only. Pick an account to continue.</p>
<form method="get" action="approve">
<input type="hidden" name="redirect_uri" value="{{.RedirectURI}}"><input type="hidden" name="state" value="{{.State}}">
{{range .Personas}}<button name="persona" value="{{.Key}}" data-persona="{{.Key}}">{{.Name}}<br><small>{{.Email}}</small></button>{{end}}
</form>
</main>`))

// consentData is what consentPage renders.
type consentData struct {
	RedirectURI string
	State       string
	Personas    []Persona
}

// ServeHTTP serves the stand-in's pages under Path(): GET authorize (the
// account picker), GET approve (issues a code that works once and redirects
// to the app's callback) and POST token (exchanges a code once). Anything
// else is 404, a wrong method 405. authorize and approve refuse any client
// id but the stand-in's own and any redirect URI but RedirectURI, so the
// stand-in cannot send a browser to another site.
func (i *Issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	page, under := strings.CutPrefix(r.URL.Path, i.path)
	want := map[string]string{pathAuthorize: http.MethodGet, pathApprove: http.MethodGet, pathToken: http.MethodPost}[page]
	if !under || want == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != want {
		w.Header().Set("Allow", want)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch page {
	case pathAuthorize:
		q := r.URL.Query()
		if q.Get("client_id") != client || q.Get("redirect_uri") != i.RedirectURI() {
			http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = consentPage.Execute(w, consentData{RedirectURI: q.Get("redirect_uri"), State: q.Get("state"), Personas: i.personas}) // a client that hung up cannot be told
	case pathApprove:
		q := r.URL.Query()
		p, ok := i.persona(q.Get("persona"))
		back, err := url.Parse(q.Get("redirect_uri"))
		if !ok || err != nil || q.Get("redirect_uri") != i.RedirectURI() {
			http.Error(w, "unknown persona or redirect_uri", http.StatusBadRequest)
			return
		}
		code := randomHex()
		i.mu.Lock()
		i.codes[code] = p
		i.mu.Unlock()
		v := back.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		back.RawQuery = v.Encode()
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, back.String(), http.StatusFound)
	case pathToken:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.PostForm.Get("code")
		i.mu.Lock()
		p, ok := i.codes[code]
		delete(i.codes, code) // a code works once
		token := randomHex()
		if ok {
			i.tokens[token] = p
		}
		i.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(tokenAnswer{AccessToken: token, TokenType: tokenType, ExpiresIn: tokenTTLSeconds})
	}
}

// persona finds a persona by key.
func (i *Issuer) persona(key string) (Persona, bool) {
	for _, p := range i.personas {
		if p.Key == key {
			return p, true
		}
	}
	return Persona{}, false
}

// randomHex is a fresh 128-bit value for codes and tokens.
func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	return hex.EncodeToString(b)
}

// tokenAnswer is the stand-in's OAuth token response (RFC 6749 section
// 5.1), the shape the oauth plugin decodes from a real provider.
type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// tokenType is the RFC 6750 token type every OAuth provider answers.
const tokenType = "Bearer"

// tokenTTLSeconds is the advertised lifetime of a stand-in access token.
// Nothing refreshes it: the oauth plugin uses it once, at the callback, to
// read the profile.
const tokenTTLSeconds = 3600
