// Command gated-app is an app closed by default: one gate in front of every
// route with a written list of what is public, sign-in through providers
// built from settings and held to a list of who may sign in, and, in
// development only, a stand-in provider that signs in made-up people with no
// client registered anywhere.
//
//	APP_ENV=dev go run ./gated-app
//
// Outside development it needs a provider and a list:
//
//	GOOGLE_CLIENT_ID=… GOOGLE_CLIENT_SECRET=… ALLOWED_EMAIL_DOMAINS=example.com go run ./gated-app
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "gated-app.db"
	// authPrefix is where the library's routes are mounted. The oauth plugin's
	// callback paths assume oauth.DefaultMountPrefix, which is this.
	authPrefix = oauth.DefaultMountPrefix
	// signInPage is the app's sign-in page; a refused or failed callback lands
	// on it with ?error=<code>.
	signInPage = "/sign-in"
	// routeSignIn is what the sign-in page reads: the buttons to draw and the
	// sentence for a refused person.
	routeSignIn = "/api/sign-in"
	// routeMe is one of the app's own routes; behind the gate it needs no
	// check of its own.
	routeMe = "/api/me"
	// routeHealth is the liveness probe.
	routeHealth = "/healthz"
	// listSeparator separates the entries of a list setting.
	listSeparator = ","
	// envDevelopment is the value of envEnv that means development.
	envDevelopment = "dev"
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
	readHeaderTimeout = 5 * time.Second
)

// The environment variables that configure the app.
const (
	// envEnv is the environment the app runs in; only "dev" is development.
	envEnv = "APP_ENV"
	// envAllowedDomains and envAllowedEmails name who may sign in through a
	// real provider; envAllowAnyone ("true") opens the app to every account
	// of the provider on purpose; envContact is whom a refused person asks.
	envAllowedDomains = "ALLOWED_EMAIL_DOMAINS"
	envAllowedEmails  = "ALLOWED_EMAILS"
	envAllowAnyone    = "ALLOW_ANYONE"
	envContact        = "ACCESS_CONTACT"
	// The provider settings. A provider is configured when its client id is
	// set; a half-set one is refused at start-up.
	envGoogleID     = "GOOGLE_CLIENT_ID"
	envGoogleSecret = "GOOGLE_CLIENT_SECRET"
	envOIDCIssuer   = "OIDC_ISSUER"
	envOIDCID       = "OIDC_CLIENT_ID"
	envOIDCSecret   = "OIDC_CLIENT_SECRET"
	envOIDCName     = "OIDC_NAME"
	// envCallbackOrigin is the origin of the redirect URI registered at the
	// providers when it is not the app's own (a provider that refuses the
	// app's origin); empty is the app's own.
	envCallbackOrigin = "CALLBACK_ORIGIN"
	// envBackendURL is where the server reaches itself for the stand-in's
	// token exchange when it cannot use its public URL; empty is the public
	// URL.
	envBackendURL = "BACKEND_URL"
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	// Use ":" + port to accept connections from the network.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs, and the only one the callback relay
	// ever redirects to.
	baseURL = "http://localhost:" + port
)

// sqlitePragmas are the settings every SQLite connection needs: WAL so readers
// do not block the writer, and a busy timeout instead of an immediate
// "database is locked".
const sqlitePragmas = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

// sqliteDSN builds the SQLite URI for a database file. It escapes the path
// instead of concatenating "file:"+path, because a "#" or "?" in a path would
// otherwise start the URI's fragment or query and open a different file. It
// escapes only the path, never building a url.URL with a scheme, because Go
// writes a relative path such as "auth.db" as "file://auth.db", which SQLite
// reads as a host.
func sqliteDSN(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + sqlitePragmas
}

// config is the app's sign-in configuration, read once at start-up.
type config struct {
	// Development is true only for APP_ENV=dev. It is the one statement the
	// stand-in provider is built on.
	Development bool
	// Providers are the real providers, in button order.
	Providers []oauth.Settings
	// Allow is who may sign in through a real provider.
	Allow oauth.Allow
	// CallbackOrigin and BackendURL are the two addresses that may differ
	// from the base URL; both are empty in the usual case.
	CallbackOrigin string
	BackendURL     string
}

// configFromEnv reads the configuration through getenv (os.Getenv in main, a
// map in the tests).
//
//ds:def id=gatedapp-configfromenv-4kq8wn2x owner=@khanakia stability=stable
func configFromEnv(getenv func(string) string) config {
	cfg := config{
		Development: getenv(envEnv) == envDevelopment,
		Allow: oauth.Allow{
			Domains: strings.Split(getenv(envAllowedDomains), listSeparator),
			Emails:  strings.Split(getenv(envAllowedEmails), listSeparator),
			Anyone:  getenv(envAllowAnyone) == "true",
			Contact: getenv(envContact),
		},
		CallbackOrigin: getenv(envCallbackOrigin),
		BackendURL:     getenv(envBackendURL),
	}
	if id := getenv(envGoogleID); id != "" {
		cfg.Providers = append(cfg.Providers, oauth.Settings{Kind: oauth.KindGoogle, ClientID: id, ClientSecret: getenv(envGoogleSecret)})
	}
	if id := getenv(envOIDCID); id != "" {
		cfg.Providers = append(cfg.Providers, oauth.Settings{
			Kind: oauth.KindOIDC, Title: getenv(envOIDCName),
			Issuer: getenv(envOIDCIssuer), ClientID: id, ClientSecret: getenv(envOIDCSecret),
		})
	}
	return cfg
}

func main() {
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	app, err := newApp(db, baseURL, configFromEnv(os.Getenv))
	if err != nil {
		// A half-set provider, a list that names nobody, the stand-in
		// outside development: each stops the app here, with a sentence.
		log.Fatal(err)
	}
	defer app.auth.Close()
	if _, err := app.auth.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	h, err := app.handler()
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range app.oauth.Providers() {
		if !p.Development {
			log.Printf("register this redirect URI for %s: %s", p.Name, app.oauth.RedirectURI(p.ID))
		}
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// app is the wired library with the parts the handler needs.
type app struct {
	auth  *auth.Auth
	oauth *oauth.Plugin
	// dev is the stand-in provider; nil outside development.
	dev *oauthdev.Issuer
	// allow is the rule the oauth plugin enforces, kept for its sentence.
	allow oauth.Allow
}

// newApp wires sign-in for the app at base.
//
// The providers come from settings (oauth.FromSettings), which refuses a
// half-set one by name. In development the stand-in is added last:
// oauthdev.New builds it only for Development(true), so the same line in
// production is a start-up error, not an open door.
//
// Who may sign in is one rule (oauth.AllowList). The stand-in is exempt: it
// signs in made-up people. Development is passed on so an empty list, which
// outside development stops auth.New, starts in development and admits
// nobody through a real provider.
//
// CallbackOrigin moves the real providers' redirect URI to another origin
// when one is set, and keeps the stand-in on the app's own.
//
//ds:def id=gatedapp-newapp-7wn3kq5x owner=@khanakia stability=stable
func newApp(db *sql.DB, base string, cfg config) (*app, error) {
	providers, err := oauth.FromSettings(cfg.Providers...)
	if err != nil {
		return nil, err
	}
	var dev *oauthdev.Issuer
	if cfg.Development {
		dev, err = oauthdev.New(base, oauthdev.Development(cfg.Development), oauthdev.BackendURL(cfg.BackendURL))
		if err != nil {
			return nil, err
		}
		providers = append(providers, dev.Provider())
	}
	allow := cfg.Allow
	allow.Exempt = []string{oauthdev.ProviderID}
	allow.Development = cfg.Development

	op := oauth.New(
		oauth.WithProviders(providers...),
		oauth.AllowList(allow),
		oauth.CallbackOrigin(cfg.CallbackOrigin, oauthdev.ProviderID),
		oauth.ErrorURL(signInPage),
	)
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(email.New(email.WithMailer(logMailer{})), op),
	)
	if err != nil {
		return nil, err
	}
	return &app{auth: a, oauth: op, dev: dev, allow: allow}, nil
}

// publicRoutes is everything a signed-out caller may reach, each with the
// reason it must. Anything not listed here needs a signed-in user, the
// library's own routes included, so a route added tomorrow is closed until
// someone adds a line and writes down why.
//
//ds:def id=gatedapp-publicroutes-2kq9wn6x owner=@khanakia stability=stable
func (p *app) publicRoutes() []authhttp.Public {
	list := []authhttp.Public{
		{Pattern: "GET " + signInPage, Reason: "the sign-in page itself"},
		{Pattern: "GET " + routeSignIn, Reason: "the signed-out sign-in page reads which buttons to draw and the refusal sentence; it holds no secret"},
		{Pattern: "GET " + authPrefix + "/oauth/{provider}/start", Reason: "sign-in start: a signed-out browser begins the flow here"},
		{Pattern: "GET " + authPrefix + "/oauth/{provider}/callback", Reason: "the provider sends a not-yet-signed-in browser back here; the library checks the state"},
		{Pattern: "POST " + authPrefix + "/sign-out", Reason: "sign-out must work for an expired session too"},
		{Pattern: "GET " + routeHealth, Reason: "liveness probe"},
	}
	if p.dev != nil {
		list = append(list, p.dev.Public()...)
	}
	return list
}

// handler mounts the library, the stand-in's pages (development only) and
// the app's own routes, puts the gate in front of all of them, and the
// callback relay in front of the gate: a callback that arrives on the
// CallbackOrigin host carries no cookie of the app, so it is relayed to the
// base URL before anything else looks at it. Without a CallbackOrigin the
// relay passes everything.
//
//ds:def id=gatedapp-handler-8wk3nq5x owner=@khanakia stability=stable
func (p *app) handler() (http.Handler, error) {
	opts := []authhttp.Option{authhttp.Prefix(authPrefix)}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(p.auth, opts...))
	if p.dev != nil {
		mux.Handle(oauthdev.PathPrefix+"/", p.dev)
	}
	mux.HandleFunc("GET "+signInPage, signIn)
	mux.HandleFunc("GET "+routeSignIn, p.signInInfo)
	mux.HandleFunc("GET "+routeMe, me)
	mux.HandleFunc("GET "+routeHealth, health)

	gate, err := authhttp.Gate(p.auth, p.publicRoutes(), opts...)
	if err != nil {
		return nil, err
	}
	return p.oauth.CallbackRelay(gate(mux)), nil
}

// signInInfoResponse is what routeSignIn answers.
type signInInfoResponse struct {
	// Providers are the buttons, in order: id (the start link's segment),
	// name, icon key, and the development mark of the stand-in.
	Providers []oauth.ProviderInfo `json:"providers"`
	// Refusals maps an ?error=<code> the page may land on to its sentence.
	Refusals map[string]string `json:"refusals"`
}

// signInInfo tells the sign-in page what to draw: one button per provider
// (the plugin's own list) and the sentence for a person the allow list
// refused, which names whom to ask when a contact is configured.
//
//ds:def id=gatedapp-signininfo-5nq2wk8x owner=@khanakia stability=stable
func (p *app) signInInfo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(signInInfoResponse{ // a client that hung up cannot be told
		Providers: p.oauth.Providers(),
		Refusals:  map[string]string{oauth.CodeEmailNotAllowed: p.allow.RefusalMessage()},
	})
}

// meResponse is what routeMe answers.
type meResponse struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// me is an app route with no check of its own: the gate has already refused
// anyone signed out, and handed it the request with the session resolved.
func me(w http.ResponseWriter, r *http.Request) {
	u := authhttp.MustUser(r)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meResponse{ID: u.ID, Name: u.Name}) // a client that hung up cannot be told
}

// health answers the liveness probe.
func health(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok\n")) // a client that hung up cannot be told
}

// signInPageHTML draws one link per provider from routeSignIn, marks the
// development stand-in, and shows the sentence for the ?error code a refused
// callback landed with. It names no provider itself.
const signInPageHTML = `<!doctype html>
<meta charset="utf-8">
<title>Sign in</title>
<h1>Sign in</h1>
<p id="msg"></p>
<div id="buttons"></div>
<script>
fetch("` + routeSignIn + `").then(r => r.json()).then(page => {
  const code = new URLSearchParams(location.search).get("error");
  if (code) document.getElementById("msg").textContent = page.refusals[code] || "Sign-in failed (" + code + ").";
  for (const p of page.providers) {
    const a = document.createElement("a");
    a.href = "` + authPrefix + `/oauth/" + p.id + "/start";
    a.textContent = "Continue with " + p.name + (p.development ? " (development)" : "");
    a.dataset.provider = p.id;
    a.dataset.icon = p.icon || "";
    document.getElementById("buttons").append(a, document.createElement("br"));
  }
});
</script>
`

// signIn serves signInPageHTML.
func signIn(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(signInPageHTML)) // a client that hung up cannot be told
}

// logMailer prints mail instead of sending it. This app sends none: the
// email plugin is here to store the address a provider vouches for.
type logMailer struct{}

// Send logs the message.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
