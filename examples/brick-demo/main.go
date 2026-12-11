// Command brick-demo is a small brick app whose sign-in, sign-up, password
// reset, magic link, email verification, two-step verification and account
// pages are ubgo/auth's brick components (clients/brick). Mail is not sent:
// it is printed to the log and listed at /outbox, so every link can be
// followed by hand. Passkeys and security keys work in a browser on
// localhost; DEV_SIGNIN=1 adds the OAuth development provider (oauthdev,
// development only), so the provider buttons and connected accounts can
// be tried with no client registered anywhere.
//
//	GOPRIVATE=github.com/ubgo/brick go run .   # then open http://localhost:8081
//	DEV_SIGNIN=1 GOPRIVATE=github.com/ubgo/brick go run .
//
// It needs brick, which is not released yet (clients/brick/README.md).
package main

import (
	"cmp"
	"context"
	"database/sql"
	"embed"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	authbrick "github.com/ubgo/auth/clients/brick"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/lastlogin"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/twofactor"
	"github.com/ubgo/brick"
	assetshttp "github.com/ubgo/brick/contrib/assets-http"
	kitstarlark "github.com/ubgo/brick/contrib/kit-starlark"
	scriptstarlark "github.com/ubgo/brick/contrib/script-starlark"
	"github.com/ubgo/brick/state"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

//go:embed content
var content embed.FS

const (
	dbFile            = "brick-demo.db"
	authPrefix        = "/auth"
	readHeaderTimeout = 5 * time.Second
)

// The port comes from $PORT with the examples' default 8081, so two
// examples can listen side by side; BASE_URL follows it.
var port = cmp.Or(os.Getenv("PORT"), "8081")

var baseURL = cmp.Or(os.Getenv("BASE_URL"), "http://localhost:"+port)

func main() {
	db, err := sql.Open("sqlite", "file:"+dbFile+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	box := &outbox{}
	// The development provider approves whoever clicks, so it is on only
	// when the environment says this is development.
	var iss *oauthdev.Issuer
	if os.Getenv("DEV_SIGNIN") == "1" {
		if iss, err = oauthdev.New(baseURL, oauthdev.Development(true), oauthdev.AuthPrefix(authPrefix)); err != nil {
			log.Fatal(err)
		}
	}
	a, err := newAuth(db, baseURL, box, nil, iss, auth.WithSecret([]byte(demoSecret())))
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	h, err := newHandler(a, box, iss)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: ":" + port, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// demoSecret is the key that seals two-step secrets. A real app reads it
// from its secret store; the demo takes AUTH_SECRET or a fixed dummy value.
func demoSecret() string {
	return cmp.Or(os.Getenv("AUTH_SECRET"), "demo-only-secret-change-me-0123456789")
}

// newAuth wires the plugins the components use; pw tunes the password
// plugin (the test lowers the hashing cost), and iss, when set, is the
// OAuth development provider.
func newAuth(db *sql.DB, base string, m email.Mailer, pw []password.Option, iss *oauthdev.Issuer, opts ...auth.Option) (*auth.Auth, error) {
	pk := passkey.New(passkey.DisplayName("Acme"))
	plugins := []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(pw...),
		magiclink.New(),
		pk,
		// Security keys as second factors are the passkey plugin's keys.
		twofactor.New(twofactor.WithSecurityKeys(pk.SecurityKeys())),
		// The cookie lets the sign-in page mark the method used last, the
		// provider by name.
		lastlogin.New(lastlogin.WithCookie("", 0), lastlogin.WithResolver(lastlogin.ProviderResolver)),
		// Organizations show members' addresses and prove email domains
		// through DNS; invitations go through the email plugin's mailer
		// (the outbox) and link to /invitations.
		organization.New(organization.MemberEmails(), organization.Domains(organization.DomainsConfig{})),
		apikey.New(apikey.Scopes("read", "write")),
	}
	if iss != nil {
		plugins = append(plugins, oauth.New(oauth.WithProviders(iss.Provider())))
	}
	return auth.New(append([]auth.Option{
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(plugins...),
	}, opts...)...)
}

// newHandler builds the brick engine with the auth library and mounts every
// page, brick's action endpoint and assets, and the auth routes.
func newHandler(a *auth.Auth, box *outbox, iss *oauthdev.Issuer) (http.Handler, error) {
	c := authbrick.New(a, authbrick.Options{AppName: "Acme", AfterSignIn: "/account", APIPrefix: authPrefix})
	sc, err := scriptstarlark.New(c.WithGlobals(kitstarlark.WithKit(scriptstarlark.Options{}, kitstarlark.Options{})))
	if err != nil {
		return nil, err
	}
	bo := brick.Options{FS: content, Scripting: sc, State: state.Options{Store: state.NewMemoryStore(0, 0)}}
	c.Apply(&bo)
	eng, err := brick.New(bo)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle(brick.DefaultAssetBase+brick.ActionEndpoint, c.Handler(eng.ActionHandler()))
	mux.Handle(brick.DefaultAssetBase, assetshttp.Handler(brick.DefaultAssetBase, func() assetshttp.Source { return eng }))
	mux.Handle("GET /outbox", box)
	if iss != nil {
		mux.Handle(iss.Path()+"/", iss)
	}
	pages, err := fs.Glob(content, "content/*.brick")
	if err != nil {
		return nil, err
	}
	for _, file := range pages {
		name := strings.TrimSuffix(strings.TrimPrefix(file, "content/"), ".brick")
		path := "/" + name
		if name == "index" {
			path = "/{$}"
		}
		mux.Handle(path, c.Handle(eng, file))
	}
	return mux, nil
}

// outbox keeps the last mails so the demo can show them: a dev stand-in for
// a real mailer, never for production.
type outbox struct{ mails []email.Mail }

func (o *outbox) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	o.mails = append(o.mails, m)
	if len(o.mails) > 20 {
		o.mails = o.mails[1:]
	}
	return nil
}

// ServeHTTP lists the mails, newest first, with their links made relative to
// this server so they open here.
func (o *outbox) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString(`<!doctype html><meta charset="utf-8"><title>Outbox</title><body style="font:14px system-ui;max-width:720px;margin:32px auto"><h1>Outbox</h1><p>Mail the demo would have sent. <a href="/">Home</a></p>`)
	for i := len(o.mails) - 1; i >= 0; i-- {
		m := o.mails[i]
		b.WriteString("<article style=\"border:1px solid #ddd;border-radius:8px;padding:12px;margin:12px 0\"><b>" + htmlEscape(m.Subject) + "</b> to " + htmlEscape(m.To) + "<pre style=\"white-space:pre-wrap\">" + linkify(m.Text) + "</pre></article>")
	}
	_, _ = w.Write([]byte(b.String())) // a client that hung up cannot be told
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// linkify turns the http(s) links of a mail into anchors.
func linkify(text string) string {
	words := strings.Fields(text)
	out := htmlEscape(text)
	for _, w := range words {
		if u, err := url.Parse(w); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			e := htmlEscape(w)
			out = strings.Replace(out, e, `<a href="`+e+`">`+e+`</a>`, 1)
		}
	}
	return out
}
