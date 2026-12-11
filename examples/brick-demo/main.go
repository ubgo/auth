// Command brick-demo is a small brick app whose sign-in, sign-up, password
// reset, magic link, email verification, two-step verification, account,
// organization, admin, activity, phone, username, terms, email-challenge,
// device and wallet pages are ubgo/auth's brick components (clients/brick).
// Mail and text messages are not sent: they are printed to the log and
// listed at /outbox, so every link and code can be followed by hand. The
// first account with ADMIN_EMAIL (alice@example.com by default), once its
// address is verified, is an admin and sees /admin/users. Passkeys and security keys work in a browser on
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	authbrick "github.com/ubgo/auth/clients/brick"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/deviceauth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/emailchallenge"
	"github.com/ubgo/auth/plugin/lastlogin"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/siwe"
	"github.com/ubgo/auth/plugin/terms"
	"github.com/ubgo/auth/plugin/twofactor"
	"github.com/ubgo/auth/plugin/username"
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

// adminEmail is the address whose verified holder is an admin.
var adminEmail = cmp.Or(os.Getenv("ADMIN_EMAIL"), "alice@example.com")

// termsVersion is the version of the demo's terms a sign-up accepts.
const termsVersion = "2026-12"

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
// OAuth development provider. m takes mail and text messages both.
func newAuth(db *sql.DB, base string, m *outbox, pw []password.Option, iss *oauthdev.Issuer, opts ...auth.Option) (*auth.Auth, error) {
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
		// The verified holder of ADMIN_EMAIL is an admin; every account's
		// events are kept for /activity and /admin/audit.
		admin.New(admin.AdminEmails(adminEmail)),
		audit.New(),
		// Sign-in by a texted code (the outbox takes the texts) and
		// usernames, both set on /identity.
		phone.New(phone.Login(), phone.SignInWithCode(), phone.Multiple(), phone.WithSMS(texts{m})),
		username.New(username.Login()),
		terms.New(terms.Current(termsVersion)),
		// Passwordless sign-in that always signs in the browser that asked
		// (/email-sign-in, the mail links to /email-challenge); devices
		// with no keyboard (/device); Ethereum wallets on /sign-in.
		emailchallenge.New(),
		deviceauth.New(),
		siwe.New(),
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
	// Every page under content/, at its path: content/admin/users.brick is
	// /admin/users.
	err = fs.WalkDir(content, "content", func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(file, ".brick") {
			return err
		}
		name := strings.TrimSuffix(strings.TrimPrefix(file, "content/"), ".brick")
		path := "/" + name
		if name == "index" {
			path = "/{$}"
		}
		mux.Handle(path, c.Handle(eng, file))
		return nil
	})
	return mux, err
}

// outbox keeps the last mails so the demo can show them: a dev stand-in for
// a real mailer, never for production. The library delivers in the
// background after its transaction commits, so Send runs on its own
// goroutine.
type outbox struct {
	mu    sync.Mutex
	mails []email.Mail
	// settle, when set, waits for deliveries still running before the
	// outbox is read (the tests set it to Auth.WaitDeliveries, so a code is
	// there the moment the request that sent it has answered).
	settle func()
}

func (o *outbox) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.mails = append(o.mails, m)
	if len(o.mails) > 20 {
		o.mails = o.mails[1:]
	}
	return nil
}

// texts is the outbox as the phone plugin's SMSSender: a text message is
// kept like a mail to its number.
type texts struct{ o *outbox }

func (t texts) Send(ctx context.Context, number, text string) error {
	return t.o.Send(ctx, email.Mail{To: number, Subject: "Text message", Text: text})
}

// list is a copy of the mails, oldest first.
func (o *outbox) list() []email.Mail {
	if o.settle != nil {
		o.settle()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.mails)
}

// ServeHTTP lists the mails, newest first, with their links made relative to
// this server so they open here.
func (o *outbox) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString(`<!doctype html><meta charset="utf-8"><title>Outbox</title><body style="font:14px system-ui;max-width:720px;margin:32px auto"><h1>Outbox</h1><p>Mail the demo would have sent. <a href="/">Home</a></p>`)
	mails := o.list()
	for i := len(mails) - 1; i >= 0; i-- {
		m := mails[i]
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
