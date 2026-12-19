// Command bearer-spa is a browser app that never holds a session cookie. The
// deployment turns session cookies off (auth.WithTokenDelivery with
// DeliveryRefresh): every sign-in answers a short-lived access token and a
// refresh token in response headers, the page sends the access token as
// Authorization: Bearer, and sign-out drops both.
//
//	go run ./bearer-spa
//
// Then open http://localhost:8081 and sign in as one of the development
// stand-in's made-up people. The sign-in is a browser navigation (start,
// the stand-in's consent page, the callback), and a navigation cannot read a
// response header, so the callback lands back on the page with a single-use
// code in the URL fragment (#handoff=…) and no cookie. The page redeems the
// code at POST /auth/redeem, bound to a verifier only it holds, and gets the
// pair. It calls /me with the access token, swaps the refresh token for a
// new pair at POST /auth/token/refresh, and signs out.
//
// The development stand-in signs in anyone it lists; it is built only with
// Development(true), so this program is a development tool, not a template
// for production wiring of the provider.
package main

import (
	"cmp"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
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
	// dbFile is the SQLite database the example creates next to it.
	dbFile = "bearer-spa.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
	// accessTTL is how long an access token works; the refresh token keeps
	// the session for its usual lifetime.
	accessTTL = 5 * time.Minute
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr listens on this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL.
	baseURL = "http://" + addr
	// secret derives the access tokens' key. A real app reads 32 random
	// bytes from its secret store; a fixed value would let anyone who reads
	// this file forge access tokens.
	secret = []byte(cmp.Or(os.Getenv("AUTH_SECRET"), "development-only-secret-0123456789abcdef"))
)

//go:embed page.html
var page []byte

// sqlitePragmas are the settings every SQLite connection needs: WAL so readers
// do not block the writer, and a busy timeout instead of an immediate
// "database is locked".
const sqlitePragmas = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

// sqliteDSN builds the SQLite URI for a database file, escaping the path so a
// "#" or "?" in it cannot start the URI's fragment or query.
func sqliteDSN(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + sqlitePragmas
}

func main() {
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	a, dev, err := newAuth(db, baseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(a, dev), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// cookielessOptions are the settings this example is about: an access and
// refresh pair for every sign-in, and no session cookie anywhere. Redirect
// sign-ins hand off through the fragment (WithTokenDelivery implies
// WithRedirectHandoff with AllSignIns).
//
//ds:def id=bearerspa-options-4kw8nq2x owner=@khanakia stability=stable
func cookielessOptions() []auth.Option {
	return []auth.Option{
		auth.WithSecret(secret),
		auth.WithRefreshTokens(auth.RefreshTokens{AccessTTL: accessTTL}),
		auth.WithTokenDelivery(auth.DeliveryRefresh),
	}
}

// newAuth wires the development stand-in as the only provider, with the
// cookieless options; extra options (a test clock) come last.
func newAuth(db *sql.DB, base string, extra ...auth.Option) (*auth.Auth, *oauthdev.Issuer, error) {
	dev, err := oauthdev.New(base, oauthdev.Development(true))
	if err != nil {
		return nil, nil, err
	}
	opts := append([]auth.Option{
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(email.New(email.NoMail()), oauth.New(oauth.WithProviders(dev.Provider()))),
	}, cookielessOptions()...)
	a, err := auth.New(append(opts, extra...)...)
	return a, dev, err
}

// newHandler mounts the page, the library's routes, the stand-in's pages
// and /me, which only a signed-in user may see.
func newHandler(a *auth.Auth, dev *oauthdev.Issuer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// A strict policy is the app's half of keeping a token out of a
		// script's reach: no inline script, no other origin.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("GET /page.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(script)
	})
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle(oauthdev.PathPrefix+"/", dev)
	mux.Handle("GET /me", authhttp.Middleware(a)(authhttp.RequireUser(http.HandlerFunc(me))))
	return mux
}

//go:embed page.js
var script []byte

// me answers the signed-in user.
func me(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.CurrentUser(r.Context()) // RequireUser let only a user through
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id": u.ID, "name": u.Name})
}
