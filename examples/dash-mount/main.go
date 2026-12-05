// Command dash-mount is an app whose top-level paths belong to its users:
// /acme is the acme workspace's page and /acme/<anything> is the
// workspace's own content, so every path of the app itself lives under "/-/".
// The auth handler is mounted at "/-/auth" and, in development, the
// stand-in provider's pages at "/-/dev/oauth": oauth.MountPrefix,
// oauthdev.Mount and oauthdev.AuthPrefix make the redirect URIs, the
// callback relay and the stand-in follow the handler.
//
//	APP_ENV=dev go run ./dash-mount
//
// then open http://localhost:8081/-/auth/oauth/dev/start, pick a person, and
// http://localhost:8081/-/api/me answers who you are.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	dbFile = "dash-mount.db"
	// appPrefix starts every path of the app itself; every other path is a
	// workspace's.
	appPrefix = "/-"
	// authPrefix is where the auth handler is mounted. It is given to
	// authhttp.Prefix, oauth.MountPrefix and oauthdev.AuthPrefix, so the
	// handler, the redirect URIs and the stand-in agree.
	authPrefix = appPrefix + "/auth"
	// devPath is where the development stand-in's pages live.
	devPath = appPrefix + "/dev/oauth"
	// routeMe is one of the app's own routes, behind the gate.
	routeMe = appPrefix + "/api/me"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
	// sqlitePragmas: WAL so readers do not block the writer, and a busy
	// timeout instead of an immediate "database is locked".
	sqlitePragmas = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
)

var (
	// port is 8081, or $PORT, so two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// baseURL is the app's public URL.
	baseURL = "http://localhost:" + port
)

// errNotDevelopment: this example signs in only through the development
// stand-in, so it runs only with APP_ENV=dev.
var errNotDevelopment = errors.New("dash-mount signs in through the development stand-in only: run it with APP_ENV=dev")

func main() {
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: dbFile}).EscapedPath()+"?"+sqlitePragmas)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	app, err := newApp(db, baseURL, os.Getenv("APP_ENV") == "dev")
	if err != nil {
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
	log.Printf("listening on %s; register %s at a real provider", baseURL, app.oauth.RedirectURI("google"))
	srv := &http.Server{Addr: "localhost:" + port, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// app is the wired auth instance, its oauth plugin and the stand-in.
type app struct {
	auth  *auth.Auth
	oauth *oauth.Plugin
	dev   *oauthdev.Issuer
}

// newApp builds the stand-in at devPath with the plugin's prefix, and the
// oauth plugin told where the handler is mounted.
//
//ds:def id=dashmount-newapp-c2wafej5 owner=@khanakia stability=stable
func newApp(db *sql.DB, base string, development bool) (*app, error) {
	dev, err := oauthdev.New(base, oauthdev.Development(development),
		oauthdev.Mount(devPath), oauthdev.AuthPrefix(authPrefix))
	if err != nil {
		return nil, errors.Join(errNotDevelopment, err)
	}
	op := oauth.New(oauth.WithProviders(dev.Provider()), oauth.MountPrefix(authPrefix))
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(email.New(email.WithMailer(logMailer{})), op),
	)
	if err != nil {
		return nil, err
	}
	return &app{auth: a, oauth: op, dev: dev}, nil
}

// handler mounts the auth handler at authPrefix and the stand-in at its
// path, behind one gate, and leaves every path outside appPrefix to the
// workspaces.
//
//ds:def id=dashmount-handler-sr8ua6pc owner=@khanakia stability=stable
func (p *app) handler() (http.Handler, error) {
	opts := []authhttp.Option{authhttp.Prefix(authPrefix)}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(p.auth, opts...))
	mux.Handle(p.dev.Path()+"/", p.dev)
	mux.HandleFunc("GET "+routeMe, me)
	public := append(p.dev.Public(),
		authhttp.Public{Pattern: "GET " + authPrefix + "/oauth/{provider}/start", Reason: "sign-in start: a signed-out browser begins the flow"},
		authhttp.Public{Pattern: "GET " + authPrefix + "/oauth/{provider}/callback", Reason: "the provider's redirect back to a not-yet-signed-in browser"},
	)
	gate, err := authhttp.Gate(p.auth, public, opts...)
	if err != nil {
		return nil, err
	}
	app := gate(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == appPrefix || strings.HasPrefix(r.URL.Path, appPrefix+"/") {
			app.ServeHTTP(w, r)
			return
		}
		workspace(w, r)
	}), nil
}

// me answers the signed-in user; the gate already refused everyone else.
func me(w http.ResponseWriter, r *http.Request) {
	u := authhttp.MustUser(r)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id": u.ID, "name": u.Name})
}

// workspace stands for the users' own pages: /acme, /acme/anything.
func workspace(w http.ResponseWriter, r *http.Request) {
	name, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("workspace " + name + "\n"))
}

// logMailer prints instead of sending: this example sends no mail.
type logMailer struct{}

// Send logs the subject and recipient only.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to %s: %s", m.To, m.Subject)
	return nil
}
