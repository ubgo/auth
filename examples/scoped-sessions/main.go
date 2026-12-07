// Command scoped-sessions serves many tenants on one origin, a path per
// tenant (/t/acme/…, /t/globex/…), with one session cookie for the origin,
// and binds each session to the tenants its user belongs to. alice, signed
// up at acme, is signed in at /t/acme/ and signed out at /t/globex/, so a
// page that reads "the signed-in user plus the tenant in the path" never
// lets her into globex.
//
//	go run ./scoped-sessions
//
// Mail is printed to the log instead of sent.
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
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "scoped-sessions.db"
	// tenantPrefix is where a tenant's routes live: /t/<tenant>/auth/… and
	// /t/<tenant>/workspace.
	tenantPrefix = "/t/"
	// authPrefix is where the library's routes are mounted under the tenant.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs, and links in mail point at it.
	baseURL = "http://localhost:" + port
)

// sqlitePragmas are the settings every SQLite connection needs: WAL so
// readers do not block the writer, and a busy timeout instead of an
// immediate "database is locked".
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

	a, err := auth.New(append(appOptions(), auth.WithDB(db, sqlb.SQLiteDialect{}), auth.WithBaseURL(baseURL), auth.WithPlugins(plugins(logMailer{})...))...)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(a), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// plugins makes email addresses unique per tenant (ScopedByTenant): a
// sign-up at acme gives the user an identity in acme, which is what a
// scoped session is judged by.
//
//ds:def id=scopedsessions-plugins-5kw2nq8v owner=@khanakia stability=stable
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.ScopedByTenant(), email.WithMailer(m)),
		password.New(),
	}
}

// appOptions binds every session to the tenants its user has an identity
// in. Without it alice's acme session would be signed in at globex too, as
// her acme user.
//
//ds:def id=scopedsessions-appoptions-9qm3wk7d owner=@khanakia stability=stable
func appOptions() []auth.Option {
	return []auth.Option{auth.WithScopedSessions()}
}

// newHandler puts the tenant from the path into the request context first,
// and only then resolves the session (authhttp.Middleware) and runs the
// library's routes, so the session is judged in that tenant. The order
// matters: a session resolved before the tenant is known is not judged
// again by CurrentUser.
//
//ds:def id=scopedsessions-newhandler-3vn8kq5w owner=@khanakia stability=stable
func newHandler(a *auth.Auth) http.Handler {
	inner := http.NewServeMux()
	inner.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	inner.Handle("/workspace", authhttp.Middleware(a)(authhttp.RequireUser(workspaceHandler())))

	mux := http.NewServeMux()
	mux.Handle(tenantPrefix+"{tenant}/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := r.PathValue("tenant")
		r = r.WithContext(auth.WithScope(r.Context(), tenant))
		http.StripPrefix(tenantPrefix+tenant, inner).ServeHTTP(w, r)
	}))
	return mux
}

// workspaceResponse is what /t/{tenant}/workspace answers.
type workspaceResponse struct {
	Tenant string `json:"tenant"`
	UserID string `json:"userId"`
}

// workspaceHandler is a tenant's members-only page. It trusts the signed-in
// user and the tenant in the path, with no membership check of its own:
// under WithScopedSessions a user who is not in the tenant never gets here
// (RequireUser answers 401).
//
//ds:def id=scopedsessions-workspacehandler-7wd4kn2q owner=@khanakia stability=stable
func workspaceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, _ := auth.ScopeFrom(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workspaceResponse{Tenant: tenant, UserID: authhttp.MustUser(r).ID}) // a client that hung up cannot be told
	})
}

// logMailer prints mail instead of sending it.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
