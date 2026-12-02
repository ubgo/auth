// Command admin-own-api names its admins by email address in configuration
// and serves its own admin API instead of the library's routes: whoever
// signs in holding a listed address verified is an admin, with no grant
// step, and the admin plugin is called from Go only, by handlers the app
// mounts where it wants them.
//
//	ADMIN_EMAILS=alice@example.com go run ./admin-own-api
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
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "admin-own-api.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// envAdminEmails names the admins: email addresses separated by commas.
	envAdminEmails = "ADMIN_EMAILS"
	// adminEmailSeparator separates the addresses in envAdminEmails.
	adminEmailSeparator = ","
	// The app's own admin API. The paths are the app's choice; nothing of
	// the library's lives under them.
	routeUsers = "/api/admin/users"
	routeBan   = "/api/admin/ban"
	routeAudit = "/api/admin/audit"
	// homePage is where the sign-in page sends a signed-in user.
	homePage = "/me"
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
	readHeaderTimeout = 5 * time.Second
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	// Use ":" + port to accept connections from the network.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs, and links in mail point at it.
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

func main() {
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	a, err := newAuth(db, logMailer{}, adminEmails(os.Getenv(envAdminEmails)))
	if err != nil {
		log.Fatal(err) // a list that is not email addresses fails here, not in production
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	h, err := newHandler(a)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// adminEmails splits the configured list into addresses, dropping empty
// entries, so an unset variable names nobody rather than one empty address.
func adminEmails(list string) []string {
	var out []string
	for _, addr := range strings.Split(list, adminEmailSeparator) {
		if addr = strings.TrimSpace(addr); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

// newAuth wires sign-in by mailed link, the audit log, and the admin plugin
// with two options. AdminEmails makes whoever holds one of the configured
// addresses verified an admin, decided at each call, so an operator is an
// admin from their first sign-in and stops being one when the address leaves
// the list or their account. WithoutRoutes takes the plugin's HTTP routes
// away: its operations are reached only through its Go methods, which the
// app calls from its own handlers.
//
//ds:def id=adminown-newauth-5k9wq3xm owner=@khanakia stability=stable
func newAuth(db *sql.DB, m email.Mailer, admins []string) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m)),
			magiclink.New(magiclink.SignUp()),
			admin.New(admin.AdminEmails(admins...), admin.WithoutRoutes()),
			audit.New(),
		),
	)
}

// newHandler mounts the library's routes (none of them the admin plugin's),
// the page a mailed link opens, and the app's own admin API. The middleware
// puts the request's session in the context; the admin plugin's Go methods
// read it from there and refuse anyone who is not an admin, so the handlers
// carry no check of their own.
//
//ds:def id=adminown-newhandler-8n4xw2qk owner=@khanakia stability=stable
func newHandler(a *auth.Auth) (http.Handler, error) {
	ad, err := auth.PluginOf[*admin.Plugin](a)
	if err != nil {
		return nil, err
	}
	mw := authhttp.Middleware(a)
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.HandleFunc("GET "+magiclink.DefaultPage, linkPage)
	mux.Handle("GET "+homePage, mw(authhttp.RequireUser(http.HandlerFunc(me))))
	mux.Handle("GET "+routeUsers, mw(users(ad)))
	mux.Handle("POST "+routeBan, mw(ban(ad)))
	mux.Handle("GET "+routeAudit, mw(auditLog(ad)))
	return mux, nil
}

// users answers the user list. ad.Users runs the same operation the
// library's route would: signed in, permitted, hooks, audit.
//
//ds:def id=adminown-users-2q7mk9xw owner=@khanakia stability=stable
func users(ad *admin.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, err := ad.Users(r.Context(), admin.UsersRequest{Sort: admin.UserSortNameAsc})
		answer(w, r, page, err)
	}
}

// banRequest is the body of the app's ban route.
type banRequest struct {
	UserID string `json:"userId"`
	Reason string `json:"reason"`
}

// ban bans a user. The plugin still requires a fresh sign-in and still
// refuses an admin target, a listed one included.
func ban(ad *admin.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in banRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			authhttp.WriteErrorFor(w, r, auth.ErrBadRequest)
			return
		}
		answer(w, r, auth.Done{OK: true}, ad.Ban(r.Context(), in.UserID, in.Reason))
	}
}

// auditLog answers the audit log, where the ban above is recorded with the
// admin as its actor although no library route served it.
func auditLog(ad *admin.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, err := ad.Audit(r.Context(), audit.Query{Op: admin.EndpointBan})
		answer(w, r, page, err)
	}
}

// answer writes v as JSON, or err in the library's error shape, so the app's
// API refuses the way the library's routes do.
func answer(w http.ResponseWriter, r *http.Request, v any, err error) {
	if err != nil {
		authhttp.WriteErrorFor(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a client that hung up cannot be told
}

// meResponse is what /me answers.
type meResponse struct {
	ID string `json:"id"`
}

// me is an app handler: RequireUser has already refused anyone signed out.
func me(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meResponse{ID: authhttp.MustUser(r).ID}) // a client that hung up cannot be told
}

// linkPageHTML is the page a mailed sign-in link opens. It does not sign in
// on load: mail scanners open every link to preview it, and a GET that signed
// in would spend the link before its owner clicked. The button POSTs the
// token from the address bar to the sign-in route, from the app's own origin.
const linkPageHTML = `<!doctype html>
<meta charset="utf-8">
<title>Sign in</title>
<button id="go">Sign in</button>
<pre id="out"></pre>
<script>
document.getElementById("go").onclick = async () => {
  const token = new URLSearchParams(location.search).get("token");
  const res = await fetch("` + authPrefix + `/magiclink/sign-in", {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token}),
  });
  if (res.ok) { location.href = "` + homePage + `"; return; }
  document.getElementById("out").textContent = (await res.json()).error.message;
};
</script>
`

// linkPage serves linkPageHTML.
func linkPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(linkPageHTML)) // a client that hung up cannot be told
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an email
// API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
