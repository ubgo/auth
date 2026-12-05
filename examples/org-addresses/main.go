// Command org-addresses runs an app whose organizations live at the top of
// its own URLs, example.com/<slug>/...: the words the app's own pages use
// there are reserved, a slug must be one the router can serve, and a renamed
// organization keeps its old slug, so an old link is sent on to the new
// address and never reaches a stranger who took the old name.
//
//	go run ./org-addresses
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
	"regexp"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "org-addresses.db"
	// authPrefix is where the library's routes are mounted. Its first
	// segment is one of the app's own words, so it is reserved below.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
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

	a, err := newAuth(db, logMailer{})
	if err != nil {
		log.Fatal(err) // a broken plugin combination fails here, not in production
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

// appWords are the first path segments the app serves itself; no
// organization may take one, or its address would be the app's page.
var appWords = []string{"auth", "admin", "settings", "login", "signup", "static"}

// routableSlug is the shape the app's router accepts as an organization's
// segment: letters and digits in groups joined by single dashes. It is
// narrower than organization.SlugPattern, which also accepts "acme-" and
// "a--b".
var routableSlug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString

// newOrganizations builds the organization plugin for organizations that
// live at example.com/<slug>: the app's own words are reserved, every slug
// is one the router can serve, and a rename keeps the old slug for the
// organization, so nobody else can take it and old links can be sent on.
//
//ds:def id=orgaddresses-neworganizations-2k8wq5nx owner=@khanakia stability=stable
func newOrganizations() *organization.Plugin {
	return organization.New(
		organization.ReservedSlugs(appWords...),
		organization.SlugRule(routableSlug),
		organization.KeepFormerSlugs(),
	)
}

// plugins is the plugin list, shared with the test's harness.
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(),
		newOrganizations(),
	}
}

// newAuth wires the library.
func newAuth(db *sql.DB, m email.Mailer) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(plugins(m)...),
	)
}

// newHandler mounts the library's routes and, at every other path, the
// organizations' pages.
func newHandler(a *auth.Auth) (http.Handler, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("/", authhttp.Middleware(a)(orgPage(orgs)))
	return mux, nil
}

// orgAnswer is what an organization's page shows its members.
type orgAnswer struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
	Path string `json:"path"`
}

// sendOldLink answers a request for example.com/<slug>/<rest> whose slug an
// organization was renamed away from: a permanent redirect to the same
// path under the organization's current slug. It reports false when slug
// is nobody's former slug, so the caller serves the page as usual. The old
// address was public, and so is the new one, so the redirect is the same
// for every visitor; the page behind it still checks membership.
//
//ds:def id=orgaddresses-sendoldlink-7n3xk9wq owner=@khanakia stability=stable
func sendOldLink(w http.ResponseWriter, r *http.Request, orgs *organization.Plugin, slug, rest string) (bool, error) {
	orgID, ok, err := orgs.FormerSlugOwner(r.Context(), slug)
	if err != nil || !ok {
		return false, err
	}
	o, err := orgs.GetFor(r.Context(), orgID)
	if err != nil {
		return false, err
	}
	target := "/" + o.Slug + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusPermanentRedirect)
	return true, nil
}

// orgPage serves example.com/<slug>/<rest>: an old slug is sent on to the
// current one; a live slug answers the organization to its members (a
// stranger or a signed-out visitor gets the plugin's 404 or 401).
func orgPage(orgs *organization.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		slug, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if slug == "" {
			http.NotFound(w, r)
			return
		}
		if rest != "" {
			rest = "/" + rest
		}
		sent, err := sendOldLink(w, r, orgs, slug, rest)
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		if sent {
			return
		}
		o, err := orgs.Get(r.Context(), organization.GetRequest{OrgSlug: slug})
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(orgAnswer{Name: o.Name, Slug: o.Slug, Path: rest}) // a client that hung up cannot be told
	})
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an email
// API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
