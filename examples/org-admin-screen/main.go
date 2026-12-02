// Command org-admin-screen runs an app with organizations and the two
// screens that need more than the signed-in person's own view: a Members
// page that shows each member's email address beside their name and role,
// and an operator's page that lists the app's users with the organizations
// each belongs to.
//
//	go run ./org-admin-screen
//	go run ./org-admin-screen grant alice@example.com
//
// Mail is printed to the log instead of sent.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "org-admin-screen.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// peoplePath is the operator's page: users with their organizations.
	peoplePath = "/admin/people"
	// grantCommand is the subcommand that makes the first admin.
	grantCommand = "grant"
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
	ctx := context.Background()
	if _, err := a.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) == 3 && os.Args[1] == grantCommand {
		id, err := grantByEmail(ctx, a, os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s (%s) is an admin\n", os.Args[2], id)
		return
	}
	h, err := newHandler(a)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// newOrganizations builds the organization plugin for a Members page that
// shows addresses. MemberEmails puts each member's email address in every
// result that lists members (the members route, get-full-organization and
// MembersFor), loaded for the whole page in one query. It is off by default
// because every member who may list the members then sees every other
// member's address.
//
//ds:def id=orgadminscreen-neworganizations-4q7mx2vk owner=@khanakia stability=stable
func newOrganizations() *organization.Plugin {
	return organization.New(organization.MemberEmails())
}

// plugins is the plugin list, shared with the test's harness: passwords,
// the admin plugin as the operator's gate, and organizations.
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(),
		admin.New(),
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

// grantByEmail makes the owner of a verified address an admin, from the
// command line: the first admin cannot be made by another one.
func grantByEmail(ctx context.Context, a *auth.Auth, address string) (string, error) {
	ad, err := auth.PluginOf[*admin.Plugin](a)
	if err != nil {
		return "", err
	}
	idn, err := a.FindIdentity(ctx, email.KindEmail, address, true)
	if err != nil {
		return "", fmt.Errorf("find a verified %s: %w", address, err)
	}
	return idn.UserID, ad.Grant(ctx, idn.UserID)
}

// newHandler mounts the library's routes, the organization plugin's members
// route among them, and the operator's page.
func newHandler(a *auth.Auth) (http.Handler, error) {
	ad, err := auth.PluginOf[*admin.Plugin](a)
	if err != nil {
		return nil, err
	}
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("GET "+peoplePath, authhttp.Middleware(a)(peoplePage(ad, orgs)))
	return mux, nil
}

// membership is one organization a person belongs to, with their role in it.
type membership struct {
	Org  string            `json:"org"`
	Slug string            `json:"slug"`
	Role organization.Role `json:"role"`
}

// personRow is one user on the operator's page.
type personRow struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Email string       `json:"email"`
	Orgs  []membership `json:"orgs"`
}

// peopleAnswer is one page of the operator's page.
type peopleAnswer struct {
	People []personRow `json:"people"`
	Total  int64       `json:"total"`
}

// people is the operator's page: one page of the app's users and, beside
// each, the organizations they belong to with their role. The admin
// plugin's list is the gate (it answers only an admin) and gives the page of
// users; UserOrgsFor then gives the organizations of all of them in one
// query. UserOrgsFor checks no session and no membership, so it is called
// only after the gate.
//
//ds:def id=orgadminscreen-people-9k3wz6tn owner=@khanakia stability=stable
func people(ctx context.Context, ad *admin.Plugin, orgs *organization.Plugin, in admin.UsersRequest) (peopleAnswer, error) {
	users, err := ad.Users(ctx, in)
	if err != nil {
		return peopleAnswer{}, err
	}
	ids := make([]string, 0, len(users.Users))
	for _, u := range users.Users {
		ids = append(ids, u.ID)
	}
	byUser, err := orgs.UserOrgsFor(ctx, ids...)
	if err != nil {
		return peopleAnswer{}, err
	}
	out := peopleAnswer{People: make([]personRow, 0, len(users.Users)), Total: users.Total}
	for _, u := range users.Users {
		row := personRow{ID: u.ID, Name: u.Name, Email: u.Email, Orgs: []membership{}}
		for _, o := range byUser[u.ID] { // absent for a person in no organization
			row.Orgs = append(row.Orgs, membership{Org: o.Name, Slug: o.Slug, Role: o.Role})
		}
		out.People = append(out.People, row)
	}
	return out, nil
}

// peoplePage serves people as JSON; a caller who is not an admin gets the
// admin plugin's own refusal.
func peoplePage(ad *admin.Plugin, orgs *organization.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := people(r.Context(), ad, orgs, admin.UsersRequest{Query: r.URL.Query().Get("query")})
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out) // a client that hung up cannot be told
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
