// Command audit-sign-ins runs an internal tool whose people are added by an
// administrator and sign in through the company's identity provider, and
// answers the two questions its operators ask of the audit log: who was
// turned away at sign-in, and why; and which account was deleted, once the
// account itself is gone.
//
//	go run ./audit-sign-ins add-person alice@example.com Alice
//	go run ./audit-sign-ins
//
// It needs no provider account: a stand-in identity provider for development
// runs in the same process, at /dev-idp, and signs in whoever its form names.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "audit-sign-ins.db"
	// authPrefix is where the library's routes are mounted; the oauth
	// plugin's default callback URL assumes oauth.DefaultMountPrefix.
	authPrefix = oauth.DefaultMountPrefix
	// providerName is the route segment and stored name of the provider.
	providerName = "corp"
	// devIDPPath is the stand-in identity provider's sign-in page.
	devIDPPath = "/dev-idp"
	// accessLogPath is the operators' page of sign-ins and deleted accounts.
	accessLogPath = "/access-log"
	// addPersonCommand is the subcommand an administrator adds a person with.
	addPersonCommand = "add-person"
	// pageSize is how many events one page of the access log holds.
	pageSize = 2
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
	readHeaderTimeout = 5 * time.Second
)

// The query parameters of the stand-in provider's page and of the access log.
const (
	paramWho         = "who"
	paramState       = "state"
	paramRedirectURI = "redirect_uri"
	paramCode        = "code"
	paramBefore      = "before"
	paramBeforeID    = "beforeId"
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs.
	baseURL = "http://localhost:" + port
)

// operators are the verified addresses that may read the access log. A real
// app asks its own roles (the admin plugin's RequireAdmin, for example).
var operators = []string{"alice@example.com"}

// errBadCursor is the app's refusal for an access-log position it cannot
// read.
var errBadCursor = auth.NewError("app.bad_cursor", http.StatusBadRequest, "The position in the log is not valid.")

// errNotOperator is the app's refusal for a signed-in person who may not
// read the access log.
var errNotOperator = auth.NewError("app.not_operator", http.StatusForbidden, "Only an operator may read the access log.")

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

	au := newAudit()
	a, err := newAuth(db, au, devProvider{})
	if err != nil {
		log.Fatal(err) // a broken plugin combination fails here, not in production
	}
	defer a.Close()
	ctx := context.Background()
	if _, err := a.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	if len(os.Args) == 4 && os.Args[1] == addPersonCommand {
		u, err := addPerson(ctx, a, os.Args[2], os.Args[3])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s (%s) may sign in\n", os.Args[2], u.ID)
		return
	}

	log.Printf("listening on %s; sign in at %s%s/%s/%s/start", baseURL, baseURL, authPrefix, oauth.PluginName, providerName)
	srv := &http.Server{Addr: addr, Handler: newHandler(a, au), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// newAudit builds the audit log. AllSignIns records every sign-in, the
// provider's callback included: a callback is a read (a GET), so without the
// option a refused one leaves no row and nobody can see who was turned away.
// Types names the deletion: this app deletes an account at once, so its
// account-delete operation is the "user deleted" event (the built-in mapping
// gives that type to the confirm step of a deletion by mailed link).
//
//ds:def id=auditsignins-newaudit-3h7kq9wz owner=@khanakia stability=stable
func newAudit() *audit.Plugin {
	return audit.New(
		audit.AllSignIns(),
		audit.Types(map[auth.EndpointID]audit.EventType{auth.EndpointDeleteAccount: audit.TypeUserDeleted}),
	)
}

// newAuth wires the tool: addresses with no mail of the app's own, the
// provider as the only way in and closed to sign-up (an administrator adds
// people), self-service deletion, and the audit log. The test builds the app
// with the same function and its own provider.
func newAuth(db *sql.DB, au *audit.Plugin, corp oauth.Provider) (*auth.Auth, error) {
	var a *auth.Auth
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.NoMail()),
			oauth.New(oauth.WithProviders(corp), oauth.NoSignUp()),
			au,
		),
		auth.WithAccountDeletion(auth.AccountDeletion{}),
		// The hook runs long after New returned, so it reads a through the
		// variable New's result is assigned to.
		auth.WithDataHooks(nameDeletedAccount(func() *auth.Auth { return a })),
	)
	return a, err
}

// nameDeletedAccount is a data hook that writes the address of an account
// into the audit row of the operation that deletes it. The row would
// otherwise carry only the user's id, which names nobody once the user and
// their identities are gone. A data hook holds only the context, so it uses
// auth.Annotate rather than a Call; outside an operation (a job calling
// a.DeleteUser) Annotate reports false and records nothing.
//
//ds:def id=auditsignins-namedeletedaccount-6t2xv8pm owner=@khanakia stability=stable
func nameDeletedAccount(core func() *auth.Auth) auth.DataHooks {
	return auth.DataHooks{User: auth.TableHooks[auth.User]{
		BeforeDelete: func(ctx context.Context, _ sqlb.DBTX, u *auth.User) error {
			ids, err := core().VerifiedIdentities(ctx, u.ID, email.KindEmail)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				auth.Annotate(ctx, auth.AnnotationIdentifier, ids[0].Value)
			}
			return nil
		},
	}}
}

// addPerson is what the administrator does instead of an open sign-up: a
// user with a verified address. The provider's callback then signs in the
// person whose verified address matches, and refuses everyone else.
func addPerson(ctx context.Context, a *auth.Auth, address, name string) (auth.User, error) {
	var u auth.User
	err := a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		var err error
		if u, err = a.CreateUser(ctx, auth.NewUser{Name: name}); err != nil {
			return err
		}
		_, err = a.CreateIdentity(ctx, auth.NewIdentity{UserID: u.ID, Kind: email.KindEmail, Raw: address, Verified: true, Primary: true})
		return err
	})
	return u, err
}

// accessLogTypes are the events the access log shows, of every operation
// that produces them: sign-ins by any method, refused ones included, and
// deleted accounts.
var accessLogTypes = []audit.EventType{audit.TypeUserSignedIn, audit.TypeUserDeleted}

// cursor is a position in the log: the event a page ended on. The zero
// cursor is the start, the newest event.
type cursor struct {
	At time.Time `json:"before"`
	ID string    `json:"beforeId"`
}

// accessLog reads one page of the access log, the events older than after,
// newest first. Types asks for several event types in one query, and Before
// with BeforeID pages by position, so a sign-in recorded while an operator
// reads does not shift the pages: no event is skipped or shown twice.
//
//ds:def id=auditsignins-accesslog-8m4zc5rj owner=@khanakia stability=stable
func accessLog(ctx context.Context, au *audit.Plugin, after cursor) ([]audit.Event, cursor, error) {
	pg, err := au.Events(ctx, audit.Query{
		Types:    accessLogTypes,
		Before:   after.At,
		BeforeID: after.ID,
		Limit:    pageSize,
	})
	if err != nil || len(pg.Events) == 0 {
		return nil, cursor{}, err
	}
	last := pg.Events[len(pg.Events)-1]
	return pg.Events, cursor{At: last.At, ID: last.ID}, nil
}

// newHandler mounts the library's routes, the stand-in provider's page, the
// operators' access log and a page that says who is signed in.
func newHandler(a *auth.Auth, au *audit.Plugin) http.Handler {
	mw := authhttp.Middleware(a)
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.HandleFunc("GET "+devIDPPath, devIDPPage)
	mux.Handle("GET "+accessLogPath, mw(authhttp.RequireUser(accessLogPage(a, au))))
	mux.Handle("GET /me", mw(authhttp.RequireUser(http.HandlerFunc(me))))
	return mux
}

// logLine is one event as the access log shows it.
type logLine struct {
	At         time.Time       `json:"at"`
	Type       audit.EventType `json:"type"`
	OK         bool            `json:"ok"`
	Code       string          `json:"code,omitempty"`
	Identifier string          `json:"identifier,omitempty"`
}

// logPage is one page of the access log and, when the page was not empty,
// where the next one starts.
type logPage struct {
	Events []logLine `json:"events"`
	Next   *cursor   `json:"next,omitempty"`
}

// accessLogPage serves the access log to an operator, a page at a time.
func accessLogPage(a *auth.Auth, au *audit.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := requireOperator(r.Context(), a, authhttp.MustUser(r).ID); err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		after := cursor{ID: r.URL.Query().Get(paramBeforeID)}
		if raw := r.URL.Query().Get(paramBefore); raw != "" {
			at, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				authhttp.WriteErrorFor(w, r, errBadCursor)
				return
			}
			after.At = at
		}
		events, next, err := accessLog(r.Context(), au, after)
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		out := logPage{Events: make([]logLine, 0, len(events))}
		for _, e := range events {
			out.Events = append(out.Events, logLine{At: e.At, Type: e.Type, OK: e.OK, Code: e.Code, Identifier: e.Identifier})
		}
		if len(events) > 0 {
			out.Next = &next
		}
		writeJSON(w, out)
	})
}

// requireOperator refuses anyone whose verified addresses are not on the
// operators list.
func requireOperator(ctx context.Context, a *auth.Auth, userID string) error {
	ids, err := a.VerifiedIdentities(ctx, userID, email.KindEmail)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(ids, func(id auth.Identity) bool { return slices.Contains(operators, id.Value) }) {
		return errNotOperator
	}
	return nil
}

// meResponse is what GET /me answers.
type meResponse struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// me answers the user of the session.
func me(w http.ResponseWriter, r *http.Request) {
	u := authhttp.MustUser(r)
	writeJSON(w, meResponse{ID: u.ID, Name: u.Name})
}

// writeJSON answers v.
func writeJSON[T any](w http.ResponseWriter, v T) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a client that hung up cannot be told
}

// devProvider stands in for the company's identity provider, for
// development only: its sign-in page is this program's /dev-idp, the code it
// hands back is the address typed there, and it vouches for that address
// without asking for anything. Replace it with oauth.Google, oauth.OIDC or
// any other provider.
type devProvider struct{}

// Name is the provider's route segment and stored name.
func (devProvider) Name() string { return providerName }

// AuthCodeURL sends the browser to the stand-in sign-in page.
func (devProvider) AuthCodeURL(state, _, redirectURI string) string {
	return baseURL + devIDPPath + "?" + url.Values{paramState: {state}, paramRedirectURI: {redirectURI}}.Encode()
}

// Exchange turns the code, which is the address the page was given, into a
// profile with that address verified.
func (devProvider) Exchange(_ context.Context, _ *http.Client, code, _, _ string) (oauth.Profile, error) {
	return oauth.Profile{Subject: "dev-" + code, Email: code, EmailVerified: true}, nil
}

// devIDPTemplate is the stand-in sign-in page: a form that asks who signs in.
var devIDPTemplate = template.Must(template.New("dev-idp").Parse(`<!doctype html>
<meta charset="utf-8">
<title>Stand-in identity provider</title>
<form method="get">
<input type="hidden" name="` + paramState + `" value="{{.State}}">
<input type="hidden" name="` + paramRedirectURI + `" value="{{.RedirectURI}}">
<input name="` + paramWho + `" type="email" placeholder="alice@example.com"> <button>Sign in</button>
</form>
`))

// devIDPData fills devIDPTemplate.
type devIDPData struct {
	State       string
	RedirectURI string
}

// devIDPPage is the stand-in provider's sign-in page. With who set it sends
// the browser back to the app's callback with who as the code; without, it
// shows the form. It trusts whatever it is given, which is why it is for
// development only.
func devIDPPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if who := q.Get(paramWho); who != "" {
		back := q.Get(paramRedirectURI) + "?" + url.Values{paramCode: {who}, paramState: {q.Get(paramState)}}.Encode()
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := devIDPTemplate.Execute(w, devIDPData{State: q.Get(paramState), RedirectURI: q.Get(paramRedirectURI)}); err != nil {
		log.Printf("stand-in provider page: %v", err)
	}
}
