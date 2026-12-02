// Command org-join-on-sign-in invites a colleague who has no account yet and
// makes them a member the moment they first sign in: Alice creates an
// organization and invites bob@example.com, Bob asks for a sign-in link at
// that address, and his first session already holds the membership. No
// invitations page, no accept call.
//
//	go run ./org-join-on-sign-in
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
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "org-join-on-sign-in.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// signInPage is where an invitation mail sends its reader: the app's
	// sign-in page. With JoinOnSignIn nothing on the other side of the link
	// has to accept the invitation, so any page a person can sign in from
	// will do.
	signInPage = "/sign-in"
	// homePage is the app's own page, which lists the caller's organizations.
	homePage = "/home"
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

// The invitation mail, in the app's words: the invitee only has to sign in.
const (
	inviteSubject = "You are invited to join a team"
	inviteText    = "You were invited to join an organization. Sign in with this address and you are in:\n\n"
)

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

// newAuth wires sign-in by mailed link and organizations whose invitations
// are accepted at sign-in. A link proves the mailbox, so an account a link
// creates holds its address verified from the first session: exactly what an
// invitation is matched to. JoinOnSignIn then accepts every pending
// invitation to that address inside the sign-in itself, and InviteLink
// points the invitation mail at the sign-in page, since no page has to call
// accept.
//
//ds:def id=orgjoin-newauth-7m2qk4xw owner=@khanakia stability=stable
func newAuth(db *sql.DB, m email.Mailer) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m), email.Templates(mailTemplates)),
			magiclink.New(magiclink.SignUp()),
			organization.New(
				organization.JoinOnSignIn(),
				organization.InviteLink(func() string { return baseURL + signInPage }),
			),
		),
	)
}

// mailTemplates words the invitation and leaves every other message to the
// email plugin's defaults.
func mailTemplates(m auth.Message) (subject, text string) {
	if m.Purpose == organization.PurposeInvite {
		return inviteSubject, inviteText + m.Link
	}
	return email.DefaultTemplates(m)
}

// newHandler mounts the library's routes, the page a mailed sign-in link
// opens, and the app's home page.
func newHandler(a *auth.Auth) (http.Handler, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.HandleFunc("GET "+magiclink.DefaultPage, linkPage)
	mux.Handle("GET "+homePage, authhttp.Middleware(a)(authhttp.RequireUser(home(orgs))))
	return mux, nil
}

// homeResponse is what the home page answers: who is signed in and the
// organizations they belong to, with their role in each.
type homeResponse struct {
	User          string                     `json:"user"`
	Organizations []organization.OrgWithRole `json:"organizations"`
}

// home lists the caller's organizations. For someone invited before they
// had an account it is not empty on the very first request: the membership
// was written in the transaction that created their session.
//
//ds:def id=orgjoin-home-3x8wn5qd owner=@khanakia stability=stable
func home(orgs *organization.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := orgs.List(r.Context())
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(homeResponse{User: authhttp.MustUser(r).ID, Organizations: list}) // a client that hung up cannot be told
	}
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
