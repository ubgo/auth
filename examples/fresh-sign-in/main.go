// Command fresh-sign-in is the backend of an account page that adds a way to
// sign in: another email address or a phone number. Adding one needs a fresh
// session of the user's own (signed in or re-authenticated within the fresh
// window, never an API key or an admin acting as the user), so whoever finds
// a session left open cannot add a way back in of their own. Once the new
// address or number is verified, every address and number the user already
// verified is told.
//
//	go run ./fresh-sign-in
//
// Mail and texts are printed to the log instead of sent.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "fresh-sign-in.db"
	// authPrefix is where the library's routes are mounted.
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

	a, err := auth.New(append(appOptions(db), auth.WithPlugins(plugins(logMailer{}, logSMS{})...))...)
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

// appOptions are the core settings. Nothing here is about freshness: the
// fresh window (ten minutes unless auth.WithFreshWindow says otherwise), the
// rule that adding a way in needs it, and the notice to the user's verified
// addresses and numbers are all on by default.
func appOptions(db *sql.DB) []auth.Option {
	return []auth.Option{
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
	}
}

// plugins is the app's plugin list with the secure defaults: email.add and
// phone.add are FreshSignIn operations, and verifying a new address or
// number tells the user's other verified ones. Multiple lets an account hold
// several addresses; without it add refuses a second one.
//
//ds:def id=freshsignin-plugins-4wq8nk2v owner=@khanakia stability=stable
func plugins(m email.Mailer, sms phone.SMSSender) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.Multiple(), email.WithMailer(m)),
		password.New(),
		phone.New(phone.WithSMS(sms)),
	}
}

// legacyPlugins is the same list with the old requirement back: a session of
// any age may add an address or a number. Use it only while your settings
// page learns to re-authenticate first; an admin acting as the user is still
// refused. auth.WithoutSignInMethodNotices() is the core switch that stops
// the notice, for an app that tells its users itself.
//
//ds:def id=freshsignin-legacyplugins-7kd3wq5m owner=@khanakia stability=stable
func legacyPlugins(m email.Mailer, sms phone.SMSSender) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.Multiple(), email.WithMailer(m), email.AddWithoutFreshSignIn()),
		password.New(),
		phone.New(phone.WithSMS(sms), phone.AddWithoutFreshSignIn()),
	}
}

// newHandler mounts the library's routes: /auth/email/add and /verify,
// /auth/phone/add and /verify, and /auth/password/reauthenticate among them.
func newHandler(a *auth.Auth) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	return mux
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an
// email API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}

// logSMS prints texts instead of sending them. Replace it with your SMS
// provider's API client.
type logSMS struct{}

// Send logs the text, including the code, so you can type it in by hand.
func (logSMS) Send(_ context.Context, to, text string) error {
	log.Printf("sms to=%s %q", to, text)
	return nil
}
