// Command pool-guard is an app with a hook of its own inside the library's
// transaction: every password sign-in adds a row to the app's sign-in log,
// in the same transaction as the session. A hook like that must read and
// write through auth.Conn(ctx), the transaction's own connection. One that
// uses the app's *sql.DB instead takes a second connection from the pool
// while the transaction holds one, and with a pool of N, N sign-ins at once
// wait for each other forever.
//
// auth.PoolGuard catches that mistake at the first such statement. Tests
// get it from authtest by default; this program opens its pool through it
// when STAGING is set, in report-only mode, so a staging server logs the
// mistake with the stack that made it and keeps answering.
//
//	go run ./pool-guard
//	STAGING=1 go run ./pool-guard
//
// Mail is printed to the log instead of sent.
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
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "pool-guard.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
	// envStaging names the variable that opens the pool through the guard.
	envStaging = "STAGING"
	// createSignInLog is the app's own table, beside the library's.
	createSignInLog = `CREATE TABLE IF NOT EXISTS app_sign_in_log (at TIMESTAMP NOT NULL)`
	// insertSignIn adds one row to it; countSignIns counts the rows.
	insertSignIn = `INSERT INTO app_sign_in_log (at) VALUES (?)`
	countSignIns = `SELECT COUNT(*) FROM app_sign_in_log`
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
	db, _, err := openPool("sqlite", sqliteDSN(dbFile), os.Getenv(envStaging) != "")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(createSignInLog); err != nil {
		log.Fatal(err)
	}

	app := &app{}
	app.auth, err = auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithOperationHooks(app.signInLog()),
		auth.WithPlugins(plugins(logMailer{})...),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer app.auth.Close()
	if _, err := app.auth.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(app.auth), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// openPool opens the app's pool. On staging it goes through an
// auth.PoolGuard in report-only mode: a statement that takes a second pool
// connection inside the library's transaction still runs, and the guard
// logs it with the stack of the code that made it. In production the pool
// is opened plainly; the guard adds a map lookup under a mutex to every
// statement. The guard is returned for a test that reads its violations;
// it is nil in production. A driver with a connector of its own (pgx, go-sql-driver)
// wraps it with auth.NewPoolGuard and sql.OpenDB instead.
//
//ds:def id=poolguard-openpool-4kq8wn3v owner=@khanakia stability=stable
func openPool(driver, dsn string, staging bool) (*sql.DB, *auth.PoolGuard, error) {
	if !staging {
		db, err := sql.Open(driver, dsn)
		return db, nil, err
	}
	return auth.OpenGuardedDB(driver, dsn,
		auth.PoolGuardReportOnly(),
		auth.PoolGuardOnViolation(func(v auth.PoolViolation) {
			log.Printf("pool guard: %v\n%s", v, v.Stack)
		}),
	)
}

// app holds the wired library, which the hook reads its connection from.
type app struct {
	auth *auth.Auth
}

// plugins is the sign-in the hook runs on.
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New()}
}

// signInLog adds a row to the app's sign-in log after every password
// sign-in, inside the sign-in's transaction: a failure rolls the session
// back with it. It reads and writes through a.auth.Conn(ctx), the
// connection the transaction already holds, never through the app's own
// *sql.DB. (The count stands for any read a hook makes: a plan, a flag.)
//
//ds:def id=poolguard-signinlog-7vm3kq2d owner=@khanakia stability=stable
func (a *app) signInLog() auth.OperationHook {
	return auth.OperationHook{
		Match: []auth.EndpointID{password.EndpointSignIn},
		After: func(ctx context.Context, _ *auth.Call, _ any) error {
			conn, err := a.auth.Conn(ctx)
			if err != nil {
				return err
			}
			rows, err := conn.QueryContext(ctx, countSignIns)
			if err != nil {
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, insertSignIn, a.auth.Now())
			return err
		},
	}
}

// newHandler mounts the library's routes.
func newHandler(a *auth.Auth) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	return mux
}

// logMailer prints mail instead of sending it.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
