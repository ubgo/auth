// Command connector-registrations is a login server that AI tools register
// themselves with (dynamic client registration with no session, as MCP
// connectors do), held to four rules so that open registration cannot be
// abused or fill the database:
//
//   - a registration policy: callbacks only on the AI tool's host or on the
//     person's own machine, no name that passes for the app's own, always a
//     public client with PKCE;
//
//   - budgets: at most a few never-used self-registered clients per
//     registering address and in all, the oldest making room for a new one;
//
//   - last use: every client records when it last got a token, and the
//     operator lists clients by where they came from and whether they were
//     ever used;
//
//   - clean-up: a self-registered client nobody owns is deleted after a day
//     with no token, or 90 days after its last one, by the scheduled sweep.
//
//     go run ./connector-registrations
//
// Mail is printed to the log instead of sent; each sweep and eviction is
// logged.
package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "connector-registrations.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
	// appName is the app's own name, which no connector may take.
	appName = "Acme"
	// toolHost is the web AI tool's host: a callback there is accepted.
	toolHost = "tool.example"
	// sweepEvery is how often main runs the scheduled clean-up, and
	// sweepRetention how long it keeps spent and expired rows of the core.
	sweepEvery     = time.Hour
	sweepRetention = 24 * time.Hour
	// envSecret names the variable holding the app's secret (32 bytes or
	// more), which keys the per-address registration tags.
	envSecret = "AUTH_SECRET"
)

// The budgets and lifetimes of self-registered clients nobody owns.
//
//ds:def id=connectorreg-limits-6wq3kn8d owner=@khanakia stability=stable
const (
	// perSource is how many never-used clients one registering address (an
	// IPv6 address by its /64) may have waiting for their first sign-in.
	perSource = 3
	// total is how many may wait in all, from every address.
	total = 500
	// neverUsedTTL is how long a client may wait for its first token.
	neverUsedTTL = 24 * time.Hour
	// idleTTL is how long after its last token a client is kept.
	idleTTL = 90 * 24 * time.Hour
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL and the provider's issuer.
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

	secret := []byte(os.Getenv(envSecret))
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret) // crypto/rand.Read never fails
		log.Printf("%s is not set: a random secret, so registration tags reset on restart", envSecret)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	app := &app{}
	ps, err := app.plugins(logMailer{}, key)
	if err != nil {
		log.Fatal(err)
	}
	app.auth, err = auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithSecret(secret),
		auth.WithPlugins(ps...),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer app.auth.Close()
	if _, err := app.auth.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	go app.sweepLoop(context.Background())

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(app), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// app is the login server: the wired library and the provider the operator
// calls from Go.
type app struct {
	auth     *auth.Auth
	provider *oauthprovider.Plugin
	// swept hears each client the sweep or a budget deleted; main logs it,
	// a test records it.
	swept func(oauthprovider.SweptClient)
}

// connectorRules is what a self-registering connector may ask for.
//
//ds:def id=connectorreg-rules-3vk8wq2n owner=@khanakia stability=stable
var connectorRules = oauthprovider.ConnectorRegistration{
	RedirectHosts:      []string{toolHost},
	AllowLoopback:      true,
	ReservedNames:      []string{appName},
	FoldConfusables:    true,
	RefuseMixedScripts: true,
}

// plugins wires passwords to sign in with, the jwt plugin as the
// provider's signer only, and the provider.
func (a *app) plugins(m email.Mailer, key ed25519.PrivateKey) ([]auth.Plugin, error) {
	policy, err := oauthprovider.ConnectorRegistrationPolicy(connectorRules)
	if err != nil {
		return nil, err // a mistyped rule stops the start
	}
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(baseURL), jwt.SignOnly())
	a.provider = oauthprovider.New(jw, a.providerOptions(policy)...)
	return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New(), jw, a.provider}, nil
}

// providerOptions opens registration to connectors (MCP: anonymous
// registration, as MCP clients do it) and holds it to the policy, the
// budgets and the clean-up rules. OnClientSwept hears every deletion, by
// the sweep or by a budget, once it committed: the place for an audit log.
//
//ds:def id=connectorreg-provideroptions-8nm4wk5q owner=@khanakia stability=stable
func (a *app) providerOptions(policy oauthprovider.RegistrationPolicyFunc) []oauthprovider.Option {
	return []oauthprovider.Option{
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage("/login"),
		oauthprovider.ConsentPage("/consent"),
		oauthprovider.MCP(),
		oauthprovider.RegistrationPolicy(policy),
		oauthprovider.MaxUnusedRegistrationsPerSource(perSource),
		oauthprovider.MaxUnusedRegistrations(total),
		oauthprovider.SweepNeverUsedClients(neverUsedTTL),
		oauthprovider.SweepIdleClients(idleTTL),
		oauthprovider.OnClientSwept(func(_ context.Context, c oauthprovider.SweptClient) {
			if a.swept != nil {
				a.swept(c)
				return
			}
			log.Printf("client %s (%q, %s) deleted: %s", c.ClientID, c.Name, c.Origin, c.Rule)
		}),
	}
}

// sweepLoop runs the library's scheduled clean-up every hour, which runs
// the client rules among the core's own. Sweep is idempotent, so several
// instances may each run it; auth.SweepIfDue with WithSweepSchedule lets
// one of them work per interval instead.
func (a *app) sweepLoop(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		if _, err := a.auth.Sweep(ctx, sweepRetention); err != nil {
			log.Printf("sweep: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// waitingClients lists the self-registered clients that never got a token,
// oldest first: what the operator looks at before tightening a budget.
//
//ds:def id=connectorreg-waitingclients-2kq7wn4v owner=@khanakia stability=stable
func (a *app) waitingClients(ctx context.Context) ([]oauthprovider.Client, error) {
	page, err := a.provider.ListClients(ctx, oauthprovider.ClientQuery{
		Origins:   []oauthprovider.ClientOrigin{oauthprovider.ClientOriginRegistration, oauthprovider.ClientOriginDocument},
		NeverUsed: true,
	})
	return slices.Clip(page.Clients), err
}

// newHandler mounts the library's routes and the provider's endpoints
// (discovery, registration, authorize, token, keys). The login and consent
// pages are left out: see examples/oauth-provider for them.
func newHandler(a *app) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a.auth, authhttp.Prefix(authPrefix)))
	mux.Handle("/.well-known/", a.provider.Handler())
	mux.Handle(oauthprovider.DefaultBasePath+"/", a.provider.Handler())
	return mux
}

// logMailer prints mail instead of sending it.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
