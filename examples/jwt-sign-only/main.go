// Command jwt-sign-only runs an app whose JWTs are all signed by its own
// code: a person gets a token for the export service only after the app's
// own rule says they may export. The jwt plugin is wired with SignOnly, so it
// serves no route at all, and a signed-in user cannot mint a token under the
// same key by calling POST /auth/jwt/token.
//
//	go run ./jwt-sign-only
//
// Mail is printed to the log instead of sent.
package main

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "jwt-sign-only.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// exportTokenPath is the app's own route that hands out an export token.
	exportTokenPath = "/export-token"
	// exportPath is the export service's route, in this process for the
	// example; in a deployment it is another program holding the public key.
	exportPath = "/export"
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
	// baseURL is the app's public URL; its origin is the tokens' issuer.
	baseURL = "http://localhost:" + port
)

// The export token: who may read it, how long it lives, and the claim that
// says what it allows.
const (
	audience    = "exports"
	exportTTL   = 2 * time.Minute
	claimScope  = "scope"
	scopeExport = "export"
)

// exporters are the verified addresses allowed to export. A real app reads
// this from its own tables (a role, a plan, a permission); the point is that
// the rule is the app's, and it runs before any token exists.
var exporters = []string{"alice@example.com"}

// errNotExporter is the app's refusal for a signed-in person who may not
// export.
var errNotExporter = auth.NewError("app.not_exporter", http.StatusForbidden, "You are not allowed to export.")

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
	_, key, err := ed25519.GenerateKey(rand.Reader) // in production, load it from your secret store
	if err != nil {
		log.Fatal(err)
	}
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	jw := newJWT(key)
	a, err := newAuth(db, logMailer{}, jw)
	if err != nil {
		log.Fatal(err) // a broken plugin combination fails here, not in production
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(a, jw), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// newJWT builds the jwt plugin as a signer for this program's own code:
// SignOnly leaves the token, template and key-set routes unserved, so the
// only tokens under key are the ones exportToken signs. Sign, PublicKeys and
// Verifier work as they do without the option.
//
//ds:def id=jwtsignonly-newjwt-7k2mq9xd owner=@khanakia stability=stable
func newJWT(key crypto.Signer) *jwt.Plugin {
	return jwt.New(
		jwt.WithSigningKey(key),
		jwt.Audience(audience),
		jwt.SignOnly(),
	)
}

// newAuth wires email addresses, passwords and the signer. The test builds
// the app with the same function.
func newAuth(db *sql.DB, m email.Mailer, jw *jwt.Plugin) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(plugins(m, jw)...),
	)
}

// plugins is the plugin list, shared with the test's harness.
func plugins(m email.Mailer, jw *jwt.Plugin) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(),
		jw,
	}
}

// newHandler mounts the library's routes (none of them the jwt plugin's),
// the app's export-token route for a signed-in person, and the export
// service.
func newHandler(a *auth.Auth, jw *jwt.Plugin) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("POST "+exportTokenPath, authhttp.Middleware(a)(authhttp.RequireUser(exportToken(a, jw))))
	mux.Handle("GET "+exportPath, exportService(newVerifier(jw)))
	return mux
}

// mayExport is the app's own rule: one of the person's verified addresses is
// on the exporters list.
func mayExport(ctx context.Context, a *auth.Auth, userID string) (bool, error) {
	ids, err := a.VerifiedIdentities(ctx, userID, email.KindEmail)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(ids, func(id auth.Identity) bool { return slices.Contains(exporters, id.Value) }), nil
}

// signExportToken signs a short token that says its holder may export. It is
// called only after mayExport said yes: Sign is Go only, and under SignOnly
// it is the single way a token comes to exist.
//
//ds:def id=jwtsignonly-signexporttoken-4w8nz3qk owner=@khanakia stability=stable
func signExportToken(ctx context.Context, jw *jwt.Plugin, userID string) (jwt.TokenResult, error) {
	return jw.Sign(ctx, jwt.SignRequest{
		Subject: userID,
		TTL:     exportTTL,
		Claims:  map[string]any{claimScope: scopeExport},
	})
}

// exportToken answers a token for the export service to a person who may
// export, and the app's refusal to anyone else. It checks the origin itself:
// the library checks it on its own routes, but this is the app's route, and
// a cookie-authenticated POST from another site would otherwise be accepted.
func exportToken(a *auth.Auth, jw *jwt.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.TrustsOrigin(authhttp.RequestOf(r).Client.Origin) {
			authhttp.WriteErrorFor(w, r, auth.ErrOriginNotTrusted)
			return
		}
		u := authhttp.MustUser(r)
		ok, err := mayExport(r.Context(), a, u.ID)
		if err == nil && !ok {
			err = errNotExporter
		}
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		tok, err := signExportToken(r.Context(), jw, u.ID)
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, tok)
	})
}

// newVerifier is the export service's verifier. No key-set route exists
// under SignOnly, so the service is handed the public keys: here from the
// plugin in the same process, in a deployment from configuration.
//
//ds:def id=jwtsignonly-newverifier-9x5vt2hm owner=@khanakia stability=stable
func newVerifier(jw *jwt.Plugin) jwt.Verifier {
	return jwt.Verifier{
		Keys:     jwt.KeysFromJWKS(jw.PublicKeys()),
		Issuer:   auth.OriginOf(baseURL),
		Audience: audience,
	}
}

// exportAnswer is what the export service answers for a valid token.
type exportAnswer struct {
	Subject string `json:"subject"`
	Rows    int    `json:"rows"`
}

// exportError is the export service's refusal.
type exportError struct {
	Error string `json:"error"`
}

// bearerPrefix starts the Authorization header of a bearer token.
const bearerPrefix = "Bearer "

// sampleRows is how many rows the export "contains".
const sampleRows = 3

// exportService answers GET /export for a token signed by this app that
// carries the export scope.
func exportService(v jwt.Verifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), bearerPrefix)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, exportError{Error: "no token"})
			return
		}
		got, err := v.Verify(token)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, exportError{Error: err.Error()})
			return
		}
		var scope string
		if raw, ok := got.Extra[claimScope]; ok {
			_ = json.Unmarshal(raw, &scope) // a scope that is not a string is no scope
		}
		if scope != scopeExport {
			writeJSON(w, http.StatusForbidden, exportError{Error: "the token does not allow an export"})
			return
		}
		writeJSON(w, http.StatusOK, exportAnswer{Subject: got.Subject, Rows: sampleRows})
	})
}

// writeJSON answers v with status.
func writeJSON[T any](w http.ResponseWriter, status int, v T) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // a client that hung up cannot be told
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an email
// API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
