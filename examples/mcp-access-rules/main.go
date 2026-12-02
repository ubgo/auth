// Command mcp-access-rules runs one login server for two MCP servers, docs
// and billing, whose clients register themselves. A rule per person and
// resource decides who gets a token for which server: Alice may use docs,
// Bob docs and billing. Refusals are written to the audit log with the
// client, the resources and the person, and the operator can take one
// person off one server, tokens included.
//
//	go run ./mcp-access-rules
//	go run ./mcp-access-rules allow alice@example.com billing
//	go run ./mcp-access-rules deny alice@example.com billing
//	go run ./mcp-access-rules refusals
//
// Mail is printed to the log instead of sent. Set JWT_SIGNING_KEY and
// AUTH_SECRET to keep tokens valid across restarts.
package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "mcp-access-rules.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// loginPath, consentPath and noAccessPath are the app's own pages the
	// provider sends a browser to.
	loginPath    = "/login"
	consentPath  = "/consent"
	noAccessPath = "/no-access"
	// docsPath and billingPath are the two MCP servers, in this process for
	// the example; each is a resource of its own.
	docsPath    = "/mcp/docs"
	billingPath = "/mcp/billing"
	// scopeMCPTools is the scope both MCP servers require.
	scopeMCPTools = "mcp:tools"
	// cmdAllow puts an address on a server's list and cmdDeny takes it off,
	// tokens included; cmdRefusals prints who was refused which server.
	cmdAllow    = "allow"
	cmdDeny     = "deny"
	cmdRefusals = "refusals"
	// envSigningKey names the variable holding the Ed25519 seed, base64url.
	envSigningKey = "JWT_SIGNING_KEY"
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
	// baseURL is the login server's public URL and the tokens' issuer.
	baseURL = "http://localhost:" + port
	// docsURL and billingURL identify the two MCP servers (RFC 8707): what a
	// client names in its resource parameter, and what a token is issued for.
	docsURL    = baseURL + docsPath
	billingURL = baseURL + billingPath
)

// serverNames are the short names the commands accept.
var serverNames = map[string]string{"docs": docsURL, "billing": billingURL}

// appSchema is the app's own table: who may reach which MCP server, by
// verified address. The rule reads it on every request, so a change counts
// at the next code, token and token check, with no restart.
const appSchema = `CREATE TABLE IF NOT EXISTS mcp_access (
	resource TEXT NOT NULL,
	email    TEXT NOT NULL,
	PRIMARY KEY (resource, email)
)`

// Statements the app runs itself, on the connection a.Conn returns, so
// inside an operation they join its transaction.
const (
	selectAccess = `SELECT email FROM mcp_access WHERE resource = ?`
	insertAccess = `INSERT INTO mcp_access (resource, email) VALUES (?, ?) ON CONFLICT DO NOTHING`
	deleteAccess = `DELETE FROM mcp_access WHERE resource = ? AND email = ?`
	countAccess  = `SELECT COUNT(*) FROM mcp_access`
)

// firstAccess is who may reach what on a new database: Alice docs, Bob docs
// and billing.
var firstAccess = [][2]string{
	{docsURL, "alice@example.com"},
	{docsURL, "bob@example.com"},
	{billingURL, "bob@example.com"},
}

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
	key, err := signingKey(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	app, err := newApp(db, logMailer{}, key, []byte(os.Getenv(auth.EnvSecret)))
	if err != nil {
		log.Fatal(err) // a broken plugin combination fails here, not in production
	}
	defer app.auth.Close()
	ctx := context.Background()
	if err := app.migrate(ctx); err != nil {
		log.Fatal(err)
	}

	if len(os.Args) > 1 {
		if err := app.command(ctx, os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	log.Printf("login server on %s; MCP servers at %s and %s", baseURL, docsURL, billingURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(app), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// signingKey reads the token signing key from the environment, or makes one
// for this run and says so.
func signingKey(getenv func(string) string) (ed25519.PrivateKey, error) {
	if s := getenv(envSigningKey); s != "" {
		seed, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s must be %d bytes, base64url without padding", envSigningKey, ed25519.SeedSize)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	log.Printf("%s is not set: signing with a new key for this run", envSigningKey)
	return key, nil
}

// app is the wired library with the two plugins the commands and the tests
// call from Go.
type app struct {
	auth     *auth.Auth
	provider *oauthprovider.Plugin
	audit    *audit.Plugin
}

// resourceRule is the rule per person and resource. MCP clients register
// themselves, so every person's client is one nobody knew before and a rule
// per client (ClientAccess) cannot tell docs from billing. AccessRule gets
// the whole request, the resources the token is for among it, and
// ResourceAllowList turns a list per resource into such a rule: every
// resource of the request must list one of the person's verified addresses,
// and a resource the lookup does not know lets nobody in.
//
//ds:def id=mcpaccessrules-resourcerule-5n8wq3xk owner=@khanakia stability=stable
func (a *app) resourceRule() oauthprovider.Option {
	return oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList))
}

// allowList reads one MCP server's list from the app's table. A server with
// no row, and a read that fails, let nobody in.
func (a *app) allowList(ctx context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
	conn, err := a.auth.Conn(ctx)
	if err != nil {
		log.Printf("access list of %s: %v", r.Identifier, err)
		return oauthprovider.AllowList{}, false
	}
	rows, err := conn.QueryContext(ctx, selectAccess, r.Identifier)
	if err != nil {
		log.Printf("access list of %s: %v", r.Identifier, err)
		return oauthprovider.AllowList{}, false
	}
	defer rows.Close()
	var list oauthprovider.AllowList
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			log.Printf("access list of %s: %v", r.Identifier, err)
			return oauthprovider.AllowList{}, false
		}
		list.Emails = append(list.Emails, address)
	}
	return list, rows.Err() == nil && len(list.Emails) > 0
}

// migrate creates the library's tables, then the app's, and on a new
// database fills the lists with firstAccess.
func (a *app) migrate(ctx context.Context) error {
	if _, err := a.auth.Migrate(ctx); err != nil {
		return err
	}
	db := a.auth.DB()
	if _, err := db.ExecContext(ctx, appSchema); err != nil {
		return err
	}
	var n int
	if err := db.QueryRowContext(ctx, countAccess).Scan(&n); err != nil || n > 0 {
		return err
	}
	for _, row := range firstAccess {
		if _, err := db.ExecContext(ctx, insertAccess, row[0], row[1]); err != nil {
			return err
		}
	}
	return nil
}

// newProvider configures the login server: the two MCP servers as protected
// resources, clients that register themselves (MCP), and the rule.
func (a *app) newProvider(jw *jwt.Plugin) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage(loginPath),
		oauthprovider.ConsentPage(consentPath),
		oauthprovider.NoAccessPage(noAccessPath),
		oauthprovider.Scopes(append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools)...),
		oauthprovider.ProtectedResource(docsURL, scopeMCPTools),
		oauthprovider.ProtectedResource(billingURL, scopeMCPTools),
		oauthprovider.RegistrationDefaultResources(docsURL, billingURL),
		oauthprovider.MCP(),
		a.resourceRule(),
	)
}

// newApp wires the library: passwords to sign in with, the jwt plugin as
// the provider's signer only (SignOnly: the provider publishes the keys
// itself), the provider, and the audit log that records each refusal. The
// test builds the app from plugins on its own harness.
func newApp(db *sql.DB, m email.Mailer, key ed25519.PrivateKey, secret []byte) (*app, error) {
	a := &app{}
	var err error
	a.auth, err = auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithSecret(secret),
		auth.WithPlugins(a.plugins(m, key)...),
	)
	return a, err
}

// plugins is the plugin list; it keeps the provider and the audit log on
// the app for the Go calls. The rule reads a.auth, which the caller sets
// once auth.New returned: no request arrives before that.
func (a *app) plugins(m email.Mailer, key ed25519.PrivateKey) []auth.Plugin {
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(baseURL), jwt.SignOnly())
	a.provider, a.audit = a.newProvider(jw), audit.New()
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(),
		jw, a.provider, a.audit,
	}
}

// newHandler mounts the library's routes, the provider's endpoints, the
// app's sign-in, consent and no-access pages, and the two MCP servers. Each
// MCP server accepts only a token issued for itself: RequireToken with its
// own Resource.
func newHandler(app *app) http.Handler {
	op := app.provider
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(app.auth, authhttp.Prefix(authPrefix)))
	mux.Handle("/.well-known/", op.Handler())
	mux.Handle(oauthprovider.DefaultBasePath+"/", op.Handler())
	mux.Handle("GET "+loginPath, loginPage(op))
	mux.HandleFunc("GET "+consentPath, consentPage)
	mux.HandleFunc("GET "+noAccessPath, noAccessPage)
	for path, resource := range map[string]string{docsPath: docsURL, billingPath: billingURL} {
		guard := op.RequireToken(oauthprovider.RequireOptions{Resource: resource, Scopes: []string{scopeMCPTools}, JSONRPC: true})
		mux.Handle(path, guard(mcpServer(resource)))
	}
	return mux
}

// command runs an operator's subcommand.
func (a *app) command(ctx context.Context, args []string) error {
	switch {
	case len(args) == 1 && args[0] == cmdRefusals:
		lines, err := a.refusals(ctx)
		if err != nil {
			return err
		}
		for _, l := range lines {
			fmt.Printf("%s  %s  client=%s  resources=%s  %s\n", l.At.Format(time.RFC3339), l.Person, l.ClientID, l.Resources, l.Code)
		}
		return nil
	case len(args) == 3 && args[0] == cmdAllow && serverNames[args[2]] != "":
		if err := a.allow(ctx, args[1], serverNames[args[2]]); err != nil {
			return err
		}
		fmt.Printf("%s may use %s\n", args[1], serverNames[args[2]])
		return nil
	case len(args) == 3 && args[0] == cmdDeny && serverNames[args[2]] != "":
		n, err := a.deny(ctx, args[1], serverNames[args[2]])
		if err != nil {
			return err
		}
		fmt.Printf("%s may no longer use %s; tokens revoked: %d\n", args[1], serverNames[args[2]], n)
		return nil
	}
	return fmt.Errorf("usage: %s | %s <address> docs|billing | %s <address> docs|billing", cmdRefusals, cmdAllow, cmdDeny)
}

// allow puts an address on one MCP server's list.
func (a *app) allow(ctx context.Context, address, resource string) error {
	_, err := a.auth.DB().ExecContext(ctx, insertAccess, resource, address)
	return err
}

// deny takes an address off one MCP server's list and, in the same
// transaction, revokes every token its owner holds for that server, at
// every client, leaving their tokens for the other server alone. The rule
// alone already refuses the next code, refresh and token check; revoking
// also ends a JWT access token at a resource server that checks signatures
// by itself and asks the provider nothing. A token issued for both servers
// is revoked whole.
//
//ds:def id=mcpaccessrules-deny-2v7kz9qm owner=@khanakia stability=stable
func (a *app) deny(ctx context.Context, address, resource string) (int64, error) {
	var revoked int64
	err := a.auth.Tx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, deleteAccess, resource, address); err != nil {
			return err
		}
		idn, err := a.auth.FindIdentity(ctx, email.KindEmail, address, true)
		if errors.Is(err, auth.ErrIdentityNotFound) {
			return nil // nobody has verified this address, so no token exists
		}
		if err != nil {
			return err
		}
		revoked, err = a.provider.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: idn.UserID, Resource: resource})
		return err
	})
	return revoked, err
}

// refusal is one refused request as the operator reads it.
type refusal struct {
	At        time.Time
	Person    string
	ClientID  string
	Resources string
	Code      string
}

// refusedOps are the provider's operations a refusal of the rule shows up
// on: the browser steps and the token endpoint.
var refusedOps = []auth.EndpointID{
	oauthprovider.EndpointAuthorize, oauthprovider.EndpointContinue, oauthprovider.EndpointConsent, oauthprovider.EndpointToken,
}

// refusals lists who was refused which MCP server, newest first. The
// provider annotates a refusal of the rule with the client and the
// resources, which the audit log stores as ClientID and Resources; the
// person is the actor at a browser step, where they are signed in, and the
// subject at the token endpoint, where nobody is.
//
//ds:def id=mcpaccessrules-refusals-8h4xn6wt owner=@khanakia stability=stable
func (a *app) refusals(ctx context.Context) ([]refusal, error) {
	var out []refusal
	for _, op := range refusedOps {
		pg, err := a.audit.Events(ctx, audit.Query{Op: op})
		if err != nil {
			return nil, err
		}
		for _, e := range pg.Events {
			if e.OK || e.ClientID == "" {
				continue
			}
			out = append(out, refusal{
				At: e.At, Person: a.addressOf(ctx, cmp.Or(e.SubjectID, e.ActorID)),
				ClientID: e.ClientID, Resources: e.Resources, Code: e.Code,
			})
		}
	}
	slices.SortStableFunc(out, func(x, y refusal) int { return y.At.Compare(x.At) })
	return out, nil
}

// addressOf is a user's verified address for a line of output, or the id
// when the user has none or is gone.
func (a *app) addressOf(ctx context.Context, userID string) string {
	ids, err := a.auth.VerifiedIdentities(ctx, userID, email.KindEmail)
	if err != nil || len(ids) == 0 {
		return userID
	}
	return ids[0].Value
}

// mcpAnswer is what an MCP server answers for a valid token.
type mcpAnswer struct {
	Server   string `json:"server"`
	UserID   string `json:"user_id"`
	ClientID string `json:"client_id"`
}

// mcpServer stands in for a real MCP server at resource: it answers who is
// calling. RequireToken has already checked the token is for this server.
func mcpServer(resource string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, ok := oauthprovider.TokenFrom(r.Context())
		if !ok {
			http.Error(w, "no token", http.StatusUnauthorized) // unreachable behind RequireToken
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mcpAnswer{Server: resource, UserID: at.UserID, ClientID: at.ClientID}) // a client that hung up cannot be told
	})
}

// loginPageTemplate is the sign-in form. After a successful sign-in it sends
// the browser to resume, the provider's own route that continues the
// authorization request the query carries.
var loginPageTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<meta charset="utf-8">
<title>Sign in</title>
<form id="f"><input name="identifier" type="email"> <input name="password" type="password"> <button>Sign in</button></form>
<pre id="out"></pre>
<script>
const resume = {{.Resume}};
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target));
  const res = await fetch("{{.Prefix}}/password/sign-in", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (res.ok) { location.href = resume; return; }
  document.getElementById("out").textContent = (await res.json()).error.message;
};
</script>
`))

// loginPageData fills loginPageTemplate.
type loginPageData struct {
	Resume string
	Prefix string
}

// loginPage serves the sign-in form for an authorization request.
func loginPage(op *oauthprovider.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data := loginPageData{Resume: op.ResumeURL(r.URL.Query()), Prefix: authPrefix}
		if err := loginPageTemplate.Execute(w, data); err != nil {
			log.Printf("login page: %v", err)
		}
	})
}

// consentPageHTML asks the person to allow the client, and posts the answer
// with the signed authorization query it was opened with.
const consentPageHTML = `<!doctype html>
<meta charset="utf-8">
<title>Allow access</title>
<p>A client asks for: <span id="scope"></span></p>
<button id="allow">Allow</button> <button id="deny">Deny</button>
<script>
const q = new URLSearchParams(location.search);
document.getElementById("scope").textContent = q.get("scope");
const answer = async (accept) => {
  const res = await fetch("` + authPrefix + `/oauthprovider/consent", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({oauth_query: location.search.slice(1), accept}),
  });
  location.href = (await res.json()).redirect_to;
};
document.getElementById("allow").onclick = () => answer(true);
document.getElementById("deny").onclick = () => answer(false);
</script>
`

// consentPage serves consentPageHTML.
func consentPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(consentPageHTML)) // a client that hung up cannot be told
}

// noAccessPage is where a signed-in person the rule refuses lands.
func noAccessPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(strings.TrimSpace(oauthprovider.ErrNoAccess.Message) + "\n")) // a client that hung up cannot be told
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an email
// API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
