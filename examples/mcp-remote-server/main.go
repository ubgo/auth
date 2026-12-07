// Command mcp-remote-server runs a login server and the MCP servers it
// issues tokens for as separate programs, the way they are deployed: the
// login server holds the users, the clients and the database; each MCP
// server holds nothing but the login server's address and verifies every
// token itself with the published keys (signature, expiry, issuer, that the
// audience is this server, the scope). A token issued for the docs server is
// refused by the billing server, even for a person allowed at both.
//
//	go run ./mcp-remote-server          # the login server, on $PORT (8081)
//	go run ./mcp-remote-server docs     # the docs MCP server, on $DOCS_PORT (8082)
//	go run ./mcp-remote-server billing  # the billing MCP server, on $BILLING_PORT (8083)
//
// Mail is printed to the log instead of sent. Set JWT_SIGNING_KEY and
// AUTH_SECRET to keep tokens valid across restarts of the login server.
package main

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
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
	// dbFile is the login server's SQLite database, created next to where you
	// run the program. The MCP servers have none.
	dbFile = "mcp-remote-server.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// loginPath, consentPath and noAccessPath are the login server's own
	// pages the provider sends a browser to.
	loginPath    = "/login"
	consentPath  = "/consent"
	noAccessPath = "/no-access"
	// mcpPath is where each MCP server answers, on its own host.
	mcpPath = "/mcp"
	// scopeMCPTools is the scope both MCP servers require.
	scopeMCPTools = "mcp:tools"
	// appName is the app's own name, which no connector may take.
	appName = "Acme"
	// toolHost is the web AI tool's host: a connector's callback there is
	// accepted, on any other host refused. Desktop tools call back on the
	// person's own machine (loopback).
	toolHost = "tool.example"
	// serverDocs and serverBilling name the two MCP servers on the command
	// line.
	serverDocs    = "docs"
	serverBilling = "billing"
	// mcpAccessTTL is the lifetime of an access token for either MCP server,
	// set on the resource rather than on the whole provider. An MCP server
	// checks the token by signature alone and asks the login server nothing,
	// so a person taken off a server's list keeps reaching it with a token
	// already issued for at most this long; the refresh after it is refused.
	//
	//ds:def id=mcpremote-mcpaccessttl-7kq2wn5d owner=@khanakia stability=stable
	mcpAccessTTL = 5 * time.Minute
	// envSigningKey names the variable holding the Ed25519 seed, base64url.
	envSigningKey = "JWT_SIGNING_KEY"
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
	readHeaderTimeout = 5 * time.Second
)

var (
	// port is the login server's port: 8081, or $PORT when it is set, so two
	// examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the login server listens: this machine only, for
	// development.
	addr = "localhost:" + port
	// baseURL is the login server's public URL: the issuer every token
	// names and every MCP server checks.
	baseURL = "http://localhost:" + port
	// jwksURL is where the login server publishes its public keys; the MCP
	// servers fetch them from here.
	jwksURL = baseURL + oauthprovider.DefaultBasePath + "/jwks"
	// docs and billing are the two MCP servers, each a host of its own.
	docs    = newMCPSite("Docs", cmp.Or(os.Getenv("DOCS_PORT"), "8082"))
	billing = newMCPSite("Billing", cmp.Or(os.Getenv("BILLING_PORT"), "8083"))
	// sites are the MCP servers by their command-line name.
	sites = map[string]mcpSite{serverDocs: docs, serverBilling: billing}
)

// firstAccess is who may reach which MCP server when the login server
// starts: Alice docs, Bob docs and billing. The lists live in memory here;
// examples/mcp-access-rules keeps them in a table of the app's own.
var firstAccess = map[string][]string{
	docs.url:    {"alice@example.com", "bob@example.com"},
	billing.url: {"bob@example.com"},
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
	if len(os.Args) > 1 {
		site, ok := sites[os.Args[1]]
		if !ok {
			log.Fatalf("usage: mcp-remote-server [%s|%s]", serverDocs, serverBilling)
		}
		// An MCP server is a program of its own: no database, no provider,
		// only the login server's published keys.
		h, err := mcpServer(site, jwt.NewRemoteKeys(jwksURL, nil).Lookup, nil)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s MCP server at %s, keys from %s", site.name, site.url, jwksURL)
		srv := &http.Server{Addr: site.addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
		log.Fatal(srv.ListenAndServe())
	}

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
	if err := app.migrate(context.Background()); err != nil {
		log.Fatal(err)
	}
	log.Printf("login server on %s; MCP servers %s and %s", baseURL, docs.url, billing.url)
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

// mcpSite is one MCP server: where it listens and the URL that identifies
// it (RFC 8707), which is the audience of every token issued for it.
type mcpSite struct {
	name string
	addr string
	url  string
}

// newMCPSite describes the MCP server called name, listening on port.
func newMCPSite(name, port string) mcpSite {
	host := "localhost:" + port
	return mcpSite{name: name, addr: host, url: "http://" + host + mcpPath}
}

// metadataPath is where the server publishes its protected-resource
// metadata: the well-known prefix inserted before the resource's path (RFC
// 9728 section 3.1). metadataURL is the same on the server's own host.
func (s mcpSite) metadataPath() string { return oauthprovider.WellKnownProtectedResource + mcpPath }

// metadataURL is metadataPath on the MCP server's own host, never the login
// server's.
func (s mcpSite) metadataURL() string { return "http://" + s.addr + s.metadataPath() }

// mcpServer is one MCP server in a process of its own. It serves its
// RFC 9728 document, which tells an MCP client which login server to use,
// and guards its endpoint with ResourceGuard: a JWT access token is verified
// with the login server's published keys (keys), its issuer, an audience
// that is this server's URL and nothing else, its expiry, and the scope. A
// refusal is 401 (403 for a missing scope) with the challenge that names the
// metadata document, in the JSON-RPC envelope MCP clients read. now is the
// clock; nil is time.Now.
//
//ds:def id=mcpremote-mcpserver-3vn8qk2x owner=@khanakia stability=stable
func mcpServer(s mcpSite, keys func(kid string) (crypto.PublicKey, bool), now func() time.Time) (http.Handler, error) {
	meta, err := oauthprovider.ProtectedResourceMetadata(s.url, []string{baseURL}, []string{scopeMCPTools})
	if err != nil {
		return nil, err
	}
	guard := oauthprovider.ResourceGuard{
		Issuer:              baseURL,
		Audience:            s.url,
		Keys:                keys,
		Scopes:              []string{scopeMCPTools},
		ResourceMetadataURL: s.metadataURL(),
		JSONRPC:             true,
		Now:                 now,
	}
	if err := guard.Validate(); err != nil {
		return nil, err // an empty Issuer or Audience fails here, at start
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+s.metadataPath(), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta) // a client that hung up cannot be told
	})
	mux.Handle(mcpPath, guard.Middleware(tools(s)))
	return mux, nil
}

// mcpAnswer is what an MCP server answers for a valid token.
type mcpAnswer struct {
	Server  string `json:"server"`
	Subject string `json:"sub"`
	Client  string `json:"client_id"`
}

// tools stands in for the MCP server's tools: it answers who is calling, as
// the verified token says.
func tools(s mcpSite) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := oauthprovider.GuardedTokenFrom(r.Context()) // always set behind the guard
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mcpAnswer{Server: s.name, Subject: tok.Subject, Client: tok.ClientID}) // a client that hung up cannot be told
	})
}

// app is the login server: the wired library, the provider the tests and
// the operator call from Go, and who may reach which MCP server.
type app struct {
	auth     *auth.Auth
	provider *oauthprovider.Plugin
	mu       sync.Mutex
	access   map[string][]string
}

// newApp wires the login server: passwords to sign in with, the jwt plugin
// as the provider's signer only (SignOnly: the provider publishes the keys
// itself), and the provider.
func newApp(db *sql.DB, m email.Mailer, key ed25519.PrivateKey, secret []byte) (*app, error) {
	a := &app{}
	plugins, err := a.plugins(m, key)
	if err != nil {
		return nil, err
	}
	a.auth, err = auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithSecret(secret),
		auth.WithPlugins(plugins...),
	)
	return a, err
}

// plugins is the plugin list; it keeps the provider on the app. The test
// builds the app from it on its own harness.
func (a *app) plugins(m email.Mailer, key ed25519.PrivateKey) ([]auth.Plugin, error) {
	a.access = map[string][]string{}
	for resource, addresses := range firstAccess {
		a.access[resource] = slices.Clone(addresses)
	}
	registration, err := oauthprovider.ConnectorRegistrationPolicy(connectorRules)
	if err != nil {
		return nil, err // a mistyped rule stops the start
	}
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(baseURL), jwt.SignOnly())
	a.provider = a.newProvider(jw, registration)
	return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New(), jw, a.provider}, nil
}

// connectorRules is what a connector may register. Registration is open to
// anyone (MCP), so it is narrowed to what the AI tools need: callbacks on the
// web tool's host or on the person's own machine, no name that passes for
// the app's own, and only the scopes the MCP servers serve. Every
// connector becomes a public client with PKCE, and the fields a consent
// page would show or the provider would fetch are dropped.
//
//ds:def id=mcpremote-connectorrules-8mx3qv5k owner=@khanakia stability=stable
var connectorRules = oauthprovider.ConnectorRegistration{
	RedirectHosts: []string{toolHost},
	AllowLoopback: true,
	ReservedNames: []string{appName},
	// Look-alike spellings of the reserved name, and names mixing Latin
	// with Cyrillic, Greek or Armenian letters, are refused too.
	FoldConfusables:    true,
	RefuseMixedScripts: true,
	Scopes:             append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools),
}

// newProvider configures the login server for MCP clients: they register
// themselves (MCP opens anonymous registration) under the connector rules
// (registration), every new client is linked to both MCP servers, and the
// rule decides per person and server. The MCP
// servers are not declared with ProtectedResource, which would also serve
// their metadata from the login server's host: each serves its own, and the
// login server knows them as registry resources (migrate).
//
//ds:def id=mcpremote-newprovider-9wd4kz7m owner=@khanakia stability=stable
func (a *app) newProvider(jw *jwt.Plugin, registration oauthprovider.RegistrationPolicyFunc) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage(loginPath),
		oauthprovider.ConsentPage(consentPath),
		oauthprovider.NoAccessPage(noAccessPath),
		oauthprovider.Scopes(append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools)...),
		oauthprovider.RegistrationDefaultResources(docs.url, billing.url),
		oauthprovider.MCP(),
		// Both MCP servers check tokens with ResourceGuard, which checks no
		// DPoP proofs, so the login server issues Bearer tokens only.
		oauthprovider.DisableDPoP(),
		oauthprovider.RegistrationPolicy(registration),
		oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList)),
	)
}

// migrate creates the library's tables and registers the two MCP servers
// as resources with their token lifetime. SeedMerge sets the lifetime on
// every start and keeps what an admin changed otherwise.
//
//ds:def id=mcpremote-migrate-4hx9mq2t owner=@khanakia stability=stable
func (a *app) migrate(ctx context.Context) error {
	if _, err := a.auth.Migrate(ctx); err != nil {
		return err
	}
	ttl := int64(mcpAccessTTL / time.Second)
	lifetime := &ttl
	var seeds []oauthprovider.ResourceSeed
	for _, s := range []mcpSite{docs, billing} {
		name := s.name
		seeds = append(seeds, oauthprovider.ResourceSeed{Identifier: s.url, ResourcePatch: oauthprovider.ResourcePatch{Name: &name, AccessTTL: &lifetime}})
	}
	return a.provider.SeedResources(ctx, oauthprovider.SeedMerge, seeds...)
}

// allowList is one MCP server's list. A server with no list lets nobody in.
func (a *app) allowList(_ context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	emails, ok := a.access[r.Identifier]
	return oauthprovider.AllowList{Emails: slices.Clone(emails)}, ok && len(emails) > 0
}

// removeAccess takes a person off one MCP server: the rule refuses their
// next code, refresh and token check at once, and RevokeUserForResource
// revokes the tokens already issued for that server. The MCP server itself
// asks the login server nothing, so an access token it already holds keeps
// working until it expires (mcpAccessTTL).
//
//ds:def id=mcpremote-removeaccess-6tm3vx8q owner=@khanakia stability=stable
func (a *app) removeAccess(ctx context.Context, userID, address, resource string) (int64, error) {
	a.mu.Lock()
	a.access[resource] = slices.DeleteFunc(a.access[resource], func(e string) bool { return e == address })
	a.mu.Unlock()
	return a.provider.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: userID, Resource: resource})
}

// newHandler mounts the login server: the library's routes, the provider's
// endpoints (discovery, registration, authorize, token, keys) and the
// login, consent and no-access pages. The MCP servers are not here.
func newHandler(a *app) http.Handler {
	op := a.provider
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a.auth, authhttp.Prefix(authPrefix)))
	mux.Handle("/.well-known/", op.Handler())
	mux.Handle(oauthprovider.DefaultBasePath+"/", op.Handler())
	mux.Handle("GET "+loginPath, loginPage(op))
	mux.HandleFunc("GET "+consentPath, consentPage)
	mux.HandleFunc("GET "+noAccessPath, noAccessPage)
	return mux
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

// consentPageHTML asks the person to allow the client for the MCP servers
// and scopes in the signed query, and posts the answer with that query
// unchanged. The client's name is one it chose when it registered itself,
// so the page labels it as such rather than vouching for it.
const consentPageHTML = `<!doctype html>
<meta charset="utf-8">
<title>Allow access</title>
<p>A client that calls itself <b id="client"></b> (a name it chose) asks to use <span id="resource"></span> with: <span id="scope"></span></p>
<button id="allow">Allow</button> <button id="deny">Deny</button>
<script>
const q = new URLSearchParams(location.search);
document.getElementById("scope").textContent = q.get("scope");
document.getElementById("resource").textContent = q.getAll("resource").join(", ");
fetch("` + authPrefix + `/oauthprovider/public-client?client_id=" + encodeURIComponent(q.get("client_id")))
  .then(r => r.json()).then(c => document.getElementById("client").textContent = c.client_name);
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
