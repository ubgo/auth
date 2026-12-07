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
// Each MCP server answers the MCP protocol (Streamable HTTP, JSON answers)
// with two tools, whoami and echo. Every address defaults to this machine;
// ISSUER, LISTEN, DOCS_URL, BILLING_URL, JWKS_URL and SCOPES (or an MCP
// server's flags) put the programs behind public names, and an MCP server
// behind another login server altogether:
//
//	go run ./mcp-remote-server docs -issuer https://login.example.com -url https://docs.example.com/mcp -listen :8082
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
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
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

// The environment variables that place the programs. Each has a flag of the
// same meaning on an MCP server's command line, which wins over it; with
// none set every address is on this machine, as before.
const (
	// envIssuer is the login server's public URL, the issuer every token
	// names and every MCP server checks (-issuer). Default
	// http://localhost:$PORT.
	envIssuer = "ISSUER"
	// envListen is where the program that runs listens (-listen). Default
	// localhost:$PORT for the login server, localhost:$DOCS_PORT or
	// localhost:$BILLING_PORT for an MCP server.
	envListen = "LISTEN"
	// envDocsURL and envBillingURL are the MCP servers' public URLs: the
	// resource identifier a client asks a token for, the audience the server
	// checks, and the path it serves (-url on that server). Default
	// http://localhost:$DOCS_PORT/mcp and http://localhost:$BILLING_PORT/mcp.
	envDocsURL    = "DOCS_URL"
	envBillingURL = "BILLING_URL"
	// envJWKS is where an MCP server fetches the login server's public keys
	// (-jwks). Default the issuer followed by /oauth2/jwks, where
	// oauthprovider publishes them.
	envJWKS = "JWKS_URL"
	// envScopes are the scopes, space-separated, an MCP server requires on
	// every call (-scopes). Default mcp:tools. Empty fails at start: the
	// server would accept any token issued for it.
	envScopes = "SCOPES"
)

// config places the three programs: the login server's issuer, where the
// running program listens, where an MCP server finds the keys, and both MCP
// servers.
type config struct {
	issuer  string
	listen  string
	jwks    string
	docs    mcpSite
	billing mcpSite
}

// loadConfig reads the configuration of the program server names ("" for
// the login server) from getenv, then from args, the MCP server's flags.
// Every URL must be an absolute http or https URL without a query, and an
// MCP server's URL must have a path, the one it serves.
// ds:def id=loadconfig-9zjzm27j owner=@khanakia stability=stable
func loadConfig(server string, args []string, getenv func(string) string) (config, error) {
	port := cmp.Or(getenv("PORT"), "8081")
	docsPort := cmp.Or(getenv("DOCS_PORT"), "8082")
	billingPort := cmp.Or(getenv("BILLING_PORT"), "8083")
	c := config{issuer: cmp.Or(getenv(envIssuer), "http://localhost:"+port), jwks: getenv(envJWKS)}
	c.docs = mcpSite{name: "Docs", addr: "localhost:" + docsPort, url: cmp.Or(getenv(envDocsURL), "http://localhost:"+docsPort+mcpPath)}
	c.billing = mcpSite{name: "Billing", addr: "localhost:" + billingPort, url: cmp.Or(getenv(envBillingURL), "http://localhost:"+billingPort+mcpPath)}
	scopes := cmp.Or(getenv(envScopes), scopeMCPTools)
	running := map[string]*mcpSite{serverDocs: &c.docs, serverBilling: &c.billing}[server]
	switch {
	case server == "":
		c.listen = cmp.Or(getenv(envListen), "localhost:"+port)
	case running != nil:
		c.listen = cmp.Or(getenv(envListen), running.addr)
	default:
		return config{}, fmt.Errorf("unknown server %q: %s or %s", server, serverDocs, serverBilling)
	}

	fs := flag.NewFlagSet("mcp-remote-server "+server, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error says what is wrong
	if running != nil {      // the login server reads the environment only
		fs.StringVar(&c.issuer, "issuer", c.issuer, "the login server's issuer ("+envIssuer+")")
		fs.StringVar(&c.listen, "listen", c.listen, "where to listen ("+envListen+")")
		fs.StringVar(&running.url, "url", running.url, "this MCP server's public URL")
		fs.StringVar(&c.jwks, "jwks", c.jwks, "the login server's keys ("+envJWKS+")")
		fs.StringVar(&scopes, "scopes", scopes, "the scopes every call needs ("+envScopes+")")
	}
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	c.jwks = cmp.Or(c.jwks, strings.TrimSuffix(c.issuer, "/")+oauthprovider.DefaultBasePath+"/jwks")
	for _, s := range []*mcpSite{&c.docs, &c.billing} {
		s.issuer, s.scopes = c.issuer, strings.Fields(scopes)
	}
	if len(c.docs.scopes) == 0 {
		return config{}, fmt.Errorf("%s is empty: an MCP server would accept any token issued for it", envScopes)
	}
	if c.listen == "" {
		return config{}, fmt.Errorf("%s is empty", envListen)
	}
	for name, raw := range map[string]string{envIssuer: c.issuer, envJWKS: c.jwks, envDocsURL: c.docs.url, envBillingURL: c.billing.url} {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return config{}, fmt.Errorf("%s must be an absolute http or https URL without user, query or fragment: %q", name, raw)
		}
		if (name == envDocsURL || name == envBillingURL) && (u.Path == "" || u.Path == "/") {
			return config{}, fmt.Errorf("%s must have a path, the one the MCP server serves: %q", name, raw)
		}
	}
	return c, nil
}

// site is the MCP server called name.
func (c config) site(name string) (mcpSite, bool) {
	switch name {
	case serverDocs:
		return c.docs, true
	case serverBilling:
		return c.billing, true
	}
	return mcpSite{}, false
}

// cfg is the configuration from the environment, which the login server
// and the tests run with. An MCP server reads its own in main, with its
// flags on top.
var cfg = func() config {
	c, err := loadConfig("", nil, os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	return c
}()

var (
	// baseURL is the login server's public URL: the issuer every token
	// names and every MCP server checks.
	baseURL = cfg.issuer
	// docs and billing are the two MCP servers, each a host of its own.
	docs    = cfg.docs
	billing = cfg.billing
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
		c, err := loadConfig(os.Args[1], os.Args[2:], os.Getenv)
		if err != nil {
			log.Fatalf("%v\nusage: mcp-remote-server [%s|%s [-issuer URL] [-url URL] [-listen ADDR] [-jwks URL] [-scopes \"S ...\"]]", err, serverDocs, serverBilling)
		}
		site, _ := c.site(os.Args[1])
		// An MCP server is a program of its own: no database, no provider,
		// only the login server's published keys.
		h, err := mcpServer(site, jwt.NewRemoteKeys(c.jwks, nil).Lookup, nil)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("%s MCP server %s on %s; issuer %s, keys from %s", site.name, site.url, c.listen, site.issuer, c.jwks)
		srv := &http.Server{Addr: c.listen, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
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
	srv := &http.Server{Addr: cfg.listen, Handler: newHandler(app), ReadHeaderTimeout: readHeaderTimeout}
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

// mcpSite is one MCP server: where it listens, the URL that identifies it
// (RFC 8707), which is the audience of every token issued for it and the
// path it serves, the login server it trusts and the scopes every call
// needs.
type mcpSite struct {
	name   string
	addr   string
	url    string
	issuer string
	scopes []string
}

// path is the path the MCP server serves: its URL's.
func (s mcpSite) path() string {
	u, _ := url.Parse(s.url) // loadConfig checked it
	return u.Path
}

// metadataPath is where the server publishes its protected-resource
// metadata: the well-known prefix inserted before the resource's path (RFC
// 9728 section 3.1).
func (s mcpSite) metadataPath() string { return oauthprovider.WellKnownProtectedResource + s.path() }

// metadataURL is metadataPath on the MCP server's own public host, never
// the login server's.
func (s mcpSite) metadataURL() string { return strings.TrimSuffix(s.url, s.path()) + s.metadataPath() }

// mcpServer is one MCP server in a process of its own. It serves its
// RFC 9728 document, which tells an MCP client which login server to use,
// and guards its endpoint with ResourceGuard: a JWT access token is verified
// with the login server's published keys (keys), its issuer, an audience
// that is this server's URL and nothing else, its expiry, and the scopes. A
// refusal is 401 (403 for a missing scope) with the challenge that names the
// metadata document, in the JSON-RPC envelope MCP clients read. Behind the
// guard, mcpHandler answers MCP. now is the clock; nil is time.Now.
//
//ds:def id=mcpremote-mcpserver-3vn8qk2x owner=@khanakia stability=stable
func mcpServer(s mcpSite, keys func(kid string) (crypto.PublicKey, bool), now func() time.Time) (http.Handler, error) {
	meta, err := oauthprovider.ProtectedResourceMetadata(s.url, []string{s.issuer}, s.scopes)
	if err != nil {
		return nil, err
	}
	guard := oauthprovider.ResourceGuard{
		Issuer:              s.issuer,
		Audience:            s.url,
		Keys:                keys,
		Scopes:              s.scopes,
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
	mux.Handle(s.path(), guard.Middleware(mcpHandler(s)))
	return mux, nil
}

// The MCP protocol as this server speaks it: Streamable HTTP, where each
// POST carries one JSON-RPC message and the answer is plain JSON (never a
// server-sent event stream), with no session id.
const (
	// latestProtocol is the MCP protocol version answered to a client that
	// asks for one this server does not know.
	latestProtocol = "2025-06-18"
	// maxMCPBody bounds one JSON-RPC message.
	maxMCPBody = 1 << 20
	// The JSON-RPC error codes the server answers.
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	// The tools.
	toolWhoami = "whoami"
	toolEcho   = "echo"
)

// mcpProtocols are the MCP protocol versions answered as the client asks.
var mcpProtocols = []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

// rpcMessage is one JSON-RPC message from the client: a request with an
// id, or a notification without one.
type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// rpcError is a JSON-RPC error.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpTool is one entry of tools/list.
type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// mcpTools are the two tools: whoami tells who is calling, echo shows
// arguments. Neither reads or changes anything.
var mcpTools = []mcpTool{
	{
		Name:        toolWhoami,
		Description: "Tells who is calling, as the verified access token says: the server, the person's user id and address, the AI tool's client id and the scopes. The answer is JSON.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        toolEcho,
		Description: "Answers the given text back.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"text": map[string]any{"type": "string", "description": "The text to send back"}},
			"required":   []string{"text"},
		},
	},
}

// whoamiAnswer is what whoami answers, as the text of its result.
type whoamiAnswer struct {
	Server  string   `json:"server"`
	Subject string   `json:"sub"`
	Email   string   `json:"email,omitempty"`
	Client  string   `json:"client_id"`
	Scopes  []string `json:"scopes"`
}

// mcpHandler answers MCP behind the guard: initialize, ping, tools/list and
// tools/call, and 202 with no body for a notification
// (notifications/initialized) or a client's answer. GET, which would open a
// server-sent event stream, and DELETE, which would end a session, are not
// offered: 405, as the protocol allows.
// ds:def id=mcphandler-brq7jd86 owner=@khanakia stability=stable
func mcpHandler(s mcpSite) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var msg rpcMessage
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBody))
		if err != nil || json.Unmarshal(body, &msg) != nil {
			writeRPC(w, nil, nil, &rpcError{rpcParseError, "one JSON-RPC message expected"})
			return
		}
		if msg.JSONRPC != "2.0" || msg.Method == "" {
			if len(msg.ID) == 0 && msg.Method == "" { // a client's answer to a request: none is ever sent
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeRPC(w, msg.ID, nil, &rpcError{rpcInvalidRequest, "a JSON-RPC 2.0 request expected"})
			return
		}
		if len(msg.ID) == 0 { // a notification: no answer
			w.WriteHeader(http.StatusAccepted)
			return
		}
		tok, _ := oauthprovider.GuardedTokenFrom(r.Context()) // always set behind the guard
		result, rerr := s.dispatch(msg, tok)
		writeRPC(w, msg.ID, result, rerr)
	})
}

// dispatch answers one request.
func (s mcpSite) dispatch(msg rpcMessage, tok oauthprovider.GuardedToken) (any, *rpcError) {
	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &p) // a missing version gets the latest
		version := latestProtocol
		if slices.Contains(mcpProtocols, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": strings.ToLower(appName + "-" + s.name), "version": "0.1.0"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools}, nil
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			return nil, &rpcError{rpcInvalidParams, "invalid params"}
		}
		text, err := s.callTool(p.Name, p.Arguments, tok)
		if err != nil { // a tool's failure is a result the model reads, not a protocol error
			return map[string]any{"content": []any{textContent(err.Error())}, "isError": true}, nil
		}
		return map[string]any{"content": []any{textContent(text)}}, nil
	}
	return nil, &rpcError{rpcMethodNotFound, "method not found: " + msg.Method}
}

// callTool runs one tool for the caller the token names.
func (s mcpSite) callTool(name string, args map[string]any, tok oauthprovider.GuardedToken) (string, error) {
	switch name {
	case toolWhoami:
		var address string
		_ = json.Unmarshal(tok.Claims["email"], &address) // present only when the login server puts it in the token
		out, err := json.Marshal(whoamiAnswer{Server: s.name, Subject: tok.Subject, Email: address, Client: tok.ClientID, Scopes: tok.Scopes})
		return string(out), err
	case toolEcho:
		text, ok := args["text"].(string)
		if !ok {
			return "", errors.New("echo needs a text argument")
		}
		return text, nil
	}
	return "", errors.New("unknown tool: " + name)
}

// textContent is one text item of a tool's result.
func textContent(text string) map[string]any { return map[string]any{"type": "text", "text": text} }

// writeRPC writes one JSON-RPC answer, a result or an error, never both; a
// result even when empty (ping's {}). An id the request did not carry is
// null.
func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, rerr *rpcError) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if rerr != nil {
		out["error"] = rerr
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out) // a client that hung up cannot be told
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
