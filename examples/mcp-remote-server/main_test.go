package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

const (
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
	// clientRedirect is a connector's callback: a loopback URL, as a desktop
	// MCP client registers. The test never serves it; it reads the code from
	// the redirect.
	clientRedirect = "http://127.0.0.1:33418/callback"
	// clientScope is what a connector asks for: the MCP tools and a refresh
	// token.
	clientScope = "openid offline_access " + scopeMCPTools
	// noToolsScope is a request that leaves the MCP tools out.
	noToolsScope = "openid offline_access"
	// otherIssuer is a second login server that signs with the same key, as
	// tenants of one deployment sharing a key would: its tokens verify, but
	// they are not this login server's.
	otherIssuer = "http://login.other.example.test"
	// testSecret is the deployment secret, auth.MinSecretSize bytes.
	testSecret = "0123456789abcdef0123456789abcdef"
	// pastExpiry moves the clock past an access token's expiry and the
	// verifier's default leeway (jwt.DefaultLeeway, 30 seconds).
	pastExpiry = mcpAccessTTL + time.Minute
)

// testApp is the login server on the test harness, with the two MCP servers
// as separate HTTP servers that reach it only for its keys.
type testApp struct {
	*app
	env     *authtest.Env
	key     ed25519.PrivateKey
	h       http.Handler
	login   *authtest.Browser
	docs    *httptest.Server
	billing *httptest.Server
}

// newTestApp builds the login server the way main does, on the harness, and
// starts both MCP servers with the harness clock.
func newTestApp(t *testing.T) *testApp {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wired := &app{}
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithOptions(auth.WithSecret([]byte(testSecret))),
		authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
			plugins, err := wired.plugins(e.Mail, key)
			if err != nil {
				t.Fatal(err)
			}
			return plugins
		}))
	wired.auth = env.Auth
	if err := wired.migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := &testApp{app: wired, env: env, key: key, h: newHandler(wired)}
	a.login = env.Browser(a.h)
	a.docs, a.billing = a.serve(t, docs), a.serve(t, billing)
	return a
}

// serve starts one MCP server that fetches the login server's keys over
// HTTP, as the real one does.
func (a *testApp) serve(t *testing.T, s mcpSite) *httptest.Server {
	t.Helper()
	h, err := mcpServer(s, jwt.NewRemoteKeys(a.login.URL()+oauthprovider.DefaultBasePath+"/jwks", a.login.Client()).Lookup, a.env.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// person is someone with a verified address, signed in on a browser of
// their own, and the connector their AI tool registered for them.
type person struct {
	t      *testing.T
	a      *testApp
	user   auth.User
	b      *authtest.Browser
	client oauthprovider.Registration
}

// person creates a user with a verified address and registers a connector
// for them the way an MCP client does: with no session, public, PKCE.
func (a *testApp) person(t *testing.T, name, address string) *person {
	t.Helper()
	u := a.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: address})
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(u.ID))
	var reg oauthprovider.Registration
	a.env.Browser(a.h).Post("/oauth2/register", oauthprovider.ClientMetadata{
		Name: name + "'s connector", RedirectURIs: []string{clientRedirect}, AuthMethod: oauthprovider.AuthMethodNone,
		ApplicationType: "native", Scope: clientScope,
	}).Expect(http.StatusCreated).Decode(&reg)
	return &person{t: t, a: a, user: u, b: b, client: reg}
}

// consentAnswer is what the consent route answers.
type consentAnswer struct {
	RedirectTo string `json:"redirect_to"`
}

// code runs the authorization request for one MCP server with PKCE,
// answers the consent page, and returns the code the client is handed with
// the PKCE verifier.
func (p *person) code(resource, scope string) (code, verifier string) {
	p.t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		p.t.Fatal(err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {p.client.ClientID}, "redirect_uri": {clientRedirect}, "scope": {scope},
		"state": {"st"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": {resource},
	}
	location := p.b.Get("/oauth2/authorize?" + q.Encode()).Expect(http.StatusFound).Header.Get("Location")
	if strings.HasPrefix(location, consentPath+"?") {
		var ans consentAnswer
		p.b.Post(authPrefix+"/oauthprovider/consent", oauthprovider.ConsentRequest{Query: strings.TrimPrefix(location, consentPath+"?"), Accept: true}).Expect(http.StatusOK).Decode(&ans)
		location = ans.RedirectTo
	}
	cb, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, clientRedirect+"?") || cb.Query().Get("code") == "" {
		p.t.Fatalf("authorize for %s ended at %s (%v), not at the client with a code", resource, location, err)
	}
	return cb.Query().Get("code"), verifier
}

// form posts an OAuth form to the token endpoint.
func (p *person) form(form url.Values) *authtest.Response {
	p.t.Helper()
	req, err := http.NewRequest(http.MethodPost, p.b.URL()+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return p.b.Do(req)
}

// token gets tokens for one MCP server through the whole code flow, naming
// the server again at the token endpoint (RFC 8707).
func (p *person) token(resource, scope string) oauthprovider.TokenResponse {
	p.t.Helper()
	code, verifier := p.code(resource, scope)
	var tok oauthprovider.TokenResponse
	p.form(url.Values{
		"grant_type": {oauthprovider.GrantAuthorizationCode}, "code": {code}, "redirect_uri": {clientRedirect},
		"code_verifier": {verifier}, "client_id": {p.client.ClientID}, "resource": {resource},
	}).Expect(http.StatusOK).Decode(&tok)
	return tok
}

// refresh redeems a refresh token and returns the answer.
func (p *person) refresh(refreshToken string) *authtest.Response {
	p.t.Helper()
	return p.form(url.Values{"grant_type": {oauthprovider.GrantRefreshToken}, "refresh_token": {refreshToken}, "client_id": {p.client.ClientID}})
}

// mcpResult is one call to an MCP server.
type mcpResult struct {
	status    int
	challenge string
	body      string
}

// call posts to an MCP server's endpoint with a bearer token ("" sends
// none).
func call(t *testing.T, srv *httptest.Server, bearer string) mcpResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+mcpPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return mcpResult{status: res.StatusCode, challenge: res.Header.Get("WWW-Authenticate"), body: string(b)}
}

// getJSON reads a JSON document from url with hc.
func getJSON[T any](t *testing.T, hc *http.Client, rawURL string) T {
	t.Helper()
	res, err := hc.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var v T
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d", rawURL, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestMCPRemote_NoTokenNamesTheMetadata: an MCP client calling with no
// token gets 401 and a challenge naming the server's own metadata document,
// in the JSON-RPC envelope; that document names the login server.
//
//ds:def id=testmcpremote-notokennamesthemetadata-3q5gy3ma owner=@khanakia stability=stable
func TestMCPRemote_NoTokenNamesTheMetadata(t *testing.T) {
	a := newTestApp(t)
	got := call(t, a.docs, "")
	if got.status != http.StatusUnauthorized || !strings.Contains(got.challenge, `resource_metadata="`+docs.metadataURL()+`"`) || !strings.Contains(got.body, `"jsonrpc":"2.0"`) {
		t.Fatalf("no token = %+v", got)
	}
	meta := getJSON[oauthprovider.ResourceMetadata](t, a.docs.Client(), a.docs.URL+docs.metadataPath())
	if meta.Resource != docs.url || !slices.Equal(meta.AuthorizationServers, []string{baseURL}) || !slices.Equal(meta.ScopesSupported, []string{scopeMCPTools}) {
		t.Fatalf("docs metadata = %+v", meta)
	}
}

// TestMCPRemote_ConnectorEndToEnd: the whole connector flow across the
// three programs. The client finds the login server from the MCP server's
// metadata, reads its discovery, registers itself with no session, runs the
// code flow with PKCE and the docs server as resource through Alice's
// consent, and calls the docs server, which accepts the token from the keys
// alone.
//
//ds:def id=testmcpremote-connectorendtoend-vfmx9yak owner=@khanakia stability=stable
func TestMCPRemote_ConnectorEndToEnd(t *testing.T) {
	a := newTestApp(t)
	meta := getJSON[oauthprovider.ResourceMetadata](t, a.docs.Client(), a.docs.URL+docs.metadataPath())
	if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != baseURL {
		t.Fatalf("docs metadata names %v", meta.AuthorizationServers)
	}
	disc := getJSON[oauthprovider.Metadata](t, a.login.Client(), a.login.URL()+oauthprovider.WellKnownOAuth)
	if disc.Issuer != baseURL || disc.RegistrationEndpoint != baseURL+"/oauth2/register" || !slices.Contains(disc.CodeChallengeMethodsSupported, "S256") {
		t.Fatalf("discovery = %+v", disc)
	}

	alice := a.person(t, "Alice", aliceEmail)
	if alice.client.ClientID == "" || alice.client.Secret != "" {
		t.Fatalf("registration = %+v", alice.client)
	}
	tok := alice.token(docs.url, clientScope)
	if tok.TokenType != "Bearer" || tok.RefreshToken == "" || tok.ExpiresIn != int64(mcpAccessTTL/time.Second) {
		t.Fatalf("token = type %q, refresh %t, expires_in %d", tok.TokenType, tok.RefreshToken != "", tok.ExpiresIn)
	}
	if got := call(t, a.docs, tok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("alice at docs = %+v", got)
	}
	if who := whoami(t, a.docs, docs, tok.AccessToken); who.Server != docs.name || who.Subject != alice.user.ID || who.Client != alice.client.ClientID || !slices.Contains(who.Scopes, scopeMCPTools) {
		t.Fatalf("whoami for alice at docs = %+v", who)
	}
}

// TestMCPRemote_TokenForOneServerIsRefusedAtAnother: Bob may use both MCP
// servers, yet the token his connector got for docs is refused by billing
// with 401 and billing's own challenge: its audience is docs, so billing
// never takes it for one of its own. His billing token works there.
//
//ds:def id=testmcpremote-tokenforoneserverisrefusedatanother-9nrsw29y owner=@khanakia stability=stable
func TestMCPRemote_TokenForOneServerIsRefusedAtAnother(t *testing.T) {
	a := newTestApp(t)
	bob := a.person(t, "Bob", bobEmail)
	docsTok := bob.token(docs.url, clientScope)
	if got := call(t, a.docs, docsTok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("bob's docs token at docs = %+v", got)
	}
	got := call(t, a.billing, docsTok.AccessToken)
	if got.status != http.StatusUnauthorized || !strings.Contains(got.challenge, `error="invalid_token"`) || !strings.Contains(got.challenge, `resource_metadata="`+billing.metadataURL()+`"`) {
		t.Fatalf("bob's docs token at billing = %+v", got)
	}
	if got := call(t, a.billing, bob.token(billing.url, clientScope).AccessToken); got.status != http.StatusOK {
		t.Fatalf("bob's billing token at billing = %+v", got)
	}
}

// signedBy mints an access token for docs as a login server with issuer
// and the app's key would: same key, same type, audience and scope.
func (a *testApp) signedBy(t *testing.T, issuer, subject string) string {
	t.Helper()
	return a.mint(t, issuer, docs.url, subject)
}

// mint signs an access token with the app's key for issuer and audience,
// with the MCP tools scope.
func (a *testApp) mint(t *testing.T, issuer, audience, subject string) string {
	t.Helper()
	jw := jwt.New(jwt.WithSigningKey(a.key), jwt.Issuer(issuer), jwt.SignOnly())
	authtest.New(t, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(e.Mail)), password.New(), jw}
	}))
	tok, err := jw.Sign(context.Background(), jwt.SignRequest{
		Subject: subject, Audience: []string{audience}, Type: oauthprovider.AccessTokenType,
		Claims: map[string]any{"scope": scopeMCPTools, "client_id": "oac_minted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Token
}

// TestMCPRemote_WrongIssuerIsRefused: a token signed with the very key the
// docs server trusts, for docs, with the scope, is refused when another
// issuer signed it; the same token from this login's issuer passes, so the
// issuer alone decides.
//
//ds:def id=testmcpremote-wrongissuerisrefused-f2m75unp owner=@khanakia stability=stable
func TestMCPRemote_WrongIssuerIsRefused(t *testing.T) {
	a := newTestApp(t)
	alice := a.person(t, "Alice", aliceEmail)
	if got := call(t, a.docs, a.signedBy(t, baseURL, alice.user.ID)); got.status != http.StatusOK {
		t.Fatalf("a token from this issuer = %+v", got)
	}
	if got := call(t, a.docs, a.signedBy(t, otherIssuer, alice.user.ID)); got.status != http.StatusUnauthorized || !strings.Contains(got.challenge, `error="invalid_token"`) {
		t.Fatalf("a token from another issuer = %+v", got)
	}
}

// TestMCPRemote_ExpiredTokenIsRefused: the docs token works until its
// lifetime (the resource's, mcpAccessTTL) and the leeway have passed, then
// the docs server refuses it with nothing asked of the login server.
//
//ds:def id=testmcpremote-expiredtokenisrefused-5tkpsrqf owner=@khanakia stability=stable
func TestMCPRemote_ExpiredTokenIsRefused(t *testing.T) {
	a := newTestApp(t)
	alice := a.person(t, "Alice", aliceEmail)
	tok := alice.token(docs.url, clientScope)
	if got := call(t, a.docs, tok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("fresh token = %+v", got)
	}
	a.env.Clock.Advance(pastExpiry)
	if got := call(t, a.docs, tok.AccessToken); got.status != http.StatusUnauthorized || !strings.Contains(got.challenge, `error="invalid_token"`) {
		t.Fatalf("expired token = %+v", got)
	}
}

// TestMCPRemote_MissingScopeIs403: a token for docs granted without the
// MCP tools scope is 403 insufficient_scope naming the scope, not 401: the
// client should ask for the scope, not sign in again.
//
//ds:def id=testmcpremote-missingscopeis403-yhawk8et owner=@khanakia stability=stable
func TestMCPRemote_MissingScopeIs403(t *testing.T) {
	a := newTestApp(t)
	alice := a.person(t, "Alice", aliceEmail)
	got := call(t, a.docs, alice.token(docs.url, noToolsScope).AccessToken)
	if got.status != http.StatusForbidden || !strings.Contains(got.challenge, `error="insufficient_scope"`) || !strings.Contains(got.challenge, `scope="`+scopeMCPTools+`"`) {
		t.Fatalf("token without the tools scope = %+v", got)
	}
}

// TestMCPRemote_RemovedPersonLastsAtMostTheTokenLifetime: Bob is taken off
// docs. His refresh is refused at once, his billing token keeps working,
// and the docs server, which checks signatures only, accepts the docs token
// it already holds until that token expires, and not a moment after.
//
//ds:def id=testmcpremote-removedpersonlastsatmostthetokenlifetime-9evshxrh owner=@khanakia stability=stable
func TestMCPRemote_RemovedPersonLastsAtMostTheTokenLifetime(t *testing.T) {
	a := newTestApp(t)
	bob := a.person(t, "Bob", bobEmail)
	docsTok, billingTok := bob.token(docs.url, clientScope), bob.token(billing.url, clientScope)
	n, err := a.removeAccess(context.Background(), bob.user.ID, bobEmail, docs.url)
	if err != nil || n == 0 {
		t.Fatalf("removeAccess = %d, %v", n, err)
	}
	bob.refresh(docsTok.RefreshToken).Expect(http.StatusBadRequest)
	if got := call(t, a.docs, docsTok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("docs token right after removal = %+v; the docs server checks signatures only", got)
	}
	if got := call(t, a.billing, billingTok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("billing token after the docs removal = %+v", got)
	}
	a.env.Clock.Advance(pastExpiry)
	if got := call(t, a.docs, docsTok.AccessToken); got.status != http.StatusUnauthorized {
		t.Fatalf("docs token past its lifetime = %+v", got)
	}
}

// TestMCPRemote_ConnectorRules: registration is open to anyone, so the
// connector rules decide what may register: a callback on another host than
// the AI tool's, or a look-alike of it, and a name passing for the app's own
// are refused; a connector asking for a secret becomes a public client.
func TestMCPRemote_ConnectorRules(t *testing.T) {
	a := newTestApp(t)
	register := func(m oauthprovider.ClientMetadata) *authtest.Response {
		return a.env.Browser(a.h).Post("/oauth2/register", m)
	}
	for _, uri := range []string{"https://tool.example.evil.test/callback", "https://evil.test/callback", "http://tool.example/callback"} {
		register(oauthprovider.ClientMetadata{Name: "Tool", RedirectURIs: []string{uri}}).Expect(http.StatusBadRequest)
	}
	register(oauthprovider.ClientMetadata{Name: "ACME connector", RedirectURIs: []string{"https://tool.example/callback"}}).Expect(http.StatusBadRequest)
	var reg oauthprovider.Registration
	register(oauthprovider.ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://tool.example/callback"}, AuthMethod: oauthprovider.AuthMethodBasic, LogoURI: "https://evil.test/logo.png"}).
		Expect(http.StatusCreated).Decode(&reg)
	if !reg.Public || reg.Secret != "" || !reg.RequirePKCE || reg.LogoURI != "" {
		t.Fatalf("connector registration = %+v", reg)
	}
}

// rpcAnswer is one answer of an MCP server, as the client reads it.
type rpcAnswer struct {
	status    int
	challenge string
	raw       string
	ID        json.RawMessage `json:"id"`
	Result    json.RawMessage `json:"result"`
	Error     *rpcError       `json:"error"`
}

// rpc posts one JSON-RPC message to the MCP server s served by srv, with a
// bearer token ("" sends none), the way an MCP client does.
func rpc(t *testing.T, srv *httptest.Server, s mcpSite, bearer, message string) rpcAnswer {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+s.path(), strings.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	ans := rpcAnswer{status: res.StatusCode, challenge: res.Header.Get("WWW-Authenticate"), raw: string(b)}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &ans); err != nil {
			t.Fatalf("%s answered %d %q, not JSON-RPC", message, res.StatusCode, b)
		}
	}
	return ans
}

// toolResult is the result of tools/call.
type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

// callTool runs tools/call and returns the result.
func callTool(t *testing.T, srv *httptest.Server, s mcpSite, bearer, name, arguments string) toolResult {
	t.Helper()
	ans := rpc(t, srv, s, bearer, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+arguments+`}}`)
	var res toolResult
	if ans.status != http.StatusOK || ans.Error != nil || json.Unmarshal(ans.Result, &res) != nil || len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("tools/call %s = %d %s", name, ans.status, ans.raw)
	}
	return res
}

// whoami calls the whoami tool and decodes its answer.
func whoami(t *testing.T, srv *httptest.Server, s mcpSite, bearer string) whoamiAnswer {
	t.Helper()
	res := callTool(t, srv, s, bearer, toolWhoami, `{}`)
	var who whoamiAnswer
	if res.IsError || json.Unmarshal([]byte(res.Content[0].Text), &who) != nil {
		t.Fatalf("whoami = %+v", res)
	}
	return who
}

// TestMCPRemote_AnswersMCP: with a valid token the docs server speaks MCP
// as a client expects: initialize agrees a protocol version, the
// initialized notification is 202 with no body, ping, tools/list names both
// tools, whoami tells who is calling from the token, echo answers its text,
// a tool's failure is a result with isError, an unknown method and a body
// that is not JSON-RPC are JSON-RPC errors, and GET is 405.
// ds:def id=testmcpremote-answersmcp-c49aw9hz owner=@khanakia stability=stable
func TestMCPRemote_AnswersMCP(t *testing.T) {
	a := newTestApp(t)
	alice := a.person(t, "Alice", aliceEmail)
	tok := alice.token(docs.url, clientScope).AccessToken

	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools *struct{} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	ans := rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"tool","version":"1"}}}`)
	if ans.status != http.StatusOK || string(ans.ID) != "1" || json.Unmarshal(ans.Result, &init) != nil || init.ProtocolVersion != "2025-03-26" || init.Capabilities.Tools == nil || init.ServerInfo.Name != "acme-docs" {
		t.Fatalf("initialize = %d %s", ans.status, ans.raw)
	}
	ans = rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if json.Unmarshal(ans.Result, &init) != nil || init.ProtocolVersion != latestProtocol || string(ans.ID) != `"a"` {
		t.Fatalf("initialize with an unknown version = %s", ans.raw)
	}
	if ans := rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); ans.status != http.StatusAccepted || ans.raw != "" {
		t.Fatalf("notifications/initialized = %d %q", ans.status, ans.raw)
	}
	if ans := rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","id":2,"method":"ping"}`); ans.status != http.StatusOK || string(ans.Result) != "{}" {
		t.Fatalf("ping = %d %s", ans.status, ans.raw)
	}

	var list struct {
		Tools []mcpTool `json:"tools"`
	}
	ans = rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if json.Unmarshal(ans.Result, &list) != nil || len(list.Tools) != 2 || list.Tools[0].Name != toolWhoami || list.Tools[1].Name != toolEcho || list.Tools[1].InputSchema["type"] != "object" {
		t.Fatalf("tools/list = %s", ans.raw)
	}
	if who := whoami(t, a.docs, docs, tok); who.Server != "Docs" || who.Subject != alice.user.ID || who.Client != alice.client.ClientID || !slices.Contains(who.Scopes, scopeMCPTools) {
		t.Fatalf("whoami = %+v", who)
	}
	if res := callTool(t, a.docs, docs, tok, toolEcho, `{"text":"hello"}`); res.IsError || res.Content[0].Text != "hello" {
		t.Fatalf("echo = %+v", res)
	}
	if res := callTool(t, a.docs, docs, tok, toolEcho, `{}`); !res.IsError {
		t.Fatalf("echo without text = %+v", res)
	}
	if res := callTool(t, a.docs, docs, tok, "delete_everything", `{}`); !res.IsError {
		t.Fatalf("an unknown tool = %+v", res)
	}
	if ans := rpc(t, a.docs, docs, tok, `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`); ans.Error == nil || ans.Error.Code != rpcMethodNotFound || string(ans.ID) != "4" {
		t.Fatalf("an unknown method = %s", ans.raw)
	}
	if ans := rpc(t, a.docs, docs, tok, `not json`); ans.Error == nil || ans.Error.Code != rpcParseError || string(ans.ID) != "null" {
		t.Fatalf("a body that is not JSON = %s", ans.raw)
	}
	if ans := rpc(t, a.docs, docs, tok, `{"id":5,"method":"ping"}`); ans.Error == nil || ans.Error.Code != rpcInvalidRequest {
		t.Fatalf("a message without jsonrpc 2.0 = %s", ans.raw)
	}

	req, err := http.NewRequest(http.MethodGet, a.docs.URL+mcpPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := a.docs.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET = %d, Allow %q", res.StatusCode, res.Header.Get("Allow"))
	}
}

// TestMCPRemote_MCPNeedsAToken: every MCP call without a token, initialize
// first, is refused by the guard with 401, the challenge naming the
// server's metadata and a JSON-RPC error; none is answered.
// ds:def id=testmcpremote-mcpneedsatoken-n836masq owner=@khanakia stability=stable
func TestMCPRemote_MCPNeedsAToken(t *testing.T) {
	a := newTestApp(t)
	for _, message := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	} {
		ans := rpc(t, a.docs, docs, "", message)
		if ans.status != http.StatusUnauthorized || !strings.Contains(ans.challenge, `resource_metadata="`+docs.metadataURL()+`"`) || ans.Error == nil || ans.Result != nil {
			t.Fatalf("%s without a token = %d %q %s", message, ans.status, ans.challenge, ans.raw)
		}
	}
}

// TestMCPRemote_ServesBehindAnotherIssuer: an MCP server configured for
// another login server and a public URL with its own path serves its
// metadata on that path naming that login server, names its public
// metadata URL in the challenge, and answers MCP for that issuer's token
// for its URL. A token from the example's own login server, or one for the
// default docs URL, is refused.
// ds:def id=testmcpremote-servesbehindanotherissuer-3qqfekb2 owner=@khanakia stability=stable
func TestMCPRemote_ServesBehindAnotherIssuer(t *testing.T) {
	const (
		issuer   = "https://login.example.com"
		resource = "https://docs.example.com/tools/mcp"
	)
	a := newTestApp(t)
	c, err := loadConfig(serverDocs, []string{"-issuer", issuer, "-url", resource}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	site := c.docs
	h, err := mcpServer(site, func(string) (crypto.PublicKey, bool) { return a.key.Public(), true }, a.env.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	meta := getJSON[oauthprovider.ResourceMetadata](t, srv.Client(), srv.URL+"/.well-known/oauth-protected-resource/tools/mcp")
	if meta.Resource != resource || !slices.Equal(meta.AuthorizationServers, []string{issuer}) {
		t.Fatalf("metadata = %+v", meta)
	}
	if ans := rpc(t, srv, site, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); ans.status != http.StatusUnauthorized ||
		!strings.Contains(ans.challenge, `resource_metadata="https://docs.example.com/.well-known/oauth-protected-resource/tools/mcp"`) {
		t.Fatalf("no token = %d %q", ans.status, ans.challenge)
	}
	if who := whoami(t, srv, site, a.mint(t, issuer, resource, "usr_alice")); who.Subject != "usr_alice" {
		t.Fatalf("whoami = %+v", who)
	}
	for name, tok := range map[string]string{
		"the example's own issuer": a.mint(t, baseURL, resource, "usr_alice"),
		"the default docs URL":     a.mint(t, issuer, docs.url, "usr_alice"),
	} {
		if ans := rpc(t, srv, site, tok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); ans.status != http.StatusUnauthorized || !strings.Contains(ans.challenge, `error="invalid_token"`) {
			t.Fatalf("a token from %s = %d %s", name, ans.status, ans.raw)
		}
	}
}

// TestMCPRemote_ConfigFromTheEnvironment: with nothing set every address is
// on this machine; the environment places the programs, an MCP server's
// flags win over it, and a URL that is not absolute, an MCP URL without a
// path, no scope at all, an unknown server or a flag the login server does
// not take fail at start.
// ds:def id=testmcpremote-configfromtheenvironment-ym34bb4p owner=@khanakia stability=stable
func TestMCPRemote_ConfigFromTheEnvironment(t *testing.T) {
	envOf := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}

	c, err := loadConfig("", nil, envOf())
	if err != nil || c.issuer != "http://localhost:8081" || c.listen != "localhost:8081" || c.jwks != "http://localhost:8081/oauth2/jwks" ||
		c.docs.url != "http://localhost:8082/mcp" || c.billing.url != "http://localhost:8083/mcp" || !slices.Equal(c.docs.scopes, []string{scopeMCPTools}) ||
		c.docs.metadataURL() != "http://localhost:8082/.well-known/oauth-protected-resource/mcp" {
		t.Fatalf("defaults = %+v, %v", c, err)
	}
	if c, err := loadConfig(serverBilling, nil, envOf("BILLING_PORT", "9083")); err != nil || c.listen != "localhost:9083" || c.billing.url != "http://localhost:9083/mcp" {
		t.Fatalf("billing on its port = %+v, %v", c, err)
	}

	env := envOf(envIssuer, "https://login.example.com", envDocsURL, "https://docs.example.com/tools/mcp", envListen, ":9000", envScopes, "mcp:tools docs:read")
	c, err = loadConfig(serverDocs, nil, env)
	if err != nil || c.issuer != "https://login.example.com" || c.listen != ":9000" || c.jwks != "https://login.example.com/oauth2/jwks" ||
		c.docs.url != "https://docs.example.com/tools/mcp" || c.docs.issuer != "https://login.example.com" || !slices.Equal(c.docs.scopes, []string{"mcp:tools", "docs:read"}) ||
		c.docs.path() != "/tools/mcp" || c.docs.metadataURL() != "https://docs.example.com/.well-known/oauth-protected-resource/tools/mcp" {
		t.Fatalf("from the environment = %+v, %v", c, err)
	}
	c, err = loadConfig(serverDocs, []string{"-issuer", "https://auth.example.org", "-url", "https://mcp.example.org/docs", "-listen", "127.0.0.1:7000", "-jwks", "https://keys.example.org/jwks.json", "-scopes", "docs:read"}, env)
	if err != nil || c.docs.issuer != "https://auth.example.org" || c.docs.url != "https://mcp.example.org/docs" || c.listen != "127.0.0.1:7000" ||
		c.jwks != "https://keys.example.org/jwks.json" || !slices.Equal(c.docs.scopes, []string{"docs:read"}) {
		t.Fatalf("flags over the environment = %+v, %v", c, err)
	}

	for name, tc := range map[string]struct {
		server string
		args   []string
		env    func(string) string
	}{
		"no scope in the environment":  {serverDocs, nil, envOf(envScopes, " ")},
		"no scope on the command line": {serverDocs, []string{"-scopes", ""}, envOf()},
		"an issuer without a scheme":   {"", nil, envOf(envIssuer, "login.example.com")},
		"an MCP URL without a path":    {serverDocs, []string{"-url", "https://docs.example.com"}, envOf()},
		"an MCP URL with a query":      {"", nil, envOf(envDocsURL, "https://docs.example.com/mcp?x=1")},
		"a keys URL with a user":       {serverDocs, []string{"-jwks", "https://alice@login.example.com/jwks"}, envOf()},
		"an unknown server":            {"wiki", nil, envOf()},
		"a flag on the login server":   {"", []string{"-issuer", "https://login.example.com"}, envOf()},
		"an extra argument":            {serverDocs, []string{"billing"}, envOf()},
	} {
		if _, err := loadConfig(tc.server, tc.args, tc.env); err == nil {
			t.Errorf("%s: loadConfig = nil, want an error", name)
		}
	}
}
