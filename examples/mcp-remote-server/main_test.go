package main

import (
	"context"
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
	got := call(t, a.docs, tok.AccessToken)
	var ans mcpAnswer
	if err := json.Unmarshal([]byte(got.body), &ans); err != nil || got.status != http.StatusOK || ans.Subject != alice.user.ID || ans.Client != alice.client.ClientID {
		t.Fatalf("alice at docs = %+v (%v)", got, err)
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
	jw := jwt.New(jwt.WithSigningKey(a.key), jwt.Issuer(issuer), jwt.SignOnly())
	authtest.New(t, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(e.Mail)), password.New(), jw}
	}))
	tok, err := jw.Sign(context.Background(), jwt.SignRequest{
		Subject: subject, Audience: []string{docs.url}, Type: oauthprovider.AccessTokenType,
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
