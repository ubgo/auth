package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

const (
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
	// clientRedirect is a self-registered client's callback: a loopback URL,
	// as a desktop MCP client registers. The test never serves it; it reads
	// the code from the redirect.
	clientRedirect = "http://127.0.0.1:33418/callback"
	// clientScope is what a client asks for: the MCP tools and a refresh
	// token.
	clientScope = "openid offline_access " + scopeMCPTools
	// testSecret is the deployment secret, auth.MinSecretSize bytes.
	testSecret = "0123456789abcdef0123456789abcdef"
)

// testApp is the example on the test harness: SQLite in memory, the
// example's own plugin list and routes.
type testApp struct {
	*app
	env *authtest.Env
	h   http.Handler
}

// newTestApp builds the app the way main does, on the harness.
func newTestApp(t *testing.T) *testApp {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wired := &app{}
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithOptions(auth.WithSecret([]byte(testSecret))),
		authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin { return wired.plugins(e.Mail, key) }))
	wired.auth = env.Auth
	if err := wired.migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &testApp{app: wired, env: env, h: newHandler(wired)}
}

// person is someone with a verified address, signed in on a browser of
// their own, and the MCP client they registered.
type person struct {
	t      *testing.T
	user   auth.User
	b      *authtest.Browser
	client oauthprovider.Registration
}

// person creates a user with a verified address and their own
// self-registered client: public, with PKCE, as an MCP client is.
func (a *testApp) person(t *testing.T, name, address string) *person {
	t.Helper()
	u := a.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: address})
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(u.ID))
	var reg oauthprovider.Registration
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{
		Name: name + "'s MCP client", RedirectURIs: []string{clientRedirect}, AuthMethod: oauthprovider.AuthMethodNone,
		ApplicationType: "native", Scope: clientScope,
	}).Expect(http.StatusCreated).Decode(&reg)
	return &person{t: t, user: u, b: b, client: reg}
}

// consentAnswer is what the consent route answers.
type consentAnswer struct {
	RedirectTo string `json:"redirect_to"`
}

// authorize runs the authorization request for the resources with PKCE,
// answering the consent page when it comes, and returns where the browser
// ends up and the PKCE verifier.
func (p *person) authorize(resources ...string) (location, verifier string) {
	p.t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		p.t.Fatal(err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {p.client.ClientID}, "redirect_uri": {clientRedirect}, "scope": {clientScope},
		"state": {"st"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": resources,
	}
	location = p.b.Get("/oauth2/authorize?" + q.Encode()).Expect(http.StatusFound).Header.Get("Location")
	if strings.HasPrefix(location, consentPath+"?") {
		var ans consentAnswer
		p.b.Post(authPrefix+"/oauthprovider/consent", oauthprovider.ConsentRequest{Query: strings.TrimPrefix(location, consentPath+"?"), Accept: true}).Expect(http.StatusOK).Decode(&ans)
		location = ans.RedirectTo
	}
	return location, verifier
}

// form posts an OAuth form to the token endpoint and returns the answer.
func (p *person) form(form url.Values) *authtest.Response {
	p.t.Helper()
	req, err := http.NewRequest(http.MethodPost, p.b.URL()+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return p.b.Do(req)
}

// code runs the authorization request and returns the code the client is
// handed, with the PKCE verifier.
func (p *person) code(resources ...string) (code, verifier string) {
	p.t.Helper()
	location, verifier := p.authorize(resources...)
	cb, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, clientRedirect+"?") || cb.Query().Get("code") == "" {
		p.t.Fatalf("authorize for %v ended at %s (%v), not at the client with a code", resources, location, err)
	}
	return cb.Query().Get("code"), verifier
}

// exchange redeems a code at the token endpoint.
func (p *person) exchange(code, verifier string) *authtest.Response {
	p.t.Helper()
	return p.form(url.Values{
		"grant_type": {oauthprovider.GrantAuthorizationCode}, "code": {code}, "redirect_uri": {clientRedirect},
		"code_verifier": {verifier}, "client_id": {p.client.ClientID},
	})
}

// token gets tokens for the resources through the whole code flow.
func (p *person) token(resources ...string) oauthprovider.TokenResponse {
	p.t.Helper()
	var tok oauthprovider.TokenResponse
	p.exchange(p.code(resources...)).Expect(http.StatusOK).Decode(&tok)
	return tok
}

// call calls an MCP server with a bearer token and returns the status.
func (a *testApp) call(t *testing.T, path, bearer string) int {
	t.Helper()
	b := a.env.Browser(a.h)
	req, err := http.NewRequest(http.MethodPost, b.URL()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	return b.Do(req).Status
}

// TestAccessRule_EachPersonReachesOnlyTheirServers: Alice's client, which
// registered itself, gets a token for docs that billing does not accept, and
// she is sent to the no-access page when it asks for billing. Bob's client,
// another unknown one, gets one token for both servers.
func TestAccessRule_EachPersonReachesOnlyTheirServers(t *testing.T) {
	a := newTestApp(t)
	alice, bob := a.person(t, "Alice", aliceEmail), a.person(t, "Bob", bobEmail)

	tok := alice.token(docsURL)
	if got := a.call(t, docsPath, tok.AccessToken); got != http.StatusOK {
		t.Fatalf("alice's docs token at docs = %d", got)
	}
	if got := a.call(t, billingPath, tok.AccessToken); got != http.StatusUnauthorized {
		t.Fatalf("alice's docs token at billing = %d", got)
	}
	if location, _ := alice.authorize(billingURL); !strings.HasPrefix(location, noAccessPath+"?") {
		t.Fatalf("alice asking for billing ended at %s, want the no-access page", location)
	}
	// Asked for both, she is refused whole: no token for docs alone.
	if location, _ := alice.authorize(docsURL, billingURL); !strings.HasPrefix(location, noAccessPath+"?") {
		t.Fatalf("alice asking for both ended at %s, want the no-access page", location)
	}

	both := bob.token(docsURL, billingURL)
	if d, b := a.call(t, docsPath, both.AccessToken), a.call(t, billingPath, both.AccessToken); d != http.StatusOK || b != http.StatusOK {
		t.Fatalf("bob's token: docs %d, billing %d", d, b)
	}
}

// TestAccessRule_RefusalsNameTheClientTheResourceAndThePerson: Alice's
// client holds a code for docs when the operator takes her off the list.
// The exchange is refused, and the audit log's row of that refusal carries
// the self-registered client, the resource and the person, although nobody
// is signed in at the token endpoint.
func TestAccessRule_RefusalsNameTheClientTheResourceAndThePerson(t *testing.T) {
	a := newTestApp(t)
	alice := a.person(t, "Alice", aliceEmail)
	ctx := context.Background()
	code, verifier := alice.code(docsURL)
	if _, err := a.deny(ctx, aliceEmail, docsURL); err != nil {
		t.Fatal(err)
	}
	alice.exchange(code, verifier).Expect(http.StatusBadRequest)

	got, err := a.refusals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("refusals = %+v, want one", got)
	}
	if r := got[0]; r.Person != aliceEmail || r.ClientID != alice.client.ClientID || r.Resources != docsURL || r.Code != oauthprovider.ErrInvalidGrant.Code {
		t.Fatalf("refusal = %+v", r)
	}

	// Back on the list, her client gets a token again.
	if err := a.allow(ctx, aliceEmail, docsURL); err != nil {
		t.Fatal(err)
	}
	if got := a.call(t, docsPath, alice.token(docsURL).AccessToken); got != http.StatusOK {
		t.Fatalf("alice at docs after allow = %d", got)
	}
}

// TestAccessRule_DenyOneServerLeavesTheOther: Bob holds a token for docs and
// one for billing; the operator takes billing away, which revokes that token
// and leaves his docs token working. An address nobody has is taken off the
// list with nothing to revoke.
func TestAccessRule_DenyOneServerLeavesTheOther(t *testing.T) {
	a := newTestApp(t)
	bob := a.person(t, "Bob", bobEmail)
	docs, billing := bob.token(docsURL), bob.token(billingURL)
	ctx := context.Background()

	n, err := a.deny(ctx, bobEmail, billingURL)
	if err != nil || n == 0 {
		t.Fatalf("deny = %d tokens, %v", n, err)
	}
	if got := a.call(t, billingPath, billing.AccessToken); got != http.StatusUnauthorized {
		t.Fatalf("bob's billing token after deny = %d", got)
	}
	if got := a.call(t, docsPath, docs.AccessToken); got != http.StatusOK {
		t.Fatalf("bob's docs token after the billing deny = %d", got)
	}
	if location, _ := bob.authorize(billingURL); !strings.HasPrefix(location, noAccessPath+"?") {
		t.Fatalf("bob asking for billing after deny ended at %s", location)
	}
	if n, err := a.deny(ctx, "nobody@example.com", docsURL); err != nil || n != 0 {
		t.Fatalf("deny for an address nobody has = %d, %v", n, err)
	}
}
