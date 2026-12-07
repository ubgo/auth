package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// testSecret keys the per-address tags in the tests.
const testSecret = "a test secret of at least thirty-two bytes"

// testApp is the login server on the harness, with every deletion the
// sweep or a budget made recorded.
type testApp struct {
	*app
	env   *authtest.Env
	h     http.Handler
	swept []oauthprovider.SweptClient
}

// newTestApp builds the login server the way main does, on the harness.
func newTestApp(t *testing.T) *testApp {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &testApp{app: &app{}}
	x.app.swept = func(c oauthprovider.SweptClient) { x.swept = append(x.swept, c) }
	x.env = authtest.New(t, authtest.WithOptions(auth.WithSecret([]byte(testSecret))), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		ps, err := x.app.plugins(e.Mail, key)
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}))
	x.app.auth = x.env.Auth
	x.h = newHandler(x.app)
	return x
}

// register registers a connector the way an AI tool does: no session, a
// callback on the tool's host.
func (x *testApp) register(t *testing.T, name string) oauthprovider.Registration {
	t.Helper()
	var reg oauthprovider.Registration
	x.env.Browser(x.h).Post("/oauth2/register", oauthprovider.ClientMetadata{
		Name: name, RedirectURIs: []string{"https://" + toolHost + "/callback"},
	}).Expect(http.StatusCreated).Decode(&reg)
	return reg
}

// use issues a token to the client for a person, as a finished sign-in
// would: the client's last use is now.
func (x *testApp) use(t *testing.T, clientID string) {
	t.Helper()
	u := x.env.CreateUser("Alice", authtest.Identity{Kind: email.KindEmail, Value: fmt.Sprintf("alice+%s@example.com", clientID)})
	if _, err := x.provider.IssueTokens(context.Background(), oauthprovider.IssueRequest{GrantType: "authorization_code", ClientID: clientID, UserID: u.ID, Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
}

// ids is the client ids of cs.
func ids(cs []oauthprovider.Client) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.ClientID)
	}
	return out
}

// TestConnectors_ThePolicyDecidesWhatRegisters: a callback on another host
// and a name passing for the app's own are refused; what registers becomes
// a public client with PKCE.
//
//ds:def id=testconnectorreg-policy-4wn8kq3d owner=@khanakia stability=stable
func TestConnectors_ThePolicyDecidesWhatRegisters(t *testing.T) {
	x := newTestApp(t)
	b := x.env.Browser(x.h)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://evil.example/callback"}}).Expect(http.StatusBadRequest)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Acme", RedirectURIs: []string{"https://" + toolHost + "/callback"}}).Expect(http.StatusBadRequest)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Аcme", RedirectURIs: []string{"https://" + toolHost + "/callback"}}).Expect(http.StatusBadRequest) // a Cyrillic А
	reg := x.register(t, "Tool")
	if !reg.Public || reg.Secret != "" || !reg.RequirePKCE {
		t.Fatalf("connector = %+v, want a public client with PKCE", reg)
	}
}

// TestConnectors_TheBudgetEvictsTheOldestWaiting: one address registers one
// more connector than its budget; the oldest that never got a token makes
// room and is reported as evicted, and one that got a token is never
// counted or evicted.
//
//ds:def id=testconnectorreg-budget-7kq2wn5v owner=@khanakia stability=stable
func TestConnectors_TheBudgetEvictsTheOldestWaiting(t *testing.T) {
	x := newTestApp(t)
	used := x.register(t, "Used tool")
	x.use(t, used.ClientID)
	var waiting []string
	for i := range perSource + 1 {
		x.env.Clock.Advance(time.Minute)
		waiting = append(waiting, x.register(t, fmt.Sprintf("Tool %d", i)).ClientID)
	}

	got, err := x.waitingClients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(got), waiting[1:]) {
		t.Fatalf("waiting clients = %v, want %v", ids(got), waiting[1:])
	}
	if len(x.swept) != 1 || x.swept[0].ClientID != waiting[0] || x.swept[0].Rule != oauthprovider.ClientSweepEvicted {
		t.Fatalf("swept = %+v, want the oldest waiting client evicted", x.swept)
	}
	all, err := x.provider.ListClients(context.Background(), oauthprovider.ClientQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ids(all.Clients), used.ClientID) {
		t.Fatal("a client that got a token is never evicted")
	}
}

// TestConnectors_TheSweepClearsWhatNobodyUses: a day later the sweep deletes
// the connectors that never got a token (a dry run first only reports
// them); the one in use stays. 90 days after its last token it goes too,
// while another connector still in use keeps the dormancy guard open.
//
//ds:def id=testconnectorreg-sweep-9vm3kw2q owner=@khanakia stability=stable
func TestConnectors_TheSweepClearsWhatNobodyUses(t *testing.T) {
	x := newTestApp(t)
	ctx := context.Background()
	idle := x.register(t, "Idle tool")
	x.use(t, idle.ClientID)
	never := x.register(t, "Never used")

	x.env.Clock.Advance(neverUsedTTL + time.Minute)
	dry, err := x.provider.SweepClients(ctx, oauthprovider.ClientSweepOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(dry.Deleted) != 1 || dry.Deleted[0].ClientID != never.ClientID || len(x.swept) != 0 {
		t.Fatalf("dry run = %+v, swept = %+v", dry, x.swept)
	}
	if _, err := x.env.Auth.Sweep(ctx, sweepRetention); err != nil {
		t.Fatal(err)
	}
	if len(x.swept) != 1 || x.swept[0].ClientID != never.ClientID || x.swept[0].Rule != oauthprovider.ClientSweepNeverUsed {
		t.Fatalf("swept = %+v, want the never-used client", x.swept)
	}

	x.env.Clock.Advance(idleTTL)
	busy := x.register(t, "Busy tool")
	x.use(t, busy.ClientID)
	if _, err := x.env.Auth.Sweep(ctx, sweepRetention); err != nil {
		t.Fatal(err)
	}
	if len(x.swept) != 2 || x.swept[1].ClientID != idle.ClientID || x.swept[1].Rule != oauthprovider.ClientSweepIdle {
		t.Fatalf("swept = %+v, want the idle client next", x.swept)
	}
}
