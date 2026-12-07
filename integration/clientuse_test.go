package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authcli"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/oauthprovider/storetest"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
)

// A client's origin and last use, the operator's list, and the clean-up of
// clients that registered themselves (SweepNeverUsedClients,
// SweepIdleClients): an app lets AI tools add its MCP servers as
// connectors, each tool registers itself, and the ones nobody uses are
// removed without ever touching a client the operator made.

// cuNeverUsed and cuIdle are the sweep TTLs the tests run with; the
// refresh tokens live shorter than cuIdle, so an idle client's tokens are
// dead by the time the idle rule looks at it.
const (
	cuNeverUsed = 2 * time.Hour
	cuIdle      = 7 * 24 * time.Hour
	cuRefresh   = 24 * time.Hour
)

// sweptLog records OnClientSwept.
type sweptLog struct {
	mu  sync.Mutex
	got []oauthprovider.SweptClient
}

func (l *sweptLog) hook(_ context.Context, c oauthprovider.SweptClient) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, c)
}

func (l *sweptLog) ids() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []string{}
	for _, c := range l.got {
		out = append(out, c.ClientID)
	}
	return out
}

// newClientUseEnv is the acme provider (self-registering MCP clients
// linked to both resources) with the sweep rules and the hook, plus opts.
func newClientUseEnv(t *testing.T, e *env, log *sweptLog, opts ...oauthprovider.Option) accessEnv {
	t.Helper()
	base := []oauthprovider.Option{
		oauthprovider.SweepNeverUsedClients(cuNeverUsed), oauthprovider.SweepIdleClients(cuIdle),
		oauthprovider.RefreshTokenTTL(cuRefresh), oauthprovider.OnClientSwept(log.hook),
	}
	return newAccessEnv(t, e, append(base, opts...)...)
}

// use signs Alice in through reg once, with a fresh session (the clock may
// have moved past the last one): a code, a token and a refresh token, and
// returns the token response.
func (x accessEnv) use(t *testing.T, reg oauthprovider.Registration) oauthprovider.TokenResponse {
	t.Helper()
	tok := must[password.SignInResult](t)(x.pw.SignIn(anon(x.a), password.SignInRequest{Identifier: alice, Password: secret})).Token
	return must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, tok, reg, acmeDocs), ""))
}

// clientOf reads a client by id from Go.
func (x accessEnv) clientOf(t *testing.T, id string) oauthprovider.Client {
	t.Helper()
	return must[oauthprovider.Client](t)(x.op.Client(context.Background(), id))
}

// gone fails t unless client id, its tokens, consents and resource links
// are all gone.
func (x accessEnv) gone(t *testing.T, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := x.op.Client(ctx, id); !errors.Is(err, oauthprovider.ErrClientNotFound) {
		t.Fatalf("swept client %s still there: %v", id, err)
	}
	if toks := must[[]oauthprovider.TokenRecord](t)(x.op.Store().Tokens(ctx, oauthprovider.TokenFilter{ClientID: id})); len(toks) != 0 {
		t.Fatalf("swept client %s left %d tokens", id, len(toks))
	}
	if _, err := x.op.Store().Consent(ctx, x.user.ID, id); !errors.Is(err, oauthprovider.ErrRecordNotFound) {
		t.Fatalf("swept client %s left its consent: %v", id, err)
	}
	var n int64
	q := x.a.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(oauthprovider.TableClientResource).Where(sqlb.Eq(oauthprovider.LinkClient, id))
	if err := x.a.One(ctx, q); err != nil || n != 0 {
		t.Fatalf("swept client %s left %d resource links: %v", id, n, err)
	}
}

// legacyClient stores a client row the way a release before the origin
// column wrote it: the column is left to its default.
func (x accessEnv) legacyClient(t *testing.T, id string, created time.Time) {
	t.Helper()
	_, err := x.a.Exec(context.Background(), sqlb.NewInsert(x.a.Dialect()).Into(oauthprovider.TableClient).Row(
		sqlb.Set(oauthprovider.ClientIDCol, id), sqlb.Set(oauthprovider.ClientName, "Old "+id), sqlb.Set(oauthprovider.ClientRedirs, acmeCallback),
		sqlb.Set(oauthprovider.ClientScopes, "openid"), sqlb.Set(oauthprovider.ClientGrants, "authorization_code"),
		sqlb.Set(oauthprovider.ClientMethod, oauthprovider.AuthMethodNone), sqlb.Set(oauthprovider.ClientSkip, false),
		sqlb.Set(oauthprovider.ClientPKCE, true), sqlb.Set(oauthprovider.ClientIntro, false),
		sqlb.Set(oauthprovider.ClientCreated, created), sqlb.Set(oauthprovider.ClientUpdated, created),
	))
	if err != nil {
		t.Fatalf("legacy client: %v", err)
	}
}

// TestClientUse_EveryWayInRecordsItsOrigin: the operator's clients
// (CreateClient, the create-client operation), dynamic registration
// (anonymous and signed in), a client ID metadata document, and a row from
// before the column (unknown).
//
//ds:def id=testclientuse-origins-4kq8wn2v owner=@khanakia stability=stable
func TestClientUse_EveryWayInRecordsItsOrigin(t *testing.T) {
	const doc = "https://tool.example.com/oauth/client.json"
	fetch := oauthprovider.CIMDFetch(func(context.Context, string) ([]byte, error) {
		return []byte(`{"client_id":"` + doc + `","client_name":"Tool","redirect_uris":["` + acmeCallback + `"],"token_endpoint_auth_method":"none"}`), nil
	})
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{}, oauthprovider.ClientIDMetadataDocuments(fetch), oauthprovider.AllowDynamicRegistration(), oauthprovider.OwnerClients())
		op := x.client(t, oauthprovider.ClientSpec{})
		owned := must[oauthprovider.Registration](t)(x.op.CreateOwnedClient(request(x.a, x.token), oauthprovider.ClientMetadata{Name: "Mine", RedirectURIs: []string{opRedirect}}))
		anonReg := x.register(t)
		signedIn := must[oauthprovider.Registration](t)(x.op.Register(request(x.a, x.token), oauthprovider.ClientMetadata{Name: "Signed", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}))
		if _, err := x.op.Authorize(request(x.a, x.token), authzFor(oauthprovider.Registration{Client: oauthprovider.Client{ClientID: doc}}, acmeDocs)); err != nil {
			t.Fatalf("authorize the document client: %v", err)
		}
		x.legacyClient(t, "cl_legacy", e.clock.Now())
		for id, want := range map[string]oauthprovider.ClientOrigin{
			op.ClientID: oauthprovider.ClientOriginOperator, owned.ClientID: oauthprovider.ClientOriginOperator,
			anonReg.ClientID: oauthprovider.ClientOriginRegistration, signedIn.ClientID: oauthprovider.ClientOriginRegistration,
			doc: oauthprovider.ClientOriginDocument, "cl_legacy": oauthprovider.ClientOriginUnknown,
		} {
			if got := x.clientOf(t, id).Origin; got != want {
				t.Errorf("%s: origin %q, want %q", id, got, want)
			}
		}
		// The origin and the last use stay out of every answer a client or
		// an owner reads.
		raw := must[[]byte](t)(json.Marshal(anonReg))
		if bytes.Contains(raw, []byte(`"origin"`)) || bytes.Contains(raw, []byte(`last_used`)) {
			t.Fatalf("the registration answer carries the origin or the last use: %s", raw)
		}
	})
}

// TestClientUse_LastUseIsWrittenAtMostOncePerInterval: the code exchange
// writes the last use, a refresh within the interval does not, one after it
// does; with a zero interval every issuance writes.
//
//ds:def id=testclientuse-lastuse-7vn3qk5w owner=@khanakia stability=stable
func TestClientUse_LastUseIsWrittenAtMostOncePerInterval(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{})
		reg := x.register(t)
		if c := x.clientOf(t, reg.ClientID); c.LastUsedAt != nil {
			t.Fatalf("a new client has a last use: %v", c.LastUsedAt)
		}
		first := e.clock.Now()
		tok := x.use(t, reg)
		if c := x.clientOf(t, reg.ClientID); c.LastUsedAt == nil || !c.LastUsedAt.Equal(first) {
			t.Fatalf("after the code exchange: last use %v, want %v", c.LastUsedAt, first)
		}
		e.clock.Advance(oauthprovider.DefaultClientLastUsedWriteInterval / 2)
		tok = must[oauthprovider.TokenResponse](t)(x.refresh(reg, tok.RefreshToken))
		if c := x.clientOf(t, reg.ClientID); !c.LastUsedAt.Equal(first) {
			t.Fatalf("a refresh within the interval wrote the last use: %v", c.LastUsedAt)
		}
		e.clock.Advance(oauthprovider.DefaultClientLastUsedWriteInterval)
		must[oauthprovider.TokenResponse](t)(x.refresh(reg, tok.RefreshToken))
		if c := x.clientOf(t, reg.ClientID); !c.LastUsedAt.Equal(e.clock.Now()) {
			t.Fatalf("a refresh after the interval: last use %v, want %v", c.LastUsedAt, e.clock.Now())
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{}, oauthprovider.ClientLastUsedWriteInterval(0))
		reg := x.register(t)
		tok := x.use(t, reg)
		e.clock.Advance(time.Second)
		must[oauthprovider.TokenResponse](t)(x.refresh(reg, tok.RefreshToken))
		if c := x.clientOf(t, reg.ClientID); !c.LastUsedAt.Equal(e.clock.Now()) {
			t.Fatalf("interval 0: last use %v, want %v", c.LastUsedAt, e.clock.Now())
		}
	})
}

// TestClientUse_ListClientsByOriginAndUse: the operator's list filters by
// origin and by never used, pages, and refuses an unknown origin.
//
//ds:def id=testclientuse-list-2wk9mv4q owner=@khanakia stability=stable
func TestClientUse_ListClientsByOriginAndUse(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{})
		ctx := context.Background()
		op := x.client(t, oauthprovider.ClientSpec{})
		var regs []oauthprovider.Registration
		for range 3 {
			e.clock.Advance(time.Second)
			regs = append(regs, x.register(t))
		}
		x.use(t, regs[1])
		ids := func(p oauthprovider.ClientPage) string {
			out := []string{}
			for _, c := range p.Clients {
				out = append(out, c.ClientID)
			}
			return strings.Join(out, ",")
		}
		self := oauthprovider.SelfRegisteredOrigins
		page := must[oauthprovider.ClientPage](t)(x.op.ListClients(ctx, oauthprovider.ClientQuery{Origins: self}))
		if got, want := ids(page), regs[0].ClientID+","+regs[1].ClientID+","+regs[2].ClientID; got != want || page.Total != 3 {
			t.Fatalf("self-registered = %s (%d), want %s", got, page.Total, want)
		}
		if page.Clients[1].LastUsedAt == nil || page.Clients[1].Origin != oauthprovider.ClientOriginRegistration {
			t.Fatalf("the list lacks the origin or the last use: %+v", page.Clients[1])
		}
		page = must[oauthprovider.ClientPage](t)(x.op.ListClients(ctx, oauthprovider.ClientQuery{Origins: self, NeverUsed: true, Limit: 1, Page: 2}))
		if got := ids(page); got != regs[2].ClientID || page.Total != 2 || page.Page != 2 || page.Limit != 1 {
			t.Fatalf("never used, page 2 of 1 = %s total %d page %d limit %d", got, page.Total, page.Page, page.Limit)
		}
		page = must[oauthprovider.ClientPage](t)(x.op.ListClients(ctx, oauthprovider.ClientQuery{Origins: []oauthprovider.ClientOrigin{oauthprovider.ClientOriginOperator}}))
		if got := ids(page); got != op.ClientID {
			t.Fatalf("operator clients = %s", got)
		}
		if _, err := x.op.ListClients(ctx, oauthprovider.ClientQuery{Origins: []oauthprovider.ClientOrigin{"admin"}}); !errors.Is(err, oauthprovider.ErrBadClientOrigin) {
			t.Fatalf("unknown origin: %v", err)
		}
	})
}

// TestClientSweep_NeverUsedSelfRegisteredClientsGo: past the never-used
// TTL a self-registered client nobody owns is deleted with its codes,
// tokens, consents and resource links, and reported to the hook; an
// operator client, a client with an owner, a client from before the
// origin, a client with an open code and a client used once all stay. A
// dry run deletes nothing, and auth.Sweep runs the same rules.
//
//ds:def id=testclientsweep-neverused-6mq2kw8v owner=@khanakia stability=stable
func TestClientSweep_NeverUsedSelfRegisteredClientsGo(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newClientUseEnv(t, e, log, oauthprovider.AllowDynamicRegistration())
		ctx := context.Background()
		op := x.client(t, oauthprovider.ClientSpec{})
		stale := x.register(t)
		owned := must[oauthprovider.Registration](t)(x.op.Register(request(x.a, x.token), oauthprovider.ClientMetadata{Name: "Signed", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}))
		x.legacyClient(t, "cl_legacy", e.clock.Now())
		pending := x.register(t)
		used := x.register(t)
		x.use(t, used)
		e.clock.Advance(cuNeverUsed + time.Minute)
		// An authorization in flight: its code is open, so the client stays.
		x.codeFor(t, must[password.SignInResult](t)(x.pw.SignIn(anon(x.a), password.SignInRequest{Identifier: alice, Password: secret})).Token, pending, acmeDocs)

		dry := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{DryRun: true}))
		if len(dry.Deleted) != 1 || dry.Deleted[0].ClientID != stale.ClientID || dry.Deleted[0].Rule != oauthprovider.ClientSweepNeverUsed || dry.KeptInUse != 1 {
			t.Fatalf("dry run = %+v", dry)
		}
		x.clientOf(t, stale.ClientID)
		if len(log.ids()) != 0 {
			t.Fatalf("a dry run called the hook: %v", log.ids())
		}

		res, err := x.a.Sweep(ctx, 0)
		if err != nil {
			t.Fatalf("auth.Sweep: %v", err)
		}
		if res[oauthprovider.PluginName] < 1 {
			t.Fatalf("auth.Sweep counted %d for the provider", res[oauthprovider.PluginName])
		}
		x.gone(t, stale.ClientID)
		if got := log.ids(); !slices.Equal(got, []string{stale.ClientID}) {
			t.Fatalf("hook heard %v, want %s", got, stale.ClientID)
		}
		if sc := log.got[0]; sc.Origin != oauthprovider.ClientOriginRegistration || sc.Name != "Agent" || sc.LastUsedAt != nil || sc.CreatedAt.IsZero() {
			t.Fatalf("hook = %+v", sc)
		}
		for _, id := range []string{op.ClientID, owned.ClientID, "cl_legacy", pending.ClientID, used.ClientID} {
			x.clientOf(t, id)
		}
		again := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{}))
		if len(again.Deleted) != 0 {
			t.Fatalf("a second sweep deleted %+v", again.Deleted)
		}
	})
}

// TestClientSweep_IdleClientsGoUnlessTheServiceWasDormant: a client whose
// last token is older than the idle TTL, with every token dead, is deleted
// while another self-registered client was used within the TTL; when none
// was (the service was off), the idle rule is held back and nothing goes.
//
//ds:def id=testclientsweep-idle-9kd4wq2m owner=@khanakia stability=stable
func TestClientSweep_IdleClientsGoUnlessTheServiceWasDormant(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newClientUseEnv(t, e, log)
		ctx := context.Background()
		idle, active := x.register(t), x.register(t)
		x.use(t, idle)
		x.use(t, active)
		op := x.client(t, oauthprovider.ClientSpec{})
		e.clock.Advance(cuIdle + time.Hour)

		// Dormant: no self-registered client was used within the TTL.
		res := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{}))
		if !res.IdleHeld || len(res.Deleted) != 0 {
			t.Fatalf("a dormant service swept %+v", res)
		}
		x.clientOf(t, idle.ClientID)
		x.clientOf(t, active.ClientID)

		// The service is back: one client signs in again.
		x.use(t, active)
		res = must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{}))
		if res.IdleHeld || len(res.Deleted) != 1 || res.Deleted[0].ClientID != idle.ClientID || res.Deleted[0].Rule != oauthprovider.ClientSweepIdle || res.Deleted[0].LastUsedAt == nil {
			t.Fatalf("idle sweep = %+v", res)
		}
		x.gone(t, idle.ClientID)
		x.clientOf(t, active.ClientID)
		x.clientOf(t, op.ClientID)
	})
	// An idle client whose refresh token still lives stays.
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{}, oauthprovider.RefreshTokenTTL(30*24*time.Hour))
		idle, active := x.register(t), x.register(t)
		x.use(t, idle)
		e.clock.Advance(cuIdle + time.Hour)
		x.use(t, active)
		res := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(context.Background(), oauthprovider.ClientSweepOptions{}))
		if len(res.Deleted) != 0 || res.KeptInUse != 1 {
			t.Fatalf("an idle client with a live refresh token: %+v", res)
		}
	})
}

// liarStore is a store that ignores every ClientFilter condition but the
// owner and the reference, as a store written before them would: the
// sweep must judge each client itself and still delete only what its rules
// select.
type liarStore struct{ *storetest.MemoryStore }

func (s liarStore) Clients(ctx context.Context, f oauthprovider.ClientFilter) ([]oauthprovider.ClientRecord, error) {
	return s.MemoryStore.Clients(ctx, oauthprovider.ClientFilter{OwnerID: f.OwnerID, ReferenceID: f.ReferenceID, Limit: f.Limit, Offset: f.Offset})
}

func (s liarStore) CountClients(ctx context.Context, f oauthprovider.ClientFilter) (int64, error) {
	return s.MemoryStore.CountClients(ctx, oauthprovider.ClientFilter{OwnerID: f.OwnerID, ReferenceID: f.ReferenceID})
}

// TestClientSweep_RulesHoldWhateverTheStoreReturns: with a store that
// returns every client whatever the filter, the sweep still deletes only
// the never-used self-registered client: never an operator client, an owned
// one, or one used.
//
//ds:def id=testclientsweep-liar-3wn7kq5d owner=@khanakia stability=stable
func TestClientSweep_RulesHoldWhateverTheStoreReturns(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newClientUseEnv(t, e, log, oauthprovider.WithStore(liarStore{storetest.NewMemoryStore()}), oauthprovider.AllowDynamicRegistration())
		op := x.client(t, oauthprovider.ClientSpec{})
		stale := x.register(t)
		owned := must[oauthprovider.Registration](t)(x.op.Register(request(x.a, x.token), oauthprovider.ClientMetadata{Name: "Signed", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}))
		used := x.register(t)
		x.use(t, used)
		e.clock.Advance(cuNeverUsed + time.Minute)
		res := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(context.Background(), oauthprovider.ClientSweepOptions{}))
		if len(res.Deleted) != 1 || res.Deleted[0].ClientID != stale.ClientID {
			t.Fatalf("swept %+v, want only %s", res.Deleted, stale.ClientID)
		}
		for _, id := range []string{op.ClientID, owned.ClientID, used.ClientID} {
			x.clientOf(t, id)
		}
	})
}

// TestClientSweep_OptionsAreChecked: the TTLs have a floor, the idle TTL
// must outlast the write interval, the interval is not negative, a sweep
// needs a store that can tell a client in use, and SweepClients without a
// rule is ErrClientSweepOff.
func TestClientSweep_OptionsAreChecked(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for name, c := range map[string]struct {
			opts []oauthprovider.Option
			want error
		}{
			"never-used under the floor": {[]oauthprovider.Option{oauthprovider.SweepNeverUsedClients(time.Minute)}, oauthprovider.ErrBadTTL},
			"idle under the floor":       {[]oauthprovider.Option{oauthprovider.SweepIdleClients(time.Minute)}, oauthprovider.ErrBadTTL},
			"idle within the interval":   {[]oauthprovider.Option{oauthprovider.ClientLastUsedWriteInterval(48 * time.Hour), oauthprovider.SweepIdleClients(24 * time.Hour)}, oauthprovider.ErrBadTTL},
			"negative interval":          {[]oauthprovider.Option{oauthprovider.ClientLastUsedWriteInterval(-time.Second)}, oauthprovider.ErrBadTTL},
			"store without ClientInUse":  {[]oauthprovider.Option{oauthprovider.SweepNeverUsedClients(time.Hour), oauthprovider.WithStore(notUseStore{storetest.NewMemoryStore()})}, oauthprovider.ErrClientUseStore},
		} {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
			op := oauthprovider.New(jw, append([]oauthprovider.Option{oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login")}, c.opts...)...)
			if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), jw, op)); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", name, err, c.want)
			}
		}
		o := newOPEnv(t, e)
		if _, err := o.op.SweepClients(context.Background(), oauthprovider.ClientSweepOptions{}); !errors.Is(err, oauthprovider.ErrClientSweepOff) {
			t.Fatalf("no rule: %v", err)
		}
	})
}

// notUseStore is a Store that is not a ClientUseStore.
type notUseStore struct{ oauthprovider.Store }

// TestClientSweep_CLI: `auth oauth-client list` shows origins and last use
// and filters, and `sweep` has a dry run, through authcli.Main.
func TestClientSweep_CLI(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{})
		stale := x.register(t)
		op := x.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{Name: "Ops"}})
		cli := func(args ...string) (int, string, string) {
			var out, errb bytes.Buffer
			code := authcli.MainWithStdin(context.Background(), x.a, append([]string{oauthprovider.CmdOAuthClient}, args...), strings.NewReader(""), &out, &errb)
			return code, out.String(), errb.String()
		}
		if code, out, _ := cli("list"); code != authcli.ExitOK || !strings.Contains(out, "registration") || !strings.Contains(out, "operator") || !strings.Contains(out, "never") {
			t.Fatalf("list: %d %q", code, out)
		}
		code, out, errOut := cli("list", "--origin", "registration", "--never-used", "--json")
		if code != authcli.ExitOK || !strings.Contains(out, stale.ClientID) || strings.Contains(out, op.ClientID) || !strings.Contains(out, `"origin": "registration"`) {
			t.Fatalf("list filtered: %d %q %q", code, out, errOut)
		}
		if code, _, errOut := cli("list", "--origin", "admin"); code != authcli.ExitFailed || !strings.Contains(errOut, "unknown client origin") {
			t.Fatalf("list bad origin: %d %q", code, errOut)
		}
		e.clock.Advance(cuNeverUsed + time.Minute)
		if code, out, _ := cli("sweep", "--dry-run"); code != authcli.ExitOK || !strings.Contains(out, "would delete "+stale.ClientID) {
			t.Fatalf("sweep dry run: %d %q", code, out)
		}
		x.clientOf(t, stale.ClientID)
		if code, out, _ := cli("sweep"); code != authcli.ExitOK || !strings.Contains(out, "deleted "+stale.ClientID) {
			t.Fatalf("sweep: %d %q", code, out)
		}
		x.gone(t, stale.ClientID)
		x.clientOf(t, op.ClientID)
	})
}

// TestClientSweep_FaultSweep: every database call of a sweep that deletes
// a never-used client, checks dormancy and deletes an idle one fails in
// turn, and each failure reaches the caller.
func TestClientSweep_FaultSweep(t *testing.T) {
	sweepFaults(t, func(t *testing.T, fe *faultEnv) func(context.Context) error {
		x := newClientUseEnv(t, fe.env, &sweptLog{})
		idle, active := x.register(t), x.register(t)
		x.use(t, idle)
		fe.clock.Advance(cuIdle + time.Hour)
		x.register(t)
		x.use(t, active)
		fe.clock.Advance(cuNeverUsed + time.Minute)
		return func(context.Context) error {
			res, err := x.op.SweepClients(context.Background(), oauthprovider.ClientSweepOptions{})
			if err == nil && len(res.Deleted) != 2 {
				t.Fatalf("the clean run deleted %+v", res.Deleted)
			}
			return err
		}
	})
}

// TestClientUse_NoTokenOutlivesItsClient: a client deleted while its token
// request runs (a sweep that committed between the client's authentication
// and the token's write, here an access rule that deletes it in the
// request's transaction) gets no token: the last-use write finds no client
// and the request fails, so no token row outlives its client.
//
//ds:def id=testclientuse-nooutlive-5kv8wq3n owner=@khanakia stability=stable
func TestClientUse_NoTokenOutlivesItsClient(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var op *oauthprovider.Plugin
		var victim string
		rule := func(ctx context.Context, req oauthprovider.AccessRequest) error {
			if req.Client.ClientID == victim && req.Stage == oauthprovider.AccessStageCodeExchange {
				return op.DeleteClient(ctx, victim)
			}
			return nil
		}
		x := newClientUseEnv(t, e, &sweptLog{}, oauthprovider.AccessRule(rule))
		op = x.op
		reg := x.register(t)
		code := x.codeFor(t, x.token, reg, acmeDocs)
		victim = reg.ClientID
		if _, err := x.exchange(reg, code, ""); !errors.Is(err, oauthprovider.ErrInvalidClient) {
			t.Fatalf("a token for a client deleted mid-request: %v, want ErrInvalidClient", err)
		}
		if toks := must[[]oauthprovider.TokenRecord](t)(x.op.Store().Tokens(context.Background(), oauthprovider.TokenFilter{ClientID: reg.ClientID})); len(toks) != 0 {
			t.Fatalf("%d token rows outlived their client", len(toks))
		}
	})
}
