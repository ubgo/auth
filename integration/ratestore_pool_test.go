package integration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

// The database rate store (auth.WithDBRateStore) inside a transaction. A
// transaction holds one pool connection for as long as it is open; a counter
// read or written through the pool from inside it needs a second one. On a
// pool of one that waits forever, and N requests on a pool of N wait for each
// other forever. Every call below runs under poolWait, so a deadlocked pool
// fails the test instead of hanging it.

// poolWait bounds one call in these tests: far more than a call takes, far
// less than the test's own deadline.
const poolWait = 10 * time.Second

// errPoolRollback is a callback's error that rolls its transaction back.
var errPoolRollback = errors.New("roll back")

// limitPool sets the pool to n connections until the test ends.
func limitPool(t *testing.T, e *env, n int) {
	t.Helper()
	prev := e.db.Stats().MaxOpenConnections
	e.db.SetMaxOpenConns(n)
	t.Cleanup(func() { e.db.SetMaxOpenConns(prev) })
}

// bounded is ctx with poolWait as its deadline.
func bounded(t *testing.T, ctx context.Context) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, poolWait)
	t.Cleanup(cancel)
	return ctx
}

// TestDBRateStore_InsideATransactionOnAPoolOfOne: RateHit and RatePeek inside
// a.Tx on a pool of one connection answer, reading through the transaction
// (the count includes the transaction's own hits), and the hits land once
// the transaction ends, a rolled-back one included.
func TestDBRateStore_InsideATransactionOnAPoolOfOne(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		e.dbRates = true
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		limitPool(t, e, 1)
		const key, window = "acme|pool", time.Minute
		for _, end := range []struct {
			name string
			err  error
		}{{"rolled back", errPoolRollback}, {"committed", nil}} {
			ctx := bounded(t, context.Background())
			before, err := a.RatePeek(ctx, key, window)
			if err != nil {
				t.Fatalf("%s: peek before: %v", end.name, err)
			}
			err = a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
				for i := 1; i <= 2; i++ {
					n, err := a.RateHit(ctx, key, window)
					if err != nil {
						return fmt.Errorf("hit %d: %w", i, err)
					}
					if n != before+i {
						return fmt.Errorf("hit %d counted %d, want %d", i, n, before+i)
					}
				}
				n, err := a.RatePeek(ctx, key, window)
				if err != nil {
					return fmt.Errorf("peek inside: %w", err)
				}
				if n != before+2 {
					return fmt.Errorf("peek inside = %d, want %d", n, before+2)
				}
				return end.err
			})
			if !errors.Is(err, end.err) {
				t.Fatalf("%s: a.Tx: %v", end.name, err)
			}
			after, err := a.RatePeek(ctx, key, window)
			if err != nil {
				t.Fatalf("%s: peek after: %v", end.name, err)
			}
			if after != before+2 {
				t.Fatalf("%s: count after the transaction = %d, want %d", end.name, after, before+2)
			}
		}
	})
}

// TestDBRateStore_PasswordGuardsOnAPoolOfOne: on a pool of one, a sign-in
// with the credential-stuffing guard answers (it reads the counts inside the
// sign-in's transaction and counts a failure after it), its failures land
// although each refusal rolls back, and an app's own a.Tx around sign-ins,
// which puts the per-account rule inside that transaction, answers and
// counts too.
func TestDBRateStore_PasswordGuardsOnAPoolOfOne(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pw := e.passwordPlugin(password.GuardCredentialStuffing(password.StuffingPolicy{PasswordFailures: 2}))
		e.dbRates = true
		a := e.newAuth(t, []auth.Option{stuffingSecret}, e.emailPlugin(), pw)
		if _, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: alice, Password: secret}); err != nil {
			t.Fatal(err)
		}
		limitPool(t, e, 1)
		signIn := func(ctx context.Context, id, p string) error {
			_, err := pw.SignIn(ctx, password.SignInRequest{Identifier: id, Password: password.Secret(p)})
			return err
		}
		if err := signIn(bounded(t, anon(a)), alice, secret); err != nil {
			t.Fatalf("right password on a pool of one: %v", err)
		}
		for i := range 2 {
			if err := signIn(bounded(t, anon(a)), "nobody@example.com", "guess-1"); !errors.Is(err, password.ErrInvalidCredentials) {
				t.Fatalf("wrong password %d on a pool of one: %v", i+1, err)
			}
		}
		if err := signIn(bounded(t, anon(a)), "someone@example.com", "guess-1"); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("a sprayed password past its failures: %v, want ErrRateLimited", err)
		}

		// The per-account rule (password sign-in: 5 a window per account)
		// counted inside the app's own transaction.
		ctx := bounded(t, anon(a))
		var last error
		for i := range 6 {
			// A new password each time, so the stuffing guard never refuses
			// and the refusal is the per-account rule's.
			last = a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
				return signIn(ctx, alice, fmt.Sprintf("wrong password %d!", i))
			})
			if errors.Is(last, context.DeadlineExceeded) {
				t.Fatalf("sign-in inside the app's a.Tx on a pool of one: %v", last)
			}
		}
		if !errors.Is(last, auth.ErrRateLimited) {
			t.Fatalf("6th wrong password inside the app's a.Tx: %v, want ErrRateLimited", last)
		}
	})
}

// opPoolEnv is a provider on the database rate store (newOPPoolEnv sets
// e.dbRates) with a code-flow client
// and a client_credentials client.
type opPoolEnv struct {
	o        opEnv
	web, m2m oauthprovider.Registration
}

func newOPPoolEnv(t *testing.T, e *env, hooks ...auth.OperationHook) opPoolEnv {
	t.Helper()
	e.dbRates = true
	var opts []auth.Option
	if len(hooks) > 0 {
		opts = append(opts, auth.WithOperationHooks(hooks...))
	}
	o := newOPEnvWith(t, e, opts, oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read"))
	return opPoolEnv{
		o:   o,
		web: o.client(t, oauthprovider.ClientSpec{SkipConsent: true}),
		m2m: o.client(t, oauthprovider.ClientSpec{ClientCredentialsScopes: []string{"api:read"}, ClientMetadata: oauthprovider.ClientMetadata{GrantTypes: []string{"client_credentials"}}}),
	}
}

// refresh is a code exchange's refresh token for the web client.
func (p opPoolEnv) refresh(t *testing.T) string {
	t.Helper()
	res := must[oauthprovider.TokenResponse](t)(p.o.op.Token(anon(p.o.a), exchange(p.web, p.o.code(t, authzReq(p.web.ClientID)), opVerifier)))
	if res.RefreshToken == "" {
		t.Fatal("the code exchange issued no refresh token")
	}
	return res.RefreshToken
}

// refreshReq presents rt with the web client's secret.
func (p opPoolEnv) refreshReq(rt string) oauthprovider.TokenRequest {
	return oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientID: p.web.ClientID, ClientSecret: p.web.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}
}

// TestDBRateStore_TokenRequestsOnAPoolOfOne: on a pool of one connection, a
// refresh, a client_credentials request and a failed client authentication
// at the token endpoint all answer; the failures land although each refusal
// rolls its transaction back, so the address is refused, the right secret
// included, once it used up ClientAuthFailureLimit.
func TestDBRateStore_TokenRequestsOnAPoolOfOne(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		p := newOPPoolEnv(t, e)
		rt := p.refresh(t)
		limitPool(t, e, 1)
		server := "198.51.100.20"
		if _, err := p.o.op.Token(bounded(t, fromIP(p.o.a, server)), p.refreshReq(rt)); err != nil {
			t.Fatalf("a refresh on a pool of one: %v", err)
		}
		if _, err := p.o.op.Token(bounded(t, fromIP(p.o.a, server)), ccRequest(p.m2m, p.m2m.Secret)); err != nil {
			t.Fatalf("client_credentials on a pool of one: %v", err)
		}
		guesser := "198.51.100.21"
		for i := range oauthprovider.DefaultClientAuthFailures {
			if _, err := p.o.op.Token(bounded(t, fromIP(p.o.a, guesser)), ccRequest(p.m2m, "ubos_guess")); !errors.Is(err, oauthprovider.ErrInvalidClient) {
				t.Fatalf("failed client authentication %d on a pool of one: %v, want invalid_client", i+1, err)
			}
		}
		if _, err := p.o.op.Token(bounded(t, fromIP(p.o.a, guesser)), ccRequest(p.m2m, p.m2m.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("the right secret past the failures: %v, want rate_limited", err)
		}
		if _, err := p.o.op.Token(bounded(t, fromIP(p.o.a, server)), ccRequest(p.m2m, p.m2m.Secret)); err != nil {
			t.Fatalf("another address: %v", err)
		}
	})
}

// TestDBRateStore_ConcurrentTokenRequestsOnAPoolOfN: N token requests at once
// on a pool of N, half of them refreshes and half failed client
// authentications. A Before hook holds each inside its transaction until all
// N are there, so every connection is taken when the guard reads its counter:
// had the read needed a second connection, all N would wait for each other
// until their deadline.
func TestDBRateStore_ConcurrentTokenRequestsOnAPoolOfN(t *testing.T) {
	const n = 4
	eachEngine(t, func(t *testing.T, e *env) {
		if e.engine == auth.EngineSQLite {
			// SQLite takes one writer at a time and refuses concurrent write
			// transactions; the pool-of-one tests are the same proof there.
			t.Skip("concurrent write transactions need a server engine")
		}
		var arrived atomic.Int32
		all := make(chan struct{})
		var once sync.Once
		hold := false
		var holdMu sync.Mutex
		hook := auth.OperationHook{Match: []auth.EndpointID{oauthprovider.EndpointToken}, Before: func(context.Context, *auth.Call) error {
			holdMu.Lock()
			on := hold
			holdMu.Unlock()
			if !on {
				return nil
			}
			if arrived.Add(1) == n {
				once.Do(func() { close(all) })
			}
			select {
			case <-all:
			case <-time.After(2 * time.Second):
			}
			return nil
		}}
		p := newOPPoolEnv(t, e, hook)
		rts := make([]string, n/2)
		for i := range rts {
			rts[i] = p.refresh(t)
		}
		limitPool(t, e, n)
		holdMu.Lock()
		hold = true
		holdMu.Unlock()

		errs := make([]error, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ctx, cancel := context.WithTimeout(fromIP(p.o.a, fmt.Sprintf("198.51.100.%d", 30+i)), poolWait)
				defer cancel()
				if i%2 == 0 {
					_, errs[i] = p.o.op.Token(ctx, p.refreshReq(rts[i/2]))
					return
				}
				_, errs[i] = p.o.op.Token(ctx, ccRequest(p.m2m, "ubos_guess"))
				if errors.Is(errs[i], oauthprovider.ErrInvalidClient) {
					errs[i] = nil
				}
			}()
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Errorf("token request %d of %d at once on a pool of %d: %v", i+1, n, n, err)
			}
		}
	})
}
