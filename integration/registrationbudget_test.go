package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/oauthprovider/storetest"
	"github.com/ubgo/sqlb"
)

// Registration budgets (MaxUnusedRegistrations,
// MaxUnusedRegistrationsPerSource): anyone may register an MCP client, so
// the clients still waiting for their first sign-in are counted in the
// database, and at a budget the oldest of them makes room, the registering
// address's own first.

// from is a signed-out request from address ip.
func from(a *auth.Auth, ip string) context.Context {
	return a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{IP: ip, UserAgent: "test", Origin: testBaseURL}})
}

// newBudgetEnv is the acme provider with budget options, the sweep hook and
// no rate limits (the tests register many clients from one address).
func newBudgetEnv(t *testing.T, e *env, log *sweptLog, opts ...oauthprovider.Option) accessEnv {
	t.Helper()
	return newBudgetEnvWith(t, e, log, nil, opts...)
}

// newBudgetEnvWith is newBudgetEnv with core options added to auth.New.
func newBudgetEnvWith(t *testing.T, e *env, log *sweptLog, authOpts []auth.Option, opts ...oauthprovider.Option) accessEnv {
	t.Helper()
	return newAccessEnvWith(t, e, authOpts, append([]oauthprovider.Option{oauthprovider.NoDefaultRateLimits(), oauthprovider.OnClientSwept(log.hook)}, opts...)...)
}

// registerFrom registers an MCP client from ip, one clock tick after the
// last so creation order is unambiguous.
func (x accessEnv) registerFrom(t *testing.T, ip string) (oauthprovider.Registration, error) {
	t.Helper()
	x.e.clock.Advance(1000)
	return x.op.Register(from(x.a, ip), oauthprovider.ClientMetadata{Name: "Agent " + ip, RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"})
}

// mustRegisterFrom is registerFrom that fails t on an error.
func (x accessEnv) mustRegisterFrom(t *testing.T, ip string) oauthprovider.Registration {
	t.Helper()
	return must[oauthprovider.Registration](t)(x.registerFrom(t, ip))
}

// exists reports whether client id is stored.
func (x accessEnv) exists(t *testing.T, id string) bool {
	t.Helper()
	_, err := x.op.Client(context.Background(), id)
	if err != nil && !errors.Is(err, oauthprovider.ErrClientNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// waiting counts the self-registered clients nobody owns that never got a
// token: what the budgets count.
func (x accessEnv) waiting(t *testing.T) int64 {
	t.Helper()
	return must[int64](t)(x.op.Store().CountClients(context.Background(), oauthprovider.ClientFilter{Origins: oauthprovider.SelfRegisteredOrigins, Unowned: true, NeverUsed: true}))
}

// TestRegistrationBudget_PerSourceEvictsTheSourcesOwnOldest: at its
// budget an address's own oldest never-used client makes room, never
// another address's; an IPv6 /64 is one address.
//
//ds:def id=testregistrationbudget-persource-5nq8wk2v owner=@khanakia stability=stable
func TestRegistrationBudget_PerSourceEvictsTheSourcesOwnOldest(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newBudgetEnv(t, e, log, oauthprovider.MaxUnusedRegistrationsPerSource(2))
		a1 := x.mustRegisterFrom(t, "198.51.100.1")
		b1 := x.mustRegisterFrom(t, "198.51.100.2")
		a2 := x.mustRegisterFrom(t, "198.51.100.1")
		a3 := x.mustRegisterFrom(t, "198.51.100.1")
		if x.exists(t, a1.ClientID) || !x.exists(t, a2.ClientID) || !x.exists(t, a3.ClientID) || !x.exists(t, b1.ClientID) {
			t.Fatalf("after a third registration from one address: a1 %v a2 %v a3 %v b1 %v", x.exists(t, a1.ClientID), x.exists(t, a2.ClientID), x.exists(t, a3.ClientID), x.exists(t, b1.ClientID))
		}
		if got := log.ids(); !slices.Equal(got, []string{a1.ClientID}) || log.got[0].Rule != oauthprovider.ClientSweepEvicted {
			t.Fatalf("hook = %+v", log.got)
		}
		x.gone(t, a1.ClientID)
		// Two addresses of one /64 are one source.
		v1 := x.mustRegisterFrom(t, "2001:db8:1:2::1")
		x.mustRegisterFrom(t, "2001:db8:1:2::2")
		x.mustRegisterFrom(t, "2001:db8:1:2:ffff::3")
		if x.exists(t, v1.ClientID) {
			t.Fatal("three registrations from one IPv6 /64 kept the first: the /64 was not one source")
		}
	})
}

// TestRegistrationBudget_PerSourceFollowsIPv6Prefix: a source is grouped as
// the app's ByIP rules group an address (auth.WithIPv6Prefix through
// auth.Auth.RateAddressKey). Under a /48, three /64s of one site are one
// source; under IPv6PrefixBits, three addresses of one /64 are three.
func TestRegistrationBudget_PerSourceFollowsIPv6Prefix(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		site := newBudgetEnvWith(t, e, &sweptLog{}, []auth.Option{auth.WithIPv6Prefix(48)}, oauthprovider.MaxUnusedRegistrationsPerSource(2))
		s1 := site.mustRegisterFrom(t, "2001:db8:1:2::1")
		site.mustRegisterFrom(t, "2001:db8:1:3::1")
		site.mustRegisterFrom(t, "2001:db8:1:4::1")
		if site.exists(t, s1.ClientID) {
			t.Fatal("WithIPv6Prefix(48): three registrations from three /64s of one /48 kept the first: the /48 was not one source")
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		each := newBudgetEnvWith(t, e, &sweptLog{}, []auth.Option{auth.WithIPv6Prefix(auth.IPv6PrefixBits)}, oauthprovider.MaxUnusedRegistrationsPerSource(2))
		w1 := each.mustRegisterFrom(t, "2001:db8:1:2::1")
		each.mustRegisterFrom(t, "2001:db8:1:2::2")
		each.mustRegisterFrom(t, "2001:db8:1:2::3")
		if !each.exists(t, w1.ClientID) {
			t.Fatal("WithIPv6Prefix(IPv6PrefixBits): three addresses of one /64 evicted the first: they were counted as one source")
		}
	})
}

// TestRegistrationBudget_TotalEvictsTheSourceFirstThenTheOldest: at the
// total budget the registering address's own oldest never-used client
// goes before an older one of another address; an address with none takes
// the oldest of all.
//
//ds:def id=testregistrationbudget-total-8kw3nq5d owner=@khanakia stability=stable
func TestRegistrationBudget_TotalEvictsTheSourceFirstThenTheOldest(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newBudgetEnv(t, e, log, oauthprovider.MaxUnusedRegistrations(3), oauthprovider.MaxUnusedRegistrationsPerSource(10))
		b1 := x.mustRegisterFrom(t, "198.51.100.2")
		a1 := x.mustRegisterFrom(t, "198.51.100.1")
		a2 := x.mustRegisterFrom(t, "198.51.100.1")
		a3 := x.mustRegisterFrom(t, "198.51.100.1")
		if x.exists(t, a1.ClientID) || !x.exists(t, b1.ClientID) || !x.exists(t, a2.ClientID) || !x.exists(t, a3.ClientID) {
			t.Fatal("the total budget did not take the registering address's own oldest first")
		}
		c1 := x.mustRegisterFrom(t, "198.51.100.3")
		if x.exists(t, b1.ClientID) || !x.exists(t, c1.ClientID) || x.waiting(t) != 3 {
			t.Fatalf("a new address at the budget: b1 kept %v, waiting %d", x.exists(t, b1.ClientID), x.waiting(t))
		}
		if got := log.ids(); !slices.Equal(got, []string{a1.ClientID, b1.ClientID}) {
			t.Fatalf("evicted %v", got)
		}
	})
}

// TestRegistrationBudget_OnlyNeverUsedSelfRegisteredClientsCountOrGo:
// operator clients, owned clients and clients that got a token are not
// counted and never evicted; a client in the middle of a sign-in (an
// unspent code) is skipped, and when nothing else can go the registration
// is ErrRegistrationLimit, answered temporarily_unavailable.
//
//ds:def id=testregistrationbudget-onlyunused-3vk9wm2q owner=@khanakia stability=stable
func TestRegistrationBudget_OnlyNeverUsedSelfRegisteredClientsCountOrGo(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newBudgetEnv(t, e, log, oauthprovider.MaxUnusedRegistrations(1), oauthprovider.AllowDynamicRegistration())
		op := x.client(t, oauthprovider.ClientSpec{})
		owned := must[oauthprovider.Registration](t)(x.op.Register(request(x.a, x.token), oauthprovider.ClientMetadata{Name: "Signed", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}))
		used := x.mustRegisterFrom(t, "198.51.100.1")
		x.use(t, used)
		pending := x.mustRegisterFrom(t, "198.51.100.1")
		x.codeFor(t, x.token, pending, acmeDocs)
		if _, err := x.registerFrom(t, "198.51.100.1"); !errors.Is(err, oauthprovider.ErrRegistrationLimit) {
			t.Fatalf("a registration with only an in-use client to evict: %v, want ErrRegistrationLimit", err)
		}
		for _, id := range []string{op.ClientID, owned.ClientID, used.ClientID, pending.ClientID} {
			if !x.exists(t, id) {
				t.Fatalf("%s was evicted", id)
			}
		}
		if len(log.ids()) != 0 {
			t.Fatalf("evicted %v", log.ids())
		}
		// Over HTTP the refusal is the RFC's temporarily_unavailable.
		body := `{"client_name":"Late","redirect_uris":["` + acmeCallback + `"],"token_endpoint_auth_method":"none","application_type":"native"}`
		if w := c1Do(x.op.Handler(), http.MethodPost, "/oauth2/register", "application/json", body, nil); w.Code != http.StatusTooManyRequests || c1Error(w) != "temporarily_unavailable" {
			t.Fatalf("HTTP refusal = %d %s", w.Code, w.Body)
		}
	})
}

// TestRegistrationBudget_TheSourceIsNeverShown: the stored source is a
// keyed tag, not the address, and no answer carries it.
//
//ds:def id=testregistrationbudget-hidden-6wq2kv8n owner=@khanakia stability=stable
func TestRegistrationBudget_TheSourceIsNeverShown(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newBudgetEnv(t, e, &sweptLog{}, oauthprovider.MaxUnusedRegistrationsPerSource(5))
		reg := x.mustRegisterFrom(t, "198.51.100.9")
		rec := must[oauthprovider.ClientRecord](t)(x.op.Store().Client(context.Background(), reg.ClientID))
		if rec.RegistrationSource == nil || len(*rec.RegistrationSource) != 32 || strings.Contains(*rec.RegistrationSource, "198.51") {
			t.Fatalf("stored source = %v", rec.RegistrationSource)
		}
		page := must[oauthprovider.ClientPage](t)(x.op.ListClients(context.Background(), oauthprovider.ClientQuery{}))
		for _, v := range []any{reg, x.clientOf(t, reg.ClientID), page} {
			raw := must[[]byte](t)(json.Marshal(v))
			if strings.Contains(string(raw), *rec.RegistrationSource) || strings.Contains(string(raw), "registration_source") {
				t.Fatalf("an answer carries the source: %s", raw)
			}
		}
	})
}

// TestRegistrationBudget_ParallelRegistrationsNeverExceedIt: registrations
// from many addresses at once, on every engine, through the lock every
// instance takes: the clients waiting never exceed the budget, and a
// refusal is only ever ErrRegistrationLimit.
//
//ds:def id=testregistrationbudget-parallel-9mv4kw3x owner=@khanakia stability=stable
func TestRegistrationBudget_ParallelRegistrationsNeverExceedIt(t *testing.T) {
	const budget, perSource, racers = 3, 2, 16
	eachEngine(t, func(t *testing.T, e *env) {
		x := newBudgetEnv(t, e, &sweptLog{}, oauthprovider.MaxUnusedRegistrations(budget), oauthprovider.MaxUnusedRegistrationsPerSource(perSource))
		var wg sync.WaitGroup
		errs := make([]error, racers)
		for i := range racers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = x.op.Register(from(x.a, fmt.Sprintf("198.51.100.%d", i%4)), oauthprovider.ClientMetadata{Name: "Agent", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"})
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, oauthprovider.ErrRegistrationLimit):
				t.Errorf("a parallel registration failed with %v", err)
			}
		}
		if ok == 0 {
			t.Fatal("no parallel registration succeeded")
		}
		if n := x.waiting(t); n > budget {
			t.Fatalf("%d clients waiting, over the budget of %d", n, budget)
		}
		var n int64
		q := x.a.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(oauthprovider.TableClient).Where(sqlb.IsNotNull(oauthprovider.ClientSource))
		if err := x.a.One(context.Background(), q); err != nil || n > budget {
			t.Fatalf("%d tagged clients stored, over the budget of %d: %v", n, budget, err)
		}
	})
}

// newBareProvider is a provider and its signer with opts, for a test that
// calls auth.New itself.
func newBareProvider(opts ...oauthprovider.Option) (*jwt.Plugin, *oauthprovider.Plugin) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
	return jw, oauthprovider.New(jw, append([]oauthprovider.Option{oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login")}, opts...)...)
}

// TestRegistrationBudget_OptionsAreChecked: a negative budget, a
// per-source budget without a secret, and a budget with a store of the
// app's own fail auth.New.
func TestRegistrationBudget_OptionsAreChecked(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for name, c := range map[string]struct {
			opts   []oauthprovider.Option
			secret bool
			want   error
		}{
			"negative total":           {[]oauthprovider.Option{oauthprovider.MaxUnusedRegistrations(-1)}, true, oauthprovider.ErrBadRegistrationBudget},
			"negative new total":       {[]oauthprovider.Option{oauthprovider.MaxNewRegistrations(-1, time.Hour)}, true, oauthprovider.ErrBadRegistrationBudget},
			"new total, no window":     {[]oauthprovider.Option{oauthprovider.MaxNewRegistrations(5, 0)}, true, oauthprovider.ErrBadRegistrationBudget},
			"new total, own store":     {[]oauthprovider.Option{oauthprovider.MaxNewRegistrations(5, time.Hour), oauthprovider.WithStore(notUseStore{storetest.NewMemoryStore()})}, true, oauthprovider.ErrRegistrationBudgetStore},
			"per source, no secret":    {[]oauthprovider.Option{oauthprovider.MaxUnusedRegistrationsPerSource(3)}, false, oauthprovider.ErrNoSecret},
			"a store of the app's own": {[]oauthprovider.Option{oauthprovider.MaxUnusedRegistrations(3), oauthprovider.WithStore(notUseStore{storetest.NewMemoryStore()})}, true, oauthprovider.ErrRegistrationBudgetStore},
		} {
			jw, op := newBareProvider(c.opts...)
			opts := []auth.Option{e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), jw, op)}
			if c.secret {
				opts = append(opts, auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize))))
			}
			if _, err := auth.New(opts...); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", name, err, c.want)
			}
		}
	})
}
