package integration

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/oauthprovider/storetest"
)

// AdoptClient: an app moves the database of an older provider whose AI
// tools registered themselves before the origin was recorded. Those rows
// read back as ClientOriginUnknown, which the sweep and the registration
// budgets never touch; the move knows from the old service's own tables
// which clients registered themselves and when each last got a token, and
// AdoptClient records it, once, from unknown.

// TestClientAdopt_AnOldClientJoinsTheSweep: a client stored before the
// origin was recorded is never swept; adopted as a registration it is, by
// the never-used rule when no last use is known and by the idle rule when
// the given last use is old enough. The origin and the last use read back,
// and ListClients lists the client among the self-registered ones.
//
//ds:def id=testclientadopt-sweep-6kw3nq8v owner=@khanakia stability=stable
func TestClientAdopt_AnOldClientJoinsTheSweep(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newClientUseEnv(t, e, log)
		ctx := context.Background()
		now := e.clock.Now()
		x.legacyClient(t, "cl_old_never", now.Add(-30*24*time.Hour))
		x.legacyClient(t, "cl_old_idle", now.Add(-30*24*time.Hour))
		x.legacyClient(t, "cl_old_recent", now.Add(-30*24*time.Hour))
		// A client in use keeps the dormancy guard open, so the idle rule runs.
		x.use(t, x.register(t))
		if res := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{})); len(res.Deleted) != 0 {
			t.Fatalf("the sweep deleted clients of unknown origin: %+v", res.Deleted)
		}

		idleAt, recentAt := now.Add(-10*24*time.Hour), now.Add(-time.Hour)
		for id, last := range map[string]*time.Time{"cl_old_never": nil, "cl_old_idle": &idleAt, "cl_old_recent": &recentAt} {
			changed, err := x.op.AdoptClient(ctx, id, oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration, LastUsedAt: last})
			if err != nil || !changed {
				t.Fatalf("AdoptClient(%s) = %v, %v; want true, nil", id, changed, err)
			}
			c := x.clientOf(t, id)
			if c.Origin != oauthprovider.ClientOriginRegistration {
				t.Fatalf("%s: origin %q after adoption", id, c.Origin)
			}
			if (last == nil) != (c.LastUsedAt == nil) || (last != nil && !c.LastUsedAt.Equal(*last)) {
				t.Fatalf("%s: last use %v, want %v", id, c.LastUsedAt, last)
			}
		}
		page := must[oauthprovider.ClientPage](t)(x.op.ListClients(ctx, oauthprovider.ClientQuery{Origins: oauthprovider.SelfRegisteredOrigins, NeverUsed: true}))
		if len(page.Clients) != 1 || page.Clients[0].ClientID != "cl_old_never" {
			t.Fatalf("never-used self-registered clients = %+v, want cl_old_never", page.Clients)
		}

		res := must[oauthprovider.ClientSweepResult](t)(x.op.SweepClients(ctx, oauthprovider.ClientSweepOptions{}))
		got := []string{}
		for _, c := range res.Deleted {
			got = append(got, fmt.Sprintf("%s:%s", c.ClientID, c.Rule))
		}
		slices.Sort(got)
		if want := []string{"cl_old_idle:idle", "cl_old_never:never_used"}; !slices.Equal(got, want) {
			t.Fatalf("swept %v, want %v", got, want)
		}
		x.gone(t, "cl_old_never")
		x.gone(t, "cl_old_idle")
		x.clientOf(t, "cl_old_recent")
	})
}

// TestClientAdopt_ARecordedOriginNeverChanges: a client whose origin is
// recorded (the operator's, a registration) cannot be adopted as anything
// else, and nothing is written, the last use included. Adopting it as the
// origin it has is a no-op apart from a later last use.
//
//ds:def id=testclientadopt-origin-3vq8kw5n owner=@khanakia stability=stable
func TestClientAdopt_ARecordedOriginNeverChanges(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{})
		ctx := context.Background()
		op := x.client(t, oauthprovider.ClientSpec{})
		reg := x.register(t)
		last := e.clock.Now().Add(-time.Hour)
		for _, c := range []struct {
			id   string
			as   oauthprovider.ClientOrigin
			want oauthprovider.ClientOrigin
		}{
			{op.ClientID, oauthprovider.ClientOriginRegistration, oauthprovider.ClientOriginOperator},
			{op.ClientID, oauthprovider.ClientOriginDocument, oauthprovider.ClientOriginOperator},
			{reg.ClientID, oauthprovider.ClientOriginOperator, oauthprovider.ClientOriginRegistration},
		} {
			changed, err := x.op.AdoptClient(ctx, c.id, oauthprovider.ClientAdoption{Origin: c.as, LastUsedAt: &last})
			if !errors.Is(err, oauthprovider.ErrClientOriginSet) || changed {
				t.Fatalf("AdoptClient(%s as %s) = %v, %v; want ErrClientOriginSet", c.id, c.as, changed, err)
			}
			if got := x.clientOf(t, c.id); got.Origin != c.want || got.LastUsedAt != nil {
				t.Fatalf("%s after a refused adoption: origin %q, last use %v", c.id, got.Origin, got.LastUsedAt)
			}
		}
		// The same origin again: nothing to write without a last use, the
		// last use with one.
		if changed, err := x.op.AdoptClient(ctx, reg.ClientID, oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration}); err != nil || changed {
			t.Fatalf("AdoptClient(same origin) = %v, %v; want false, nil", changed, err)
		}
		if changed, err := x.op.AdoptClient(ctx, reg.ClientID, oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration, LastUsedAt: &last}); err != nil || !changed {
			t.Fatalf("AdoptClient(same origin, a last use) = %v, %v; want true, nil", changed, err)
		}
		if got := x.clientOf(t, reg.ClientID); got.LastUsedAt == nil || !got.LastUsedAt.Equal(last) {
			t.Fatalf("last use %v, want %v", got.LastUsedAt, last)
		}
		// An adopted client is not adopted again as something else.
		x.legacyClient(t, "cl_old", e.clock.Now())
		must[bool](t)(x.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginDocument}))
		if changed, err := x.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration}); !errors.Is(err, oauthprovider.ErrClientOriginSet) || changed {
			t.Fatalf("a second adoption as another origin = %v, %v; want ErrClientOriginSet", changed, err)
		}
		if changed, err := x.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginDocument}); err != nil || changed {
			t.Fatalf("the same adoption again = %v, %v; want false, nil", changed, err)
		}
		if got := x.clientOf(t, "cl_old").Origin; got != oauthprovider.ClientOriginDocument {
			t.Fatalf("origin %q, want cimd", got)
		}
	})
}

// TestClientAdopt_LastUseNeverMovesBack: an earlier or equal last use
// than the one stored writes nothing (a token the provider issued since
// is never hidden by an older time from the old service), a later one is
// written, and one after now is written as now.
//
//ds:def id=testclientadopt-lastuse-8nm2wq4k owner=@khanakia stability=stable
func TestClientAdopt_LastUseNeverMovesBack(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{})
		ctx := context.Background()
		x.legacyClient(t, "cl_old", e.clock.Now().Add(-30*24*time.Hour))
		at := func(d time.Duration) *time.Time { v := e.clock.Now().Add(d); return &v }
		adopt := func(last *time.Time) bool {
			t.Helper()
			return must[bool](t)(x.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration, LastUsedAt: last}))
		}
		lastUse := func() time.Time {
			t.Helper()
			c := x.clientOf(t, "cl_old")
			if c.LastUsedAt == nil {
				t.Fatal("no last use")
			}
			return *c.LastUsedAt
		}
		second := at(-2 * time.Hour)
		if !adopt(second) || !lastUse().Equal(*second) {
			t.Fatalf("first adoption: last use %v, want %v", lastUse(), *second)
		}
		if adopt(at(-5*time.Hour)) || !lastUse().Equal(*second) {
			t.Fatalf("an earlier last use moved it back to %v", lastUse())
		}
		if adopt(second) || !lastUse().Equal(*second) {
			t.Fatalf("the same last use again reported a change, or moved it to %v", lastUse())
		}
		// A time with more precision than the database keeps is the same
		// time once stored, so a second run of a move changes nothing.
		fine := second.Add(400 * time.Nanosecond)
		if adopt(&fine) {
			t.Fatal("a last use within the stored precision reported a change")
		}
		later := at(-time.Hour)
		if !adopt(later) || !lastUse().Equal(*later) {
			t.Fatalf("a later last use: %v, want %v", lastUse(), *later)
		}
		if !adopt(at(24*time.Hour)) || !lastUse().Equal(e.clock.Now()) {
			t.Fatalf("a last use after now: %v, want now %v", lastUse(), e.clock.Now())
		}
	})
}

// noOriginStore is a store of the app's own written before
// ClientFieldOrigin: it refuses the field as an unknown one.
type noOriginStore struct{ *storetest.MemoryStore }

func (s noOriginStore) UpdateClient(ctx context.Context, u oauthprovider.ClientUpdate) (bool, error) {
	if slices.Contains(u.Fields, oauthprovider.ClientFieldOrigin) {
		return false, fmt.Errorf("%w: %q", oauthprovider.ErrBadClientField, oauthprovider.ClientFieldOrigin)
	}
	return s.MemoryStore.UpdateClient(ctx, u)
}

// TestClientAdopt_Refusals: an origin that is unknown, empty or not an
// origin; a client that does not exist; a trusted client; a store that is
// not a ClientUseStore; and a store that does not know ClientFieldOrigin,
// which writes nothing. A store of the app's own that knows it adopts.
//
//ds:def id=testclientadopt-refusals-5wk9mv2q owner=@khanakia stability=stable
func TestClientAdopt_Refusals(t *testing.T) {
	trusted := oauthprovider.TrustedClient{ClientID: "first-party", ClientSpec: oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{
		Name: "First party", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}}}
	eachEngine(t, func(t *testing.T, e *env) {
		x := newClientUseEnv(t, e, &sweptLog{}, oauthprovider.TrustedClients(trusted))
		ctx := context.Background()
		x.legacyClient(t, "cl_old", e.clock.Now())
		for _, o := range []oauthprovider.ClientOrigin{oauthprovider.ClientOriginUnknown, "", "admin"} {
			if _, err := x.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: o}); !errors.Is(err, oauthprovider.ErrBadClientOrigin) {
				t.Fatalf("adopt as %q: %v, want ErrBadClientOrigin", o, err)
			}
		}
		if got := x.clientOf(t, "cl_old").Origin; got != oauthprovider.ClientOriginUnknown {
			t.Fatalf("a refused adoption wrote origin %q", got)
		}
		reg := oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration}
		if _, err := x.op.AdoptClient(ctx, "cl_nobody", reg); !errors.Is(err, oauthprovider.ErrClientNotFound) {
			t.Fatalf("unknown client: %v, want ErrClientNotFound", err)
		}
		if _, err := x.op.AdoptClient(ctx, trusted.ClientID, reg); !errors.Is(err, oauthprovider.ErrForbidden) {
			t.Fatalf("trusted client: %v, want ErrForbidden", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e, oauthprovider.WithStore(notUseStore{storetest.NewMemoryStore()}))
		if _, err := o.op.AdoptClient(context.Background(), "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration}); !errors.Is(err, oauthprovider.ErrClientUseStore) {
			t.Fatalf("a store that is not a ClientUseStore: %v, want ErrClientUseStore", err)
		}
	})
	for _, c := range []struct {
		store func() oauthprovider.Store
		want  error
	}{
		{func() oauthprovider.Store { return noOriginStore{storetest.NewMemoryStore()} }, oauthprovider.ErrBadClientField},
		{func() oauthprovider.Store { return storetest.NewMemoryStore() }, nil},
	} {
		eachEngine(t, func(t *testing.T, e *env) {
			ctx := context.Background()
			store := c.store()
			o := newOPEnv(t, e, oauthprovider.WithStore(store))
			created := e.clock.Now()
			must0(t, store.InsertClient(ctx, oauthprovider.ClientRecord{ID: "cl_old", Name: "Old", RedirectURIs: acmeCallback, Scopes: "openid",
				GrantTypes: "authorization_code", AuthMethod: oauthprovider.AuthMethodNone, RequirePKCE: true, CreatedAt: created, UpdatedAt: created}))
			last := created.Add(-time.Hour)
			changed, err := o.op.AdoptClient(ctx, "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration, LastUsedAt: &last})
			got := must[oauthprovider.ClientRecord](t)(store.Client(ctx, "cl_old"))
			if c.want != nil {
				if !errors.Is(err, c.want) || changed || got.Origin != "" || got.LastUsedAt != nil {
					t.Fatalf("%T: %v, %v, origin %q, last use %v; want %v and nothing written", store, changed, err, got.Origin, got.LastUsedAt, c.want)
				}
				return
			}
			if err != nil || !changed || got.Origin != oauthprovider.ClientOriginRegistration || got.LastUsedAt == nil || !got.LastUsedAt.Equal(last) {
				t.Fatalf("%T: %v, %v, origin %q, last use %v; want adopted", store, changed, err, got.Origin, got.LastUsedAt)
			}
		})
	}
}

// TestClientAdopt_FaultSweep: every database call of an adoption that
// writes the origin and the last use fails in turn, and each failure
// reaches the caller.
func TestClientAdopt_FaultSweep(t *testing.T) {
	sweepFaults(t, func(t *testing.T, fe *faultEnv) func(context.Context) error {
		x := newClientUseEnv(t, fe.env, &sweptLog{})
		x.legacyClient(t, "cl_old", fe.clock.Now())
		last := fe.clock.Now().Add(-time.Hour)
		return func(context.Context) error {
			changed, err := x.op.AdoptClient(context.Background(), "cl_old", oauthprovider.ClientAdoption{Origin: oauthprovider.ClientOriginRegistration, LastUsedAt: &last})
			if err == nil && !changed {
				t.Fatal("the clean run changed nothing")
			}
			return err
		}
	})
}
