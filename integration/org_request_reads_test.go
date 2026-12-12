package integration

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	"modernc.org/sqlite"
)

// countingConnector opens SQLite connections that count the SELECTs they run
// on the organization plugin's tables, so a test can see how many times a
// request read them.
type countingConnector struct {
	dsn  string
	n    *atomic.Int64
	read func(q string) bool
}

func (c countingConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := (&sqlite.Driver{}).Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, c: c}, nil
}

func (c countingConnector) Driver() driver.Driver { return &sqlite.Driver{} }

type countingConn struct {
	driver.Conn
	c countingConnector
}

func (c *countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if c.c.read(q) {
		c.c.n.Add(1)
	}
	return inner[driver.QueryerContext](c.Conn).QueryContext(ctx, q, args)
}

func (c *countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	return inner[driver.ExecerContext](c.Conn).ExecContext(ctx, q, args)
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return inner[driver.ConnBeginTx](c.Conn).BeginTx(ctx, opts)
}

// readsWorld is alice, owner of acme, on a database that counts the reads of
// the organization tables.
type readsWorld struct {
	*joinWorld
	reads *atomic.Int64
	e     *env
}

func newReadsWorld(t *testing.T, opts ...auth.Option) *readsWorld {
	t.Helper()
	n := &atomic.Int64{}
	orgRead := func(q string) bool {
		return strings.HasPrefix(strings.TrimSpace(q), "SELECT") && strings.Contains(q, tablePrefix()+"auth_org")
	}
	db := sql.OpenDB(countingConnector{dsn: sqliteDSN(filepath.Join(t.TempDir(), "auth.db"), sqlitePragmas), n: n, read: orgRead})
	t.Cleanup(func() { db.Close() })
	e := newEnv(t, auth.EngineSQLite, db, sqlb.SQLiteDialect{})
	w := &joinWorld{em: e.emailPlugin(), pw: e.passwordPlugin(), hooks: map[string]int{}}
	w.org = organization.New()
	w.a = e.newAuth(t, opts, w.em, w.pw, w.org)
	w.owner = signUpVerified(t, e, w.a, w.pw, w.em)
	w.acme = must[organization.Org](t)(w.org.Create(request(w.a, w.owner.Token), organization.CreateRequest{Name: "Acme", Slug: "acme"}))
	return &readsWorld{joinWorld: w, reads: n, e: e}
}

// page asks what a signed-in page's components ask, each on its own: the
// switcher (list and active), the header (active and role), the members
// list's role check. It returns the organization reads it took.
func (w *readsWorld) page(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	before := w.reads.Load()
	must[[]organization.OrgWithRole](t)(w.org.List(ctx))
	act := must[organization.ActiveResult](t)(w.org.Active(ctx))
	if act.Org == nil || act.Org.ID != w.acme.ID {
		t.Fatalf("active = %+v, want acme", act)
	}
	must[organization.Role](t)(w.org.Role(ctx, w.acme.ID))
	must[organization.ActiveResult](t)(w.org.Active(ctx))
	must[organization.Role](t)(w.org.Role(ctx, w.acme.ID))
	must[[]organization.OrgWithRole](t)(w.org.List(ctx))
	return w.reads.Load() - before
}

// TestOrgRequestReads_OncePerRequest: with auth.WithRequestReadCache a
// request that asks the same questions twice reads the organization tables
// once per question; without it every component reads them again.
func TestOrgRequestReads_OncePerRequest(t *testing.T) {
	off := newReadsWorld(t)
	ctx := request(off.a, off.owner.Token)
	first, again := off.page(t, ctx), off.page(t, ctx)
	if again != first || first == 0 {
		t.Fatalf("without the cache: %d reads, then %d; want the same, above zero", first, again)
	}

	on := newReadsWorld(t, auth.WithRequestReadCache())
	ctx = request(on.a, on.owner.Token)
	cached := on.page(t, ctx)
	// List, the active selection, the organization and the role: one read
	// each, however many components ask.
	if cached != 4 {
		t.Fatalf("with the cache the page took %d reads, want 4 (list, active, org, role)", cached)
	}
	if again := on.page(t, ctx); again != 0 {
		t.Fatalf("the same questions again in the request took %d reads, want 0", again)
	}
	if next := on.page(t, request(on.a, on.owner.Token)); next != cached {
		t.Fatalf("the next request took %d reads, want %d: requests never share reads", next, cached)
	}
}

// TestOrgRequestReads_RemovedMemberIsRefusedInTheSameRequest: bob's page read
// his admin role; while the request runs the owner removes him. The Mutation
// bob's page then posts must check his membership in the database and be
// refused, not trust the role the page cached. Break-verify: drop the
// Mutation and transaction checks in auth.RequestRead and the invite is
// sent by someone who is no longer a member.
func TestOrgRequestReads_RemovedMemberIsRefusedInTheSameRequest(t *testing.T) {
	w := newReadsWorld(t, auth.WithRequestReadCache())
	bob := w.member(t, w.e, "bob@example.com", w.acme)
	if err := w.org.AddMember(context.Background(), w.acme.ID, bob.User.ID, organization.RoleAdmin); err != nil && !errors.Is(err, organization.ErrAlreadyMember) {
		t.Fatal(err)
	}
	promote(t, w, bob)
	in := w.signIn(t, "bob@example.com")
	ctx := request(w.a, in.Token)
	if r := must[organization.Role](t)(w.org.Role(ctx, w.acme.ID)); r != organization.RoleAdmin {
		t.Fatalf("bob's role = %q, want admin", r)
	}
	if err := w.org.RemoveMemberFor(context.Background(), w.acme.ID, bob.User.ID); err != nil {
		t.Fatal(err)
	}
	err := w.org.Invite(ctx, organization.InviteRequest{OrgID: w.acme.ID, Email: "carol@example.com", Role: organization.RoleMember})
	if !errors.Is(err, organization.ErrNotMember) {
		t.Fatalf("invite by a removed member = %v, want ErrNotMember", err)
	}
}

// TestOrgRequestReads_SetActiveIsSeenAtOnce: a page that switches the
// workspace and renders in the same request shows the new one.
func TestOrgRequestReads_SetActiveIsSeenAtOnce(t *testing.T) {
	w := newReadsWorld(t, auth.WithRequestReadCache())
	logo := "https://example.com/globex.png"
	globex := must[organization.Org](t)(w.org.CreateFor(context.Background(), w.owner.User.ID,
		organization.CreateRequest{Name: "Globex", Slug: "globex", Logo: &logo, Metadata: auth.AppData(`{"plan":"pro"}`)}))
	ctx := request(w.a, w.owner.Token)
	if got := must[organization.ActiveResult](t)(w.org.Active(ctx)); got.Org == nil || got.Org.ID != w.acme.ID {
		t.Fatalf("active = %+v, want acme", got)
	}
	must[organization.ActiveResult](t)(w.org.SetActive(ctx, organization.SetActiveRequest{OrgID: globex.ID}))
	if got := must[organization.ActiveResult](t)(w.org.Active(ctx)); got.Org == nil || got.Org.ID != globex.ID {
		t.Fatalf("active after set-active in the same request = %+v, want globex", got)
	}
	// A value a caller changes in place never reaches the next reader.
	got := must[organization.ActiveResult](t)(w.org.Active(ctx))
	*got.OrgID = "changed"
	*got.Org.Logo = "changed"
	got.Org.Metadata[2] = 'X'
	again := must[organization.ActiveResult](t)(w.org.Active(ctx))
	if *again.OrgID != globex.ID || *again.Org.Logo != logo || string(again.Org.Metadata) != `{"plan":"pro"}` {
		t.Fatalf("a caller's change reached the cache: id %q, logo %q, metadata %s", *again.OrgID, *again.Org.Logo, again.Org.Metadata)
	}
}

// promote makes bob an admin of acme from Go when the member helper added
// him as a member.
func promote(t *testing.T, w *readsWorld, bob password.SignInResult) {
	t.Helper()
	if err := w.org.RemoveMemberFor(context.Background(), w.acme.ID, bob.User.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.org.AddMember(context.Background(), w.acme.ID, bob.User.ID, organization.RoleAdmin); err != nil {
		t.Fatal(err)
	}
}
