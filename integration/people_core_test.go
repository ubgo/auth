package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

// TestEmail_PrimaryOf: the address to show is the primary one, else the
// earliest verified, else the earliest; a user with no email identity and an
// unknown id are not in the map; the admin user list and MemberEmails show
// the same address.
func TestEmail_PrimaryOf(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ad, org := admin.New(admin.AdminEmails(alice)), organization.New(organization.MemberEmails())
		w := orgSetupWith(t, e, org, ad)
		ctx := context.Background()
		want := map[string]string{w.owner.User.ID: alice}
		var ids []string
		add := func(name, shows string, idns ...auth.NewIdentity) string {
			u := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{Name: name}))
			for _, in := range idns {
				in.UserID, in.Kind = u.ID, email.KindEmail
				must[auth.Identity](t)(w.a.CreateIdentity(ctx, in))
				e.clock.Advance(time.Minute)
			}
			if err := w.org.AddMember(ctx, w.o.ID, u.ID, organization.RoleMember); err != nil {
				t.Fatal(err)
			}
			if shows != "" {
				want[u.ID] = shows
			}
			ids = append(ids, u.ID)
			return u.ID
		}
		// The primary address wins over an older unverified one.
		add("Carol", "carol@example.com", auth.NewIdentity{Raw: "carol.old@example.com"}, auth.NewIdentity{Raw: "carol@example.com", Verified: true})
		// With none verified, the earliest wins, though it is unverified.
		add("Dan", "dan@example.com", auth.NewIdentity{Raw: "dan@example.com"}, auth.NewIdentity{Raw: "dan2@example.com"})
		// No email identity: not in the map.
		add("Erin", "")
		// Several verified: the one the person made primary, not the
		// earliest verified.
		fay := add("Fay", "fay.work@example.com", auth.NewIdentity{Raw: "fay@example.com", Verified: true}, auth.NewIdentity{Raw: "fay.work@example.com", Verified: true})
		fayIDs := must[[]auth.Identity](t)(w.a.Identities(ctx, fay))
		if !fayIDs[0].IsPrimary {
			t.Fatalf("the first verified address was not made primary: %+v", fayIDs)
		}
		must[auth.Identity](t)(w.a.SetPrimaryIdentity(ctx, fay, fayIDs[1].ID))
		// A primary removed through the core, with no other chosen: the
		// verified address shows, not the older unverified one.
		gus := add("Gus", "gus.verified@example.com", auth.NewIdentity{Raw: "gus.typo@example.com"}, auth.NewIdentity{Raw: "gus@example.com", Verified: true},
			auth.NewIdentity{Raw: "gus.verified@example.com", Verified: true})
		gusIDs := must[[]auth.Identity](t)(w.a.Identities(ctx, gus))
		if !gusIDs[1].IsPrimary || gusIDs[2].IsPrimary {
			t.Fatalf("gus's identities: %+v", gusIDs)
		}
		if err := w.a.DeleteIdentity(ctx, gus, gusIDs[1].ID); err != nil {
			t.Fatal(err)
		}

		got := must[map[string]string](t)(email.PrimaryOf(ctx, w.a, append(ids, w.owner.User.ID, "usr_nobody", ids[0])...))
		if len(got) != len(want) {
			t.Fatalf("PrimaryOf = %v, want %v", got, want)
		}
		for id, addr := range want {
			if got[id] != addr {
				t.Errorf("%s: %q, want %q", id, got[id], addr)
			}
		}
		if none := must[map[string]string](t)(email.PrimaryOf(ctx, w.a)); none == nil || len(none) != 0 {
			t.Fatalf("no ids = %v", none)
		}
		// One rule: the members list and the admin user list agree with it.
		for _, m := range must[organization.MembersResult](t)(w.org.MembersFor(ctx, organization.OrgRequest{OrgID: w.o.ID})).Members {
			if m.Email != want[m.User.ID] {
				t.Errorf("MemberEmails shows %q for %s, PrimaryOf %q", m.Email, m.User.Name, want[m.User.ID])
			}
		}
		for _, u := range must[admin.UsersResult](t)(ad.Users(request(w.a, w.owner.Token), admin.UsersRequest{Limit: 50})).Users {
			if u.Email != want[u.ID] {
				t.Errorf("the admin list shows %q for %s, PrimaryOf %q", u.Email, u.Name, want[u.ID])
			}
		}
	})
}

// orgSetupWith is orgSetup with the organization plugin given and more
// plugins beside it.
func orgSetupWith(t *testing.T, e *env, org *organization.Plugin, more ...auth.Plugin) *orgWorld {
	t.Helper()
	w := &orgWorld{em: e.emailPlugin(), pw: e.passwordPlugin(), org: org}
	w.a = e.newAuth(t, nil, append([]auth.Plugin{w.em, w.pw, w.org}, more...)...)
	w.owner = signUpVerified(t, e, w.a, w.pw, w.em)
	w.o = must[organization.Org](t)(w.org.Create(request(w.a, w.owner.Token), organization.CreateRequest{Name: "Acme", Slug: "acme"}))
	return w
}

// TestEmail_EnsureUser: an unknown address becomes a user with it verified
// and primary, named after its local part; a second call finds that user;
// an address only an unverified identity holds is nobody's, so a new user is
// made and the claimant gains nothing; a malformed address is refused with
// nothing written.
func TestEmail_EnsureUser(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		ctx := context.Background()
		id, created, err := email.EnsureUser(ctx, a, " Bob.Builder@Example.com ")
		if err != nil || !created {
			t.Fatalf("first: %q %v %v", id, created, err)
		}
		u := must[auth.User](t)(a.User(ctx, id))
		idn := must[auth.Identity](t)(a.FindIdentity(ctx, email.KindEmail, "bob.builder@example.com", true))
		if u.Name != "bob.builder" || idn.UserID != id || !idn.IsPrimary || !idn.Verified() {
			t.Fatalf("user %+v identity %+v", u, idn)
		}
		again, created, err := email.EnsureUser(ctx, a, "bob.builder@example.com")
		if err != nil || created || again != id {
			t.Fatalf("second: %q %v %v", again, created, err)
		}
		// A squatter claimed carol's address without verifying it.
		squatter := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{Name: "squatter"}))
		must[auth.Identity](t)(a.CreateIdentity(ctx, auth.NewIdentity{UserID: squatter.ID, Kind: email.KindEmail, Raw: "carol@example.com"}))
		carol, created, err := email.EnsureUser(ctx, a, "carol@example.com")
		if err != nil || !created || carol == squatter.ID {
			t.Fatalf("an unverified claim was taken for the person: %q %v %v", carol, created, err)
		}
		var users int64
		if err := e.db.QueryRow("SELECT COUNT(*) FROM " + a.TableName(auth.TableUser)).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if _, _, err := email.EnsureUser(ctx, a, "not an address"); !errors.Is(err, auth.ErrIdentifierInvalid) {
			t.Fatalf("a malformed address: %v", err)
		}
		var after int64
		if err := e.db.QueryRow("SELECT COUNT(*) FROM " + a.TableName(auth.TableUser)).Scan(&after); err != nil || after != users {
			t.Fatalf("users %d -> %d after a refused address (%v)", users, after, err)
		}
	})
}

// auditPeopleWorld is an app with the audit log, an admin (boss) and a user
// (bob), and a session in which boss is signed in as bob.
type auditPeopleWorld struct {
	a          *auth.Auth
	log        *audit.Plugin
	boss, bob  string
	bobTok     auth.Token
	actingTok  auth.Token
	actingSess auth.Session
}

func newAuditPeopleWorld(t *testing.T, e *env, authOpts []auth.Option, opts ...audit.Option) *auditPeopleWorld {
	t.Helper()
	w := &auditPeopleWorld{log: audit.New(opts...)}
	w.a = e.newAuth(t, authOpts, e.emailPlugin(), e.passwordPlugin(), w.log)
	ctx := context.Background()
	w.boss, _, _ = email.EnsureUser(ctx, w.a, "boss@example.com")
	w.bob, _, _ = email.EnsureUser(ctx, w.a, "bob@example.com")
	var err error
	if _, w.bobTok, err = w.a.CreateSession(ctx, w.bob, auth.Client{}); err != nil {
		t.Fatal(err)
	}
	if w.actingSess, w.actingTok, err = w.a.CreateImpersonationSession(ctx, w.bob, w.boss, auth.Client{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	return w
}

// TestAudit_RecordRequest: an app's own mutation is recorded with what the
// pipeline would fill (the signed-in user, the session, the admin behind an
// impersonation, the client address and user agent, the transport); what the
// caller set stands; outside a request it is Record; without IP tracking no
// address is kept.
func TestAudit_RecordRequest(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil)
		ctx := context.Background()
		const op = auth.EndpointID("widgets.rename")
		if err := w.log.RecordRequest(request(w.a, w.actingTok), audit.Event{Op: op, Plugin: "widgets", OK: true, OrgID: "org_1"}); err != nil {
			t.Fatal(err)
		}
		ev := must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]
		if ev.ActorID != w.bob || ev.ImpersonatorID != w.boss || ev.SessionID != w.actingSess.ID || ev.IP != "203.0.113.7" || ev.UserAgent != "test" ||
			ev.Transport != auth.TransportHTTP || ev.OrgID != "org_1" || !ev.OK || ev.Plugin != "widgets" || ev.Severity != audit.SeverityInfo {
			t.Fatalf("recorded while acting as bob: %+v", ev)
		}
		// What the caller set is kept.
		e.clock.Advance(time.Second)
		given := audit.Event{Op: op, Plugin: "widgets", Code: "widgets.locked", ActorID: "usr_a", SessionID: "ses_a", ImpersonatorID: "usr_i",
			IP: "198.51.100.1", UserAgent: "given", Transport: auth.Transport("graphql"), SubjectID: "usr_s"}
		if err := w.log.RecordRequest(request(w.a, w.actingTok), given); err != nil {
			t.Fatal(err)
		}
		ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]
		if ev.ActorID != "usr_a" || ev.SessionID != "ses_a" || ev.ImpersonatorID != "usr_i" || ev.IP != "198.51.100.1" || ev.UserAgent != "given" ||
			ev.Transport != auth.Transport("graphql") || ev.SubjectID != "usr_s" || ev.OK || ev.Code != "widgets.locked" {
			t.Fatalf("the caller's own fields: %+v", ev)
		}
		// An ordinary session has no impersonator.
		e.clock.Advance(time.Second)
		if err := w.log.RecordRequest(request(w.a, w.bobTok), audit.Event{Op: op, Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]; ev.ActorID != w.bob || ev.ImpersonatorID != "" {
			t.Fatalf("bob's own action: %+v", ev)
		}
		// Signed out, and outside a request.
		e.clock.Advance(time.Second)
		if err := w.log.RecordRequest(anon(w.a), audit.Event{Op: op, Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]; ev.ActorID != "" || ev.SessionID != "" || ev.IP != "203.0.113.7" {
			t.Fatalf("signed out: %+v", ev)
		}
		e.clock.Advance(time.Second)
		if err := w.log.RecordRequest(ctx, audit.Event{Op: op, Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]; ev.ActorID != "" || ev.IP != "" || ev.Transport != auth.TransportGo {
			t.Fatalf("outside a request: %+v", ev)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, []auth.Option{auth.WithoutIPTracking()})
		if err := w.log.RecordRequest(request(w.a, w.bobTok), audit.Event{Op: "widgets.rename", Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev := must[audit.Page](t)(w.log.Events(context.Background(), audit.Query{Op: "widgets.rename"})).Events[0]; ev.IP != "" || ev.UserAgent != "test" {
			t.Fatalf("without IP tracking: %+v", ev)
		}
	})
}

// TestAudit_ActorName: an event trusted code records for someone who is no
// user of the app keeps their name (ActorName) with no actor id, readable
// from the log and filtered like any event; a name longer than the column is
// cut to it; the subject's own history (MyEvents) leaves the name out, as it
// leaves out every other party; a pipeline event carries none.
func TestAudit_ActorName(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil)
		ctx := context.Background()
		const op = auth.EndpointID("widgets.member-added")
		if err := w.log.Record(ctx, audit.Event{Op: op, Plugin: "widgets", OK: true, SubjectID: w.bob, Identifier: "bob@example.com",
			OrgID: "org_1", ActorName: "Support desk carol@example.com"}); err != nil {
			t.Fatal(err)
		}
		ev := must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]
		if ev.ActorName != "Support desk carol@example.com" || ev.ActorID != "" || ev.SubjectID != w.bob || ev.OrgID != "org_1" || ev.Transport != auth.TransportGo {
			t.Fatalf("recorded for an outside actor: %+v", ev)
		}
		if got := must[audit.Page](t)(w.log.Events(ctx, audit.Query{OrgID: "org_1", UserID: w.bob})).Events; len(got) != 1 || got[0].ActorName == "" {
			t.Fatalf("found by organization and subject: %+v", got)
		}
		e.clock.Advance(time.Second)
		long := strings.Repeat("é", 400)
		if err := w.log.Record(ctx, audit.Event{Op: op, Plugin: "widgets", OK: true, SubjectID: w.bob, ActorName: long}); err != nil {
			t.Fatal(err)
		}
		if ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0]; ev.ActorName != strings.Repeat("é", 320) {
			t.Fatalf("a long name is cut to 320 characters: %d runes", len([]rune(ev.ActorName)))
		}
		for _, mine := range must[audit.Page](t)(w.log.MyEvents(request(w.a, w.bobTok), audit.MyQuery{})).Events {
			if mine.Op == op && mine.ActorName != "" {
				t.Fatalf("bob's own history names the outside actor: %+v", mine)
			}
		}
		e.clock.Advance(time.Second)
		if err := w.log.RecordRequest(request(w.a, w.bobTok), audit.Event{Op: "widgets.rename", Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev = must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: "widgets.rename"})).Events[0]; ev.ActorName != "" || ev.ActorID != w.bob {
			t.Fatalf("a signed-in user's event: %+v", ev)
		}
	})
}

// TestAudit_ImpersonatedSeverity: an event made during an impersonation
// ranks at least the given severity, never lower than it already ranks, and
// only such events; SeverityFunc still has the last word; an unknown
// severity fails start-up; without the option nothing is raised.
func TestAudit_ImpersonatedSeverity(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil, audit.ImpersonatedSeverity(audit.SeverityWarn),
			audit.Severities(map[auth.EndpointID]audit.Severity{"widgets.destroy": audit.SeverityAlert}))
		ctx := context.Background()
		sev := func(tok auth.Token, op auth.EndpointID) audit.Severity {
			t.Helper()
			e.clock.Advance(time.Second)
			if err := w.log.RecordRequest(request(w.a, tok), audit.Event{Op: op, Plugin: "widgets", OK: true}); err != nil {
				t.Fatal(err)
			}
			return must[audit.Page](t)(w.log.Events(ctx, audit.Query{Op: op})).Events[0].Severity
		}
		if got := sev(w.actingTok, "widgets.rename"); got != audit.SeverityWarn {
			t.Fatalf("done as bob: %q, want warn", got)
		}
		if got := sev(w.bobTok, "widgets.rename"); got != audit.SeverityInfo {
			t.Fatalf("done by bob himself: %q, want info", got)
		}
		if got := sev(w.actingTok, "widgets.destroy"); got != audit.SeverityAlert {
			t.Fatalf("an alert done as bob: %q, want alert (never lowered)", got)
		}
		warn := must[audit.Page](t)(w.log.Events(ctx, audit.Query{MinSeverity: audit.SeverityWarn}))
		if len(warn.Events) != 2 {
			t.Fatalf("events at warn and above: %+v", warn.Events)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil)
		if err := w.log.RecordRequest(request(w.a, w.actingTok), audit.Event{Op: "widgets.rename", Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev := must[audit.Page](t)(w.log.Events(context.Background(), audit.Query{Op: "widgets.rename"})).Events[0]; ev.Severity != audit.SeverityInfo {
			t.Fatalf("without the option: %q", ev.Severity)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil, audit.ImpersonatedSeverity(audit.SeverityAlert),
			audit.SeverityFunc(func(_ audit.Event, cur audit.Severity) audit.Severity {
				if cur == audit.SeverityAlert {
					return audit.SeverityWarn
				}
				return cur
			}))
		if err := w.log.RecordRequest(request(w.a, w.actingTok), audit.Event{Op: "widgets.rename", Plugin: "widgets", OK: true}); err != nil {
			t.Fatal(err)
		}
		if ev := must[audit.Page](t)(w.log.Events(context.Background(), audit.Query{Op: "widgets.rename"})).Events[0]; ev.Severity != audit.SeverityWarn {
			t.Fatalf("SeverityFunc after the floor: %q", ev.Severity)
		}
	})
	db, d := openSQLite(t)
	_, err := auth.New(auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithSecret(parityAppSecret),
		auth.WithPlugins(email.New(email.Login(), email.WithMailer(&mailbox{})), password.New(password.WithoutRecovery()), audit.New(audit.ImpersonatedSeverity("loud"))))
	if err == nil || !strings.Contains(err.Error(), "ImpersonatedSeverity") {
		t.Fatalf("an unknown severity: %v", err)
	}
}

// TestAudit_QueryPeople: UserIDs matches the actor or the subject of any of
// several users, Identifiers the identifier of any of several addresses,
// both together either; the other filters still narrow; the order is the
// log's; a cursor pages it; too many values are refused.
func TestAudit_QueryPeople(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil)
		ctx := context.Background()
		rec := func(ev audit.Event) {
			t.Helper()
			e.clock.Advance(time.Second)
			ev.Plugin, ev.Code = "widgets", strings.TrimPrefix(string(ev.Op), "widgets.")
			if err := w.log.Record(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
		rec(audit.Event{Op: "widgets.a", ActorID: "usr_olive", OK: true})
		rec(audit.Event{Op: "widgets.b", ActorID: "usr_zoe", SubjectID: "usr_amy", OK: true})
		rec(audit.Event{Op: "widgets.c", Identifier: "olive@example.com"})
		rec(audit.Event{Op: "widgets.d", Identifier: "stranger@example.com"})
		rec(audit.Event{Op: "widgets.e", ActorID: "usr_zoe", OK: true})
		rec(audit.Event{Op: "widgets.f", ActorID: "usr_max", Identifier: "max@example.com", OK: true, OrgID: "org_1"})
		codes := func(q audit.Query) string {
			t.Helper()
			var out []string
			for _, ev := range must[audit.Page](t)(w.log.Events(ctx, q)).Events {
				out = append(out, ev.Code)
			}
			return strings.Join(out, "")
		}
		for name, c := range map[string]struct {
			q    audit.Query
			want string
		}{
			"several users, as actor or subject": {audit.Query{UserIDs: []string{"usr_olive", "usr_amy"}}, "ba"},
			"several addresses":                  {audit.Query{Identifiers: []string{"olive@example.com", "max@example.com"}}, "fc"},
			"people by id or by address":         {audit.Query{UserIDs: []string{"usr_olive", "usr_amy"}, Identifiers: []string{"olive@example.com"}}, "cba"},
			"narrowed by organization":           {audit.Query{UserIDs: []string{"usr_olive", "usr_max"}, OrgID: "org_1"}, "f"},
			"narrowed by one user":               {audit.Query{UserIDs: []string{"usr_zoe", "usr_olive"}, UserID: "usr_amy"}, "b"},
			"nobody listed matches":              {audit.Query{UserIDs: []string{"usr_nobody"}}, ""},
			"neither set":                        {audit.Query{}, "fedcba"},
		} {
			if got := codes(c.q); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
		// A cursor walks the same events in the same order.
		q := audit.Query{UserIDs: []string{"usr_olive", "usr_amy", "usr_max"}, Identifiers: []string{"olive@example.com"}, Limit: 2}
		var walked string
		for range 5 {
			pg := must[audit.Page](t)(w.log.Events(ctx, q))
			for _, ev := range pg.Events {
				walked += ev.Code
			}
			if len(pg.Events) < pg.Limit {
				break
			}
			last := pg.Events[len(pg.Events)-1]
			q.Before, q.BeforeID = last.At, last.ID
		}
		if walked != "fcba" {
			t.Fatalf("paged %q, want fcba", walked)
		}
		many := make([]string, audit.MaxQueryValues+1)
		if _, err := w.log.Events(ctx, audit.Query{UserIDs: many}); !errors.Is(err, audit.ErrTooManyValues) || !errors.Is(err, auth.ErrBadRequest) {
			t.Fatalf("too many user ids: %v", err)
		}
		if _, err := w.log.Events(ctx, audit.Query{Identifiers: many}); !errors.Is(err, audit.ErrTooManyValues) {
			t.Fatalf("too many identifiers: %v", err)
		}
		if _, err := w.log.Events(ctx, audit.Query{UserIDs: many[:audit.MaxQueryValues]}); err != nil {
			t.Fatalf("the most allowed: %v", err)
		}
	})
}

// TestSweepIfDue: the scheduled sweep deletes an ended session and keeps a
// live one, runs once per interval whoever looks (a second look does
// nothing and says when it last ran; a look an interval later runs), of
// several looks at once exactly one sweeps, the run is one row, and a failed
// sweep is not recorded as a run.
func TestSweepIfDue(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a := e.newAuth(t, []auth.Option{auth.WithSweepSchedule(), auth.WithSession(auth.SessionConfig{IdleTimeout: time.Hour, MaxLifetime: time.Hour, RefreshAfter: time.Hour})},
			e.emailPlugin(), e.passwordPlugin())
		id, _, err := email.EnsureUser(ctx, a, "bob@example.com")
		if err != nil {
			t.Fatal(err)
		}
		_, ended, err := a.CreateSession(ctx, id, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(2 * time.Hour)
		_, live, err := a.CreateSession(ctx, id, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		const every = 24 * time.Hour
		outs := make([]auth.SweepOutcome, 4)
		var wg sync.WaitGroup
		for i := range outs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				o, err := a.SweepIfDue(ctx, every, auth.DefaultSweepRetention)
				if err != nil {
					t.Error(err)
				}
				outs[i] = o
			}()
		}
		wg.Wait()
		ran := 0
		first := e.clock.Now()
		for _, o := range outs {
			if o.Ran {
				ran++
				if o.Total() != 1 || o.Deleted["core.auth_sessions"] != 1 {
					t.Fatalf("the run deleted %v", o.Deleted)
				}
			}
			if !o.LastRanAt.Equal(first) {
				t.Fatalf("last ran at %v, want %v", o.LastRanAt, first)
			}
		}
		if ran != 1 {
			t.Fatalf("%d of four looks at once swept, want exactly one", ran)
		}
		if _, _, _, err := a.ResolveSession(ctx, ended); err == nil {
			t.Fatal("the ended session stayed")
		}
		if _, _, _, err := a.ResolveSession(ctx, live); err != nil {
			t.Fatalf("the live session was swept: %v", err)
		}
		e.clock.Advance(every - time.Minute)
		if o, err := a.SweepIfDue(ctx, every, auth.DefaultSweepRetention); err != nil || o.Ran || !o.LastRanAt.Equal(first) || o.Deleted != nil {
			t.Fatalf("a look within the interval: %+v %v", o, err)
		}
		e.clock.Advance(time.Minute)
		if o, err := a.SweepIfDue(ctx, every, auth.DefaultSweepRetention); err != nil || !o.Ran || !o.LastRanAt.Equal(e.clock.Now()) {
			t.Fatalf("a look an interval later: %+v %v", o, err)
		}
		// An interval of zero is always due.
		if o, err := a.SweepIfDue(ctx, 0, auth.DefaultSweepRetention); err != nil || !o.Ran {
			t.Fatalf("every 0: %+v %v", o, err)
		}
		var rows int
		var counts string
		if err := e.db.QueryRow("SELECT COUNT(*), MAX(counts) FROM "+a.TableName(auth.TableSweepRun)).Scan(&rows, &counts); err != nil || rows != 1 {
			t.Fatalf("rows of the last run = %d (%v)", rows, err)
		}
		if !strings.Contains(counts, `{"owner":"core.auth_sessions","deleted":0}`) {
			t.Fatalf("the stored counts: %s", counts)
		}
	})
	// A failed sweep leaves the last run as it was.
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		errSweep := errors.New("sweep failed")
		fail := &failingSweeper{}
		a := e.newAuth(t, []auth.Option{auth.WithSweepSchedule()}, e.emailPlugin(), e.passwordPlugin(), fail)
		if o, err := a.SweepIfDue(ctx, time.Hour, time.Hour); err != nil || !o.Ran {
			t.Fatalf("first: %+v %v", o, err)
		}
		first := e.clock.Now()
		e.clock.Advance(2 * time.Hour)
		fail.err = errSweep
		if o, err := a.SweepIfDue(ctx, time.Hour, time.Hour); !errors.Is(err, errSweep) || o.Ran || !o.LastRanAt.Equal(first) {
			t.Fatalf("a failing sweep: %+v %v", o, err)
		}
		fail.err = nil
		if o, err := a.SweepIfDue(ctx, time.Hour, time.Hour); err != nil || !o.Ran {
			t.Fatalf("the next look after a failure: %+v %v", o, err)
		}
	})
}

// TestSweepIfDue_TimeoutGivesTheLockBack: under WithSweepTimeout a run
// stuck on a statement stops at the limit with ErrSweepTimeout and
// TimedOut, records nothing, and gives the sweep's lock back: another
// process (a second Auth on the same database) sweeps at once.
func TestSweepIfDue_TimeoutGivesTheLockBack(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		stuck := e.newAuth(t, []auth.Option{auth.WithSweepSchedule(), auth.WithSweepTimeout(100 * time.Millisecond)}, e.emailPlugin(), e.passwordPlugin(), stuckSweeper{})
		o, err := stuck.SweepIfDue(ctx, time.Hour, time.Hour)
		if !errors.Is(err, auth.ErrSweepTimeout) || !o.TimedOut || o.Ran || o.Deleted == nil {
			t.Fatalf("a stuck run: %+v %v", o, err)
		}
		lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		other := e.newAuth(t, []auth.Option{auth.WithSweepSchedule()}, e.emailPlugin(), e.passwordPlugin())
		if o, err := other.SweepIfDue(lctx, time.Hour, time.Hour); err != nil || !o.Ran {
			t.Fatalf("the next process after a timed-out run: %+v %v", o, err)
		}
	})
}

// stuckSweeper is a plugin whose Sweep waits until its context ends (a
// statement stuck on a lock).
type stuckSweeper struct{}

func (stuckSweeper) Name() string { return "stuck" }
func (stuckSweeper) Sweep(ctx context.Context, _ time.Time) (int64, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

// failingSweeper is a plugin whose Sweep fails on demand.
type failingSweeper struct{ err error }

func (*failingSweeper) Name() string { return "failing" }
func (f *failingSweeper) Sweep(context.Context, time.Time) (int64, error) {
	return 0, f.err
}

// TestSweepIfDue_Off: without WithSweepSchedule SweepIfDue refuses (the
// table is declared whatever the option, and stays empty); the option
// without a database is refused at start-up.
func TestSweepIfDue_Off(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		if _, err := a.SweepIfDue(context.Background(), time.Hour, time.Hour); !errors.Is(err, auth.ErrSweepScheduleOff) || !errors.Is(err, auth.ErrBadOperation) {
			t.Fatalf("without the option: %v", err)
		}
	})
	_, err := auth.New(auth.WithSweepSchedule(), auth.WithSecret(parityAppSecret), auth.WithBaseURL(testBaseURL),
		auth.WithPlugins(email.New(email.Login(), email.WithMailer(&mailbox{})), password.New(password.WithoutRecovery())))
	if !errors.Is(err, auth.ErrNoDatabase) || !strings.Contains(err.Error(), "WithSweepSchedule") {
		t.Fatalf("the option without a database: %v", err)
	}
}

// TestOAuthCallbacks: NewCallbacks answers what the wired plugin answers,
// with no plugin and no provider: the redirect URI of any provider name,
// the relay of a callback from the callback origin to the base URL and
// nowhere else, every refusal of a bad origin, and nothing to relay when
// there is no origin.
func TestOAuthCallbacks(t *testing.T) {
	const origin = "http://localhost:2350"
	cb, err := oauth.NewCallbacks(testBaseURL, origin+"/", "dev")
	if err != nil || !cb.Relays() {
		t.Fatalf("NewCallbacks: %v relays=%v", err, cb.Relays())
	}
	// The wired plugin, given the same settings, says the same.
	op := oauth.New(oauth.WithProviders(&recordingProvider{name: "alpha"}), oauth.CallbackOrigin(origin, "dev"))
	a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(op))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	for name, want := range map[string]string{
		"google": origin + "/auth/oauth/google/callback", "sso": origin + "/auth/oauth/sso/callback", "dev": testBaseURL + "/auth/oauth/dev/callback",
	} {
		if got := cb.RedirectURI(name); got != want || op.RedirectURI(name) != want {
			t.Fatalf("%s: Callbacks %q, the plugin %q, want %q", name, got, op.RedirectURI(name), want)
		}
	}
	passed := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })
	do := func(h http.Handler, method, target, host, fwdHost string) *httptest.ResponseRecorder {
		passed = false
		req := httptest.NewRequest(method, target, nil)
		req.Host = host
		if fwdHost != "" {
			req.Header.Set("X-Forwarded-Host", fwdHost)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for who, h := range map[string]http.Handler{"Callbacks": cb.Relay(next), "the plugin": op.CallbackRelay(next)} {
		rec := do(h, http.MethodGet, "/auth/oauth/google/callback?code=c1&state=s1", "localhost:2350", "")
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != testBaseURL+"/auth/oauth/google/callback?code=c1&state=s1" ||
			rec.Header().Get("Cache-Control") != "no-store" || passed {
			t.Fatalf("%s: relay %d %q passed=%v", who, rec.Code, rec.Header().Get("Location"), passed)
		}
		for name, c := range map[string][3]string{
			"through the base URL":   {"/auth/oauth/google/callback?code=c1", "localhost:2350", "app.example.com"},
			"another host":           {"/auth/oauth/google/callback?code=c1", "127.0.0.1:2350", ""},
			"start path":             {"/auth/oauth/google/start", "localhost:2350", ""},
			"deeper path":            {"/auth/oauth/google/callback/x", "localhost:2350", ""},
			"an app path":            {"/api/widgets", "localhost:2350", ""},
			"empty provider segment": {"/auth/oauth//callback", "localhost:2350", ""},
		} {
			if rec := do(h, http.MethodGet, c[0], c[1], c[2]); !passed || rec.Code == http.StatusFound {
				t.Fatalf("%s: %s was relayed (%d)", who, name, rec.Code)
			}
		}
		if do(h, http.MethodPost, "/auth/oauth/google/callback", "localhost:2350", ""); !passed {
			t.Fatalf("%s: a POST must pass through", who)
		}
	}
	// No origin, or the base URL itself: the redirect URIs are on the base
	// URL and nothing is relayed.
	for _, none := range []string{"", "  ", testBaseURL, testBaseURL + "/"} {
		cb, err := oauth.NewCallbacks(testBaseURL+"/", none)
		if err != nil || cb.Relays() || cb.RedirectURI("google") != testBaseURL+"/auth/oauth/google/callback" {
			t.Fatalf("origin %q: %v relays=%v %q", none, err, cb.Relays(), cb.RedirectURI("google"))
		}
		if do(cb.Relay(next), http.MethodGet, "/auth/oauth/google/callback", "app.example.com", ""); !passed {
			t.Fatalf("origin %q: a callback was not passed on", none)
		}
	}
	for name, c := range map[string][2]string{
		"the base URL's host":    {testBaseURL, "http://app.example.com"},
		"no scheme":              {testBaseURL, "localhost:2350"},
		"a path":                 {testBaseURL, "http://localhost:2350/x"},
		"another scheme":         {testBaseURL, "ftp://localhost"},
		"no base URL":            {"", origin},
		"a base URL with a path": {testBaseURL + "/app", origin},
	} {
		if cb, err := oauth.NewCallbacks(c[0], c[1]); !errors.Is(err, oauth.ErrCallbackOrigin) || cb != nil {
			t.Fatalf("%s: %v %v, want ErrCallbackOrigin", name, cb, err)
		}
	}
	// The nil value is safe: nothing to register, everything passed on.
	var nilCB *oauth.Callbacks
	if nilCB.Relays() || nilCB.RedirectURI("google") != "" {
		t.Fatal("a nil Callbacks answered")
	}
	if do(nilCB.Relay(next), http.MethodGet, "/auth/oauth/google/callback", "localhost:2350", ""); !passed {
		t.Fatal("a nil Callbacks must pass everything on")
	}
	if got := slices.Sorted(slices.Values([]string{cb.RedirectURI("b"), cb.RedirectURI("a")})); got[0] != origin+"/auth/oauth/a/callback" {
		t.Fatalf("redirect URIs: %v", got)
	}
}

// TestAudit_QueryAboutNobody: AboutNobody keeps the events with no actor, no
// subject and an identifier that is empty or that no identity holds, beside
// the events UserIDs and Identifiers name; a try that named another user's
// address is not among them, and neither is anything a user did; alone it
// matches only the strangers' tries; a person who becomes a user stops being
// a stranger.
func TestAudit_QueryAboutNobody(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAuditPeopleWorld(t, e, nil) // boss@example.com and bob@example.com are users
		ctx := context.Background()
		rec := func(ev audit.Event) {
			t.Helper()
			e.clock.Advance(time.Second)
			ev.Op, ev.Plugin = "magiclink.sign-in", "magiclink"
			if err := w.log.Record(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
		rec(audit.Event{Code: "a", ActorID: w.bob, OK: true})                            // bob signed in
		rec(audit.Event{Code: "b", Identifier: "bob@example.com"})                       // a refused try naming bob
		rec(audit.Event{Code: "c", Identifier: "boss@example.com"})                      // a refused try naming boss
		rec(audit.Event{Code: "d", Identifier: "stranger@example.com"})                  // an address nobody has
		rec(audit.Event{Code: "e"})                                                      // named nobody: a broken link
		rec(audit.Event{Code: "f", ActorID: w.boss, OK: true})                           // boss signed in
		rec(audit.Event{Code: "g", SubjectID: w.boss, Identifier: "x@example.com"})      // about boss, by subject
		rec(audit.Event{Code: "h", ActorID: "usr_gone", Identifier: "gone@example.com"}) // someone since deleted did it
		codes := func(q audit.Query) string {
			t.Helper()
			q.Type = audit.TypeUserSignedIn
			var out string
			for _, ev := range must[audit.Page](t)(w.log.Events(ctx, q)).Events {
				out += ev.Code
			}
			return out
		}
		for name, c := range map[string]struct {
			q    audit.Query
			want string
		}{
			"bob's sign-ins and the strangers' tries": {audit.Query{UserIDs: []string{w.bob}, Identifiers: []string{"bob@example.com"}, AboutNobody: true}, "edba"},
			"the strangers' tries alone":              {audit.Query{AboutNobody: true}, "ed"},
			"bob's without the flag":                  {audit.Query{UserIDs: []string{w.bob}, Identifiers: []string{"bob@example.com"}}, "ba"},
			"boss's with the flag":                    {audit.Query{UserIDs: []string{w.boss}, AboutNobody: true}, "gfed"},
		} {
			if got := codes(c.q); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
		// Paged by cursor, the page is the same events in the same order.
		q := audit.Query{UserIDs: []string{w.bob}, Identifiers: []string{"bob@example.com"}, AboutNobody: true, Type: audit.TypeUserSignedIn, Limit: 3}
		var walked string
		for range 4 {
			pg := must[audit.Page](t)(w.log.Events(ctx, q))
			for _, ev := range pg.Events {
				walked += ev.Code
			}
			if len(pg.Events) < pg.Limit {
				break
			}
			last := pg.Events[len(pg.Events)-1]
			q.Before, q.BeforeID = last.At, last.ID
		}
		if walked != "edba" {
			t.Fatalf("paged %q, want edba", walked)
		}
		// The stranger becomes a user: the try that named them is theirs now.
		if _, _, err := email.EnsureUser(ctx, w.a, "stranger@example.com"); err != nil {
			t.Fatal(err)
		}
		if got := codes(audit.Query{AboutNobody: true}); got != "e" {
			t.Fatalf("after the stranger became a user: %q, want e", got)
		}
	})
}
