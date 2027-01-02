package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

// A member joins an organization while another request deletes it. Nothing
// but the plugin's own lock on the organization's row keeps a membership of
// a deleted organization from being left behind, since the library creates
// no foreign keys (ADR-0002). Each test holds one of the two transactions
// open at the moment the other one starts.

// raceWait bounds every wait of these tests: far longer than any statement
// takes, so only two transactions waiting for each other reach it.
const raceWait = 20 * time.Second

// raceSettle is how long the second transaction gets to either end or reach
// the lock the first one holds. Too short can only make a test pass that
// should fail, never the reverse, and the break-verified runs fail with it.
const raceSettle = 400 * time.Millisecond

const (
	patAddr   = "pat@example.com"
	newAddr   = "nina@example.com"
	acmeMail  = "acme-mail.com"
	emmaAddr  = "emma@" + acmeMail
	riverMail = "river-mail.com"
	riaAddr   = "ria@" + riverMail
)

// gate stops one hook of one transaction until the test lets it go on.
type gate struct{ reached, open chan struct{} }

func newGate() *gate { return &gate{reached: make(chan struct{}), open: make(chan struct{})} }

// raceHooks are the organization hooks of a race: whichever gate is set
// stops the first call of its hook.
type raceHooks struct {
	mu                               sync.Mutex
	beforeAdd, afterAdd, afterDelete *gate
	deletions                        int
}

func (h *raceHooks) set(g **gate) *gate {
	h.mu.Lock()
	defer h.mu.Unlock()
	*g = newGate()
	return *g
}

func (h *raceHooks) stop(g **gate) {
	h.mu.Lock()
	cur := *g
	*g = nil
	h.mu.Unlock()
	if cur != nil {
		close(cur.reached)
		<-cur.open
	}
}

func (h *raceHooks) hooks() organization.Hooks {
	return organization.Hooks{
		BeforeAddMember: func(context.Context, *organization.MemberChange) error { h.stop(&h.beforeAdd); return nil },
		AfterAddMember:  func(context.Context, organization.MemberChange) error { h.stop(&h.afterAdd); return nil },
		AfterDeleteOrg: func(context.Context, organization.Org) error {
			h.mu.Lock()
			h.deletions++
			h.mu.Unlock()
			h.stop(&h.afterDelete)
			return nil
		},
	}
}

// raceWorld is acme with its owner, and pat, a user who is in no
// organization.
type raceWorld struct {
	*orgWorld
	h   *raceHooks
	pat password.SignInResult
}

func newRaceWorld(t *testing.T, e *env) *raceWorld {
	t.Helper()
	proves := organization.DomainVerifierFunc(func(context.Context, organization.DomainChallenge) (bool, error) { return true, nil })
	h := &raceHooks{}
	w := &raceWorld{h: h, orgWorld: orgSetup(t, e, organization.WithHooks(h.hooks()), organization.AddByAddress(),
		organization.FirstOwners(), organization.JoinOnSignIn(), organization.Domains(organization.DomainsConfig{Verifier: proves}))}
	w.pat = w.orgUser(t, e, patAddr)
	return w
}

// domain gives acme a proved domain.
func (w *raceWorld) domain(t *testing.T, name string, mode organization.EnrollmentMode) {
	t.Helper()
	ctx := request(w.a, w.owner.Token)
	d := must[organization.OrgDomain](t)(w.org.AddDomain(ctx, organization.AddDomainRequest{OrgID: w.o.ID, Domain: name, Enrollment: mode, Role: organization.RoleMember}))
	must[organization.OrgDomain](t)(w.org.VerifyDomain(ctx, d.ID))
}

// strays counts the memberships that name no organization.
func (w *raceWorld) strays(t *testing.T, e *env) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow("SELECT COUNT(*) FROM " + tbl("auth_org_members") + " m LEFT JOIN " + tbl("auth_orgs") +
		" o ON o.id = m.org_id WHERE o.id IS NULL").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// start runs fn and hands over its answer.
func start(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(raceWait):
		t.Fatalf("%s: still waiting after %v", what, raceWait)
		panic("unreachable")
	}
}

// settle gives done raceSettle to answer and says whether it did; the
// answer stays readable.
func settle(done <-chan error) (<-chan error, bool) {
	again := make(chan error, 1)
	select {
	case err := <-done:
		again <- err
		return again, true
	case <-time.After(raceSettle):
		return done, false
	}
}

// joinWay is one way into an organization.
type joinWay struct {
	name string
	// prepare sets the way up and returns the call that joins.
	prepare func(t *testing.T, e *env, w *raceWorld) func() error
	// gone is the answer when the organization was deleted first; nil where
	// the call goes on without the membership (a sign-in, a verification).
	gone error
}

// joinWays is every way a membership is written beside the creator's.
func joinWays() []joinWay {
	invited := func(t *testing.T, w *raceWorld) {
		t.Helper()
		if err := w.org.Invite(request(w.a, w.owner.Token), organization.InviteRequest{OrgID: w.o.ID, Email: patAddr, Role: organization.RoleMember}); err != nil {
			t.Fatal(err)
		}
	}
	return []joinWay{
		{name: "AddMember", gone: organization.ErrOrgGone, prepare: func(_ *testing.T, _ *env, w *raceWorld) func() error {
			return func() error {
				return w.org.AddMember(context.Background(), w.o.ID, w.pat.User.ID, organization.RoleMember)
			}
		}},
		{name: "AddMemberWith", gone: organization.ErrOrgGone, prepare: func(_ *testing.T, _ *env, w *raceWorld) func() error {
			return func() error {
				return w.org.AddMemberWith(context.Background(), organization.AddMemberRequest{OrgID: w.o.ID, UserID: w.pat.User.ID, Role: organization.RoleMember})
			}
		}},
		{name: "AddMemberByAddress", gone: organization.ErrOrgGone, prepare: func(_ *testing.T, _ *env, w *raceWorld) func() error {
			return func() error {
				_, err := w.org.AddMemberByAddress(request(w.a, w.owner.Token), organization.AddByAddressRequest{OrgID: w.o.ID, Email: newAddr, Role: organization.RoleMember})
				return err
			}
		}},
		{name: "Accept", gone: organization.ErrInviteInvalid, prepare: func(t *testing.T, _ *env, w *raceWorld) func() error {
			invited(t, w)
			id := must[[]organization.Invite](t)(w.org.Invites(request(w.a, w.pat.Token)))[0].ID
			return func() error { _, err := w.org.Accept(request(w.a, w.pat.Token), id); return err }
		}},
		{name: "JoinOnSignIn", prepare: func(t *testing.T, _ *env, w *raceWorld) func() error {
			invited(t, w)
			return func() error {
				_, err := w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: patAddr, Password: secret})
				return err
			}
		}},
		{name: "EnsureOwners", gone: organization.ErrOrgGone, prepare: func(_ *testing.T, _ *env, w *raceWorld) func() error {
			return func() error {
				_, err := w.org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{newAddr}, OrgName: "Acme"})
				return err
			}
		}},
		{name: "DomainEnrollment", prepare: func(t *testing.T, e *env, w *raceWorld) func() error {
			w.domain(t, acmeMail, organization.EnrollJoin)
			must[password.SignInResult](t)(w.pw.SignUp(anon(w.a), password.SignUpRequest{Identifier: emmaAddr, Password: secret}))
			tok := e.mail.LastToken(t, w.a, emmaAddr)
			return func() error { _, err := w.em.Verify(anon(w.a), tok); return err }
		}},
		{name: "ApproveMembershipRequest", gone: organization.ErrOrgGone, prepare: func(t *testing.T, e *env, w *raceWorld) func() error {
			w.domain(t, riverMail, organization.EnrollSuggestion)
			ria := w.orgUser(t, e, riaAddr)
			s := must[[]organization.DomainSuggestion](t)(w.org.DomainSuggestions(request(w.a, ria.Token)))
			if len(s) != 1 {
				t.Fatalf("suggestions = %+v, want acme's", s)
			}
			r := must[organization.MembershipRequest](t)(w.org.AcceptSuggestion(request(w.a, ria.Token), s[0].DomainID))
			return func() error { return w.org.ApproveMembershipRequest(request(w.a, w.owner.Token), r.ID) }
		}},
	}
}

// TestOrgDelete_BesideAnAddition: for every way into an organization, a
// deletion that is still open when the addition starts, and an addition
// that is still open when the deletion starts. Either way no membership of
// the deleted organization is left, nobody waits for ever, and the addition
// that came second says so and leaves nothing behind (no user made for it).
func TestOrgDelete_BesideAnAddition(t *testing.T) {
	for _, way := range joinWays() {
		t.Run(way.name+"/deletion first", func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				w := newRaceWorld(t, e)
				join := way.prepare(t, e, w)
				g := w.h.set(&w.h.afterDelete)
				deleted := start(func() error { return w.org.DeleteFor(context.Background(), w.o.ID) })
				waitFor(t, g.reached, "the deletion")
				joined, _ := settle(start(join))
				close(g.open)
				if err := waitFor(t, deleted, "the deletion"); err != nil {
					t.Fatalf("delete: %v", err)
				}
				err := waitFor(t, joined, "the addition")
				if n := w.strays(t, e); n != 0 {
					t.Fatalf("%d membership(s) of the deleted organization are left (the addition answered %v)", n, err)
				}
				if e.engine == auth.EngineSQLite {
					return // one writer: the second may also be told the database is busy
				}
				if !errors.Is(err, way.gone) {
					t.Fatalf("the addition answered %v, want %v", err, way.gone)
				}
				if way.gone != nil {
					if _, err := w.a.FindIdentity(context.Background(), "email", newAddr, true); !errors.Is(err, auth.ErrIdentityNotFound) {
						t.Fatalf("the refused addition left a user for %s (%v)", newAddr, err)
					}
				}
			})
		})
		t.Run(way.name+"/addition first", func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				w := newRaceWorld(t, e)
				join := way.prepare(t, e, w)
				g := w.h.set(&w.h.afterAdd)
				joined := start(join)
				waitFor(t, g.reached, "the addition")
				deleted, _ := settle(start(func() error { return w.org.DeleteFor(context.Background(), w.o.ID) }))
				close(g.open)
				if err := waitFor(t, joined, "the addition"); err != nil {
					t.Fatalf("join: %v", err)
				}
				err := waitFor(t, deleted, "the deletion")
				if n := w.strays(t, e); n != 0 {
					t.Fatalf("%d membership(s) of the deleted organization are left (the deletion answered %v)", n, err)
				}
				if e.engine != auth.EngineSQLite && err != nil {
					t.Fatalf("delete: %v", err)
				}
			})
		})
	}
}

// eachLockingEngine is eachEngine without SQLite, for what row locks
// decide: there one writer holds the whole database.
func eachLockingEngine(t *testing.T, fn func(t *testing.T, e *env)) {
	eachEngine(t, func(t *testing.T, e *env) {
		if e.engine == auth.EngineSQLite {
			return
		}
		fn(t, e)
	})
}

// TestOrgDelete_TheAppsLocksComeFirst: an addition still inside the app's
// BeforeAddMember hook holds nothing of the organization, so the deletion
// goes through beside it. An app whose two Before hooks take the same lock
// of its own therefore never has the two wait for each other.
func TestOrgDelete_TheAppsLocksComeFirst(t *testing.T) {
	eachLockingEngine(t, func(t *testing.T, e *env) {
		w := newRaceWorld(t, e)
		g := w.h.set(&w.h.beforeAdd)
		joined := start(func() error {
			return w.org.AddMember(context.Background(), w.o.ID, w.pat.User.ID, organization.RoleMember)
		})
		waitFor(t, g.reached, "the addition")
		deleted, ended := settle(start(func() error { return w.org.DeleteFor(context.Background(), w.o.ID) }))
		close(g.open)
		if err := waitFor(t, joined, "the addition"); !ended || !errors.Is(err, organization.ErrOrgGone) {
			t.Fatalf("the deletion ended beside the hook = %v, the addition answered %v; want true and ErrOrgGone", ended, err)
		}
		if err := waitFor(t, deleted, "the deletion"); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if n := w.strays(t, e); n != 0 {
			t.Fatalf("%d membership(s) of the deleted organization are left", n)
		}
	})
}

// TestOrgDelete_AdditionsDoNotWaitForEachOther: two people are added to one
// organization at once; the second is a member while the first is still
// open.
func TestOrgDelete_AdditionsDoNotWaitForEachOther(t *testing.T) {
	eachLockingEngine(t, func(t *testing.T, e *env) {
		w := newRaceWorld(t, e)
		rob := w.orgUser(t, e, "rob@example.com")
		add := func(userID string) func() error {
			return func() error {
				return w.org.AddMember(context.Background(), w.o.ID, userID, organization.RoleMember)
			}
		}
		g := w.h.set(&w.h.afterAdd)
		first := start(add(w.pat.User.ID))
		waitFor(t, g.reached, "the first addition")
		second := start(add(rob.User.ID))
		select {
		case err := <-second:
			if err != nil {
				t.Errorf("second addition: %v", err)
			}
		case <-time.After(raceWait / 4):
			t.Error("the second addition waits for the first")
		}
		close(g.open)
		if err := waitFor(t, first, "the first addition"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestOrgDelete_Twice: of two deletions at once one deletes, and the other
// is told the organization is gone without its AfterDeleteOrg hook running.
func TestOrgDelete_Twice(t *testing.T) {
	eachLockingEngine(t, func(t *testing.T, e *env) {
		w := newRaceWorld(t, e)
		del := func() error { return w.org.DeleteFor(context.Background(), w.o.ID) }
		g := w.h.set(&w.h.afterDelete)
		first := start(del)
		waitFor(t, g.reached, "the first deletion")
		second, _ := settle(start(del))
		close(g.open)
		if err := waitFor(t, first, "the first deletion"); err != nil {
			t.Fatal(err)
		}
		if err := waitFor(t, second, "the second deletion"); !errors.Is(err, organization.ErrOrgGone) {
			t.Fatalf("second deletion = %v, want ErrOrgGone", err)
		}
		if w.h.deletions != 1 {
			t.Fatalf("AfterDeleteOrg ran %d times, want once", w.h.deletions)
		}
	})
}

// TestOrgDelete_AnInvitationBeingAccepted: an accept that has marked its
// invitation accepted and is not done yet, beside a deletion. The deletion
// removes that invitation too, so if the accept took the organization only
// after the invitation, each would wait for what the other holds and the
// database would end one of them with a deadlock.
func TestOrgDelete_AnInvitationBeingAccepted(t *testing.T) {
	for _, way := range joinWays() {
		if way.name != "Accept" && way.name != "JoinOnSignIn" {
			continue
		}
		t.Run(way.name, func(t *testing.T) {
			eachLockingEngine(t, func(t *testing.T, e *env) {
				w := newRaceWorld(t, e)
				join := way.prepare(t, e, w)
				g := w.h.set(&w.h.beforeAdd)
				joined := start(join)
				waitFor(t, g.reached, "the addition")
				deleted, _ := settle(start(func() error { return w.org.DeleteFor(context.Background(), w.o.ID) }))
				close(g.open)
				if err := waitFor(t, joined, "the addition"); err != nil {
					t.Errorf("join: %v", err)
				}
				if err := waitFor(t, deleted, "the deletion"); err != nil {
					t.Errorf("delete: %v", err)
				}
				if n := w.strays(t, e); n != 0 {
					t.Errorf("%d membership(s) of the deleted organization are left", n)
				}
			})
		})
	}
}
