package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauth"
)

// annotatingPlugin has one signed-out mutation whose body names the account
// it acted on through the context only, as a data hook or a plugin's
// lifecycle hook does (auth.Annotate), and reports whether it could.
type annotatingPlugin struct {
	op    *auth.Op[struct{}, auth.Done]
	noted bool
}

func newAnnotatingPlugin() *annotatingPlugin {
	p := &annotatingPlugin{}
	p.op = auth.Define(auth.OpInfo{ID: "acme.touch", Kind: auth.Mutation, Require: auth.Public, Path: "/touch"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (auth.Done, error) {
			p.noted = auth.Annotate(ctx, auth.AnnotationIdentifier, "carol@example.com")
			return auth.Done{OK: true}, nil
		})
	return p
}

func (p *annotatingPlugin) Name() string                 { return "acme" }
func (p *annotatingPlugin) Operations() []auth.Operation { return []auth.Operation{p.op} }

// TestAuditSignIns_RefusedCallbacksAndTheirAddress: with AllSignIns, an
// OAuth callback refused because sign-up is closed is recorded as a failed
// sign-in with its code and the address the provider vouched for, and a
// successful one names that address too; without the option the refusal
// leaves no row, as before. An identifier an operation learns through its
// context (auth.Annotate) is recorded the same way, and Annotate outside an
// operation records nothing.
func TestAuditSignIns_RefusedCallbacksAndTheirAddress(t *testing.T) {
	for _, all := range []bool{true, false} {
		eachEngine(t, func(t *testing.T, e *env) {
			alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
			em, pw := e.emailPlugin(), e.passwordPlugin()
			var opts []audit.Option
			if all {
				opts = append(opts, audit.AllSignIns())
			}
			au := audit.New(opts...)
			touch := newAnnotatingPlugin()
			a := e.newAuth(t, nil, em, pw, oauth.New(oauth.WithProviders(alpha), oauth.NoSignUp()), au, touch)
			owner := signUpVerified(t, e, a, pw, em)

			// alice links by her verified address and signs in.
			_, res := tokensSignIn(t, a, "alpha")
			if res.User.ID != owner.User.ID {
				t.Fatalf("sign-in = %+v", res)
			}
			// A stranger is refused: sign-up is closed.
			alpha.profile = oauth.Profile{Subject: "a-2", Email: " Stranger@Example.com", EmailVerified: true}
			b := &tokensBrowser{a: a}
			tokensMust(t, b.start("alpha", oauth.StartRequest{}))
			if _, err := b.finish("alpha"); !errors.Is(err, oauth.ErrSignUpDisabled) {
				t.Fatalf("stranger: %v", err)
			}
			pg := must[audit.Page](t)(au.Events(context.Background(), audit.Query{Type: audit.TypeUserSignedIn, Limit: 50}))
			var ok, refused *audit.Event
			for i := range pg.Events {
				ev := &pg.Events[i]
				if ev.Op != oauth.CallbackEndpoint("alpha") {
					continue
				}
				if ev.OK && ok == nil {
					ok = ev
				}
				if !ev.OK && refused == nil {
					refused = ev
				}
			}
			if ok == nil || ok.ActorID != owner.User.ID || ok.Identifier != alice || ok.IP != "203.0.113.7" {
				t.Fatalf("all=%v: successful callback = %+v", all, ok)
			}
			if all {
				if refused == nil || refused.Code != oauth.ErrSignUpDisabled.Code || refused.Identifier != "stranger@example.com" || refused.ActorID != "" || refused.Type != audit.TypeUserSignedIn {
					t.Fatalf("refused callback = %+v", refused)
				}
			} else if refused != nil {
				t.Fatalf("without AllSignIns a refused callback is not recorded, got %+v", refused)
			}

			// An identifier noted through the context alone.
			if _, err := touch.op.Call(anon(a), struct{}{}); err != nil {
				t.Fatal(err)
			}
			got := must[audit.Page](t)(au.Events(context.Background(), audit.Query{Op: "acme.touch"}))
			if !touch.noted || len(got.Events) != 1 || got.Events[0].Identifier != "carol@example.com" {
				t.Fatalf("annotated through ctx: noted=%v events=%+v", touch.noted, got.Events)
			}
		})
	}
	if auth.Annotate(context.Background(), auth.AnnotationIdentifier, "x@example.com") {
		t.Fatal("Annotate outside an operation must report false")
	}
}

// TestAuditQuery_TypesAndKeysetPaging: Types matches any of several types;
// Before and BeforeID page through the log newest first by position, with
// the id breaking ties between events of one instant, so walking the pages
// sees every event exactly once; Before alone is every event before an
// instant.
func TestAuditQuery_TypesAndKeysetPaging(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		au := audit.New()
		_ = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), au)
		ctx := context.Background()
		base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
		// Five events, two sharing an instant, of three operations.
		recs := []struct {
			op auth.EndpointID
			at time.Time
		}{
			{"organization.remove-member", base},
			{"organization.set-role", base.Add(time.Second)},
			{"organization.set-role", base.Add(time.Second)},
			{"core.sign-out", base.Add(2 * time.Second)},
			{"organization.remove-member", base.Add(3 * time.Second)},
		}
		for _, r := range recs {
			if err := au.Record(ctx, audit.Event{Op: r.op, Plugin: "test", OK: true, OrgID: "org_1", At: r.at}); err != nil {
				t.Fatal(err)
			}
		}
		types := []audit.EventType{audit.TypeMemberRemoved, audit.TypeMemberRoleUpdated}
		all := must[audit.Page](t)(au.Events(ctx, audit.Query{OrgID: "org_1", Types: types}))
		if len(all.Events) != 4 || all.Total != 4 {
			t.Fatalf("Types = %+v", all)
		}
		var walked []string
		q := audit.Query{OrgID: "org_1", Types: types, Limit: 1}
		for range 10 {
			pg := must[audit.Page](t)(au.Events(ctx, q))
			if len(pg.Events) == 0 {
				break
			}
			last := pg.Events[len(pg.Events)-1]
			walked = append(walked, last.ID)
			q.Before, q.BeforeID, q.Page = last.At, last.ID, 7
		}
		if len(walked) != 4 {
			t.Fatalf("keyset walk saw %d events: %v", len(walked), walked)
		}
		for i, ev := range all.Events {
			if walked[i] != ev.ID {
				t.Fatalf("keyset order %v differs from the log's %+v", walked, all.Events)
			}
		}
		before := must[audit.Page](t)(au.Events(ctx, audit.Query{OrgID: "org_1", Before: base.Add(time.Second)}))
		if len(before.Events) != 1 || before.Events[0].Op != "organization.remove-member" {
			t.Fatalf("Before alone = %+v", before.Events)
		}
	})
}
