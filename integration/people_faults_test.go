package integration

import (
	"context"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
)

// TestOrgPeople_EveryDatabaseFailureSurfaces fails each database call of
// the new organization operations in turn: none is reported as a success.
func TestOrgPeople_EveryDatabaseFailureSurfaces(t *testing.T) {
	for name, build := range map[string]func(w *peopleWorld) func(context.Context) error{
		"add-member, a new user": func(w *peopleWorld) func(context.Context) error {
			ctx := w.as(w.olive)
			return func(context.Context) error {
				_, err := w.org.AddMemberByAddress(ctx, organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@example.com", Role: organization.RoleMember})
				return err
			}
		},
		"remove-member, the user goes too": func(w *peopleWorld) func(context.Context) error {
			ctx := w.as(w.olive)
			return func(context.Context) error {
				_, err := w.org.RemoveMemberReport(ctx, organization.MemberRequest{OrgID: w.acme, UserID: w.max})
				return err
			}
		},
		"set-role": func(w *peopleWorld) func(context.Context) error {
			ctx := w.as(w.olive)
			return func(context.Context) error {
				return w.org.SetRole(ctx, organization.SetRoleRequest{OrgID: w.acme, UserID: w.max, Role: organization.RoleAdmin})
			}
		},
		"delete, the only-members go too": func(w *peopleWorld) func(context.Context) error {
			ctx := w.as(w.olive)
			return func(context.Context) error {
				_, err := w.org.DeleteReport(ctx, w.acme)
				return err
			}
		},
		"members with their actions": func(w *peopleWorld) func(context.Context) error {
			ctx := w.as(w.amy)
			return func(context.Context) error {
				_, err := w.org.Members(ctx, w.acme)
				return err
			}
		},
		"EnsureOwners, one new and one known": func(w *peopleWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"olive@example.com", "zoe@example.com"}, OrgName: "Acme"})
				return err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
				return build(newPeopleWorld(t, e.env, peopleOptions()...))
			})
		})
	}
}

// TestOrgPeople_EnsureOwnersFirstStartFaults: the very first start, which
// also creates the organization, fails as a whole on any database failure.
func TestOrgPeople_EnsureOwnersFirstStartFaults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		org := organization.New(peopleOptions()...)
		e.env.newAuth(t, nil, e.env.emailPlugin(), e.env.passwordPlugin(), org, audit.New())
		return func(ctx context.Context) error {
			_, err := org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"olive@example.com", "zoe@example.com"}, OrgName: "Acme"})
			return err
		}
	})
}

// TestPeopleCore_EveryDatabaseFailureSurfaces does the same for the email
// helpers, the audit additions and the scheduled sweep.
func TestPeopleCore_EveryDatabaseFailureSurfaces(t *testing.T) {
	t.Run("PrimaryOf", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			w := newAuditPeopleWorld(t, e.env, nil)
			return func(ctx context.Context) error {
				_, err := email.PrimaryOf(ctx, w.a, w.bob, w.boss)
				return err
			}
		})
	})
	t.Run("EnsureUser", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			w := newAuditPeopleWorld(t, e.env, nil)
			return func(ctx context.Context) error {
				_, _, err := email.EnsureUser(ctx, w.a, "carol@example.com")
				return err
			}
		})
	})
	t.Run("RecordRequest", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			w := newAuditPeopleWorld(t, e.env, nil)
			return func(context.Context) error {
				return w.log.RecordRequest(request(w.a, w.actingTok), audit.Event{Op: "widgets.rename", Plugin: "widgets", OK: true})
			}
		})
	})
	t.Run("Events about several people", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			w := newAuditPeopleWorld(t, e.env, nil)
			return func(ctx context.Context) error {
				_, err := w.log.Events(ctx, audit.Query{UserIDs: []string{w.bob, w.boss}, Identifiers: []string{"bob@example.com"}, AboutNobody: true})
				return err
			}
		})
	})
	t.Run("SweepIfDue, first and later runs", func(t *testing.T) {
		for _, later := range []bool{false, true} {
			sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
				a := e.env.newAuth(t, []auth.Option{auth.WithSweepSchedule()}, e.env.emailPlugin(), e.env.passwordPlugin())
				if later {
					if _, err := a.SweepIfDue(context.Background(), time.Hour, time.Hour); err != nil {
						t.Fatal(err)
					}
					e.env.clock.Advance(2 * time.Hour)
				}
				return func(ctx context.Context) error {
					out, err := a.SweepIfDue(ctx, time.Hour, time.Hour)
					if err == nil && !out.Ran {
						t.Fatal("the sweep was not due")
					}
					return err
				}
			})
		}
	})
}
