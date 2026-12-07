package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/invite"
)

// TestInviteRequired_DefaultRefusesMemberInvites: invite-only sign-up needs
// the app to decide who invites. Required() with neither CanCreate nor
// AnyMemberInvites fails auth.New, because any member could otherwise mint
// an unlimited, month-long link and post it publicly; with CanCreate the
// app's rule decides; AnyMemberInvites restores the old default.
func TestInviteRequired_DefaultRefusesMemberInvites(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), invite.New(invite.Required()))); !errors.Is(err, invite.ErrRequiredNeedsCanCreate) {
			t.Fatalf("Required() alone = %v, want ErrRequiredNeedsCanCreate", err)
		}
		staffOnly := invite.CanCreate(func(_ context.Context, inviter auth.User, in invite.Request) error {
			if inviter.Name != "Staff" || in.MaxUses == 0 {
				return invite.ErrForbidden
			}
			return nil
		})
		iv := invite.New(invite.Required(), staffOnly)
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), iv)
		_, member := p3Inviter(t, a, "Mallory")
		if _, err := iv.Create(member, invite.Request{}); !errors.Is(err, invite.ErrForbidden) {
			t.Fatalf("a member's open invite under CanCreate = %v", err)
		}
		_, staff := p3Inviter(t, a, "Staff")
		if _, err := iv.Create(staff, invite.Request{MaxUses: 1}); err != nil {
			t.Fatalf("staff's invite = %v", err)
		}

		open := invite.New(invite.Required(), invite.AnyMemberInvites())
		b := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), open)
		_, anyone := p3Inviter(t, b, "Anyone")
		if _, err := open.Create(anyone, invite.Request{}); err != nil {
			t.Fatalf("under AnyMemberInvites = %v", err)
		}
	})
}
