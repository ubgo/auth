package authbrick

import (
	"context"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/invite"
)

// The invite plugin's components: the code field on SignUpForm and the
// InviteCodes page, where a signed-in user issues sign-up codes.

// scratchInvite holds a new invite's code and link for the response that
// made it: the plugin keeps only its hash, so it is shown once.
const scratchInvite = "invite.code"

// queryInvite is the sign-up page's key for a code carried by a link
// (/sign-up?invite=…), which fills the code field.
const queryInvite = "invite"

// inviteTexts are the English texts of the invite components.
var inviteTexts = map[string]string{
	"authbrick.signUp.invite":           "Invite code",
	"authbrick.signUp.inviteHint":       "If someone gave you one.",
	"authbrick.inviteCodes.title":       "Invite codes",
	"authbrick.inviteCodes.description": "Codes let people create an account here. Share one with the people you invite.",
	"authbrick.inviteCodes.uses":        "Uses",
	"authbrick.inviteCodes.usesHint":    "Leave empty for no limit.",
	"authbrick.inviteCodes.days":        "Expires after (days)",
	"authbrick.inviteCodes.daysHint":    "Leave empty for the default.",
	"authbrick.inviteCodes.create":      "Create code",
	"authbrick.inviteCodes.newCode":     "Copy this code now: it is not shown again.",
	"authbrick.inviteCodes.link":        "Link",
	"authbrick.inviteCodes.used":        "used {uses} of {max}",
	"authbrick.inviteCodes.usedNoMax":   "used {uses} times",
	"authbrick.inviteCodes.created":     "Created",
	"authbrick.inviteCodes.expires":     "expires",
	"authbrick.inviteCodes.cancel":      "Cancel",
	"authbrick.inviteCodes.empty":       "No invite codes yet.",
	"authbrick.inviteCodes.pending":     "Open",
	"authbrick.inviteCodes.usedUp":      "Used",
	"authbrick.inviteCodes.canceled":    "Canceled",
	"authbrick.inviteCodes.rejected":    "Declined",
	"authbrick.inviteCodes.expired":     "Expired",
}

func init() { maps.Copy(english, inviteTexts) }

// setInviteHeader hands the code typed on the sign-up form to the invite
// plugin, which reads it from the request's Invite-Token header when the
// account is created (a form cannot set headers, so the client does, as
// for the terms version). An empty code leaves the request as it is, so a
// code from the plugin's cookie (an opened invite link) still counts.
func (c *Client) setInviteHeader(ctx context.Context, code string) {
	code = strings.TrimSpace(code)
	if c.inv == nil || code == "" {
		return
	}
	if r, ok := authhttp.HTTPRequest(ctx); ok {
		r.Header.Set(invite.InviteHeader, code)
	}
}

// fnInviteQuery is the code a link brought to the sign-up page (?invite=).
func (c *Client) fnInviteQuery(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return query(ctx).Get(queryInvite), nil
}

// fnInvites lists the caller's invites, newest first as the plugin does.
func (c *Client) fnInvites(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.inv == nil {
		return c.missing(ctx), nil
	}
	list, err := c.inv.List(ctx, invite.ListRequest{Limit: invite.MaxListLimit})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	now := c.a.Now()
	rows := make([]any, 0, len(list.Invites))
	for _, v := range list.Invites {
		status := string(v.Status)
		if v.Status == invite.StatusPending && !now.Before(v.ExpiresAt) {
			status = "expired"
		}
		rows = append(rows, map[string]any{
			"id": v.ID, "email": v.Email, "uses": v.Uses, "maxUses": v.MaxUses, "status": status,
			"open":           status == string(invite.StatusPending),
			"createdSeconds": c.seconds(&v.CreatedAt), "expiresSeconds": c.seconds(&v.ExpiresAt),
		})
	}
	return ok(map[string]any{"invites": rows}), nil
}

// fnInviteCreate creates a public invite: uses bounds its uses (empty or
// 0: no limit), days its life (empty or 0: the plugin's WithTTL). The code
// and link are shown once, by invite_code() in the same response.
func (c *Client) fnInviteCreate(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.inv == nil {
		return c.missing(ctx), nil
	}
	uses, _ := strconv.ParseInt(strings.TrimSpace(str(args, kw, "uses")), 10, 64)
	days, _ := strconv.ParseInt(strings.TrimSpace(str(nil, kw, "days")), 10, 64)
	req := invite.Request{MaxUses: max(uses, 0)}
	if days > 0 {
		req.ExpiresIn = days * int64(24*time.Hour/time.Second)
	}
	res, err := c.inv.Create(ctx, req)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchInvite, map[string]any{"id": res.ID, "code": res.Token.Reveal(), "url": res.URL})
	return ok(map[string]any{"id": res.ID}), nil
}

// fnInviteCode is the invite made in this response, {id, code, url}, or
// None: it is never stored where a later request could read it.
func (c *Client) fnInviteCode(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return scratchOf(ctx).get(scratchInvite), nil
}

// fnInviteCancel cancels one of the caller's invites.
func (c *Client) fnInviteCancel(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.inv == nil {
		return c.missing(ctx), nil
	}
	if err := c.inv.Cancel(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}
