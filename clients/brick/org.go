package authbrick

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
)

// The organization functions work on the caller's active organization:
// the plugin checks every call against the caller's role in it, so an id a
// page posts (a member, an invitation, a domain) only ever reaches the
// caller's own organization. A caller with no active organization gets
// organization.ErrNoActiveOrg from each.

// active is the caller's active organization and their role in it.
func (c *Client) active(ctx context.Context) (organization.Org, organization.Role, error) {
	res, err := c.org.Active(ctx)
	if err != nil {
		return organization.Org{}, "", err
	}
	if res.Org == nil {
		return organization.Org{}, "", organization.ErrNoActiveOrg
	}
	role, err := c.org.Role(ctx, res.Org.ID)
	return *res.Org, role, err
}

// seconds is t relative to now, in whole seconds (negative in the past),
// for the kit's RelativeTime; nil for no time.
func (c *Client) seconds(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return int64(t.Sub(c.a.Now()).Seconds())
}

// fnOrgs lists the caller's organizations, the active one marked:
// {orgs: [{id, name, slug, role, active}], active: {id, name, slug, role}
// or None}.
func (c *Client) fnOrgs(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	list, err := c.org.List(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	act, err := c.org.Active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	activeID := ""
	if act.OrgID != nil {
		activeID = *act.OrgID
	}
	rows := make([]any, 0, len(list))
	var current any
	for _, o := range list {
		row := map[string]any{"id": o.ID, "name": o.Name, "slug": o.Slug, "role": string(o.Role), "active": o.ID == activeID}
		if o.ID == activeID {
			current = row
		}
		rows = append(rows, row)
	}
	return ok(map[string]any{"orgs": rows, "active": current}), nil
}

// fnOrgSetActive makes one of the caller's organizations the active one.
func (c *Client) fnOrgSetActive(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.org.SetActive(ctx, organization.SetActiveRequest{OrgID: str(args, kw, "id")}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgCreate creates an organization, which becomes the active one, and
// goes to the organization page.
func (c *Client) fnOrgCreate(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, err := c.org.Create(ctx, organization.CreateRequest{Name: strings.TrimSpace(str(nil, kw, "name")), Slug: strings.TrimSpace(str(nil, kw, "slug"))})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"id": o.ID, "slug": o.Slug, "next": c.paths.Organization}), redirect(ctx, c.paths.Organization)
}

// builtInRoles are the plugin's own roles, least privileged first.
var builtInRoles = []organization.Role{organization.RoleMember, organization.RoleAdmin, organization.RoleOwner}

// fnOrgMembers lists the active organization's members: {org: {id, name,
// slug}, role (the caller's), canManage, members: [{id, name, email,
// initials, role, you, roles (the roles the caller may give), removable,
// joinedSeconds}]}. The row's actions come from the plugin (MemberActions)
// when it gives them; otherwise an owner may change and remove anyone else
// and an admin anyone but an owner, which the plugin enforces either way.
func (c *Client) fnOrgMembers(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, mine, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	list, err := c.org.Members(ctx, o.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	me := ""
	if s, signedIn := auth.CurrentSession(ctx); signedIn {
		me = s.UserID
	}
	manage := mine == organization.RoleOwner || mine == organization.RoleAdmin
	rows := make([]any, 0, len(list))
	for _, m := range list {
		you := m.User.ID == me
		var choices []organization.Role
		removable := you // anyone may leave
		if m.Actions != nil {
			choices, removable = m.Actions.RoleChoices, m.Actions.Removable
		} else if manage && !you && (mine == organization.RoleOwner || m.Role != organization.RoleOwner) {
			for _, r := range builtInRoles {
				if r != m.Role && (mine == organization.RoleOwner || r != organization.RoleOwner) {
					choices = append(choices, r)
				}
			}
			removable = true
		}
		roles := make([]any, 0, len(choices)+1)
		if len(choices) > 0 {
			roles = append(roles, string(m.Role))
			for _, r := range choices {
				roles = append(roles, string(r))
			}
		}
		emailAddr, name := m.Email, m.User.Name
		rows = append(rows, map[string]any{
			"id": m.User.ID, "name": name, "email": emailAddr, "initials": initials(cmpOr(name, emailAddr)),
			"role": string(m.Role), "you": you, "roles": roles, "removable": removable,
			"joinedSeconds": c.seconds(&m.JoinedAt),
		})
	}
	return ok(map[string]any{"org": map[string]any{"id": o.ID, "name": o.Name, "slug": o.Slug}, "role": string(mine), "canManage": manage, "members": rows}), nil
}

// fnOrgSetRole gives a member of the active organization another role.
func (c *Client) fnOrgSetRole(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	if err := c.org.SetRole(ctx, organization.SetRoleRequest{OrgID: o.ID, UserID: str(args, kw, "user"), Role: organization.Role(str(nil, kw, "role"))}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgRemoveMember removes a member of the active organization; the
// caller's own id leaves it, and the page then goes to the account page.
func (c *Client) fnOrgRemoveMember(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	user := str(args, kw, "user")
	if err := c.org.RemoveMember(ctx, organization.MemberRequest{OrgID: o.ID, UserID: user}); err != nil {
		return c.fail(ctx, err), nil
	}
	if s, signedIn := auth.CurrentSession(ctx); signedIn && s.UserID == user {
		return ok(map[string]any{"left": true, "next": c.paths.Account}), redirect(ctx, c.paths.Account)
	}
	return ok(nil), nil
}

// fnOrgInvite invites an address to the active organization with a role.
func (c *Client) fnOrgInvite(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	role := organization.Role(cmpOr(str(nil, kw, "role"), string(organization.RoleMember)))
	if err := c.org.Invite(ctx, organization.InviteRequest{OrgID: o.ID, Email: strings.TrimSpace(str(args, kw, "email")), Role: role}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgInvitations lists the active organization's pending invitations:
// [{id, email, role, expiresSeconds}].
func (c *Client) fnOrgInvitations(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	list, err := c.org.ListInvitations(ctx, o.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, inv := range list {
		if inv.Status != organization.StatusPending {
			continue
		}
		rows = append(rows, map[string]any{"id": inv.ID, "email": cmpOr(inv.Email, inv.Identifier), "role": string(inv.Role), "expiresSeconds": c.seconds(&inv.ExpiresAt)})
	}
	return ok(map[string]any{"invitations": rows}), nil
}

// fnOrgResendInvitation mails a pending invitation of the active
// organization again (the plugin's Resend), found by its id.
func (c *Client) fnOrgResendInvitation(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	list, err := c.org.ListInvitations(ctx, o.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	id := str(args, kw, "id")
	i := slices.IndexFunc(list, func(inv organization.Invitation) bool {
		return inv.ID == id && inv.Status == organization.StatusPending
	})
	if i < 0 {
		return c.fail(ctx, organization.ErrInviteInvalid), nil
	}
	inv := list[i]
	if err := c.org.Invite(ctx, organization.InviteRequest{OrgID: o.ID, Email: inv.Email, Kind: inv.Kind, Identifier: inv.Identifier, Role: inv.Role, Resend: true}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgCancelInvitation cancels a pending invitation.
func (c *Client) fnOrgCancelInvitation(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	if err := c.org.Cancel(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnMyInvitations lists the invitations waiting for the caller:
// [{id, org, role, expiresSeconds}].
func (c *Client) fnMyInvitations(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	list, err := c.org.Invites(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, inv := range list {
		rows = append(rows, map[string]any{"id": inv.ID, "org": inv.OrgName, "role": string(inv.Role), "expiresSeconds": c.seconds(&inv.ExpiresAt)})
	}
	return ok(map[string]any{"invitations": rows}), nil
}

// fnInvitationAccept joins the organization of an invitation to the
// caller, makes it the active one and goes to the organization page.
func (c *Client) fnInvitationAccept(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, err := c.org.Accept(ctx, str(args, kw, "id"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	if _, err := c.org.SetActive(ctx, organization.SetActiveRequest{OrgID: o.ID}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"next": c.paths.Organization}), redirect(ctx, c.paths.Organization)
}

// fnInvitationReject declines an invitation to the caller.
func (c *Client) fnInvitationReject(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	if err := c.org.Reject(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgDomains lists the active organization's domains: [{id, domain,
// verified, recordName, recordValue (the DNS TXT record that proves the
// domain), enrollment (what happens when someone at it signs up), role}], and its pending membership requests [{id, name, domain}].
func (c *Client) fnOrgDomains(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	list, err := c.org.ListDomains(ctx, o.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, d := range list {
		rows = append(rows, map[string]any{"id": d.ID, "domain": d.Domain, "verified": d.Verified, "recordName": d.RecordName, "recordValue": d.RecordValue, "enrollment": string(d.Enrollment), "role": string(d.Role)})
	}
	reqs, err := c.org.ListMembershipRequests(ctx, o.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	pending := make([]any, 0, len(reqs))
	for _, r := range reqs {
		if r.Status != organization.RequestPending {
			continue
		}
		pending = append(pending, map[string]any{"id": r.ID, "name": r.User.Name, "domain": r.Domain})
	}
	return ok(map[string]any{"domains": rows, "requests": pending}), nil
}

// fnOrgAddDomain claims a domain for the active organization, with an
// enrollment mode and the role people at it get (each "" keeps the
// plugin's default); it is verified once its TXT record is in DNS.
func (c *Client) fnOrgAddDomain(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	o, _, err := c.active(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	in := organization.AddDomainRequest{OrgID: o.ID, Domain: strings.TrimSpace(str(args, kw, "domain")),
		Enrollment: organization.EnrollmentMode(str(nil, kw, "enrollment")), Role: organization.Role(str(nil, kw, "role"))}
	if _, err := c.org.AddDomain(ctx, in); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgUpdateDomain changes a domain's enrollment mode and role (an empty
// one is left as it is).
func (c *Client) fnOrgUpdateDomain(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	in := organization.UpdateDomainRequest{DomainID: str(args, kw, "id")}
	if m := organization.EnrollmentMode(str(nil, kw, "enrollment")); m != "" {
		in.Enrollment = &m
	}
	if r := organization.Role(str(nil, kw, "role")); r != "" {
		in.Role = &r
	}
	if _, err := c.org.UpdateDomain(ctx, in); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgVerifyDomain looks the domain's TXT record up now.
func (c *Client) fnOrgVerifyDomain(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	d, err := c.org.VerifyDomain(ctx, str(args, kw, "id"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"verified": d.Verified}), nil
}

// fnOrgRemoveDomain removes a domain from its organization.
func (c *Client) fnOrgRemoveDomain(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	if err := c.org.RemoveDomain(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnOrgDecideRequest approves (approve=True) or rejects a membership
// request.
func (c *Client) fnOrgDecideRequest(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	id := str(args, kw, "id")
	var err error
	if flag(kw, "approve") {
		err = c.org.ApproveMembershipRequest(ctx, id)
	} else {
		err = c.org.RejectMembershipRequest(ctx, id)
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnDomainSuggestions lists organizations that verified the caller's email
// domain: [{id (the domain's), org, domain, requested}].
func (c *Client) fnDomainSuggestions(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	list, err := c.org.DomainSuggestions(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, s := range list {
		rows = append(rows, map[string]any{"id": s.DomainID, "org": s.OrgName, "domain": s.Domain, "requested": s.Requested})
	}
	return ok(map[string]any{"suggestions": rows}), nil
}

// fnAcceptSuggestion joins (or asks to join, by the domain's enrollment
// mode) an organization the caller's domain suggests: {joined}.
func (c *Client) fnAcceptSuggestion(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.org == nil {
		return c.missing(ctx), nil
	}
	r, err := c.org.AcceptSuggestion(ctx, str(args, kw, "id"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"joined": r.Status == organization.RequestApproved}), nil
}

// cmpOr is the first non-empty string.
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
