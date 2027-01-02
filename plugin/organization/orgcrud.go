package organization

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/sqlb"
)

// GetRequest names an organization by id or slug, the active one when both
// are empty, as the input of get-organization and get-full-organization.
// MembersLimit bounds the members of the full read (DefaultMembersPage, at
// most MaxMembersPage).
type GetRequest struct {
	OrgID        string `json:"orgId,omitempty"`
	OrgSlug      string `json:"orgSlug,omitempty"`
	MembersLimit int    `json:"membersLimit,omitempty,string"`
}

// FullOrg is an organization with its members, its pending invitations and,
// with Teams, its teams: one read for a settings page.
type FullOrg struct {
	Org
	Members     []MemberView `json:"members"`
	Invitations []Invitation `json:"invitations"`
	Teams       []Team       `json:"teams,omitempty"`
	// Caller is MembersResult.Caller: filled only under MemberActions.
	Caller *CallerActions `json:"caller,omitempty"`
}

// OrgUpdate is what update changes; a nil field stays as it is. An empty
// Logo clears the logo; Metadata replaces the whole document.
type OrgUpdate struct {
	Name     *string      `json:"name,omitempty"`
	Slug     *string      `json:"slug,omitempty"`
	Logo     *string      `json:"logo,omitempty"`
	Metadata auth.AppData `json:"metadata,omitempty"`
	// Fields change the extra columns named; the others stay.
	Fields auth.Fields `json:"fields,omitempty"`
	// top holds top-level body keys for fieldSet.merge; never set from Go.
	top auth.Fields
}

// UpdateRequest is the input of update: the organization (the active one
// when OrgID is empty) and the changes.
type UpdateRequest struct {
	OrgID string    `json:"orgId,omitempty"`
	Data  OrgUpdate `json:"data"`
}

// Get returns an organization the signed-in user belongs to.
func (p *Plugin) Get(ctx context.Context, in GetRequest) (Org, error) {
	return p.get.Call(ctx, in)
}

// GetFull returns an organization with its members, pending invitations and
// teams.
func (p *Plugin) GetFull(ctx context.Context, in GetRequest) (FullOrg, error) {
	return p.getFull.Call(ctx, in)
}

// Update changes an organization, as a member with organization:update.
func (p *Plugin) Update(ctx context.Context, in UpdateRequest) (Org, error) {
	return p.update.Call(ctx, in)
}

// Delete deletes an organization and everything in it, as a member with
// organization:delete.
func (p *Plugin) Delete(ctx context.Context, orgID string) error {
	_, err := p.deleteOrg.Call(ctx, OrgRequest{OrgID: orgID})
	return err
}

// DeleteReport is Delete with what it did: the users deleted with the
// organization (UsersNeedMembership).
func (p *Plugin) DeleteReport(ctx context.Context, orgID string) (DeleteResult, error) {
	return p.deleteOrg.Call(ctx, OrgRequest{OrgID: orgID})
}

// DeleteConfirmed is DeleteReport with the organization's name as the person
// typed it, for a page rendered in Go under ConfirmDeleteWithName. Without
// that option the name is not read.
func (p *Plugin) DeleteConfirmed(ctx context.Context, orgID, confirmName string) (DeleteResult, error) {
	return p.deleteOrg.Call(ctx, OrgRequest{OrgID: orgID, ConfirmName: confirmName})
}

// ConfirmDeleteWithName makes delete (POST /organization/delete, and Delete,
// DeleteReport and DeleteConfirmed from Go, which call the same operation)
// refuse with ErrConfirmName unless the request carries the organization's
// name in confirmName exactly as it is stored: compared byte for byte, not
// trimmed and case-sensitive. The check runs after the membership and
// permission checks, so a caller who may not delete the organization still
// gets ErrNotMember or ErrForbidden and learns nothing about its name.
//
// It is for an app where deleting an organization cannot be undone and the
// page asks the person to type the name first: with the option, the API
// itself holds that confirmation, so a script, a stale page or a second tab
// cannot skip it. Delete and DeleteReport send no name, so under the option
// they are always refused; a Go caller acting for a person uses
// DeleteConfirmed. DeleteFor, the operator's delete with no caller, is not
// covered and needs no name. Off by default: confirmName is not read and
// delete works as before.
//
//ds:def id=organization-confirmdeletewithname-4h7rv2pz owner=@khanakia stability=stable
func ConfirmDeleteWithName() Option { return func(p *Plugin) { p.confirmDeleteName = true } }

// ErrConfirmName refuses a delete under ConfirmDeleteWithName whose
// confirmName is not the organization's name exactly.
var ErrConfirmName = auth.NewError("organization.confirm_name", http.StatusBadRequest, "Type the organization's name exactly to delete it.")

// memberOrg resolves the organization in (by id, slug or the active one)
// and requires the caller to be a member, returning the caller's role.
func (p *Plugin) memberOrg(ctx context.Context, c *auth.Call, id, slug string) (Org, Role, error) {
	if id == "" && slug == "" {
		var err error
		if id, err = p.resolveOrg(ctx, c, ""); err != nil {
			return Org{}, "", err
		}
	}
	o, err := p.orgByIDOrSlug(ctx, id, slug)
	if err != nil {
		return Org{}, "", err
	}
	c.Annotate(auth.AnnotationOrganization, o.ID)
	r, err := p.RoleOf(ctx, o.ID, c.User.ID)
	return o, r, err
}

func (p *Plugin) doGet(ctx context.Context, c *auth.Call, in GetRequest) (Org, error) {
	o, _, err := p.memberOrg(ctx, c, in.OrgID, in.OrgSlug)
	return o, err
}

func (p *Plugin) doGetFull(ctx context.Context, c *auth.Call, in GetRequest) (FullOrg, error) {
	o, mine, err := p.memberOrg(ctx, c, in.OrgID, in.OrgSlug)
	if err != nil {
		return FullOrg{}, err
	}
	limit := in.MembersLimit
	if limit <= 0 {
		limit = DefaultMembersPage
	}
	out := FullOrg{Org: o, Invitations: []Invitation{}}
	order := []sqlb.OrderTerm{sqlb.OrderBy(MemberJoinedAt, sqlb.SortAsc), sqlb.OrderBy(MemberUserID, sqlb.SortAsc)}
	out.Members, err = p.memberViews(ctx, []sqlb.Predicate{sqlb.Eq(MemberOrgID, o.ID)}, order, min(limit, MaxMembersPage), 0)
	if err != nil {
		return FullOrg{}, err
	}
	if err := p.withActions(ctx, c, o.ID, mine, out.Members); err != nil {
		return FullOrg{}, err
	}
	if out.Caller, err = p.callerActions(ctx, c, o.ID, mine); err != nil {
		return FullOrg{}, err
	}
	if out.Invitations, err = p.invitations(ctx, o.ID, sqlb.Eq(InviteStatusCol, StatusPending), sqlb.Greater(InviteExpiresAt, p.core.Now())); err != nil {
		return FullOrg{}, err
	}
	if p.teams != nil {
		if out.Teams, err = p.teamsOf(ctx, sqlb.Eq(TeamOrgID, o.ID)); err != nil {
			return FullOrg{}, err
		}
	}
	return out, nil
}

// doUpdate needs organization:update. The slug and the name follow the create
// rules, and
// the hooks see the organization before and after.
func (p *Plugin) doUpdate(ctx context.Context, c *auth.Call, in UpdateRequest) (Org, error) {
	old, mine, err := p.memberOrg(ctx, c, in.OrgID, "")
	if err != nil {
		return Org{}, err
	}
	if err := p.authorize(ctx, c, old.ID, mine, access.Request{ResourceOrganization: access.All(ActionUpdate)}); err != nil {
		return Org{}, err
	}
	return p.applyUpdate(ctx, old, in.Data, fromClient(c))
}

// applyUpdate changes old by data between the update hooks. client refuses
// ServerOnly fields, as for a request.
func (p *Plugin) applyUpdate(ctx context.Context, old Org, data OrgUpdate, client bool) (Org, error) {
	in := UpdateRequest{OrgID: old.ID, Data: data}
	var err error
	o := old
	if in.Data.Name != nil {
		o.Name = strings.TrimSpace(*in.Data.Name)
	}
	if in.Data.Slug != nil {
		o.Slug = *in.Data.Slug
	}
	if in.Data.Logo != nil {
		o.Logo = in.Data.Logo
		if *in.Data.Logo == "" {
			o.Logo = nil
		}
	}
	if in.Data.Metadata != nil {
		o.Metadata = in.Data.Metadata
	}
	fs := p.orgFields()
	if in.Data.Fields, err = fs.merge(in.Data.Fields, in.Data.top); err != nil {
		return Org{}, err
	}
	if _, err := fs.set(in.Data.Fields, client, false); err != nil {
		return Org{}, err
	}
	o.Fields = mergeFields(old.Fields, in.Data.Fields)
	if h := p.hooks.BeforeUpdateOrg; h != nil {
		if err := h(ctx, old, &o); err != nil {
			return Org{}, err
		}
		o.ID, o.CreatedAt = old.ID, old.CreatedAt
	}
	if o.Slug = p.acceptSlug(o.Slug); o.Slug == "" {
		return Org{}, ErrBadSlug
	}
	// The name follows the create rule whenever it is set, by the request or
	// by the hook. A row stored blank before that rule existed can still have
	// its other fields changed.
	if o.Name = strings.TrimSpace(o.Name); o.Name == "" && (in.Data.Name != nil || old.Name != "") {
		return Org{}, ErrNameRequired
	}
	if err := checkMetadata(o.Metadata); err != nil {
		return Org{}, err
	}
	if o.Slug != old.Slug {
		// Checked first: a unique violation would abort a Postgres
		// transaction, and it needs to answer slug_taken. The organization
		// may take back a former slug of its own (KeepFormerSlugs).
		if err := p.slugFree(ctx, o.ID, o.Slug); err != nil {
			return Org{}, err
		}
		used, err := p.slugInUse(ctx, o.Slug)
		if err != nil {
			return Org{}, err
		}
		if used {
			return Org{}, ErrSlugTaken
		}
	}
	extra, err := fs.set(o.Fields, false, false)
	if err != nil {
		return Org{}, err
	}
	upd := sqlb.NewUpdate(p.core.Dialect()).Table(TableOrg).Set(append([]sqlb.Assignment{
		sqlb.Set(OrgName, o.Name), sqlb.Set(OrgSlug, o.Slug), sqlb.Set(OrgLogo, o.Logo), sqlb.Set(OrgMetadata, o.Metadata),
	}, extra...)...).Where(sqlb.Eq(OrgID, o.ID))
	if _, err := p.core.Exec(ctx, upd); err != nil {
		return Org{}, err
	}
	if p.formerSlugs && o.Slug != old.Slug {
		if err := p.retireSlug(ctx, o.ID, old.Slug, o.Slug); err != nil {
			return Org{}, err
		}
	}
	if len(fs.fields) > 0 {
		if o, err = p.org(ctx, o.ID); err != nil {
			return Org{}, err
		}
	}
	if h := p.hooks.AfterUpdateOrg; h != nil {
		if err := h(ctx, o); err != nil {
			return Org{}, err
		}
	}
	return o, nil
}

// doDelete needs organization:delete and removes every row of the
// organization in the call's transaction: no foreign key cascades
// (ADR-0002), so this is the cascade.
func (p *Plugin) doDelete(ctx context.Context, c *auth.Call, in OrgRequest) (DeleteResult, error) {
	o, mine, err := p.memberOrg(ctx, c, in.OrgID, "")
	if err != nil {
		return DeleteResult{}, err
	}
	if err := p.authorize(ctx, c, o.ID, mine, access.Request{ResourceOrganization: access.All(ActionDelete)}); err != nil {
		return DeleteResult{}, err
	}
	// Exact on purpose: what the person typed must be the name they see.
	if p.confirmDeleteName && in.ConfirmName != o.Name {
		return DeleteResult{}, ErrConfirmName
	}
	deleted, err := p.removeOrg(ctx, o)
	if err != nil {
		return DeleteResult{}, err
	}
	return DeleteResult{OK: true, UsersDeleted: deleted}, nil
}

// removeOrg removes o and every row of it between the delete hooks, and
// returns the ids of the users deleted with it (UsersNeedMembership). It has
// the organization's row alone until the transaction ends (holdOrg).
func (p *Plugin) removeOrg(ctx context.Context, o Org) ([]string, error) {
	if h := p.hooks.BeforeDeleteOrg; h != nil {
		if err := h(ctx, o); err != nil {
			return nil, err
		}
	}
	// Before the members are read: an addition still open is waited for, so
	// its membership is among the rows removed below.
	if err := p.holdOrg(ctx, o.ID); err != nil {
		return nil, err
	}
	// Decided before the memberships go: afterwards nobody is a member.
	leaving, err := p.onlyMembers(ctx, o.ID)
	if err != nil {
		return nil, err
	}
	d := p.core.Dialect()
	dels := []auth.Statement{
		sqlb.NewDelete(d).From(TableMember).Where(sqlb.Eq(MemberOrgID, o.ID)),
		sqlb.NewDelete(d).From(TableInvite).Where(sqlb.Eq(InviteOrgID, o.ID)),
		sqlb.NewDelete(d).From(TableActive).Where(sqlb.Eq(activeOrgKey, o.ID)),
	}
	if p.teams != nil {
		teams := p.core.Select().Exprs(TeamID).From(TableTeam).Where(sqlb.Eq(TeamOrgID, o.ID))
		dels = append(dels,
			sqlb.NewDelete(d).From(TableTeamMember).Where(sqlb.InSubquery(TeamMemberTeamID, teams)),
			sqlb.NewDelete(d).From(TableTeam).Where(sqlb.Eq(TeamOrgID, o.ID)))
	}
	if p.dynamic != nil {
		dels = append(dels, sqlb.NewDelete(d).From(TableRole).Where(sqlb.Eq(RoleOrgID, o.ID)))
	}
	if p.domains != nil {
		dels = append(dels,
			sqlb.NewDelete(d).From(TableDomainRequest).Where(sqlb.Eq(RequestOrgID, o.ID)),
			sqlb.NewDelete(d).From(TableDomain).Where(sqlb.Eq(DomainOrgID, o.ID)))
	}
	if p.formerSlugs {
		// Released with the organization (KeepFormerSlugs).
		dels = append(dels, sqlb.NewDelete(d).From(TableFormerSlug).Where(sqlb.Eq(FormerSlugOrgID, o.ID)))
	}
	dels = append(dels, sqlb.NewDelete(d).From(TableOrg).Where(sqlb.Eq(OrgID, o.ID)))
	for _, del := range dels {
		if _, err := p.core.Exec(ctx, del); err != nil {
			return nil, err
		}
	}
	if h := p.hooks.AfterDeleteOrg; h != nil {
		if err := h(ctx, o); err != nil {
			return nil, err
		}
	}
	for _, id := range leaving {
		if err := p.core.DeleteUser(ctx, id); err != nil {
			return nil, fmt.Errorf("organization: delete the user of a person left in no organization: %w", err)
		}
	}
	return leaving, nil
}
