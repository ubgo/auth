package organization

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/sqlb"
)

// People of an app whose users exist only as members of organizations: an
// install for one company, where nobody signs up. Five options, each off by
// default and each usable alone:
//
//   - AddByAddress: a member with member:create adds a person by email
//     address; someone unknown becomes a user at once.
//   - MemberActions: every member row says what the caller may do to it.
//   - PreciseRefusals: the member operations say which rule refused.
//   - UsersNeedMembership: a person left in no organization stops being a
//     user.
//   - FirstOwners: EnsureOwners brings the operator's first owners in at
//     start.

// AddByAddress registers add-member (POST /organization/add-member, and
// AddMemberByAddress from Go): a signed-in member with the member:create
// permission adds a person to the organization by email address, with no
// invitation and no mail. Someone who is not a user yet becomes one at once,
// with the address as a verified, primary email identity (email.EnsureUser),
// and can sign in from then on by whatever sign-in the app has for that
// address. Only a holder of the creator role may add one; a person who is a
// member already is ErrAlreadyMember; MaxMembers and the member hooks apply;
// the audit log records it as organization_member_added with the address.
// Off by default: the route does not exist.
//
// It makes users with a verified address on the word of whoever typed it:
// whoever can later sign in as that address (a provider that vouches for it,
// a link sent to it) is that member, so a mistyped address lets a stranger
// in. Use it where members are trusted to name their colleagues, say so on
// the form, and prefer invitations (which the invitee must accept with the
// address verified) where they are not. It needs the email plugin.
//
//ds:def id=organization-addbyaddress-5n8kq3wt owner=@khanakia stability=stable
func AddByAddress() Option { return func(p *Plugin) { p.addByAddress = true } }

// CheckAddresses checks every email address a member types to bring
// someone in: add-member (AddByAddress) and invite, before anything is
// written or sent and after the caller's permission is checked, so a
// caller who may not add or invite never makes the server look a domain
// up. The checks run in order and the first refusal is the operation's
// error, unchanged. An address an AddressChecker lets through because DNS
// did not answer is still added or invited, and the answer says so:
// AddByAddressResult.AddressUnchecked, InviteResult.AddressUnchecked
// (addressUnchecked in the JSON), and the caller's own email.CheckNotes
// on the context, when it put some there, note the address too. email.AddressChecker{...}.AddressCheck() is the usual
// one: a plain address, a top-level domain that exists, a domain that
// receives mail, refused with one sentence naming the domain
// (email.address_format, email.address_unreachable); the email plugin's
// RequireMX and BlockDomains, or the app's own func, fit too. Giving it
// twice runs both lists.
//
// The address is checked whether or not it already belongs to a user, so
// the answer tells nothing about which accounts exist. An invitation by
// another identifier kind (InviteBy) is not checked; neither are
// EnsureOwners' addresses, the operator's own setting (check that at start
// with the same checker if you want), nor domain auto-invitations, whose
// address a provider or a verify mail already proved. Off by default:
// add-member and invite take any address the email plugin's normalizer
// accepts, as before.
//
//ds:def id=organization-checkaddresses-3m8wq2kd owner=@khanakia stability=stable
func CheckAddresses(checks ...email.AddressCheck) Option {
	return func(p *Plugin) {
		if auth.RefuseNilEach(&p.optErrs, "organization.CheckAddresses", checks) {
			return
		}
		p.addressChecks = append(p.addressChecks, checks...)
	}
}

// checkAddress runs the CheckAddresses checks on a normalized address.
func (p *Plugin) checkAddress(ctx context.Context, address string) error {
	for _, check := range p.addressChecks {
		if err := check(ctx, address); err != nil {
			return err
		}
	}
	return nil
}

// MemberActions fills MemberView.Actions, and the Caller of a members result
// (CallerActions: the roles the caller may give a new member, by invitation
// and by address), in the results a signed-in member
// reads (the members route, Members and ListMembers, get-full-organization
// and GetFull): for each member, the roles the caller may give them now,
// whether the caller may remove them (leave, on their own row), and the code
// of the rule that locks the row when one does. It is computed from the same
// checks the operations make (the member:update and member:delete
// permissions, the creator-role rule, the last-owner rule), so a page offers
// exactly what the server would then allow, without copying the rules into
// the browser. The server still enforces every rule on the change itself.
// Off by default: Actions is nil and the JSON carries no actions key.
// MembersFor, which has no caller, never fills it.
//
//ds:def id=organization-memberactions-2v7wq9km owner=@khanakia stability=stable
func MemberActions() Option { return func(p *Plugin) { p.memberActions = true } }

// PreciseRefusals makes remove-member, set-role and add-member say which
// rule refused, instead of one organization.forbidden or
// organization.not_member for all of them: ErrOwnersOnly when a caller
// without the creator role touches a holder of it or tries to grant it,
// ErrRoleAboveYours when the role given holds a permission the caller's
// own role lacks,
// ErrMembersRole when the caller's role does not manage members at all, and
// ErrMemberGone when the person named is not a member (any more). A caller
// who is not a member themselves still gets ErrNotMember, the answer of an
// unknown organization, and the last owner still gets ErrLastOwner. Off by
// default, so the codes an app's pages are keyed on do not change.
//
//ds:def id=organization-preciserefusals-8t4nx6qd owner=@khanakia stability=stable
func PreciseRefusals() Option { return func(p *Plugin) { p.preciseRefusals = true } }

// UsersNeedMembership makes a user exist only as a member of at least one
// organization: a person removed from their last organization, or leaving
// it, stops being a user. Their user is deleted (auth.DeleteUser: identities,
// sessions and every plugin's rows of theirs) in the transaction that removes
// the membership, so both happen or neither. Deleting an organization does
// the same for every member whose only organization it was, except the
// signed-in person deleting it, who stays a user with no organization. The
// results say so: RemoveResult.UserDeleted and DeleteResult.UsersDeleted.
// Off by default: a removed member stays a user.
//
// It is for an app where being a user means being in an organization (an
// install for one company, with sign-up closed): kept as a user, a removed
// person could still sign in. It deletes accounts, so it is wrong for an app
// where people sign up for themselves: there a removed member keeps their
// account. The User BeforeDelete hooks run and may refuse, which refuses the
// removal. A person in several organizations loses only the one. It applies
// to remove-member, delete, RemoveMemberFor and DeleteFor; a user who was
// never a member is not touched.
//
//ds:def id=organization-usersneedmembership-6k2mw8vx owner=@khanakia stability=stable
func UsersNeedMembership() Option { return func(p *Plugin) { p.usersNeedMembership = true } }

// KeepUserFunc answers whether userID keeps their user when UsersNeedMembership
// would delete it (KeepUsers). It runs inside the transaction that removes the
// membership, so it reads through ctx (auth's Tx-aware calls) and opens no
// second connection.
type KeepUserFunc func(ctx context.Context, userID string) (bool, error)

// KeepUsers exempts some users from UsersNeedMembership: a person keep
// answers true for stays a user, with no organization, when their last
// membership ends (removed, leaving, or their only organization deleted),
// instead of being deleted. It is for the people who are users of the app
// for another reason than a membership: its operators, the admins of the
// admin plugin (admin.IsAdmin), whom an organization's owner can remove from
// their organization but must not be able to delete from the app. The
// answers say so: RemoveResult.UserDeleted is false and
// DeleteResult.UsersDeleted leaves them out.
//
// keep is asked only for a user UsersNeedMembership would delete, once per
// user, inside the removal's transaction. An error refuses the removal (or
// the organization's deletion) with that error and changes nothing: a user
// whose standing cannot be read is never deleted by guess. Several KeepUsers
// options are each asked; any true keeps the user. Without
// UsersNeedMembership it does nothing. A nil keep is refused
// (auth.ErrNilOption).
//
//ds:def id=organization-keepusers-5r8wq2mz owner=@khanakia stability=stable
func KeepUsers(keep KeepUserFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("organization.KeepUsers", keep) {
			return
		}
		p.keepUsers = append(p.keepUsers, keep)
	}
}

// kept reports whether a KeepUsers option keeps userID's user.
func (p *Plugin) kept(ctx context.Context, userID string) (bool, error) {
	for _, keep := range p.keepUsers {
		ok, err := keep(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("organization: whether %s keeps their user (KeepUsers): %w", userID, err)
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// FirstOwners turns EnsureOwners on: Migrate creates auth_org_first_owners,
// the record of every address EnsureOwners brought in, which is what keeps a
// person removed later from being put back by the next start. Off by
// default: no table, and EnsureOwners answers ErrFirstOwnersOff. It needs
// the email plugin.
//
//ds:def id=organization-firstowners-3q9tk5nw owner=@khanakia stability=stable
func FirstOwners() Option { return func(p *Plugin) { p.firstOwners = true } }

// FirstOwnersLockName is the lock EnsureOwnersLock takes when its
// LockConfig names none.
const FirstOwnersLockName = "ubgo_auth_org_first_owners"

// EnsureOwnersLock makes EnsureOwners serialize itself across processes: its
// transaction holds the lock c describes (auth.Auth.LockedTx), so several
// processes starting at once on a new database bring the first owners in one
// after another, and each after the first finds them there, instead of the
// second failing on the address's unique index. The zero LockConfig is the
// default lock under FirstOwnersLockName: on Postgres the transaction-level
// advisory lock (safe behind a transaction pooler), on MySQL GET_LOCK per
// database, on SQLite the database's write lock from the transaction's
// first statement; c.Name, c.Wait, c.Kind and c.Locker choose otherwise, as
// for auth.WithMigrationLock. Off by default: EnsureOwners then runs in a
// plain transaction and the app serializes it (its own start lock). With
// the option, an EnsureOwners called inside the app's own transaction takes
// the lock inside it on Postgres and SQLite, and is refused on MySQL, whose
// lock belongs to a connection (call it outside the transaction). It needs
// FirstOwners.
//
//ds:def id=organization-ensureownerslock-8v2nq5wk owner=@khanakia stability=stable
func EnsureOwnersLock(c auth.LockConfig) Option {
	return func(p *Plugin) {
		if c.Name == "" && c.Locker == nil {
			c.Name = FirstOwnersLockName
		}
		p.firstOwnersLock = &c
	}
}

// Refusals of PreciseRefusals, and of EnsureOwners without FirstOwners.
var (
	// ErrOwnersOnly refuses a caller without the creator role who changes or
	// removes a holder of it, or grants it (PreciseRefusals).
	ErrOwnersOnly = auth.NewError("organization.owners_only", http.StatusForbidden, "Only an owner can change or remove an owner, or make someone an owner.")
	// ErrRoleAboveYours refuses a caller who grants a role holding a
	// permission their own role lacks (PreciseRefusals).
	ErrRoleAboveYours = auth.NewError("organization.role_above_yours", http.StatusForbidden, "You cannot give a role that allows more than your own.")
	// ErrMembersRole refuses a caller whose role does not manage members
	// (PreciseRefusals).
	ErrMembersRole = auth.NewError("organization.members_role", http.StatusForbidden, "Your role does not allow managing members.")
	// ErrMemberGone refuses a change to someone who is not a member of the
	// organization, for a caller who is (PreciseRefusals).
	ErrMemberGone = auth.NewError("organization.member_gone", http.StatusNotFound, "This person is not a member of this organization.")
	// ErrFirstOwnersOff is EnsureOwners without FirstOwners: there is no
	// table to remember whom it brought in.
	ErrFirstOwnersOff = errors.New("organization: EnsureOwners needs the FirstOwners option")
)

// memberGone is the refusal for a person named who is not a member.
func (p *Plugin) memberGone() error {
	if p.preciseRefusals {
		return ErrMemberGone
	}
	return ErrNotMember
}

// targetRole is RoleOf for the member an operation is about, whose caller is
// known to be a member: ErrNotMember becomes memberGone.
func (p *Plugin) targetRole(ctx context.Context, orgID, userID string) (Role, error) {
	r, err := p.RoleOf(ctx, orgID, userID)
	if errors.Is(err, ErrNotMember) {
		return "", p.memberGone()
	}
	return r, err
}

// authorizeMembers is authorize for a member action; under PreciseRefusals
// its refusal is ErrMembersRole.
func (p *Plugin) authorizeMembers(ctx context.Context, c *auth.Call, orgID string, mine Role, action string) error {
	err := p.authorize(ctx, c, orgID, mine, access.Request{ResourceMember: access.All(action)})
	if p.preciseRefusals && errors.Is(err, ErrForbidden) {
		return ErrMembersRole
	}
	return err
}

// What invite and add-member ask the authorizer for. One value each, read by
// the operation and by callerActions, so what a page is told the caller may
// do and what the server then allows are decided by the same request.
var (
	inviteNeeds = access.Request{ResourceInvitation: access.All(ActionCreate)}
	addNeeds    = access.Request{ResourceMember: access.All(ActionCreate)}
)

// authorizeAdd is add-member's permission check; under PreciseRefusals its
// refusal is ErrMembersRole.
func (p *Plugin) authorizeAdd(ctx context.Context, c *auth.Call, orgID string, mine Role) error {
	err := p.authorize(ctx, c, orgID, mine, addNeeds)
	if p.preciseRefusals && errors.Is(err, ErrForbidden) {
		return ErrMembersRole
	}
	return err
}

// guardCreatorMember is guardCreator for a member operation; under
// PreciseRefusals its refusal is ErrOwnersOnly.
func (p *Plugin) guardCreatorMember(mine Role, touched ...Role) error {
	err := p.guardCreator(mine, touched...)
	if err != nil && p.preciseRefusals {
		return ErrOwnersOnly
	}
	return err
}

// nameMember annotates the running operation with userID's address
// (auth.AnnotationIdentifier) under MemberEmails, so the audit row of a
// removal or a role change names the member by an address that stays
// readable after their user is gone. Nothing without MemberEmails, outside
// an operation, or for a member with no email identity.
func (p *Plugin) nameMember(ctx context.Context, userID string) error {
	if !p.memberEmails {
		return nil
	}
	addrs, err := email.PrimaryOf(ctx, p.core, userID)
	if err != nil {
		return err
	}
	if a := addrs[userID]; a != "" {
		auth.Annotate(ctx, auth.AnnotationIdentifier, a)
	}
	return nil
}

// AddByAddressRequest is the input of add-member: the organization (the
// session's active one when OrgID is empty), the person's email address and
// the role they get, which may hold several roles.
type AddByAddressRequest struct {
	OrgID string `json:"orgId,omitempty"`
	Email string `json:"email"`
	Role  Role   `json:"role"`
}

// AuditOrgID is OrgRequest's, for add-member.
func (r AddByAddressRequest) AuditOrgID() string { return r.OrgID }

// AddByAddressResult is the output of add-member: the member as the members
// list shows them, with their address, and whether their user was made now.
type AddByAddressResult struct {
	Member MemberView `json:"member"`
	// Created is true when the address belonged to no user: the person was
	// made a user by this call.
	Created bool `json:"created"`
	// AddressUnchecked is true when an AddressChecker given to
	// CheckAddresses let the address through because DNS did not answer
	// (email.CheckedAddress.Unchecked): the person was added without
	// knowing whether the address's domain receives mail, so a page can
	// say it could not be checked and ask for the spelling to be looked
	// at. False when the check ran and passed, and when no check is given.
	AddressUnchecked bool `json:"addressUnchecked"`
}

// AddMemberByAddress adds the person with an email address to an
// organization as the signed-in user of ctx (add-member); see AddByAddress.
// Without that option it is auth.ErrOperationNotWired.
func (p *Plugin) AddMemberByAddress(ctx context.Context, in AddByAddressRequest) (AddByAddressResult, error) {
	return p.addMemberOp.Call(ctx, in)
}

// doAddByAddress needs member:create, and only a holder of the creator role
// may add one. The user is found or made inside the operation's transaction,
// so a refusal after that (a full organization, a hook) leaves no user
// behind.
func (p *Plugin) doAddByAddress(ctx context.Context, c *auth.Call, in AddByAddressRequest) (AddByAddressResult, error) {
	var out AddByAddressResult
	orgID, err := p.resolveOrg(ctx, c, in.OrgID)
	if err != nil {
		return out, err
	}
	addr, err := c.Auth.Normalize(email.KindEmail, in.Email)
	if err != nil {
		return out, err
	}
	c.Annotate(auth.AnnotationIdentifier, addr)
	mine, err := p.RoleOf(ctx, orgID, c.User.ID)
	if err != nil {
		return out, err
	}
	if err := p.checkRole(ctx, orgID, in.Role); err != nil {
		return out, err
	}
	if err := p.authorizeAdd(ctx, c, orgID, mine); err != nil {
		return out, err
	}
	if err := p.guardCreatorMember(mine, in.Role); err != nil {
		return out, err
	}
	if err := p.guardCeiling(ctx, c, orgID, mine, in.Role); err != nil {
		return out, err
	}
	// notes hears whether the address check let it through without a DNS
	// answer; a caller's own CheckNotes around the call hear it too.
	ctx, notes := email.WithCheckNotes(ctx)
	if err := p.checkAddress(ctx, addr); err != nil {
		return out, err
	}
	unchecked := len(notes.Unchecked()) > 0
	userID, created, err := email.EnsureUser(ctx, c.Auth, addr)
	if err != nil {
		return out, err
	}
	c.Annotate(auth.AnnotationSubject, userID)
	if err := p.refuseMember(ctx, orgID, userID); err != nil {
		return out, err
	}
	if err := p.join(ctx, orgID, userID, in.Role, nil); err != nil {
		return out, err
	}
	views, err := p.memberViews(ctx, []sqlb.Predicate{sqlb.Eq(MemberOrgID, orgID), sqlb.Eq(MemberUserID, userID)}, nil, 1, 0)
	if err != nil {
		return out, err
	}
	if len(views) != 1 {
		// A BeforeAddMember hook cannot remove the row, so this is a
		// database that lost it between two statements of one transaction.
		return out, fmt.Errorf("organization: add-member: the new member %s is not listed", userID)
	}
	out.Member, out.Created, out.AddressUnchecked = views[0], created, unchecked
	out.Member.Email = addr
	return out, p.withActions(ctx, c, orgID, mine, nil, &out.Member)
}

// AllowedActions is what the caller may do to one member (MemberActions).
type AllowedActions struct {
	// RoleChoices are the static roles the caller may give this member now,
	// the one they hold left out: the built-in roles from least to most
	// privileged, then the app's own (WithRoles) by name. Empty when none.
	// Roles an organization made at run time (DynamicRoles) are not listed.
	RoleChoices []Role `json:"roleChoices"`
	// Removable is true when the caller may remove this member, or leave
	// when the row is their own.
	Removable bool `json:"removable"`
	// Locked is the code of the rule that offers neither, when the row is
	// the caller's own or the caller manages members: ErrLastOwner's for
	// the last holder of the creator role looking at themself,
	// ErrOwnersOnly's for a caller without that role looking at a holder.
	// "" otherwise, also for a caller who manages nobody.
	Locked string `json:"locked,omitempty"`
}

// CallerActions is what the caller may do in an organization that is not
// about one member (MemberActions): the roles they may give a new one. Each
// list is in RoleChoices' order and holds static roles only.
type CallerActions struct {
	// InviteRoles are the roles the caller may invite with: empty when
	// they may not invite, and when invitations are off
	// (WithoutInvitations).
	InviteRoles []Role `json:"inviteRoles"`
	// AddRoles are the roles the caller may add a person by address with:
	// empty when they may not, and without AddByAddress.
	AddRoles []Role `json:"addRoles"`
}

// callerActions decides CallerActions for the caller of c, who holds mine in
// orgID, by the checks invite and add-member make themselves: the
// authorizer on inviteNeeds and addNeeds, then the creator-role rule for
// each role. Nil without MemberActions.
func (p *Plugin) callerActions(ctx context.Context, c *auth.Call, orgID string, mine Role) (*CallerActions, error) {
	if !p.memberActions {
		return nil, nil
	}
	out := &CallerActions{InviteRoles: []Role{}, AddRoles: []Role{}}
	grantable := func(on bool, needs access.Request) ([]Role, error) {
		roles := []Role{}
		if !on {
			return roles, nil
		}
		ok, err := p.allows(ctx, c, orgID, c.User.ID, mine, needs, access.And)
		if err != nil || !ok {
			return roles, err
		}
		for _, r := range p.roleChoices() {
			err := p.guardGrant(ctx, c, orgID, mine, r)
			switch {
			case err == nil:
				roles = append(roles, r)
			case !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrRoleAboveYours):
				return roles, err
			}
		}
		return roles, nil
	}
	var err error
	if out.InviteRoles, err = grantable(!p.noInvitations, inviteNeeds); err != nil {
		return nil, err
	}
	if out.AddRoles, err = grantable(p.addByAddress, addNeeds); err != nil {
		return nil, err
	}
	return out, nil
}

// withActions fills Actions of every view (MemberActions) for the caller of
// c, who holds mine in orgID. more are views held elsewhere than in the
// slice (a single result). The permissions are asked once, the owners
// counted once, whatever the page size.
func (p *Plugin) withActions(ctx context.Context, c *auth.Call, orgID string, mine Role, views []MemberView, more ...*MemberView) error {
	if !p.memberActions || (len(views) == 0 && len(more) == 0) {
		return nil
	}
	may := func(action string) (bool, error) {
		return p.allows(ctx, c, orgID, c.User.ID, mine, access.Request{ResourceMember: access.All(action)}, access.And)
	}
	canUpdate, err := may(ActionUpdate)
	if err != nil {
		return err
	}
	canDelete, err := may(ActionDelete)
	if err != nil {
		return err
	}
	owners, err := p.owners(ctx, orgID)
	if err != nil {
		return err
	}
	// The role choices are those the caller may give (guardCeiling);
	// actionsFor applies the creator-role and last-owner rules per member.
	roles := []Role{}
	for _, r := range p.roleChoices() {
		err := p.guardCeiling(ctx, c, orgID, mine, r)
		switch {
		case err == nil:
			roles = append(roles, r)
		case !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrRoleAboveYours):
			return err
		}
	}
	for i := range views {
		views[i].Actions = p.actionsFor(mine, views[i].Role, views[i].User.ID == c.User.ID, owners, canUpdate, canDelete, roles)
	}
	for _, v := range more {
		v.Actions = p.actionsFor(mine, v.Role, v.User.ID == c.User.ID, owners, canUpdate, canDelete, roles)
	}
	return nil
}

// roleChoices are the static roles in the order AllowedActions lists them.
func (p *Plugin) roleChoices() []Role {
	var builtin, own []Role
	for i := len(RoleValues) - 1; i >= 0; i-- {
		if _, ok := p.roles[RoleValues[i]]; ok {
			builtin = append(builtin, RoleValues[i])
		}
	}
	for r := range p.roles {
		if !slices.Contains(RoleValues, r) {
			own = append(own, r)
		}
	}
	slices.Sort(own)
	return append(builtin, own...)
}

// actionsFor decides AllowedActions for a caller holding mine, with the
// member permissions canUpdate and canDelete, looking at a member holding
// theirs (self when it is the caller) in an organization with owners
// holders of the creator role. It applies the rules of set-role and
// remove-member in their order.
func (p *Plugin) actionsFor(mine, theirs Role, self bool, owners int64, canUpdate, canDelete bool, roles []Role) *AllowedActions {
	out := &AllowedActions{RoleChoices: []Role{}}
	lastOwner := theirs.Has(p.creatorRole) && owners <= 1
	guarded := p.guardCreator(mine, theirs) != nil
	if canUpdate && !guarded {
		for _, r := range roles {
			if JoinRoles(r) == JoinRoles(theirs) || p.guardCreator(mine, r) != nil || (lastOwner && !r.Has(p.creatorRole)) {
				continue
			}
			out.RoleChoices = append(out.RoleChoices, r)
		}
	}
	switch {
	case self:
		out.Removable = !lastOwner
		if lastOwner {
			out.Locked = ErrLastOwner.Code
		}
	case guarded:
		if canUpdate || canDelete {
			out.Locked = ErrOwnersOnly.Code
		}
	default:
		out.Removable = canDelete && !lastOwner
	}
	return out
}

// RemoveResult is the output of remove-member.
type RemoveResult struct {
	OK bool `json:"ok"`
	// UserDeleted is true when it was the person's last organization and
	// UsersNeedMembership deleted their user with the membership: they are
	// no longer a user and every session of theirs ended.
	UserDeleted bool `json:"userDeleted,omitempty"`
}

// DeleteResult is the output of delete.
type DeleteResult struct {
	OK bool `json:"ok"`
	// UsersDeleted are the ids of the users UsersNeedMembership deleted with
	// the organization: its members who were in no other, except the
	// signed-in person who deleted it.
	UsersDeleted []string `json:"usersDeleted,omitempty"`
}

// membershipCounts is how many organizations each of userIDs is a member of;
// a user in none is not in the map.
func (p *Plugin) membershipCounts(ctx context.Context, userIDs []string) (map[string]int, error) {
	out := map[string]int{}
	for chunk := range slices.Chunk(userIDs, MaxMembersPage) {
		var id string
		q := p.core.Select().Columns(sqlb.Bind(MemberUserID, &id)).From(TableMember).Where(sqlb.In(MemberUserID, chunk...))
		if err := p.core.Each(ctx, q, func() error { out[id]++; return nil }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// endUserWithout deletes userID's user when UsersNeedMembership is on and
// they are a member of no organization (their last membership was just
// removed), and reports whether it did.
func (p *Plugin) endUserWithout(ctx context.Context, userID string) (bool, error) {
	if !p.usersNeedMembership {
		return false, nil
	}
	counts, err := p.membershipCounts(ctx, []string{userID})
	if err != nil || counts[userID] > 0 {
		return false, err
	}
	if keep, err := p.kept(ctx, userID); err != nil || keep {
		return false, err
	}
	if err := p.core.DeleteUser(ctx, userID); err != nil {
		return false, fmt.Errorf("organization: delete the user of a person left in no organization: %w", err)
	}
	return true, nil
}

// onlyMembers are the members of orgID who are in no other organization,
// except the signed-in user of ctx: the users UsersNeedMembership deletes
// with the organization. Nil without the option.
func (p *Plugin) onlyMembers(ctx context.Context, orgID string) ([]string, error) {
	if !p.usersNeedMembership {
		return nil, nil
	}
	me, _ := auth.CurrentUser(ctx)
	var ids []string
	var id string
	q := p.core.Select().Columns(sqlb.Bind(MemberUserID, &id)).From(TableMember).Where(sqlb.Eq(MemberOrgID, orgID)).
		Order(sqlb.OrderBy(MemberJoinedAt, sqlb.SortAsc), sqlb.OrderBy(MemberUserID, sqlb.SortAsc))
	if err := p.core.Each(ctx, q, func() error {
		if id != me.ID {
			ids = append(ids, id)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	counts, err := p.membershipCounts(ctx, ids)
	if err != nil {
		return nil, err
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { return counts[id] > 1 })
	out := ids[:0]
	for _, id := range ids {
		keep, err := p.kept(ctx, id)
		if err != nil {
			return nil, err
		}
		if !keep {
			out = append(out, id)
		}
	}
	return out, nil
}

// The record of first owners (FirstOwners): one row per address EnsureOwners
// brought in, kept when the person's user is deleted, which is the point.
const (
	TableNameFirstOwner  = "auth_org_first_owners"
	TableAliasFirstOwner = "ofo"

	// ColFirstOwnerAddress is the normalized email address, the key.
	ColFirstOwnerAddress = "address"
	// ColFirstOwnerUserID is the user the address belonged to when it was
	// recorded; it is not kept in step with the user, who may be gone.
	ColFirstOwnerUserID = "first_user_id"
	// ColFirstOwnerAt is when the address was recorded.
	ColFirstOwnerAt = "brought_in_at"

	// migrationFirstOwners creates the record; permanent.
	migrationFirstOwners = "0008_organization_first_owners"

	// EndpointEnsureOwner is the id EnsureOwners records each person it
	// makes under in the audit log. It is never called: no request makes a
	// first owner.
	EndpointEnsureOwner auth.EndpointID = "organization.ensure-owner"
	// EventTypeFirstOwner is the audit event type of EndpointEnsureOwner.
	EventTypeFirstOwner = "organization_first_owner_added"
)

// TableFirstOwner is the record of first owners; it exists under
// FirstOwners.
var TableFirstOwner = sqlb.Table{Name: TableNameFirstOwner, Alias: TableAliasFirstOwner}

// Typed columns of auth_org_first_owners.
var (
	FirstOwnerAddress = sqlb.Col[string](TableFirstOwner, ColFirstOwnerAddress)
	FirstOwnerUserID  = sqlb.Col[string](TableFirstOwner, ColFirstOwnerUserID)
	FirstOwnerAt      = sqlb.Col[time.Time](TableFirstOwner, ColFirstOwnerAt)
)

// firstOwnerMigration, part of legacyMigrations, is FROZEN. It created the
// record of first owners.
func (p *Plugin) firstOwnerMigration(t auth.SQLTypes) auth.Migration {
	return auth.Migration{Owner: PluginName, Name: migrationFirstOwners, Statements: []string{
		"CREATE TABLE IF NOT EXISTS " + p.formerName(TableFirstOwner) + " (" +
			ColFirstOwnerAddress + " " + t.Value + " NOT NULL PRIMARY KEY, " +
			ColFirstOwnerUserID + " " + t.ID + " NOT NULL, " +
			ColFirstOwnerAt + " " + t.Timestamp + " NOT NULL)" + t.TableSuffix,
	}}
}

// AuditEventTypes names the event type of EndpointEnsureOwner for
// plugin/audit (its EventTyper), which cannot learn it from an operation:
// there is none.
func (p *Plugin) AuditEventTypes() map[auth.EndpointID]string {
	if !p.firstOwners {
		return nil
	}
	return map[auth.EndpointID]string{EndpointEnsureOwner: EventTypeFirstOwner}
}

// EnsureOwnersRequest is what EnsureOwners needs.
type EnsureOwnersRequest struct {
	// Emails are the first owners' addresses, as the operator configured
	// them. Blank entries are skipped and repeats count once.
	Emails []string
	// OrgName names the first organization when one is created: when the
	// app has none yet.
	OrgName string
	// OrgSlug is that organization's slug; empty means SlugOf(OrgName).
	OrgSlug string
}

// EnsureOwnersResult says what one EnsureOwners did, by address.
type EnsureOwnersResult struct {
	// Created are the addresses made users now.
	Created []string
	// Existing are the addresses that were users already; they are left as
	// they are, in whatever organizations they are in.
	Existing []string
	// OrgID is the id of the organization created now, "" when one existed.
	OrgID string
	// Joined are the addresses added to the first organization now, with
	// the creator role.
	Joined []string
	// NotPutBack are the addresses brought in by an earlier run whose user
	// is gone since (removed from their last organization under
	// UsersNeedMembership, or deleted): they are not made again.
	NotPutBack []string
}

// EnsureOwners brings an app's first owners in, from Go only: each address
// that is not a user becomes one (email.EnsureUser: a verified, primary
// email identity) and joins the app's first organization, the oldest one,
// with the creator role; when the app has no organization, it is created
// with them (OrgName, OrgSlug). It is for the start of an app whose owners
// are configuration (an install for one company, sign-up closed) and is safe
// to run at every start:
//
//   - an address that is a user already is left alone, so a person an owner
//     removed from the first organization is not put back;
//   - an address brought in before whose user is gone is not made again
//     (the record FirstOwners keeps), so a person removed for good stays
//     removed while the setting still names them;
//   - an address taken out of the setting removes nobody.
//
// An address that was a user before the record existed is recorded now
// without being made or joined. Each person made is recorded in the audit
// log, when one is registered, as EndpointEnsureOwner
// (organization_first_owner_added) with the address and the organization.
// Everything runs in one transaction, or joins the one in ctx. Two processes
// starting at the same moment on a new database can both try to make the
// same user, and without EnsureOwnersLock the second then fails on the
// address's unique index with nothing written: give EnsureOwnersLock, run it
// under the app's start lock, or let that process start again. Under
// EnsureOwnersLock the transaction holds a cross-process lock, so the second
// waits for the first and finds its owners there.
//
// The addresses are stored as verified on the operator's word; see
// email.EnsureUser for what that means. A malformed address is refused
// before anything is written. Without FirstOwners it is ErrFirstOwnersOff.
//
//ds:def id=organization-ensureowners-4w6kt9nm owner=@khanakia stability=stable
func (p *Plugin) EnsureOwners(ctx context.Context, in EnsureOwnersRequest) (EnsureOwnersResult, error) {
	var out EnsureOwnersResult
	if p.core == nil {
		return out, auth.ErrOperationNotWired
	}
	if !p.firstOwners {
		return out, ErrFirstOwnersOff
	}
	var addrs []string
	for _, raw := range in.Emails {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		a, err := p.core.Normalize(email.KindEmail, raw)
		if err != nil {
			return out, fmt.Errorf("organization: EnsureOwners: %q is not an email address: %w", raw, err)
		}
		if !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return out, nil
	}
	run := p.core.Tx
	if p.firstOwnersLock != nil {
		lock := *p.firstOwnersLock
		run = func(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
			return p.core.LockedTx(ctx, lock, fn)
		}
	}
	err := run(ctx, func(ctx context.Context, _ *sql.Tx) error {
		out = EnsureOwnersResult{}
		// users are the addresses that are users once this loop is done, in
		// the setting's order; fresh the ones made now.
		var users, fresh []string
		ids := map[string]string{}
		for _, a := range addrs {
			recorded, err := p.firstOwnerRecorded(ctx, a)
			if err != nil {
				return err
			}
			isUser := true
			if _, err := p.core.FindIdentity(ctx, email.KindEmail, a, true); errors.Is(err, auth.ErrIdentityNotFound) {
				isUser = false
			} else if err != nil {
				return err
			}
			if recorded && !isUser {
				out.NotPutBack = append(out.NotPutBack, a)
				continue
			}
			userID, created, err := email.EnsureUser(ctx, p.core, a)
			if err != nil {
				return fmt.Errorf("organization: EnsureOwners: the user of %s: %w", a, err)
			}
			if !recorded {
				ins := sqlb.NewInsert(p.core.Dialect()).Into(TableFirstOwner).Row(sqlb.Set(FirstOwnerAddress, a),
					sqlb.Set(FirstOwnerUserID, userID), sqlb.Set(FirstOwnerAt, p.core.Now()))
				if _, err := p.core.Exec(ctx, ins); err != nil {
					return fmt.Errorf("organization: EnsureOwners: record %s: %w", a, err)
				}
			}
			if created {
				out.Created = append(out.Created, a)
				fresh = append(fresh, a)
			} else {
				out.Existing = append(out.Existing, a)
			}
			users = append(users, a)
			ids[a] = userID
		}
		first, err := p.oldestOrg(ctx)
		if err != nil {
			return err
		}
		join := fresh
		if first == "" {
			if len(users) == 0 {
				return nil
			}
			// No organization: create it with every first owner who is a
			// user, the first of them as its creator.
			u, err := p.core.User(ctx, ids[users[0]])
			if err != nil {
				return err
			}
			slug := in.OrgSlug
			if slug == "" {
				slug = SlugOf(in.OrgName)
			}
			org, err := p.createOrg(ctx, u, CreateRequest{Name: in.OrgName, Slug: slug}, false)
			if err != nil {
				return fmt.Errorf("organization: EnsureOwners: the first organization: %w", err)
			}
			out.OrgID, first = org.ID, org.ID
			out.Joined = append(out.Joined, users[0])
			join = users[1:]
		}
		for _, a := range join {
			if err := p.addMemberTx(ctx, first, ids[a], p.creatorRole, nil); err != nil {
				return fmt.Errorf("organization: EnsureOwners: add %s to the first organization: %w", a, err)
			}
			out.Joined = append(out.Joined, a)
		}
		if p.recorder == nil {
			return nil
		}
		// One audit event per person made now: no request made them, so no
		// operation hook saw it.
		for _, a := range fresh {
			if err := p.recorder.Record(ctx, audit.Event{Op: EndpointEnsureOwner, Plugin: PluginName, OK: true,
				SubjectID: ids[a], Identifier: a, OrgID: first}); err != nil {
				return fmt.Errorf("organization: EnsureOwners: record %s in the audit log: %w", a, err)
			}
		}
		return nil
	})
	if err != nil {
		return EnsureOwnersResult{}, err
	}
	return out, nil
}

// firstOwnerRecorded reports whether addr was brought in before.
func (p *Plugin) firstOwnerRecorded(ctx context.Context, addr string) (bool, error) {
	var n int64
	q := p.core.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(TableFirstOwner).Where(sqlb.Eq(FirstOwnerAddress, addr))
	if err := p.core.One(ctx, q); err != nil {
		return false, err
	}
	return n > 0, nil
}

// oldestOrg is the id of the app's oldest organization, "" when it has
// none.
func (p *Plugin) oldestOrg(ctx context.Context) (string, error) {
	var id string
	q := p.core.Select().Columns(sqlb.Bind(OrgID, &id)).From(TableOrg).
		Order(sqlb.OrderBy(OrgCreatedAt, sqlb.SortAsc), sqlb.OrderBy(OrgID, sqlb.SortAsc)).Limit(1)
	if err := p.core.One(ctx, q); err != nil {
		if errors.Is(err, sqlb.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return id, nil
}

// slugNotAllowed is every run of characters a slug cannot hold.
var slugNotAllowed = regexp.MustCompile(`[^a-z0-9]+`)

// maxSlugLength is the longest slug SlugPattern accepts.
const maxSlugLength = 48

// SlugOf makes a slug from an organization's name by SlugPattern's rule:
// lower-cased, every run of other characters one dash, no dash at either
// end, at most 48 characters. "Acme  Data!" is "acme-data". It returns ""
// when the name gives no slug the pattern accepts (no letter or digit, or
// only one), so the caller decides what stands in. It does not check that
// the slug is free; CheckSlug does.
//
//ds:def id=organization-slugof-7m3xq8vk owner=@khanakia stability=stable
func SlugOf(name string) string {
	s := strings.Trim(slugNotAllowed.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > maxSlugLength {
		s = strings.Trim(s[:maxSlugLength], "-")
	}
	if !SlugPattern.MatchString(s) {
		return ""
	}
	return s
}
