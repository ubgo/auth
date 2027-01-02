# github.com/ubgo/auth/plugin/organization

Adds workspaces to an app: users create organizations, invite colleagues by email, and hold roles (owner, admin, member, the app's own, or roles each organization creates) whose permission statements every operation and the app's own routes check. Optional: an active organization per session, teams, dynamic roles and lifecycle hooks.

## Install

```sh
go get github.com/ubgo/auth/plugin/organization
```

This is its own module because organizations are not authentication: an app with no groups never carries the code, and the plugin can be redesigned without touching the core. It brings no third-party dependency: the core, [`plugin/access`](../access) (the permission vocabulary, its own module) and `github.com/ubgo/sqlb`.

## Wire it

Taken from [`examples/organizations`](../../examples/organizations/main.go):

```go
a, err := auth.New(
	auth.WithDB(db, sqlb.SQLiteDialect{}),
	auth.WithBaseURL(baseURL),
	auth.WithPlugins(
		email.New(email.Login(), email.Recover(), email.WithMailer(m)),
		password.New(),
		organization.New(),
	),
)
// then: a.Migrate(ctx), and mount authhttp.Handler(a, authhttp.Prefix("/auth"))
```

Guard the app's own routes by role in the organization the request names:

```go
orgs, err := auth.PluginOf[*organization.Plugin](a)
mw := authhttp.Middleware(a)
orgInPath := func(r *http.Request) string { return r.PathValue("org") }
mux.Handle("GET /orgs/{org}/billing", mw(orgs.RequireRole(orgInPath, organization.RoleAdmin)(billing)))
```

`RequireRole` must sit inside `authhttp.Middleware`. A signed-out request gets `401 auth.signed_out`, a non-member `404 organization.not_member`, and a lower role, or a member without the custom role named, `403 organization.forbidden`.

`auth.New` fails when:

| Condition | Error text |
|---|---|
| The `email` plugin is missing, and invitations are addressed by email (the default) | `"organization" requires "email"` (from `Requires`) |
| A plugin named `email` registers no email identifier kind | `invitations are addressed by email; add the email plugin` |
| `InviteBy` names a kind no plugin registers | `organization: invitations are addressed by "phone", which no plugin registers` |
| `InviteBy` names a kind whose plugin cannot deliver (username), without `InviteInApp` | `organization: invitations are addressed by "username", whose plugin cannot deliver messages: …` (`errors.Is(err, auth.ErrNoDeliverer)`) |
| `InviteBy()` with no kind | `organization: InviteBy needs at least one identifier kind; use WithoutInvitations to turn invitations off` |
| Neither `auth.WithBaseURL` nor `organization.InviteLink` is set, with invitations on | `organization: invitation links need auth.WithBaseURL or organization.InviteLink` |

Invitations need not be email. `organization.InviteBy(phone.KindPhone)` addresses them by phone in a phone-only app (`{"kind":"phone","identifier":"+14155550123"}`; `email` still works and means kind `email`), delivered through that kind's plugin and accepted only by a user holding the verified identity of that kind and value. `organization.WithoutInvitations()` unmounts the invitation routes for an app that adds members only from Go (`AddMember`), and then needs no identifier plugin or `BaseURL`.

The invitation mail is sent through the email plugin with purpose [`organization.PurposeInvite`](ds:block?id=purposeinvite-48v8gjic) (`"organization.invite"`) and `Message.Link` set to the invitations page. Out of the box it reads "You are invited to join an organization", with a short body ending in the link: the plugin sends that wording as `Message.DefaultSubject` and `Message.DefaultText`, which the email plugin uses when the app's templates have no case for the purpose. To word it yourself, handle [`organization.PurposeInvite`](ds:block?id=purposeinvite-48v8gjic) in `email.Templates` as the example does. The message's `Data` is an `organization.InvitationData` (invitation id, address, role, team, expiry; organization id, name, slug and logo; inviter id, name and primary verified address), read with `m.Data.(organization.InvitationData)`; the plugin is an `auth.MessageDataDecoder`, so the type survives `auth.WithDeliveryOutbox`.

Tests: the `orgtest` package (`orgtest.New(env)`, `NewOrganization`, `SaveOrganization`, `AddMember`) builds and saves organizations for an `authtest.Env` through the plugin's own Go API.

## Options

| Option | What it does | Default |
|---|---|---|
| `organization.WithInviteTTL(d)` | How long an invitation stays acceptable | [7 days](ds:block?id=defaultinvitettl-q2vrh7rg) ([`DefaultInviteTTL`](ds:block?id=defaultinvitettl-q2vrh7rg)) |
| `organization.InviteLink(func() string)` | The page the invitation mail links to; called per mail | `BaseURL` + `/invitations` ([`DefaultInvitePage`](ds:block?id=defaultinvitepage-ffc5fetf)) |
| `organization.InviteBy(kinds...)` | Identifier kinds an invitation may be addressed to, such as `phone.KindPhone`; the first is used when a request names no kind. Each must be registered by a plugin that delivers messages ([`auth.Config.CanDeliver`](ds:block?id=core-config-candeliver-3wq8rn5t)), checked at `auth.New`; email requires the email plugin only when listed | `email.KindEmail` |
| `organization.WithoutInvitations()` | Unmounts invite, invites, accept, invitation, reject, cancel and list-invitations, for members added from Go only | invitations on |
| [`organization.JoinOnSignIn()`](ds:block?id=organization-joinonsignin-4kq7wn2x) | When a session is created for a user (every sign-in method; the full session after the second factor, not the pending one; never an impersonation), every invitation `accept` would take for them (pending, unexpired, addressed to a VERIFIED identity of theirs) is accepted as `accept` does it: same hooks, `MaxMembers`, team, status and audit record, in the sign-in's transaction. A refusal (a full organization, a hook) never refuses the sign-in: that invitation stays pending. With it `InviteLink` may point at any page a person can sign in from. Refused together with `WithoutInvitations` | off: an invitation waits for `accept` |
| [`organization.RestoreActiveOnSignIn()`](ds:block?id=organization-restoreactiveonsignin-7mq3vx9k) | A new session with no active organization gets the user's last-used one: the organization whose membership was made active most recently (set-active, create, set-active-team), or, with none recorded, the user's only organization when they belong to exactly one; otherwise nothing. The choice is kept on the membership (`auth_org_members.last_active_at`, declared only with this option), so an organization the user left or that was deleted is never restored. Runs in the sign-in's transaction after `JoinOnSignIn`; skips a session owing its second factor or a session task (the full session is restored) and an impersonation, which also records nothing. The team is not restored | off: a new session has no active organization |
| `organization.InviteMessage(func(InviteMail) (subject, text string))` | Words the invitation mail from the invitation, the organization, the inviter and the link; an `email.Templates` case for `PurposeInvite` still wins | the plugin's generic wording |
| `organization.InviteLimit(n, window)` | Invitations allowed per client address per window | [50](ds:block?id=invitelimit-6wd9gmj5) per [hour](ds:block?id=invitewindow-fhrf25ap) (`DefaultInviteLimit`, `DefaultInviteWindow`) |
| `organization.ReplacePendingInvites()` | Inviting an address again withdraws its pending invitations to that organization first, so one invitation and one fresh mail stand | off: every invite adds a pending invitation |
| `organization.RefuseRepeatInvites()` | Inviting an address that already holds a pending, unexpired invitation to the organization is `organization.already_invited`, unless the request sets `resend`; `ReplacePendingInvites` wins over it | off: every invite adds a pending invitation |
| `organization.CreateGate(func(ctx, auth.User) (bool, error))` | Decides who may create an organization, for example by plan; `false` is `organization.create_forbidden` | everyone signed in |
| `organization.MaxOwned(n)` | At most n organizations owned per user; counted as owner memberships | no cap |
| `organization.MaxMembers(n)` | At most n members per organization, checked when someone joins (accept, `AddMember`); invitations still go out | no cap |
| `organization.InvitationLimit(n)` | At most n pending invitations per organization; `0` is no cap | 100 (`DefaultInvitationLimit`) |
| `organization.RejectExistingMembers()` | Inviting or `AddMember` of someone already in the organization is `organization.already_member` | off: allowed, and accepting keeps the role |
| `organization.MemberEmails()` | Every members result carries each member's email address in `email` (`MemberView.Email`): `members` (`Members`, `ListMembers`), `get-full-organization` (`GetFull`) and `MembersFor`. The address is the primary email, else the earliest verified one, else the earliest email identity, else none (`email.PrimaryOf`, the rule the admin plugin's user rows follow), loaded for the whole page in one query. Every member allowed to list the members then sees every member's address | off: no `email` key, as before |
| `organization.AddByAddress()` | Registers `add-member`: a member with `member:create` adds a person by email address with a role (only a creator-role holder adds one). Someone who is not a user becomes one at once, with the address as a verified, primary email identity (`email.EnsureUser`); a member already is `organization.already_member`; `MaxMembers` and the member hooks apply; audited as `organization_member_added`. It makes users with a verified address on the caller's word, with no confirmation. Needs the email plugin | off: no route |
| `organization.MemberActions()` | Every member row a signed-in member reads (`members`, `get-full-organization`) carries `actions` (`MemberView.Actions`, an `AllowedActions`): `roleChoices` (the static roles the caller may give, the current one left out, built-in ones from least to most privileged, then `WithRoles` ones by name), `removable`, and `locked` (`organization.last_owner` on the last owner's own row, `organization.owners_only` for a caller without the creator role looking at a holder). The result itself carries `caller` (`MembersResult.Caller`, `FullOrg.Caller`, a `CallerActions`): `inviteRoles` and `addRoles`, the roles the caller may give a new member by invitation and by address, each empty when the caller may not or that way is off, decided by the request `invite` and `add-member` themselves hand the authorizer and the creator-role rule. Computed from the operations' own checks; `MembersFor` never fills it | off: no `actions` and no `caller` key |
| `organization.AllowGrantingStrongerRoles()` | A member who may manage members gives any non-creator role, also one holding permissions their own role lacks | off: `set-role`, `invite`, `add-member`, a domain's role and a membership approval refuse a role beyond the caller's own permissions |
| `organization.PreciseRefusals()` | `remove-member`, `set-role` and `add-member` answer `organization.owners_only` (a caller without the creator role touches a holder or grants it), `organization.role_above_yours` (the role given holds a permission the caller's lacks), `organization.members_role` (the caller's role manages no members) and `organization.member_gone` (the person named is not a member) | off: `organization.forbidden` and `organization.not_member` |
| `organization.ConfirmDeleteWithName()` | `delete` needs `confirmName`, the organization's name exactly as stored (no trimming, case-sensitive), or answers `organization.confirm_name`; checked after the membership and permission checks. Covers the operation: the route, `Delete` and `DeleteReport` (which send no name, so they are refused) and `DeleteConfirmed(ctx, orgID, name)`; `DeleteFor` needs no name. For a page that asks the person to type the name before an irreversible delete, so no script or stale page can skip it | off: `confirmName` is not read |
| `organization.ReservedSlugs(slugs...)` | Slugs no organization may take, compared after folding (trimmed, lower-cased): create (the request, `CreateFor`, the organization `EnsureOwners` makes), a rename and `check-slug` refuse them, `organization.slug_reserved`. Several calls add up; an entry `SlugPattern` never accepts changes nothing. For an app whose organizations live at `example.com/<slug>` beside its own pages | none reserved |
| `organization.SlugRule(func(slug string) bool)` | The app's own rule on top of `SlugPattern`: a slug must pass both, or it is `organization.bad_slug` on create, a rename and a Before hook's slug, and not available at `check-slug`. Lookups by slug are not held to it. For a router narrower than the pattern, such as no trailing or double dash | `SlugPattern` alone |
| `organization.KeepFormerSlugs()` | A rename records the old slug for the organization in `auth_org_former_slugs`; nobody else may take it (create, a rename and `check-slug` answer it as taken), the organization may take it back, and deleting the organization releases it. `FormerSlugOwner(ctx, slug)` and `FormerSlugs(ctx, orgID)` read the record, for an app that sends old links on | off: a rename frees the old slug at once; the two reads are `ErrFormerSlugsOff` |
| `organization.UsersNeedMembership()` | A person removed from, or leaving, their last organization is deleted as a user (`auth.DeleteUser`) in the same transaction; deleting an organization does the same for every member whose only organization it was, except the signed-in person deleting it. `remove-member` answers `userDeleted`, `delete` answers `usersDeleted`. Applies to `RemoveMemberFor` and `DeleteFor` too. It deletes accounts: only for an app where a user exists as a member | off: a removed member stays a user |
| `organization.KeepUsers(func(ctx, userID) (bool, error))` | Exempts users from `UsersNeedMembership`: a person the function answers true for stays a user with no organization, with their sessions, when their last membership ends (removed, leaving, or the organization deleted). For people who are users for another reason, such as the app's operators (`KeepUsers(adminPlugin.IsAdmin)`). Asked inside the removal's transaction, once per user; an error refuses the removal or the deletion and changes nothing. Several are each asked; any true keeps | none: everyone left in no organization is deleted |
| `organization.FirstOwners()` | Turns on `EnsureOwners` and creates `auth_org_first_owners`, the record of every address it brought in. Needs the email plugin | off: no table; `EnsureOwners` is `ErrFirstOwnersOff` |
| `organization.EnsureOwnersLock(auth.LockConfig{})` | `EnsureOwners` runs under `auth.Auth.LockedTx`: copies of the app starting at once bring the owners in one after another, and the second finds them instead of failing on the address's unique index. Zero `LockConfig` is the default lock under `FirstOwnersLockName` (Postgres transaction-level advisory lock, MySQL `GET_LOCK` per database, SQLite write lock). Inside the caller's transaction: taken in it on Postgres and SQLite, refused on MySQL. Needs `FirstOwners` | off: a plain transaction, the app serializes |
| `organization.CreatorRole(r)` | The creator's role, and the role the owner protections guard | `RoleOwner` |
| `organization.WithAccessControl(ac)` | The permission vocabulary (`access.AccessControl`); start from `DefaultStatements` to keep the plugin's own checks | `DefaultAccessControl` |
| `organization.WithRoles(map[Role]access.Role)` | Static roles added to, or replacing, `DefaultRoles()` | owner, admin, member |
| `organization.WithAuthorizer(a)` | Decides every permission (`Authorizer`: `Authorize(ctx, AccessRequest) (bool, error)`; any error refuses): each operation's check, `has-permission`, `Can`, `RequirePermission`, the grant check of a dynamic role and `APIKeyPermission`. Wrap `p.RoleAuthorizer()` to add a rule to the roles. Under a custom authorizer the creator's API-key shortcut is off | `RoleAuthorizer()` |
| `organization.Teams(TeamsConfig{MaxTeams, MaxMembersPerTeam, AllowRemovingAllTeams, NoDefaultTeam, DefaultTeamName})` | Teams inside an organization; a default team with the creator unless `NoDefaultTeam` | off |
| `organization.DynamicRoles(DynamicRolesConfig{MaxRoles})` | Roles created per organization at run time (dynamic access control) | off |
| `organization.Domains(DomainsConfig{Verifier, RecordPrefix, TrustVerifiedEmail, IsPublicDomain, MaxDomains})` | Verified domains: an organization claims an email domain, proves it (a DNS TXT record through the replaceable [`DomainVerifier`](ds:block?id=domainverifier-xyngwy9v), or with `TrustVerifiedEmail` the admin's own verified address at it) and enrolls users whose email there becomes verified, by the domain's [enrollment mode](ds:block?id=enrollmentmode-3c3jpwcb); public mail domains are refused (`IsDefaultPublicDomain` unless replaced); 10 domains per organization (`DefaultMaxDomains`) | off |
| `organization.WithFields(FieldsConfig{Org, Member, Invitation, Team, Role})` | Extra columns per table, each a `Field{Name, Type, Nullable, Default, Required, ServerOnly}`, read and written as a `fields` object; one migration per field | none |
| `organization.WithHooks(Hooks{…})` | Typed Before/After hooks on organizations, members, invitations, teams and team members, inside the operation's transaction; a Before hook may change the row | none |
| `organization.WithHooksFrom(func(a *auth.Auth) Hooks)` | The same hooks, built in `Init` with the `*auth.Auth`, so a hook writes the app's rows through `a.Conn(ctx)` in the operation's transaction; refused together with `WithHooks` | none |

A page built from several components (a switcher, a header with the caller's role, a members list) asks the plugin the same things again; with `auth.WithRequestReadCache()` on the core, the active selection, an organization by id, a role and the caller's list of organizations are read once per request. Role checks inside an operation that writes always read the database. See the [core option](../../docs/concepts/configuration.md).

`Validate` refuses `InviteLimit` with a limit below 1 or a non-positive window (`organization: InviteLimit needs a positive limit and window`), a `CreatorRole` that is not one static role, a `WithRoles` role whose permissions the access control does not declare, a nil access control, a nil authorizer (`auth.ErrNilOption` naming `organization.WithAuthorizer`, as for every option given nil), and a negative `InvitationLimit`, team limit or `MaxRoles`.

## Routes and Go API

Routes are under the mount prefix (`/auth` below). A Query is served as GET with its input in the query string; a Mutation as POST with a JSON body.

| Route | Go method | Requirement | Rate limit |
|---|---|---|---|
| `POST /auth/organization/create` `{name, slug, logo, metadata, keepCurrentActiveOrganization}` | `Create(ctx, CreateRequest)` | SignedIn; `CreateGate` and `MaxOwned` apply; becomes the session's active organization | none |
| `GET /auth/organization/check-slug?slug=` | `CheckSlug(ctx, slug)` | SignedIn | none |
| `GET /auth/organization/list` | `List(ctx)` | SignedIn | none |
| `GET /auth/organization/members?orgId=&page=&limit=&sortBy=&sortDirection=&filterField=&filterOperator=&filterValue=` | `Members(ctx, orgID)`, `ListMembers(ctx, OrgRequest)` | SignedIn, member | none |
| `GET /auth/organization/role?orgId=` | `Role(ctx, orgID)` | SignedIn, member | none |
| `POST /auth/organization/invite` `{orgId, email, role, teamId, resend}` | `Invite(ctx, InviteRequest)` | SignedIn, `invitation:create`; only a creator-role holder invites with that role; `InvitationLimit` | [50](ds:block?id=invitelimit-6wd9gmj5) per [hour](ds:block?id=invitewindow-fhrf25ap) per IP by default (`InviteLimit`) |
| `GET /auth/organization/invites` | `Invites(ctx)` | SignedIn | none |
| `GET /auth/organization/invite?inviteId=` | `Invitation(ctx, inviteID)` | SignedIn, verified invited address | none |
| `POST /auth/organization/accept` `{inviteId}` | `Accept(ctx, inviteID)` | SignedIn, verified invited address; `MaxMembers` applies | none |
| `POST /auth/organization/remove-member` `{orgId, userId}`, `{orgId, email}` or `{orgId, kind, identifier}` | `RemoveMember(ctx, MemberRequest)` | SignedIn; the caller leaving, or `member:delete`; only a creator-role holder removes one | none |
| `POST /auth/organization/add-member` `{orgId, email, role}` | `AddMemberByAddress(ctx, AddByAddressRequest)` returns `AddByAddressResult{Member, Created}` | With `AddByAddress` only. SignedIn, `member:create`; only a creator-role holder adds one | none |
| `POST /auth/organization/set-role` `{orgId, userId, role}` (role a string or an array) | `SetRole(ctx, SetRoleRequest)` | SignedIn, `member:update`; only a creator-role holder grants it or changes a holder | none |
| `GET /auth/organization/get-organization?orgId=` or `?orgSlug=` | `Get(ctx, GetRequest)` | SignedIn, member | none |
| `GET /auth/organization/get-full-organization?orgId=&membersLimit=` | `GetFull(ctx, GetRequest)` | SignedIn, member | none |
| `POST /auth/organization/update` `{orgId, data: {name, slug, logo, metadata}}` | `Update(ctx, UpdateRequest)` | SignedIn, `organization:update` | none |
| `POST /auth/organization/delete` `{orgId}`, `{orgId, confirmName}` under `ConfirmDeleteWithName` | `Delete(ctx, orgID)`, `DeleteReport(ctx, orgID)`, `DeleteConfirmed(ctx, orgID, name)` | SignedIn, `organization:delete` | none |
| `POST /auth/organization/set-active` `{orgId}` or `{orgSlug}`, `{}` to clear | `SetActive(ctx, SetActiveRequest)` | SignedIn, member, a session (not an API key) | none |
| `GET /auth/organization/active` | `Active(ctx)` | SignedIn | none |
| `POST /auth/organization/reject-invitation` `{inviteId}` | `Reject(ctx, inviteID)` | SignedIn, verified invited address | none |
| `POST /auth/organization/cancel-invitation` `{inviteId}` | `Cancel(ctx, inviteID)` | SignedIn, `invitation:cancel` | none |
| `GET /auth/organization/list-invitations?orgId=` | `ListInvitations(ctx, orgID)` | SignedIn, member | none |
| `POST /auth/organization/has-permission` `{orgId, permissions, connector}` | `HasPermission(ctx, PermissionRequest)` | SignedIn, member | none |
| `POST /auth/organization/create-team`, `GET list-teams`, `POST update-team`, `POST remove-team`, `POST set-active-team`, `GET list-user-teams`, `GET list-team-members`, `POST add-team-member`, `POST remove-team-member` | `CreateTeam`, `ListTeams`, `UpdateTeam`, `RemoveTeam`, `SetActiveTeam`, `ListUserTeams`, `ListTeamMembers`, `AddTeamMember`, `RemoveTeamMember` | With `Teams` only; `team:create`, `team:update`, `team:delete` as the guide lists | none |
| `POST /auth/organization/create-role`, `POST update-role`, `POST delete-role`, `GET get-role`, `GET list-roles` | `CreateRole`, `UpdateRole`, `DeleteRole`, `GetRole`, `ListRoles` | With `DynamicRoles` only; `ac:create`, `ac:update`, `ac:delete`, `ac:read` | none |
| `POST /auth/organization/add-domain` `{orgId, domain, enrollmentMode, role}`, `GET list-domains?orgId=`, `POST verify-domain` `{domainId}`, `POST update-domain` `{domainId, enrollmentMode, role}`, `POST remove-domain` `{domainId}` | `AddDomain`, `ListDomains`, `VerifyDomain`, `UpdateDomain`, `RemoveDomain` | With `Domains` only; list needs membership, the rest `organization:update`; a domain never grants the creator role | `verify-domain`: 10 per minute per client address (`DefaultVerifyLimit`, `DefaultVerifyWindow`) |
| `GET /auth/organization/domain-suggestions`, `POST accept-suggestion` `{domainId}`, `GET list-membership-requests?orgId=`, `POST approve-membership-request` `{requestId}`, `POST reject-membership-request` `{requestId}` | `DomainSuggestions`, `AcceptSuggestion`, `ListMembershipRequests`, `ApproveMembershipRequest`, `RejectMembershipRequest` | With `Domains` only; suggestions are the caller's own verified emails; requests need `member:create`, and approval checks again that the domain and the requester's address are still verified | none |

Every operation that takes `orgId` uses the session's active organization when it is left out, and answers `organization.no_active` when there is none.

`invite` with `resend: true`, when the address already holds a pending invitation to the organization, mails that invitation again with a fresh expiry instead of creating another (also one that expired unaccepted and was not swept yet, which then counts toward `InvitationLimit` again): it keeps its id, role and team, the caller needs `invitation:create` and, for an invitation carrying the creator role, that role; with nothing pending it is an ordinary invite. `members` filters with `filterField`, `filterOperator` and `filterValue`: on `role`, `userId` and `name` the operators `eq`, `ne`, `in`, `not_in` (comma-separated values), `contains`, `starts_with` and `ends_with`, all case-sensitive on every engine (GLOB on SQLite, whose LIKE ignores case) with `%` and `_` taken as text; on `joinedAt` (or `createdAt`, the same column) an RFC 3339 instant with `eq`, `ne`, `lt`, `lte`, `gt` and `gte`. `lt`/`gt` on text are `organization.bad_query`, because the order of two names depends on each engine's collation. `list-team-members` without `teamId` lists the session's active team (`organization.no_active_team` when there is none).

`check-slug` answers `{slug, available}` with the normalized slug; a slug outside `SlugPattern` or `SlugRule`, a reserved one and a former slug are not available. `members` pages like the admin list: `limit` defaults to 50 (`DefaultMembersPage`) and is clamped to 200 (`MaxMembersPage`); the result carries `total`, `page` and `limit`. Each member is `{user: {id, name, image}, role, joinedAt, fields}`; under `MemberEmails` it also carries `email`, the member's primary email address (else their earliest email identity, verified or not; omitted for a member with none), so a members page shows addresses without looking them up. `remove-member` by `email` resolves a verified address; an unknown or unverified one is `organization.not_member`, like an unknown id.

`remove-member` answers `{ok, userDeleted}` and `delete` answers `{ok, usersDeleted}`; the two extra keys appear only when `UsersNeedMembership` deleted someone. From Go, `RemoveMemberReport(ctx, MemberRequest)` and `DeleteReport(ctx, orgID)` return them (`RemoveResult`, `DeleteResult`); `RemoveMember` and `Delete` return only the error, as before.

`EnsureOwners(ctx, EnsureOwnersRequest{Emails, OrgName, OrgSlug})`, with `FirstOwners`, is Go only and for the app's start: each address that is not a user becomes one and joins the oldest organization with the creator role; with no organization, one is created (`OrgName`, and `OrgSlug` or `SlugOf(OrgName)`). An address that is a user already is left alone, one brought in before whose user is gone is not made again (`EnsureOwnersResult.NotPutBack`), and each person made is recorded in the audit log as `organization.ensure-owner` (`EndpointEnsureOwner`, type `EventTypeFirstOwner`). `SlugOf(name)` is the slug a name gives, `""` when it gives none.

Operation ids are the `Endpoint*` constants (`organization.create` and so on). From Go, with no transport:

| Function | Use |
|---|---|
| `(*Plugin).RoleOf(ctx, orgID, userID)` | The user's role, or `ErrNotMember` |
| `(*Plugin).Can(ctx, orgID, userID, access.Request, connector)` | Whether the authorizer (the user's roles by default) allows the request, or `ErrNotMember` |
| `(*Plugin).RequirePermission(orgID func(*http.Request) string, access.Request)` | Middleware like `RequireRole`, by permission |
| `(*Plugin).ActiveOrgID(ctx)` | The request's active organization |
| `(*Plugin).AddMemberWith(ctx, AddMemberRequest{OrgID, UserID, Role, Fields})` | `AddMember` with member fields |
| `(*Plugin).CreateFor(ctx, userID, CreateRequest)` | Creates an organization owned by userID from trusted code (a seed, an import); `CreateGate` and `MaxOwned` do not apply, the slug rules do |
| `(*Plugin).AddMember(ctx, orgID, userID, role)` | Adds a member without an invitation; an existing member keeps their role; `MaxMembers` applies |
| `(*Plugin).RequireRole(orgID func(*http.Request) string, role)` | Middleware, shown above. A built-in role is compared by rank (`Role.AtLeast`); a custom role must be held itself (since v0.1.17: before, a custom role ranked 0 and so admitted every member). For "any member" pass `RoleMember`; to admit whoever holds a permission, `RequirePermission` |
| `(*Plugin).Sweep(ctx, cutoff)` | Deletes invitations that expired unaccepted before cutoff (accepted ones stay) and the active selections of expired sessions. Run by `auth sweep` |
| `(*Plugin).ListAll(ctx, AllOrgsRequest{Page, Limit, Search})` | Every organization of the app, newest first, with `MemberCount`, paged like the members list; `Search` matches inside the slug |
| [`(*Plugin).FirstOrg(ctx)`](ds:block?id=organization-firstorg-7k3wq9dn) | The app's first organization: the oldest, which `EnsureOwners` brings the first owners into; `ErrNotMember` when there is none. For trusted code that acts on "the" organization of an app made for one company |
| `(*Plugin).UserOrgsFor(ctx, userIDs...)` | The organizations of each of several users with their role in each (`map[string][]OrgWithRole`, each list ordered by name), in one query, for a page of users on an operator's admin screen; a user in none or an unknown id is absent, no ids give an empty map, more than `MaxMembersPage` distinct ids is `ErrBadQuery`. A platform call like the ones below: no session or membership check, so call it behind the app's own admin gate |
| `(*Plugin).MarkDomainVerified(ctx, domainID)` | Verifies a domain from trusted code with no proof, for an operator who checked ownership another way; never a route. Another organization's verified domain is still `organization.domain_taken` |
| `NormalizeDomain(raw)`, `EmailDomain(addr)`, `DNSVerifier{Resolver}`, `IsDefaultPublicDomain(d)` | The domain rules behind the operations, for an app's own screens or a verifier that wraps the DNS one |
| `(*Plugin).GetFor`, `UpdateFor`, `DeleteFor`, `MembersFor`, `SetRoleFor`, `RemoveMemberFor`, `InvitationsFor`, `CancelFor` | The platform API: the same operations on any organization, for an operator's admin screen (a dashboard organization overview). No session or membership is checked, so call them behind the app's own admin gate (for example the admin plugin's `IsAdmin`); the slug rules, the last-owner rule (`ErrLastOwner`) and every hook still apply, and each runs in one transaction. They are Go calls, so they bypass the operation pipeline and its audit record, as `CreateFor` and `AddMember` do |
| `MembersQuery`, `MembersPageQuery`, `PendingInvitesQuery`, `MembershipQuery` | The typed statements behind the operations, for an app's own queries |
| `UserJoin(orgID)` + `UserBindings(&UserMembership{})` | Adds one organization's membership to a composite user query (LEFT join; `IsMember()` is false for a non-member) |

Built-in roles, most privileged first: [`RoleOwner`](ds:block?id=roleowner-szv8n5ye), [`RoleAdmin`](ds:block?id=roleadmin-cghbz3fj), [`RoleMember`](ds:block?id=rolemember-k755wabe) (`RoleValues`), with these permissions (`DefaultStatements`, `DefaultRoles()`; resources `organization`, `member`, `invitation`, `team`, `ac`). A stored role may hold several, comma-joined (`Role.Parts`, `Role.Has`, `JoinRoles`); a member passes a check when any one of their roles does. `Role.AtLeast(need)` compares the built-in ranks and requires a custom role itself (a custom role ranks 0); `RequireRole` uses it. A member gives only roles within their own permissions (`AllowGrantingStrongerRoles()` lifts this).

## Tables and columns

| Table (alias) | Columns | Keys |
|---|---|---|
| `auth_orgs` (`og`) | `id`, `slug`, `name`, `created_at`, `logo`, `metadata` | `id` primary key, `slug` unique |
| `auth_org_members` (`om`) | `org_id`, `user_id`, `role`, `joined_at`, and `last_active_at` (nullable) with `RestoreActiveOnSignIn` | primary key (`org_id`, `user_id`); no foreign keys: `a.DeleteUser` removes a user's memberships (`UserTables`), and removing a member is the plugin's own operation |
| `auth_org_invites` (`oi`) | `id`, `org_id`, `email` (the address of an email invitation, `""` for another kind), `identifier_kind`, `identifier` (every invitation's kind and normalized value), `role`, `invited_by`, `expires_at`, `accepted_at`, `created_at`, `status`, `team_id` | `id` primary key; no foreign keys |
| `auth_org_actives` (`oa`) | `session_id`, `user_id`, `org_id`, `team_id`, `expires_at` | `session_id` primary key, index on `user_id`; a user table (`a.DeleteUser`), cleared at sign-out (`auth.SessionLifecycle`) and by `Sweep` |
| `auth_org_teams` (`ot`), with `Teams` | `id`, `org_id`, `name`, `created_at`, `updated_at` | `id` primary key |
| `auth_org_team_members` (`otm`), with `Teams` | `team_id`, `user_id`, `created_at` | primary key (`team_id`, `user_id`); a user table |
| `auth_org_roles` (`orl`), with `DynamicRoles` | `id`, `org_id`, `role`, `permission` (JSON), `created_at`, `updated_at` | `id` primary key, unique (`org_id`, `role`) |
| `auth_org_domains` (`odm`), with `Domains` | `id`, `org_id`, `domain`, `verified_domain` (NULL until proved), `enrollment`, `role`, `token`, `created_by`, `verified_at`, `created_at` | `id` primary key, unique (`org_id`, `domain`), `verified_domain` unique: many organizations may claim a domain, only the first to prove it owns it |
| `auth_org_domain_requests` (`odr`), with `Domains` | `id`, `org_id`, `user_id`, `domain_id`, `status` (`pending`, `approved`, `rejected`), `created_at`, `decided_at`, `decided_by` | `id` primary key, unique (`org_id`, `user_id`); a user table |
| `auth_org_first_owners` (`ofo`), with `FirstOwners` | `address` (the normalized email address), `first_user_id` (the user it belonged to when recorded, not kept in step), `brought_in_at` | `address` primary key; not a user table on purpose: the row must outlive the person's user, which is what keeps `EnsureOwners` from making them again |
| `auth_org_former_slugs` (`ofs`), with `KeepFormerSlugs` | `slug` (a former slug), `org_id` (the organization renamed away from it), `retired_at` | `slug` primary key, index on `org_id`; removed with its organization |

The plugin also reads `auth_identities` under the alias `oid` to match invitations to verified addresses. Migrations, on Postgres, MySQL and SQLite: `0001_organization` (the first three tables), `0002_organization_fields` (logo, metadata, status, team), `0003_organization_active`, `0004_organization_teams` and `0005_organization_roles` when their option is on, so turning one on later migrates then, and `0006_organization_invite_identifier` (the invitation's kind and identifier, filled from `email` for existing rows). `0008_organization_first_owners` creates the record of first owners when `FirstOwners` is on, and `0009_organization_former_slugs` the record of former slugs when `KeepFormerSlugs` is on. Table names follow `auth.RenameTable` and `auth.WithTablePrefix`. Typed columns (`OrgID`, `MemberRole`, `InviteEmail`, …) and the `Col*` name constants are exported for joins. The plugin's tables are not in the stability contract (`stability_test.go` covers only `auth_users`, `auth_identities` and `auth_sessions`), so treat their columns as stable only by convention within a version.

A slug is 2 to 48 lowercase letters, digits and dashes, not starting with a dash (`SlugPattern`), and is lowercased before it is checked. `SlugRule` narrows it, `ReservedSlugs` takes words out, and `KeepFormerSlugs` keeps a renamed organization's old slugs for it.

## Errors

| Error variable | Code | HTTP | When |
|---|---|---|---|
| `ErrNotMember` | `organization.not_member` | 404 | The caller (or the target) is not a member; 404 so a stranger cannot tell the organization exists |
| `ErrForbidden` | `organization.forbidden` | 403 | The caller's role is too low |
| `ErrSlugTaken` | `organization.slug_taken` | 409 | Another organization has the slug, or, with `KeepFormerSlugs`, had it before a rename |
| `ErrSlugReserved` | `organization.slug_reserved` | 409 | With `ReservedSlugs`: the slug is one of the reserved words |
| `ErrBadSlug` | `organization.bad_slug` | 400 | The slug does not match `SlugPattern`, or the app's `SlugRule` refuses it |
| `ErrNameRequired` | `organization.name_required` | 400 | The organization name is empty or only whitespace once trimmed, on create or update |
| `ErrTeamNameRequired` | `organization.team_name_required` | 400 | A team name is empty or only whitespace once trimmed, on create-team, update-team or the default team |
| `ErrBadRole` | `organization.bad_role` | 400 | The role is not one of `RoleValues` |
| `ErrLastOwner` | `organization.last_owner` | 409 | Removing or demoting the only owner |
| `ErrInviteInvalid` | `organization.invite_invalid` | 404 | Unknown, expired, already accepted, or not addressed to a verified address of the caller |
| `ErrCreateForbidden` | `organization.create_forbidden` | 403 | The `CreateGate` refused the caller |
| `ErrLimitReached` | `organization.limit_reached` | 409 | The caller already owns `MaxOwned` organizations |
| `ErrMembersLimit` | `organization.members_limit` | 409 | The organization already has `MaxMembers` members |
| `ErrNoActiveOrg` | `organization.no_active` | 400 | No `orgId` and no active organization |
| `ErrAlreadyMember` | `organization.already_member` | 409 | With `RejectExistingMembers`; and `add-member` of someone who is a member already |
| `ErrOwnersOnly` | `organization.owners_only` | 403 | With `PreciseRefusals`: a caller without the creator role changes or removes a holder of it, or grants it, in `remove-member`, `set-role` or `add-member`. Also the `locked` code of `MemberActions` |
| `ErrRoleAboveYours` | `organization.role_above_yours` | 403 | With `PreciseRefusals`: the role given in `set-role`, `invite`, `add-member`, a domain's enrollment role or a membership request's approval holds a permission the caller's own role lacks (without the option: `organization.forbidden`) |
| `ErrMembersRole` | `organization.members_role` | 403 | With `PreciseRefusals`: the caller's role lacks the member permission the operation needs |
| `ErrMemberGone` | `organization.member_gone` | 404 | With `PreciseRefusals`: the person named in `remove-member` or `set-role` is not a member; the caller is |
| `ErrOrgGone` | `organization.gone` | 409 | Another request deleted the organization while this one was adding a member to it, or deleting it too; nothing was written. An accept in the same moment answers `organization.invite_invalid`, since the invitation went with the organization |
| `ErrConfirmName` | `organization.confirm_name` | 400 | With `ConfirmDeleteWithName`: `delete` without `confirmName`, or with one that is not the organization's name exactly |
| `ErrFirstOwnersOff` | none (a Go error) | | `EnsureOwners` without `FirstOwners` |
| `ErrFormerSlugsOff` | none (a Go error) | | `FormerSlugOwner` or `FormerSlugs` without `KeepFormerSlugs` |
| `ErrInvitationLimit` | `organization.invitation_limit` | 409 | `InvitationLimit` pending invitations |
| `ErrBadMetadata` | `organization.bad_metadata` | 400 | Metadata not a JSON object, or over `MaxMetadataSize` |
| `ErrBadQuery` | `organization.bad_query` | 400 | An unsupported members sort or filter |
| `ErrTeamNotFound` | `organization.team_not_found` | 404 | Unknown team, or one of an organization the caller is not in |
| `ErrTeamsLimit`, `ErrTeamMembersLimit`, `ErrLastTeam` | `organization.teams_limit`, `organization.team_members_limit`, `organization.last_team` | 409 | Team limits |
| `ErrRoleNotFound` | `organization.role_not_found` | 404 | Unknown dynamic role |
| `ErrRoleTaken`, `ErrRolesLimit`, `ErrRoleInUse` | `organization.role_taken`, `organization.roles_limit`, `organization.role_in_use` | 409 | Dynamic role name in use, `MaxRoles`, or held by members |
| `ErrBadConnector` | `organization.bad_connector` | 400 | has-permission with a `connector` other than `AND` or `OR` |
| `ErrBadPermission` | `organization.bad_permission` | 400 | A permission outside the statements, or one the caller does not hold |
| `ErrPredefinedRole` | `organization.predefined_role` | 400 | `delete-role` or `update-role` naming a configured role (owner, admin, member, `WithRoles`) |
| `ErrNoActiveTeam` | `organization.no_active_team` | 400 | `list-team-members` with no `teamId` and no active team |
| `ErrAlreadyInvited` | `organization.already_invited` | 409 | With `RefuseRepeatInvites`, the address already holds a pending invitation |
| `ErrInviteAddress` | `organization.invite_address` | 400 | An invitee or member named by both `email` and `identifier`, or by a kind `InviteBy` does not allow |
| `ErrDomainNotFound` | `organization.domain_not_found` | 404 | Unknown domain, or one of an organization the caller is not in |
| `ErrBadDomain` | `organization.bad_domain` | 400 | Not a domain name of two or more labels (`NormalizeDomain`) |
| `ErrPublicDomain` | `organization.public_domain` | 400 | A public mail domain (`DomainsConfig.IsPublicDomain`) |
| `ErrDomainTaken` | `organization.domain_taken` | 409 | Another organization proved the domain, or this one added it already |
| `ErrDomainsLimit` | `organization.domains_limit` | 409 | `MaxDomains` domains |
| `ErrDomainNotVerified` | `organization.domain_not_verified` | 409 | `verify-domain` found no matching TXT record yet |
| `ErrDomainCheckFailed` | `organization.domain_check_failed` | 503 | The verifier could not look (a DNS outage) |
| `ErrBadEnrollment` | `organization.bad_enrollment` | 400 | An enrollment mode outside `EnrollmentModeValues` |
| `ErrDomainRole` | `organization.domain_role` | 400 | A domain given the creator role |
| `ErrRequestInvalid` | `organization.request_invalid` | 404 | A suggestion or membership request that is unknown, not the caller's, decided, or whose domain or address is no longer verified |

### Conditions that share a code

Several distinct conditions answer with one code. Each such case is one of three folds, each on purpose:

| Fold | Conditions | Here | Why |
|---|---|---|---|
| A stranger cannot tell what exists | An unknown organization, an unknown member, a user who is not a member, a caller who is not a member or may not access the organization | `organization.not_member` (404) | An unknown organization and one the caller may not see answer alike, so a guessed id reveals nothing |
| | An unknown invitation, one addressed to someone else, one that waits for the invitee to verify their address, and one expired, accepted, rejected or canceled | `organization.invite_invalid` (404) | Telling the holder of a guessed id that it is addressed to someone else, or still waits for a verification, confirms that the invitation and its address exist |
| | An unknown or invalid team id, the members of a team the caller may not read, and a team the caller is not in on `set-active-team` | `organization.team_not_found` (404) | A team of another organization answers like an unknown one; `remove-team-member` of someone not in the team answers `organization.not_member` |
| One code per kind, the action is the route | A role too low for the action, whatever the action (update or delete the organization, invite, cancel, delete or update a member, create, update or delete a team or team member, create, read, list, get, update or delete a role, invite with this role) | `organization.forbidden` (403) | The client knows which route it called; the code says the role is too low |
| Same meaning, one name | An existing organization and a taken slug; the only owner leaving and an organization left without an owner; creating a role outside an organization and having no active organization | `organization.slug_taken`, `organization.last_owner`, `organization.no_active` | Each pair is one condition |

A missing access control is a configuration error, refused by `Validate` at start-up instead of on a request. An invitation whose inviter has since left the organization stays valid: it can be accepted, so it is shown as one.

## Security notes

Joining at sign-in (`JoinOnSignIn`) changes when an invitation is accepted, never who may accept it: the match is `accept`'s own, a VERIFIED identity of the same kind and value as the invitation, so typing an invited address into a sign-up joins nothing. An app that invites by a kind must keep that kind's verification on. The invitee no longer chooses: every pending invitation addressed to them is accepted at their next sign-in, so use `accept` and `reject-invitation` instead where joining must be the invitee's decision. An address verified while already signed in joins at the next sign-in; `accept` works in between.

| Property | Pinned by |
|---|---|
| An invitation is accepted only by a user who has VERIFIED the invited address; typing the address into an account is not enough | `TestOrganization_InviteNeedsAVerifiedAddress`, `TestPendingInvitesQuery_RequiresVerifiedIdentity` |
| The address match is exact on normalized values, with no `lower()` in SQL | `TestPendingInvitesQuery_RequiresVerifiedIdentity` |
| An invitation to another kind (`InviteBy`) matches only a verified identity of that same kind and value | `TestPendingInvitesQuery_RequiresVerifiedIdentity`, `TestOrgAddress_PhoneOnlyAppInvitesByPhone` |
| An `InviteBy` kind whose plugin cannot deliver is refused at `auth.New` with `auth.ErrNoDeliverer`; a delivering kind beside it wires | `TestValidate_InviteKindMustDeliver` |
| An invitation cannot be accepted twice, including by two concurrent requests | `TestOrganization_RolesAndRemoval`, `TestOrgCov_ConcurrentAcceptLosesTheRace` |
| Accepting an invitation as an existing member does not change their role | `TestOrgCov_AcceptingAsAMemberKeepsTheRole` |
| An admin cannot invite above their own role or remove an owner; only an owner changes roles; the last owner stays | `TestOrgCov_RefusalsAndRoleRules`, `TestOrganization_RolesAndRemoval` |
| A stranger gets 404, not 403, from `RequireRole` and from every operation | `TestMiddleware_ScopeAndRole`, `TestOrgCov_RequireRoleRefusals` |
| With `JoinOnSignIn`, someone invited before they had an account is a member on their first sign-in with the address verified, with the invited role, the accept and member hooks run once and one `organization.accept` audit record naming their session; an unverified address joins nothing; a second sign-in accepts nothing more | `TestOrgJoinOnSignIn_InvitedBeforeSignUp` |
| Without the option a sign-in accepts nothing | `TestOrgJoinOnSignIn_OffByDefault` |
| A sign-in accepts only what `accept` would: not an expired or canceled invitation, not one to an address the user holds unverified | `TestOrgJoinOnSignIn_OnlyWhatAcceptWouldTake` |
| A refusal never refuses the sign-in: a full organization (`MaxMembers`) leaves the invitation pending and the user signed in; a refusal after the writes (an After hook) is undone to the savepoint, the membership and status with it, and the next invitation of the same sign-in is still accepted; an error that is not a refusal fails the sign-in and leaves no membership | `TestOrgJoinOnSignIn_AFullOrganizationNeverRefusesTheSignIn`, `TestOrgJoinOnSignIn_ARefusalAfterTheWritesIsUndone`, `TestOrgJoinOnSignIn_AnErrorThatIsNoRefusalFailsTheSignIn` |
| An impersonation joins nothing, and neither does a session still owing its second factor or a session task; the full session that replaces it does | `TestOrgJoinOnSignIn_NotForASessionThatSignsNobodyIn`, `TestOrgJoinOnSignIn_AfterASessionTask` |
| `JoinOnSignIn` with `WithoutInvitations` stops `auth.New`; every database failure of a sign-in that accepts an invitation fails the sign-in | `TestOrgJoinOnSignIn_RefusedWithoutInvitations`, `TestOrgJoinOnSignIn_EveryDatabaseFailureSurfaces` |
| With `RestoreActiveOnSignIn` a new session starts in the organization the user chose last (by create or set-active, also from a restored session); with none chosen, in their only organization; in nothing with two unchosen or none; never in one they left or that was deleted; an impersonation is not restored and what the admin chooses is not remembered as the user's; the full session after the second factor is restored; an organization joined at the same sign-in (`JoinOnSignIn`) counts; without the option nothing is restored; every database failure fails the sign-in or the set-active | `TestOrgRestoreActive_LastUsedOrganization`, `TestOrgRestoreActive_OnlyOrganization`, `TestOrgRestoreActive_NeverAnOrganizationLeftOrDeleted`, `TestOrgRestoreActive_NotForASessionThatSignsNobodyIn`, `TestOrgRestoreActive_AfterJoinOnSignIn`, `TestOrgRestoreActive_OffByDefault`, `TestOrgRestoreActive_EveryDatabaseFailureSurfaces` |
| A member's email address is in a members result only under `MemberEmails`; without it the JSON has no `email` key | `TestOrg_MemberEmails`, `TestOrg_MemberEmailsOffByDefault` |
| `add-member` exists only with `AddByAddress`; it needs `member:create`, only a creator-role holder adds one, a member already is refused, and a refusal leaves no user behind, not even after the user was made | `TestOrgPeople_AddByAddress`, `TestOrgPeople_AddByAddressRollsBack`, `TestOrgPeople_AddByAddressOff` |
| A person is added by a VERIFIED holder of the address only: an unverified claim is nobody's, and a new user is made | `TestEmail_EnsureUser` |
| What `MemberActions` offers each caller is what the server then allows, and under `PreciseRefusals` each refusal names its rule; without the options the rows carry nothing and the codes are the general ones | `TestOrgPeople_MemberRules`, `TestOrgPeople_MemberActionsEverywhere`, `TestOrgPeople_OffByDefault` |
| The roles `caller` lists for a new member are exactly the roles `invite` and `add-member` then accept from that caller; a way that is off lists none; without `MemberActions` there is no `caller` | `TestOrgPeople_CallerActions` |
| With `UsersNeedMembership` a person's user ends with their last membership and never while they have another, in one transaction; a deleted organization ends its only-members but not the person deleting it; without the option nobody is deleted | `TestOrgPeople_RemovalEndsAccess`, `TestOrgPeople_RemovalIsOneTransaction`, `TestOrgPeople_DeletedOrganizationEndsItsOnlyMembers`, `TestOrgPeople_OffByDefault` |
| Deleting an organization while somebody joins it leaves no membership behind, by every way in (`AddMember`, `AddMemberWith`, `add-member`, `accept`, `JoinOnSignIn`, `EnsureOwners`, domain enrollment, an approved request) and in both orders; neither waits for the other for ever; additions do not wait for each other; locks an app takes in `BeforeAddMember` and `BeforeDeleteOrg` come before the plugin's | `TestOrgDelete_BesideAnAddition`, `TestOrgDelete_AnInvitationBeingAccepted`, `TestOrgDelete_TheAppsLocksComeFirst`, `TestOrgDelete_AdditionsDoNotWaitForEachOther`, `TestOrgDelete_Twice` |
| With `KeepUsers` a person it answers true for keeps their user and sessions when removed from, leaving or losing their last organization, everyone else goes as before; an error of the function refuses the removal and the deletion with nothing changed; without `UsersNeedMembership` it is never asked | `TestOrgPeople_KeepUsers`, `TestOrgPeople_KeepUsersErrorRefuses`, `TestOrgPeople_KeepUsersOnlyWithMembershipRule` |
| Under `ConfirmDeleteWithName` a delete with no name, the wrong case or a space around it is `organization.confirm_name` and removes nothing, a caller without `organization:delete` still gets `organization.forbidden`, the exact name deletes, and `DeleteFor` needs none; without the option `delete` needs no name | `TestOrg_ConfirmDeleteWithName`, `TestOrg_DeleteNeedsNoNameByDefault` |
| A reserved slug is refused by create (HTTP, `Create`, `CreateFor`, `EnsureOwners`), a rename and `check-slug`, after folding; a slug the app's `SlugRule` refuses is `organization.bad_slug` there and from a Before hook; a renamed organization's old slug is refused to everyone else, may be taken back by it, and is released by a delete; without the options none of this happens; every database failure of create, rename, check-slug, delete and the two reads surfaces | `TestOrg_ReservedSlugs`, `TestOrg_ReservedSlugsEnsureOwners`, `TestOrg_SlugRule`, `TestOrg_KeepFormerSlugs`, `TestOrg_SlugOptionsOffByDefault`, `TestOrg_KeepFormerSlugsFaults` |
| `EnsureOwners` never puts back a person removed since, and never makes one twice; a malformed address writes nothing | `TestOrgPeople_EnsureOwners`, `TestOrgPeople_EnsureOwnersSlug` |
| Under `EnsureOwnersLock`, starts at once each succeed and make each address once; the option needs `FirstOwners` | `TestOrgPeople_EnsureOwnersTogether`, `TestOrgPeople_EnsureOwnersLockNeedsFirstOwners` |
| Under `MemberEmails` the audit rows of a removal and a role change name the member by address; without it they name nobody | `TestOrgPeople_AuditNamesTheMember`, `TestOrgPeople_AuditNamesNobodyWithoutMemberEmails` |
| The org id in `UserJoin` is bound, never interpolated | `TestUserJoin_BindsOrgIDRatherThanInterpolating` |
| Every database failure in every operation reaches the caller | `TestOrgCov_EveryDatabaseFailureSurfaces`, `TestR30_FaultSweep` |
| Every operation checks a permission; only a creator-role holder grants or touches that role; a member cannot create a dynamic role stronger than their own | `TestR30_PermissionsAndCustomRoles`, `TestR30_DynamicRoles` |
| A rejected or canceled invitation cannot be accepted; only its addressee rejects it; a stranger canceling learns nothing | `TestR30_InvitationStates` |
| A hook cannot move a row past a check (ids and the invited address are restored); a failing hook leaves nothing behind | `TestR30_Hooks`, `TestR30_EveryHookCanFail` |
| Leaving an organization leaves its teams and drops the active selection; deleting an organization removes every row of it | `TestR30_Teams`, `TestR30_ActiveOrganization`, `TestR30_FieldsGetUpdateDelete` |

| An extra field is written only when declared and of its column's type; a client cannot set a `ServerOnly` one; `Required` is enforced on create | `TestR30_AdditionalFields`, `TestR30_FieldsValidate` |
| A domain enrolls a user only from a VERIFIED email (an identity created verified, or one whose `verified_at` is set), only when the organization has proved the domain, and an enrollment refusal (`MaxMembers`, a hook) never fails the user's own verification | `TestDomains_AutoJoinOnlyAfterVerification` (examples/org-domains), `TestEnroll_IgnoresWhatIsNotAVerifiedEmail` |
| A proved domain belongs to one organization (the unique `verified_domain` decides, for a sequential and a concurrent attempt alike; add-domain also refuses a domain already proved); a claim another organization cannot prove blocks nobody; a member cannot add or remove a domain; public mail domains are refused | `TestDomains_AutoJoinOnlyAfterVerification` |
| A suggestion becomes a membership only through an admin's approval, which checks again that the domain and the address are still verified; a rejected user is not suggested again | `TestDomains_SuggestionAndInvitation`, `TestDomains_RequestDecidedConcurrently`, `TestDomains_ApprovalAfterCreatorRoleChanged` |
| The DNS record is compared in constant time and exactly; a lookup failure is `organization.domain_check_failed`, never a pass | `TestDNSVerifier` |

Limits: an organization's name is not validated beyond trimming. Invitations are addressed by email only. Columns cannot be renamed (tables can, with `auth.RenameTable`). Extra fields are accepted in a `fields` object or as top-level keys beside the built-in ones; a field sent both ways is `auth.field_invalid`, an unknown top-level key `auth.bad_request`; responses carry them in `fields`.

## Example

- Runnable recipe: [`examples/organizations`](../../examples/organizations/) (`go run ./organizations` from `examples/`).
- Verified domains: [`examples/org-domains`](../../examples/org-domains/) (`go run ./org-domains`).
- Invited before the first sign-in, a member at once: [`examples/org-join-on-sign-in`](../../examples/org-join-on-sign-in/) (`go run ./org-join-on-sign-in`).
- API reference: https://pkg.go.dev/github.com/ubgo/auth/plugin/organization
