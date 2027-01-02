# Organizations

You will have workspaces in your app: a user creates an organization, invites colleagues by email, members hold roles that grant permissions, your own routes require a role or a permission, and your own queries join the membership. On top of that, as far as you need it: an active organization per session, invitations that can be rejected and canceled, teams inside an organization, roles your app defines at start-up or each organization creates at run time, and hooks around every change. An invitation can be accepted only by someone who has proved they own the invited address.

## Before you start

- An app with email sign-in, as in [your first app](../start/first-app.md). By default the organization plugin requires the [email plugin](email.md): invitations are addressed to email, and `auth.New` fails without it. A phone-only or username-only app invites by another kind, or adds members only from the server; see [Inviting by phone, or not at all](#inviting-by-phone-or-not-at-all).
- The example is [`examples/organizations`](../../examples/organizations): Alice creates Acme and invites Bob, Bob accepts once his address is verified, and two app pages are guarded by role. `go run ./organizations` in `examples/` serves it on `localhost:8081`; `go test ./organizations` runs it. The transcripts below come from that program.
- Steps 9 and 12 to 14 and inviting by phone are built from a second example, [`examples/org-teams`](../../examples/org-teams): teams, the active organization and team, a role Acme creates for itself, typed hooks, and invitations by email and by text message. `go run ./org-teams` serves it on `localhost:8081`; `go test ./org-teams` runs the whole flow, two users and a phone number included.
- The plugin is its own module (`go get github.com/ubgo/auth/plugin/organization`), because organizations are not authentication: an app with no groups never carries the code, and the plugin can be redesigned (nested levels, app-defined permissions) without touching the core.
- What the plugin owns: `auth_orgs`, `auth_org_members`, `auth_org_invites` and `auth_org_actives` (each session's active organization and team), plus `auth_org_teams` and `auth_org_team_members` with `organization.Teams`, and `auth_org_roles` with `organization.DynamicRoles`. No foreign keys: deleting an organization, a member or a user removes the rows in Go, in one transaction.
- Roles are `owner`, `admin` and `member` out of the box, with default permissions; a role is a set of permission statements from the [access](access.md) module, so an app adds its own roles and resources the same way. A member may hold several roles.

## Step 1 — Wire the plugin

Add `organization.New()` next to the email plugin. The invitation mail needs a page to link to, so either `auth.WithBaseURL` is set (the link is then the base URL plus [`/invitations`](ds:block?id=defaultinvitepage-ffc5fetf)) or `organization.InviteLink` names one.

<!-- ds:block id=newauth-yt5aa3nm -->
**newAuth** · [`examples/organizations/main.go:110-120`](../../examples/organizations/main.go#L110-L120)

```go
func newAuth(db *sql.DB, m email.Mailer) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m), email.Templates(mailTemplates)),
			password.New(),
			organization.New(),
		),
	)
}
```
<!-- /ds:block hash=a62e2d -->

Check: `auth.New` refuses a setup nobody could be invited in. Without the email plugin: `auth: plugin dependency not registered: "organization" requires "email"`. Without a base URL or `InviteLink`: `auth: plugin "organization": organization: invitation links need auth.WithBaseURL or organization.InviteLink`.

## Step 2 — Create an organization

`POST /auth/organization/create` with a name and a slug. The name is trimmed and may not be empty or only whitespace (`400 organization.name_required`). The slug appears in URLs, so it is 2 to 48 lowercase letters, digits and dashes and may not start with a dash; it is lowercased before the check, and it is unique across the deployment. An app can reserve words, add its own rule and keep renamed organizations' old slugs (Step 22). The creator becomes the owner.

```sh
O='Origin: http://localhost:8081'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme","slug":"-Acme"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme","slug":"Acme"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme 2","slug":"acme"}'
```

```json
{"error":{"code":"organization.bad_slug","message":"Use lowercase letters, digits and dashes."}}
{"id":"org_7n2gshuichmdexqwfljzp56x","slug":"acme","name":"Acme","createdAt":"2026-10-01T05:19:20.39302Z"}
{"error":{"code":"organization.slug_taken","message":"This address is already in use."}}
```

From Go: `org.Create(ctx, organization.CreateRequest{Name: "Acme", Slug: "acme"})` returns the `Org`; `ctx` must carry the signed-in request (`a.WithRequest`). `org.List(ctx)` returns the caller's organizations with their role in each:

```sh
curl -s -b alice.txt localhost:8081/auth/organization/list
```

```json
{"orgs":[{"id":"org_7n2gshuichmdexqwfljzp56x","slug":"acme","name":"Acme","createdAt":"2026-10-01T05:19:20.39302Z","role":"owner"}]}
```

## Step 3 — Invite by email

An admin or owner invites an address with a role no higher than their own. The address is normalized and stored, and a mail goes out through the email plugin with purpose [`organization.invite`](ds:block?id=purposeinvite-48v8gjic). Invitations are limited to [50](ds:block?id=invitelimit-6wd9gmj5) per [hour](ds:block?id=invitewindow-fhrf25ap) per client address.

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","email":"Bob@Example.com","role":"member"}'
```

```text
{"ok":true,"addressUnchecked":false}

2026/10/01 10:49:20 mail to=bob@example.com subject="You are invited to join a team"
You were invited to join an organization. Sign in with this address, verify it if you have not, and accept the invitation here:

http://localhost:8081/invitations
```

The example words the mail itself with `email.Templates`; without that, the plugin's own wording goes out ("You are invited to join an organization", with the link at the end):

<!-- ds:block id=mailtemplates-6y8uywp9 -->
**mailTemplates** · [`examples/organizations/main.go:126-131`](../../examples/organizations/main.go#L126-L131)

```go
func mailTemplates(m auth.Message) (subject, text string) {
	if m.Purpose == organization.PurposeInvite {
		return inviteSubject, inviteText + m.Link
	}
	return email.DefaultTemplates(m)
}
```
<!-- /ds:block hash=549868 -->

Every invitation message also carries a typed payload, `m.Data`, an `organization.InvitationData` (type-safe template variables): the invitation id, the invited address and role, the team, the expiry, the organization's id, name, slug and logo, and the inviter's id, name and primary verified address. A template reads it with a type assertion, so a renamed field is a compile error, not an empty line in a mail:

```go
if d, ok := m.Data.(organization.InvitationData); ok {
	return d.InviterName + " invited you to " + d.OrganizationName, "Join as " + string(d.Role) + ":\n\n" + m.Link
}
```

Under `auth.WithDeliveryOutbox` the message is stored as JSON and sent later; the plugin implements `auth.MessageDataDecoder`, so the template still receives an `InvitationData`, never a map.

A role outside `owner`, `admin`, `member` is `400 organization.bad_role`:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","email":"dave@example.com","role":"root"}'
```

```json
{"error":{"code":"organization.bad_role","message":"This role does not exist."}}
```

### Inviting by phone, or not at all

Invitations are addressed by email unless `organization.InviteBy(kinds...)` names other identifier kinds: `organization.InviteBy(phone.KindPhone)` for a phone-only app, `organization.InviteBy(email.KindEmail, phone.KindPhone)` for either. The request then names the invitee as `{"kind":"phone","identifier":"+14155550123","role":"member"}` (the `email` field still works and means kind `email`; `kind` may be left out when only one kind is allowed). The value is normalized by its kind, the invitation is delivered through that kind's plugin (an SMS for phone), and it is accepted only by a user holding a **verified** identity of that kind and value, exactly as for email. Every kind must be registered by an identifier plugin, or `auth.New` fails; the email plugin is required only when email is among the kinds. A kind whose plugin cannot deliver messages (username) fails `auth.New` with `auth.ErrNoDeliverer` (the plugin asks [`auth.Config.CanDeliver`](ds:block?id=core-config-candeliver-3wq8rn5t) at start-up), rather than the first invite. Naming both `email` and `identifier`, or a kind `InviteBy` does not allow, is `400 organization.invite_address`. Invitations carry `kind` and `identifier` for every kind, and `email` only for an email invitation.

The [`org-teams`](../../examples/org-teams) example invites by either kind. Its `newAuth` is in Step 12; inviting Carol by her number, as she would type it:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H 'Origin: http://localhost:8081' \
  -d '{"kind":"phone","identifier":"+1 (555) 010-0177","role":"member"}'
```

```text
{"ok":true,"addressUnchecked":false}

2026/10/09 08:42:19 sms to=+15550100177
You were invited to join an organization. Sign in with this address, verify it if you have not, and accept the invitation here:

http://localhost:8081/invitations
```

Carol signs up with her email, adds the number (`POST /auth/phone/add`), verifies it with the texted code (`POST /auth/phone/verify`), and only then does `GET /auth/organization/invites` list the invitation, with `"kind":"phone","identifier":"+15550100177"`. Check: `TestOrgTeams_TeamsRolesAndInvites` in `examples/org-teams`.

An app with no mail or SMS service (the email plugin under `email.NoMail()`, Google sign-in only) still adds members with their consent through [`organization.InviteInApp()`](ds:block?id=org-inviteinapp-6qw2nd8k): an invite stores the pending invitation and sends nothing, for any kind, so no `BaseURL`, `InviteLink` or deliverer is needed, and a kind whose plugin cannot deliver (username) may be addressed. The invitee sees it in your app: signed in with that address verified, `GET /auth/organization/invites` lists it and `POST /auth/organization/accept` (or `reject-invitation`) answers it, as in Step 4; a resend only renews the expiry. Tell the inviter so ("they will see it when they sign in"), since no message goes out. Without the option every invitation is sent, which under `email.NoMail()` only fails in the background (`auth: delivery failed` in the log). Checks: `TestOrg_InviteInApp`, `TestOrg_InviteInAppWithAMailer` (integration), `TestValidate_InviteInAppAllowsAnyRegisteredKind`.

An app that adds members only from the server (`org.AddMember`) passes `organization.WithoutInvitations()`: the invitation routes are not mounted, and no identifier plugin, `BaseURL` or `InviteLink` is needed.

## Step 4 — Accept, with a verified address only

Bob signs up with the invited address. His list of invitations, `GET /auth/organization/invites`, is empty until he verifies it, because anyone can type any address at sign-up; the invitation is matched against the identities the user has verified, exactly, on the normalized value.

```sh
curl -s -c bob.txt -X POST localhost:8081/auth/password/sign-up -H "$O" \
  -d '{"identifier":"bob@example.com","password":"correct horse battery staple","name":"Bob"}'
curl -s -b bob.txt localhost:8081/auth/organization/invites
curl -s -b bob.txt -X POST localhost:8081/auth/email/verify -H "$O" -d '{"token":"<token from the mailed link>"}'
curl -s -b bob.txt localhost:8081/auth/organization/invites
```

```json
{"user":{"id":"usr_ruqwnkq3nklnfdhqjrdmtbfd","name":"Bob","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"invites":[]}
{"email":"bob@example.com"}
{"invites":[{"id":"inv_vpe2ps24ob223xsawzo4ranh","orgId":"org_7n2gshuichmdexqwfljzp56x","orgName":"Acme","email":"bob@example.com","role":"member","expiresAt":"2026-10-08T05:19:20.498563Z"}]}
```

Carol, signed in with a different verified address, cannot accept Bob's invitation by its id. Bob accepts once; the second time it is gone:

```sh
curl -s -b carol.txt -X POST localhost:8081/auth/organization/accept -H "$O" -d '{"inviteId":"inv_vpe2ps24ob223xsawzo4ranh"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/accept -H "$O" -d '{"inviteId":"inv_vpe2ps24ob223xsawzo4ranh"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/accept -H "$O" -d '{"inviteId":"inv_vpe2ps24ob223xsawzo4ranh"}'
curl -s -b bob.txt localhost:8081/auth/organization/list
```

```json
{"error":{"code":"organization.invite_invalid","message":"This invitation is not valid any more."}}
{"id":"org_7n2gshuichmdexqwfljzp56x","slug":"acme","name":"Acme","createdAt":"2026-10-01T05:19:20.39302Z"}
{"error":{"code":"organization.invite_invalid","message":"This invitation is not valid any more."}}
{"orgs":[{"id":"org_7n2gshuichmdexqwfljzp56x","slug":"acme","name":"Acme","createdAt":"2026-10-01T05:19:20.39302Z","role":"member"}]}
```

Accepting as someone who is already a member changes nothing: an invitation never promotes or demotes. Invitations expire after [a week](ds:block?id=defaultinvitettl-q2vrh7rg) (`organization.WithInviteTTL` changes it); `auth sweep` deletes expired unaccepted ones through the plugin's `Sweep`, together with the active-organization selections of expired sessions, and accepted ones stay as a record of who invited whom.

<!-- ds:block id=plugin-sweep-3qf5nypp -->
**Plugin.Sweep** · [`plugin/organization/organization.go:3086-3095`](../../plugin/organization/organization.go#L3086-L3095)

```go
func (p *Plugin) Sweep(ctx context.Context, cutoff time.Time) (int64, error) {
	q := sqlb.NewDelete(p.core.Dialect()).From(TableInvite).
		Where(sqlb.Less(InviteExpiresAt, cutoff), sqlb.IsNull(InviteAccepted))
	n, err := p.core.Exec(ctx, q)
	if err != nil {
		return n, err
	}
	m, err := p.core.Exec(ctx, sqlb.NewDelete(p.core.Dialect()).From(TableActive).Where(sqlb.LessEq(ActiveExpiresAt, cutoff)))
	return n + m, err
}
```
<!-- /ds:block hash=2e436f -->

## Step 5 — Roles

Every operation checks a permission, `resource:action`, against the caller's roles; the built-in roles grant these defaults (`organization.DefaultRoles`):

| Role | Permissions | In words |
|---|---|---|
| [`owner`](ds:block?id=roleowner-szv8n5ye) | every statement of `organization.DefaultStatements` | Everything, including deleting the organization. Only an owner may grant the owner role or change or remove an owner, and the last owner can neither leave nor be demoted, even when two owners remove each other at the same moment (the count is a locking read) |
| [`admin`](ds:block?id=roleadmin-cghbz3fj) | `organization:update`, `member:create/update/delete`, `invitation:create/cancel`, `team:create/update/delete`, `ac:create/read/update/delete` | Run the organization except deleting it or touching owners |
| [`member`](ds:block?id=rolemember-k755wabe) | `ac:read` | List members and teams; leave |

Every member may read the organization, its members and its invitations, and leave. A member holding several roles (`"admin,billing"`, or `["admin","billing"]` in JSON) may do what any one of them allows. A member who manages members gives only roles within their own: `set-role`, `invite`, `add-member`, a domain's enrollment role and the approval of a membership request refuse a role holding any permission the caller's role lacks (`organization.forbidden`, or `organization.role_above_yours` under `PreciseRefusals`), the rule `create-role` already applies, so an admin cannot give themself a role an owner made with `organization:delete`. An owner is never limited; `AllowGrantingStrongerRoles()` turns the rule off. `Role.AtLeast` compares the built-in roles by rank, and requires a custom role itself (a custom role ranks 0, so a rank comparison would let every member pass):

<!-- ds:block id=role-atleast-wxmtstyb -->
**Role.AtLeast** · [`plugin/organization/organization.go:260-271`](../../plugin/organization/organization.go#L260-L271)

```go
func (r Role) AtLeast(need Role) bool {
	for _, part := range need.Parts() {
		if slices.Contains(RoleValues, part) {
			if r.Rank() < part.Rank() {
				return false
			}
		} else if !r.Has(part) {
			return false
		}
	}
	return true
}
```
<!-- /ds:block hash=4c417c -->

Alice lists the members; Carol, not a member, gets `404 organization.not_member`, the same answer as for an organization that does not exist; Bob, a member, may not invite:

```sh
curl -s -b alice.txt 'localhost:8081/auth/organization/members?orgId=org_7n2gshuichmdexqwfljzp56x'
curl -s -b carol.txt 'localhost:8081/auth/organization/members?orgId=org_7n2gshuichmdexqwfljzp56x'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","email":"carol@example.com","role":"member"}'
```

```json
{"members":[{"user":{"id":"usr_m3mzjqnkozbyecm67f6evmxp","name":"Alice","image":""},"role":"owner","joinedAt":"2026-10-01T05:19:20.393135Z"},{"user":{"id":"usr_ruqwnkq3nklnfdhqjrdmtbfd","name":"Bob","image":""},"role":"member","joinedAt":"2026-10-01T05:19:24.933532Z"}]}
{"error":{"code":"organization.not_member","message":"Not found."}}
{"error":{"code":"organization.forbidden","message":"Your role does not allow this."}}
```

Alice promotes Bob to admin with `POST /auth/organization/set-role`. He may now invite a member or an admin, but not an owner, and he may change the roles of members and admins but not make anyone an owner:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/set-role -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_ruqwnkq3nklnfdhqjrdmtbfd","role":"admin"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","email":"carol@example.com","role":"owner"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","email":"carol@example.com","role":"admin"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/set-role -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_ruqwnkq3nklnfdhqjrdmtbfd","role":"owner"}'
```

```json
{"ok":true}
{"error":{"code":"organization.forbidden","message":"Your role does not allow this."}}
{"ok":true,"addressUnchecked":false}
{"error":{"code":"organization.forbidden","message":"Your role does not allow this."}}
```

The last owner stays. Alice cannot demote herself or leave while she is the only owner; Bob, an admin, cannot remove her; Bob may leave:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/set-role -H "$O" \
  -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_m3mzjqnkozbyecm67f6evmxp","role":"member"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_m3mzjqnkozbyecm67f6evmxp"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_m3mzjqnkozbyecm67f6evmxp"}'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_7n2gshuichmdexqwfljzp56x","userId":"usr_ruqwnkq3nklnfdhqjrdmtbfd"}'
curl -s -b bob.txt localhost:8081/auth/organization/list
```

```json
{"error":{"code":"organization.last_owner","message":"An organization needs at least one owner."}}
{"error":{"code":"organization.last_owner","message":"An organization needs at least one owner."}}
{"error":{"code":"organization.forbidden","message":"Your role does not allow this."}}
{"ok":true}
{"orgs":[]}
```

From Go: `org.SetRole(ctx, organization.SetRoleRequest{…})`, `org.RemoveMember(ctx, organization.MemberRequest{…})`, and `org.RoleOf(ctx, orgID, userID)` for your own checks, which returns `organization.ErrNotMember` for a non-member.

## Step 6 — Require a role on your own routes

`RequireRole` is middleware for the app's routes. It takes a function that finds the organization in the request (a path value, a header, a subdomain) and the least role allowed, and it must sit inside `authhttp.Middleware`. A stranger gets 404, a lower role 403. A custom role (`WithRoles`, dynamic roles) has no rank: `RequireRole(…, "billing")` admits only members holding `billing`; to admit whoever may do something, use `RequirePermission` (`TestOrganization_RequireRoleCustomRole`):

<!-- ds:block id=plugin-requirerole-nk7tdwhr -->
**Plugin.RequireRole** · [`plugin/organization/organization.go:3106-3121`](../../plugin/organization/organization.go#L3106-L3121)

```go
func (p *Plugin) RequireRole(orgID func(r *http.Request) string, role Role) func(http.Handler) http.Handler {
	return authhttp.RequireFunc(func(r *http.Request) error {
		u, ok := auth.CurrentUser(r.Context())
		if !ok {
			return auth.ErrSignedOut
		}
		have, err := p.RoleOf(r.Context(), orgID(r), u.ID)
		if err != nil {
			return err
		}
		if !have.AtLeast(role) {
			return ErrForbidden
		}
		return nil
	})
}
```
<!-- /ds:block hash=49dbaa -->

The example guards two pages, a dashboard for every member and billing for admins and owners:

<!-- ds:block id=newhandler-kn3pd8s3 -->
**newHandler** · [`examples/organizations/main.go:139-150`](../../examples/organizations/main.go#L139-L150)

```go
func newHandler(a *auth.Auth) (http.Handler, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return nil, err
	}
	mw := authhttp.Middleware(a)
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("GET /orgs/{"+pathOrgParam+"}/dashboard", mw(orgs.RequireRole(orgInPath, organization.RoleMember)(page("dashboard"))))
	mux.Handle("GET /orgs/{"+pathOrgParam+"}/billing", mw(orgs.RequireRole(orgInPath, organization.RoleAdmin)(page("billing"))))
	return mux, nil
}
```
<!-- /ds:block hash=9d26f4 -->

<!-- ds:block id=orginpath-kmt4xuts -->
**orgInPath** · [`examples/organizations/main.go:156`](../../examples/organizations/main.go#L156-L156)

```go
func orgInPath(r *http.Request) string { return r.PathValue(pathOrgParam) }
```
<!-- /ds:block hash=4d387b -->

From the example's own [walkthrough](../../examples/organizations/README.md), Bob as a member and Alice as the owner:

```sh
curl -s -b bob.txt localhost:8081/orgs/org_uthxqr3x3c4pgpfee2v6hs6m/dashboard
curl -s -b bob.txt localhost:8081/orgs/org_uthxqr3x3c4pgpfee2v6hs6m/billing
curl -s -b alice.txt localhost:8081/orgs/org_uthxqr3x3c4pgpfee2v6hs6m/billing
curl -s -b carol.txt localhost:8081/orgs/org_uthxqr3x3c4pgpfee2v6hs6m/dashboard
```

```json
{"page":"dashboard","orgId":"org_uthxqr3x3c4pgpfee2v6hs6m","user":"Bob"}
{"error":{"code":"organization.forbidden","message":"Your role does not allow this."}}
{"page":"billing","orgId":"org_uthxqr3x3c4pgpfee2v6hs6m","user":"Alice"}
{"error":{"code":"organization.not_member","message":"Not found."}}
```

## Step 7 — Your own workspace data

Everything of yours that belongs to a workspace references `auth_orgs.id`, the way a user's rows reference `auth_users.id`; reading and joining the plugin's tables is open to the app, writing them is not (the invariants live in the operations). The typed columns are exported (`organization.OrgID`, `organization.MemberRole`, …), so a query against them is checked at compile time.

To bring one organization's membership into a composite user query, join with `UserJoin` and bind with `UserBindings`. The join is LEFT, so a non-member still comes back, with an empty role and a nil `JoinedAt`:

<!-- ds:block id=userjoin-m9umxmfp -->
**UserJoin** · [`plugin/organization/organization.go:3055-3064`](../../plugin/organization/organization.go#L3055-L3064)

```go
func UserJoin(orgID string) sqlb.Join {
	return sqlb.Join{
		Type:  sqlb.JoinLeft,
		Table: TableMember,
		On: []sqlb.Predicate{
			sqlb.EqExpr(MemberUserID, auth.UserID),
			sqlb.Eq(MemberOrgID, orgID),
		},
	}
}
```
<!-- /ds:block hash=5f6400 -->

<!-- ds:block id=usermembership-2dd9ujgq -->
**UserMembership** · [`plugin/organization/organization.go:3021-3035`](../../plugin/organization/organization.go#L3021-L3035)

```go
type UserMembership struct {
	// Role is the user's role in the organization the join was parameterised
	// with. Empty when they are not a member, because the join is LEFT and the
	// binding coalesces the null away.
	Role Role

	// JoinedAt is nil when they are not a member.
	//
	// A pointer rather than a bare time.Time because this column arrives via a
	// LEFT join and database/sql cannot scan NULL into a time.Time. Coalescing
	// it would mean inventing a fallback timestamp, which is worse than nil: a
	// zero time reads as a real value from 1 January year 1 and will eventually
	// be formatted into someone's interface.
	JoinedAt *time.Time
}
```
<!-- /ds:block hash=7185a9 -->

<!-- ds:block id=userbindings-dcvjmyv7 -->
**UserBindings** · [`plugin/organization/organization.go:3074-3079`](../../plugin/organization/organization.go#L3074-L3079)

```go
func UserBindings(dst *UserMembership) []sqlb.Binding {
	return []sqlb.Binding{
		sqlb.Bind(sqlb.Coalesce(MemberRole, sqlb.Literal[Role]("''")), &dst.Role),
		sqlb.Bind(sqlb.Nullable(MemberJoinedAt), &dst.JoinedAt),
	}
}
```
<!-- /ds:block hash=575f13 -->

The org id is bound as a parameter inside the `ON` clause, never interpolated, so a value from the URL is safe to pass. See [databases](../concepts/databases.md) for the composite user itself.

Writing your own rows is where the transaction matters. An app table keyed by `org_id` (projects, billing, settings) should never disagree with `auth_orgs`: no organization without its first row, no rows left after the organization is deleted. [`examples/org-workspace`](../../examples/org-workspace) keeps a `project` table that way, in two places.

Every organization, created over HTTP or from Go, gets its first project from an `AfterCreateOrg` hook, and `BeforeDeleteOrg` removes the projects. Hooks run inside the operation's transaction, and `a.Conn(ctx)` returns that transaction, so an error in either hook rolls the organization back too. The hooks need the `*auth.Auth`, which does not exist yet when the plugin's options are built, so they are passed with `organization.WithHooksFrom(hooks)`: the plugin calls `hooks(a)` once, when `auth.New` initializes it.

<!-- ds:block id=orgworkspace-hooks-4k8wq2vn -->
**hooks** · [`examples/org-workspace/main.go:159-174`](../../examples/org-workspace/main.go#L159-L174)

```go
func hooks(a *auth.Auth) organization.Hooks {
	return organization.Hooks{
		AfterCreateOrg: func(ctx context.Context, org organization.Org, _ auth.User) error {
			_, err := addProject(ctx, a, org.ID, defaultProject)
			return err
		},
		BeforeDeleteOrg: func(ctx context.Context, org organization.Org) error {
			conn, err := a.Conn(ctx)
			if err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, deleteProjects, org.ID)
			return err
		},
	}
}
```
<!-- /ds:block hash=97a026 -->

When your code creates the organization itself (an import, a sign-up that also creates the company), wrap it in `a.Tx`. `CreateFor` joins the transaction, so a row of yours that cannot be written undoes the organization as well:

<!-- ds:block id=orgworkspace-import-7n3vx5qe -->
**importWorkspace** · [`examples/org-workspace/main.go:219-234`](../../examples/org-workspace/main.go#L219-L234)

```go
func importWorkspace(ctx context.Context, a *auth.Auth, orgs *organization.Plugin, in ImportRequest) (organization.Org, error) {
	var org organization.Org
	err := a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		var err error
		if org, err = orgs.CreateFor(ctx, in.OwnerID, organization.CreateRequest{Name: in.Name, Slug: in.Slug}); err != nil {
			return err
		}
		for _, name := range in.Projects {
			if _, err := addProject(ctx, a, org.ID, name); err != nil {
				return err
			}
		}
		return nil
	})
	return org, err
}
```
<!-- /ds:block hash=49a175 -->

Try it: `go test ./org-workspace` in `examples`. `TestOrgWorkspace_ImportIsAllOrNothing` imports a workspace whose project collides with the default one and finds neither the organization nor any project afterwards; `TestOrgWorkspace_DeleteTakesTheProjects` deletes one organization over HTTP and keeps another's projects. The app's own routes over the table check the request's origin themselves (the library checks it only on its own routes), which the example's README shows with a real run:

```json
{"orgId":"org_jzvh7nimq3wewbk76cqil6bq","projects":[{"id":"prj_kfkjxpw7wg7wxvegd4skpot5","name":"General"}]}
{"error":{"code":"project.name_taken","message":"A project with this name already exists."}}
{"error":{"code":"auth.origin_not_trusted","message":"This request came from a site that is not trusted."}}
```

## Step 8 — Logo, metadata, update and delete

`create` also takes `logo` (a URL) and `metadata` (a JSON object of at most 16 KiB, `organization.MaxMetadataSize`), and both come back on every read of the organization. A member reads one organization with `GET /auth/organization/get-organization?orgId=` (or `orgSlug=`), and a settings page reads everything at once with `GET /auth/organization/get-full-organization`: the organization, its members (`membersLimit`, default 50), its pending invitations and, with teams on, its teams.

`POST /auth/organization/update` with `{orgId, data: {name, slug, logo, metadata}}` needs `organization:update` (owner, admin); a field left out stays, an empty `logo` clears it, and the name and the slug follow the create rules. A `Before` hook's name is held to the same rule. An organization stored with a blank name before this rule existed can still have its other fields changed; its name can only change to a real one. `POST /auth/organization/delete` with `{orgId}` needs `organization:delete` (owner only) and removes the organization with its members, invitations, teams, dynamic roles and every session's selection of it, in one transaction. From Go: `org.Get`, `org.GetFull`, `org.Update`, `org.Delete`.

Where deleting an organization cannot be undone and the page asks the person to type its name first, [`organization.ConfirmDeleteWithName()`](ds:block?id=organization-confirmdeletewithname-4h7rv2pz) makes the API hold that confirmation too, so a script, a stale page or a second tab cannot skip it: `delete` then needs `{orgId, confirmName}`, and a `confirmName` that is missing or not the stored name exactly (compared byte for byte: no trimming, case-sensitive, so `acme` and `Acme ` do not delete `Acme`) is `400 organization.confirm_name` with nothing removed. The check comes after the membership and permission checks, so a caller who may not delete the organization still gets `organization.not_member` or `organization.forbidden`. It covers the operation, which is the route and, from Go, `org.Delete` and `org.DeleteReport` (which send no name, so under the option they are always refused) and `org.DeleteConfirmed(ctx, orgID, name)` for a page rendered in Go. `org.DeleteFor`, the operator's delete with no caller, is not covered. Off by default: `confirmName` is not read.

A deletion and somebody joining at the same moment wait for each other on the organization's row (Postgres and MySQL; SQLite has one writer). If the addition is first, the deletion waits for it and removes its membership too. If the deletion is first, the addition waits for it and answers `409 organization.gone` with nothing written; an accept answers `404 organization.invite_invalid`, a sign-in under `JoinOnSignIn` and a domain enrollment go on without the membership. Of two deletions at once the second answers `organization.gone`. The row is taken after your `BeforeAddMember`, `BeforeAcceptInvitation` and `BeforeDeleteOrg` hooks, so a lock of your own that both sides take there always comes first. Take it in `BeforeDeleteOrg`, not in `AfterDeleteOrg`, which runs with the row already held. A long `AfterDeleteOrg` hook keeps additions to that organization waiting, each with its database connection, so keep slow work out of it (`a.AfterCommit`).

## Step 9 — The active organization

Each session may have an active organization (`activeOrganizationId`). Creating an organization makes it active (send `keepCurrentActiveOrganization: true` to keep the current one); `POST /auth/organization/set-active` with `{orgId}` or `{orgSlug}` switches, for members only, and `{}` clears it. `GET /auth/organization/active` answers `{activeOrganizationId, activeTeamId, organization}`.

Every operation that takes an `orgId` uses the active organization when it is left out, so a frontend that has selected a workspace can call `members`, `invite`, `list-invitations` and the rest without repeating it; with neither, the answer is `400 organization.no_active`. In your own handlers, `org.ActiveOrgID(ctx)` returns it.

The selection lives in `auth_org_actives`, keyed by session id, not as a column of `auth_sessions`, so it works with every [session store](../concepts/sessions.md) (SQL, Redis, memory, stateless). Signing out drops it, a pending second-factor session hands it to the full session, removing a member drops theirs, and `auth sweep` removes the selections of expired sessions. An API-key request has no session and gets `409 auth.session_data_unavailable` from `set-active`.

A new session starts with no active organization, so by default a user who signs in again must pick their workspace again. [`organization.RestoreActiveOnSignIn()`](ds:block?id=organization-restoreactiveonsignin-7mq3vx9k) gives a new session the organization the user chose last: every time a session's active organization is set (set-active, create, set-active-team), the moment is written on the membership (`auth_org_members.last_active_at`, a nullable column declared only with the option), and when a session is created with no selection, the organization of the latest one becomes active; with none recorded, the user's only organization when they belong to exactly one; otherwise nothing. Leaving an organization, being removed or its deletion takes the memory with the membership, so nobody lands in an organization they are no longer in. It runs in the sign-in's transaction, after `JoinOnSignIn` (an organization just joined counts), and skips the sessions that option skips: one owing its second factor or a session task (the full session is restored) and an impersonation, which also records nothing. The team is not restored. Check: `TestOrgRestoreActive_LastUsedOrganization`, `TestOrgRestoreActive_OnlyOrganization`, `TestOrgRestoreActive_NeverAnOrganizationLeftOrDeleted` and `TestOrgRestoreActive_OffByDefault` in the integration suite.

An app route that scopes its own queries to the selection reads it from Go. The example's `/workspace` page answers the active organization and team:

<!-- ds:block id=orgteams-workspace-6t3hs8qe -->
**workspace** · [`examples/org-teams/main.go:181-199`](../../examples/org-teams/main.go#L181-L199)

```go
func workspace(orgs *organization.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		active, err := orgs.Active(r.Context())
		if err != nil {
			authhttp.WriteError(w, err)
			return
		}
		if active.OrgID == nil {
			authhttp.WriteError(w, errNoWorkspace)
			return
		}
		out := workspaceResponse{OrgID: *active.OrgID}
		if active.TeamID != nil {
			out.TeamID = *active.TeamID
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out) // a client that hung up cannot be told
	}
}
```
<!-- /ds:block hash=523e2e -->

Right after Alice creates Acme, it is her active organization:

```sh
curl -s -b alice.txt localhost:8081/auth/organization/active
curl -s -b alice.txt localhost:8081/workspace
```

```json
{"activeOrganizationId":"org_cnovtgatzadaew2d5g6fmd4r","activeTeamId":null,"organization":{"id":"org_cnovtgatzadaew2d5g6fmd4r","slug":"acme","name":"Acme","createdAt":"2026-10-09T03:12:19.801789Z"}}
{"orgId":"org_cnovtgatzadaew2d5g6fmd4r"}
```

Check: `TestOrgTeams_TeamsRolesAndInvites` (the selection after create, and after `set-active-team`).

## Step 10 — Invitation states

An invitation is `pending`, `accepted`, `rejected` or `canceled` (`organization.InviteStatusValues`). The invitee declines with `POST /auth/organization/reject-invitation {inviteId}`, matched through the same verified address as accept. A member with `invitation:cancel` (owner, admin) withdraws one with `POST /auth/organization/cancel-invitation {inviteId}`; a stranger, an unknown id and an invitation that is no longer pending all get `404 organization.invite_invalid`. `GET /auth/organization/list-invitations?orgId=` lists every invitation of the organization, newest first, with its status, inviter and team, for any member.

To send a pending invitation again, invite the same address with `"resend": true`: the invitation keeps its id, role and team, gets a fresh expiry and a new mail, and no second invitation is created. An invitation that expired unaccepted, and that the sweep has not deleted yet, is renewed the same way, so an admin's Resend on an expired row brings that row back rather than adding a second one beside it; renewed, it is live again and counts toward `InvitationLimit` (at the cap the resend is `organization.invitation_limit`). With nothing pending, `resend` is an ordinary invite. To make a plain second invite fail instead of adding another pending invitation, turn on `organization.RefuseRepeatInvites()`; the second invite is then `409 organization.already_invited`.

An organization holds at most 100 pending invitations by default (`organization.InvitationLimit(n)`; `0` is no cap); one more is `409 organization.invitation_limit`. Inviting an existing member is allowed by default and accepting keeps their role; `organization.RejectExistingMembers()` refuses it with `409 organization.already_member`, and refuses `AddMember` of a member too.

## Step 11 — Permissions and your own roles

`POST /auth/organization/has-permission` with `{orgId, permissions: {"member": ["delete"]}, connector}` answers `{"success": true|false}` for the caller; `connector` is `AND` (default) or `OR` across resources; anything else is `400 organization.bad_connector` (and `access.Role.Authorize` denies an unknown connector, so `Can` answers false). On the server, `org.Can(ctx, orgID, userID, access.Request{…}, access.And)` answers the same, and `RequirePermission` guards a route the way `RequireRole` does:

<!-- ds:block id=exampleplugin-requirepermission-ph8srha8 -->
**ExamplePlugin_RequirePermission** · [`plugin/organization/example_test.go:29-38`](../../plugin/organization/example_test.go#L29-L38)

```go
func ExamplePlugin_RequirePermission() {
	orgs := organization.New()
	orgInPath := func(r *http.Request) string { return r.PathValue("org") }
	createProject := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	mux := http.NewServeMux()
	// Inside authhttp.Middleware in a real app.
	mux.Handle("POST /orgs/{org}/projects", orgs.RequirePermission(orgInPath, access.Request{"project": access.All("create")})(createProject))
	fmt.Println("mounted")
	// Output: mounted
}
```
<!-- /ds:block hash=2f3da9 -->

To add resources of your own, build an access control from a copy of `organization.DefaultStatements` plus yours, and roles from it, with the [access](access.md) module:

<!-- ds:block id=examplewithroles-unstje3r -->
**ExampleWithRoles** · [`plugin/organization/example_test.go:14-24`](../../plugin/organization/example_test.go#L14-L24)

```go
func ExampleWithRoles() {
	s := access.Statements{"project": {"create", "share"}}
	for k, v := range organization.DefaultStatements {
		s[k] = v
	}
	ac := access.MustNew(s)
	billing := ac.MustRole(access.Permissions{"project": {"create"}, organization.ResourceInvitation: {organization.ActionCreate}})
	org := organization.New(organization.WithAccessControl(ac), organization.WithRoles(map[organization.Role]access.Role{"billing": billing}))
	fmt.Println(org.Name(), billing.Allows(access.Request{"project": access.All("create")}))
	// Output: organization true
}
```
<!-- /ds:block hash=4bafcc -->

`WithRoles` adds roles and replaces a built-in one given under its name; `auth.New` refuses a role that names a statement the access control does not declare. `organization.CreatorRole(r)` makes the creator `admin`, say, instead of `owner`; it is also the role the owner protections guard. `TestR30_PermissionsAndCustomRoles` in `integration/r30_test.go` runs this setup on all three engines.

**A model other than roles.** Every permission decision above (each operation's check, `has-permission`, `Can`, `RequirePermission`, the grant check of a dynamic role, and plugin/apikey's organization-key question) goes through one `organization.Authorizer`, and `organization.WithAuthorizer(a)` replaces the role check with yours: attributes, a relationship store, a policy engine. It receives an `organization.AccessRequest` (organization, user, the member's role, the `access.Request`, the connector, the operation and the call) and any error refuses. Membership stays the plugin's, so a non-member is refused before it is asked, and roles keep deciding which roles a member may be given and the owner protections. To keep the roles and add a rule, wrap `org.RoleAuthorizer()`. Under a custom authorizer the creator role's all-permissions shortcut for organization API keys is off: the authorizer decides those keys too. [Bring your own authorization](../extending/11-authorization.md) builds one on a relationship store.

## Step 12 — Teams

`organization.Teams(organization.TeamsConfig{…})` turns on teams, sub-groups inside an organization. Every new organization gets a default team named after it, with the creator in it (`NoDefaultTeam` turns that off, `DefaultTeamName` names it).

The [`org-teams`](../../examples/org-teams) example turns on teams, run-time roles, hooks and invitations by email or phone in one place; its limits are named constants of the app:

<!-- ds:block id=orgteams-newauth-4w7nq2xk -->
**newAuth** · [`examples/org-teams/main.go:115-131`](../../examples/org-teams/main.go#L115-L131)

```go
func newAuth(db *sql.DB, m email.Mailer, sms phone.SMSSender, joined func(organization.MemberChange)) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m)),
			phone.New(phone.WithSMS(sms)),
			password.New(),
			organization.New(
				organization.Teams(organization.TeamsConfig{MaxTeams: maxTeams, MaxMembersPerTeam: maxMembersPerTeam}),
				organization.DynamicRoles(organization.DynamicRolesConfig{MaxRoles: maxCustomRoles}),
				organization.InviteBy(email.KindEmail, phone.KindPhone),
				organization.WithHooks(hooks(joined)),
			),
		),
	)
}
```
<!-- /ds:block hash=3d07fb -->

Acme has its default team as soon as it exists, and Alice adds one; `orgId` is left out, so the active organization is used:

```sh
curl -s -b alice.txt localhost:8081/auth/organization/list-teams
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create-team -H 'Origin: http://localhost:8081' -d '{"name":"Design"}'
```

```json
{"teams":[{"id":"team_l4gxddx374afpejp3qxeb3lo","orgId":"org_cnovtgatzadaew2d5g6fmd4r","name":"Acme","createdAt":"2026-10-09T03:12:19.801889Z","updatedAt":"2026-10-09T03:12:19.801889Z","memberCount":1}]}
{"id":"team_y3ckjx5vzmybhohh7ltuyeov","orgId":"org_cnovtgatzadaew2d5g6fmd4r","name":"Design","createdAt":"2026-10-09T03:12:19.83225Z","updatedAt":"2026-10-09T03:12:19.83225Z","memberCount":0}
```


| Route | Needs |
|---|---|
| `POST /auth/organization/create-team {orgId, name}` | `team:create`; at most `MaxTeams` per organization (`409 organization.teams_limit`); the name is trimmed and may not be blank (`400 organization.team_name_required`) |
| `GET /auth/organization/list-teams?orgId=` | membership; each team carries `memberCount` |
| `POST /auth/organization/update-team {teamId, data: {name}}` | `team:update`; the name is trimmed and may not be blank (`400 organization.team_name_required`), as on create-team |
| `POST /auth/organization/remove-team {teamId}` | `team:delete`; the last team stays (`409 organization.last_team`) unless `AllowRemovingAllTeams` |
| `POST /auth/organization/add-team-member {teamId, userId}` | `team:update`; the user must be a member of the organization; at most `MaxMembersPerTeam` (`409 organization.team_members_limit`) |
| `POST /auth/organization/remove-team-member {teamId, userId}` | yourself, or `team:update` |
| `POST /auth/organization/set-active-team {teamId}` | being in the team; it also makes its organization active. `{}` clears the team and keeps the organization |
| `GET /auth/organization/list-user-teams` | signed in: the caller's teams in every organization |
| `GET /auth/organization/list-team-members?teamId=` | membership of the team's organization; without `teamId`, the session's active team (`400 organization.no_active_team` when there is none) |

A team of an organization the caller is not in answers `404 organization.team_not_found`, like an unknown one. An invitation may carry `teamId`, and accepting it joins that team too. Leaving or being removed from the organization removes the member from its teams; deleting a team clears it from the sessions that had it active.

In the example Bob is invited with `"teamId"` set to Design, so accepting puts him in it (`list-user-teams` answers that one team), and Carol chooses Design with `set-active-team`, after which `/workspace` answers both ids. Check: `TestOrgTeams_TeamsRolesAndInvites`.

## Step 13 — Roles created at run time

`organization.DynamicRoles(organization.DynamicRolesConfig{MaxRoles: n})` lets each organization define roles of its own, stored in `auth_org_roles` (dynamic access control):

| Route | Needs |
|---|---|
| `POST /auth/organization/create-role {orgId, role, permission}` | `ac:create`, and holding every permission the role grants: nobody mints a role stronger than their own |
| `POST /auth/organization/update-role {orgId, roleId or roleName, data: {roleName, permission}}` | `ac:update`; renaming only while no member holds the role |
| `POST /auth/organization/delete-role {orgId, roleId or roleName}` | `ac:delete`; refused while a member holds it (`409 organization.role_in_use`) |
| `GET /auth/organization/get-role`, `GET /auth/organization/list-roles` | `ac:read` (every built-in role has it) |

`update-role` and `delete-role` naming a configured role (owner, admin, member, or one from `WithRoles`) answer `400 organization.predefined_role`: those change only with a deploy.

A dynamic role is assigned like any other (`set-role`, `invite`), and its permissions count in every check. Its name may not be a static role's (`409 organization.role_taken`), a permission outside the statements is `400 organization.bad_permission`, and an organization holds at most `MaxRoles` (`409 organization.roles_limit`).

Alice gives Acme a `designer` role that may add and remove team members and nothing else, then invites Bob with it:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create-role -H 'Origin: http://localhost:8081' \
  -d '{"role":"designer","permission":{"team":["update"]}}'
```

```json
{"id":"role_rqhepmdzzbbbiiqqj3pikous","orgId":"org_cnovtgatzadaew2d5g6fmd4r","role":"designer","permission":{"team":["update"]},"createdAt":"2026-10-09T03:12:19.855628Z","updatedAt":"2026-10-09T03:12:19.855628Z"}
```

As a designer Bob adds Carol to Design, and his `create-team` is `403 organization.forbidden`; while he holds the role, `delete-role` is `409 organization.role_in_use`. Check: `TestOrgTeams_TeamsRolesAndInvites` and `TestOrgTeams_ErrorsUndoTheOperation`.

## Step 14 — Hooks

`organization.WithHooks(organization.Hooks{…})` takes organization hooks as typed Go functions: `Before`/`After` for creating, updating and deleting an organization; adding, removing and re-roling a member; creating, accepting, rejecting and canceling an invitation; creating, updating and deleting a team; adding and removing a team member. They run inside the operation's transaction: a `Before` hook may change the row it gets as a pointer (rename the organization, set the invitation's expiry or role) or refuse with an error, and an `After` hook's error rolls the whole operation back. A hook that writes your own rows needs the `*auth.Auth` for `a.Conn(ctx)` (the operation's transaction) or `a.Exec`: pass `organization.WithHooksFrom(func(a *auth.Auth) organization.Hooks {…})` instead, which the plugin calls with it at start-up; `auth.New` refuses both options together. What a hook changes is checked again, and the ids and the invited address are restored, so a hook can shape a row but never move it past a permission check. `auth.OperationHook` still works on every operation id for logging and vetoes.

The example refuses one team name its UI keeps for itself, with an error of its own, and reports every new member:

<!-- ds:block id=orgteams-hooks-8m2kx5vd -->
**hooks** · [`examples/org-teams/main.go:139-152`](../../examples/org-teams/main.go#L139-L152)

```go
func hooks(joined func(organization.MemberChange)) organization.Hooks {
	return organization.Hooks{
		BeforeCreateTeam: func(_ context.Context, team *organization.Team) error {
			if strings.EqualFold(strings.TrimSpace(team.Name), reservedTeamName) {
				return ErrReservedTeamName
			}
			return nil
		},
		AfterAddMember: func(_ context.Context, m organization.MemberChange) error {
			joined(m)
			return nil
		},
	}
}
```
<!-- /ds:block hash=9cabf9 -->

The app's error reaches the client with its own code and status, and the refused team is not created:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create-team -H 'Origin: http://localhost:8081' -d '{"name":"Everyone"}'
```

```json
{"error":{"code":"app.team_name_reserved","message":"That team name is reserved."}}
```

Check: `TestOrgTeams_ErrorsUndoTheOperation` (the refusal leaves one team) and `TestOrgTeams_TeamsRolesAndInvites` (the hook saw Bob join as `designer` and Carol as `member`). Declare the error once at package level with `auth.NewError`, as the example does, so its code is registered once and the client can match it.

## Step 15 — Extra columns on the plugin's tables

`organization.WithFields(organization.FieldsConfig{Org: …, Member: …, Invitation: …, Team: …, Role: …})` adds columns of your own, each an `organization.Field{Name, Type, Nullable, Default, Required, ServerOnly}` with the core's column types (`auth.ColumnText`, `ColumnInt`, `ColumnBool`, `ColumnTimestamp`). Each field is one migration (`0006_field_<table>_<name>`), so declaring one later migrates then; a NOT NULL field needs a constant `Default`.

Requests carry the values in a `fields` object (`{"name":"Acme","slug":"acme","fields":{"seats":12}}`) or as top-level keys beside the request's own (`{"name":"Acme","slug":"acme","seats":12}`; inside `data` for an update), on create and update of an organization, team and dynamic role and on invite. A field sent both ways is `400 auth.field_invalid`, and a top-level key that is no field `400 auth.bad_request`. Every read returns them in `fields`, defaults included. A value must have the column's type (a number for an int, an RFC 3339 string for a timestamp, `null` only for a nullable field) and the name must be declared, or the answer is `400 auth.field_invalid`, which names neither. `Required` refuses a create without the field; `ServerOnly` refuses it from a client, so only Go calls and the `Before` hooks set it (a plan, an external id). Member fields are set from Go with `org.AddMemberWith(ctx, organization.AddMemberRequest{…, Fields})` or by `BeforeAddMember`; a member field cannot be `Required`, because a member joins by an invitation that carries none. `auth.New` refuses a name that is not a plain identifier or shadows a column, an unknown type, a default that is not a constant literal, and team or role fields without `Teams` or `DynamicRoles`. `TestR30_AdditionalFields` runs every table on the three engines.

## Step 16 — Verified domains

`organization.Domains(organization.DomainsConfig{…})` lets an organization claim its email domain (Clerk's verified domains). An admin adds `acme.com`, proves the organization owns it, and picks what happens to anyone whose address at `acme.com` becomes verified:

| `enrollmentMode` | What the user gets |
|---|---|
| `manual_invitation` (default) | Nothing; invite people by hand as before |
| `automatic_invitation` | A pending invitation in `GET /auth/organization/invites`, accepted like any other; no mail is sent, since the user is in the app verifying right now |
| `automatic_suggestion` | The organization in `GET /auth/organization/domain-suggestions`; `accept-suggestion` asks to join, and an admin approves with `approve-membership-request` (or `reject-membership-request`, after which it is not suggested again) |
| `automatic_join` | Membership with the domain's `role` (`member` by default) |

Only a VERIFIED address enrolls: the plugin listens for an email identity being created verified or having its `verified_at` set, so typing `bob@acme.com` into a sign-up form does nothing until Bob clicks the link. Only a PROVED domain enrolls: a claim alone does nothing, so several organizations may claim `acme.com`, and the first to prove it gets it; after that nobody else can add it. A domain never grants the creator role, public mail domains (`gmail.com` and the rest of `organization.DefaultPublicDomains`) are refused, and adding, verifying, changing and removing a domain needs `organization:update`.

The [`org-domains`](../../examples/org-domains) example wires it:

<!-- ds:block id=orgdomains-newauth-njgrxgyy -->
**newAuth** · [`examples/org-domains/main.go:98-111`](../../examples/org-domains/main.go#L98-L111)

```go
func newAuth(db *sql.DB, m email.Mailer, verifier organization.DomainVerifier) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m)),
			password.New(),
			organization.New(organization.Domains(organization.DomainsConfig{
				Verifier:           verifier,
				TrustVerifiedEmail: true,
			})),
		),
	)
}
```
<!-- /ds:block hash=2f8ec2 -->

Proof is a DNS TXT record by default: `add-domain` answers the `recordName` and `recordValue` to publish, and `verify-domain` looks it up (at most 10 times a minute per client address). Replace the check with your own [`DomainVerifier`](ds:block?id=domainverifier-xyngwy9v) (an HTTP file, your registrar's API, a fake in tests); its error answers `503 organization.domain_check_failed`, never a pass. With `TrustVerifiedEmail`, as in the example, an admin who has a verified address at the domain proves it by adding it. That is off by default because it lets any employee with a work address claim the company's domain for an organization they made; DNS needs control of the zone. From Go, `org.MarkDomainVerified(ctx, domainID)` verifies one an operator checked another way.

Alice, with a verified `alice@acme.com`, adds `acme.com` in auto-join mode; `gmail.com` is refused:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/add-domain -H 'Origin: http://localhost:8081' \
  -d '{"orgId":"org_2ms64etgftxzv7ummx3vlsqe","domain":"acme.com","enrollmentMode":"automatic_join","role":"member"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/add-domain -H 'Origin: http://localhost:8081' \
  -d '{"orgId":"org_2ms64etgftxzv7ummx3vlsqe","domain":"gmail.com"}'
```

```json
{"id":"odom_sky2r55agi7eqwzzlxe3jqv2","orgId":"org_2ms64etgftxzv7ummx3vlsqe","domain":"acme.com","enrollmentMode":"automatic_join","role":"member","verified":true,"verifiedAt":"2026-10-13T12:40:09.662605Z","recordName":"_auth-verification.acme.com","recordValue":"auth-domain-verification=svIv7ocaELO3T1vfV7dyC8X6MkHaJ2cZf3YDLfI94CU","createdAt":"2026-10-13T12:40:09.662482Z"}
{"error":{"code":"organization.public_domain","message":"This is a public email domain and cannot belong to an organization."}}
```

Bob signs up with `bob@acme.com`. He is in no organization until he verifies the address, and in Acme right after:

```sh
curl -s -b bob.txt localhost:8081/auth/organization/list
curl -s -b bob.txt -X POST localhost:8081/auth/email/verify -H 'Origin: http://localhost:8081' -d '{"token":"…"}'
curl -s -b bob.txt localhost:8081/auth/organization/list
```

```json
{"orgs":[]}
{"email":"bob@acme.com"}
{"orgs":[{"id":"org_2ms64etgftxzv7ummx3vlsqe","slug":"acme","name":"Acme","createdAt":"2026-10-13T12:40:09.649952Z","role":"member"}]}
```

People who verified an `acme.com` address before the domain was proved are not enrolled retroactively; suggestions are worked out when listed, so they do see those. Enrollment that the organization's own rules refuse (`MaxMembers`, a `BeforeAddMember` hook) is logged and skipped rather than failing the user's verification. Removing a domain drops its pending requests; invitations it created stay until canceled or expired.

## Step 17 — Join at sign-in, with no accept step

Use this when an invitee should simply be in: bob@example.com is invited to Acme before he has an account, and the first time he signs in with that address verified he is a member, without opening an invitations page. `organization.JoinOnSignIn()` accepts a user's pending invitations inside the sign-in itself. It is off by default; an invitation then waits for `accept` (Step 4).

<!-- ds:block id=orgjoin-newauth-7m2qk4xw -->
**newAuth** · [`examples/org-join-on-sign-in/main.go:116-129`](../../examples/org-join-on-sign-in/main.go#L116-L129)

```go
func newAuth(db *sql.DB, m email.Mailer) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m), email.Templates(mailTemplates)),
			magiclink.New(magiclink.SignUp()),
			organization.New(
				organization.JoinOnSignIn(),
				organization.InviteLink(func() string { return baseURL + signInPage }),
			),
		),
	)
}
```
<!-- /ds:block hash=1cf67f -->

Here a mailed link is the sign-in, so an account it creates holds its address verified from the first session. The invitation mail links to the sign-in page: with this option the link only has to bring the invitee to the app, so `InviteLink` may point anywhere a person can sign in. The app's first page finds the membership already there:

<!-- ds:block id=orgjoin-home-3x8wn5qd -->
**home** · [`examples/org-join-on-sign-in/main.go:166-176`](../../examples/org-join-on-sign-in/main.go#L166-L176)

```go
func home(orgs *organization.Plugin) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := orgs.List(r.Context())
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(homeResponse{User: authhttp.MustUser(r).ID, Organizations: list}) // a client that hung up cannot be told
	}
}
```
<!-- /ds:block hash=74c13f -->

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_ueeh2ns7mr4oy3aerf77lnmv","email":"bob@example.com","role":"admin"}'
curl -s -c bob.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"…"}'
curl -s -b bob.txt localhost:8081/home
curl -s -b bob.txt localhost:8081/auth/organization/invites
```

```json
{"ok":true}
{"user":{"id":"usr_5nqjb2yep7cdj6zfzi7bet6o","name":"","image":""},"created":true,"secondFactorRequired":false}
{"user":"usr_5nqjb2yep7cdj6zfzi7bet6o","organizations":[{"id":"org_ueeh2ns7mr4oy3aerf77lnmv","slug":"acme","name":"Acme","createdAt":"2026-12-02T07:50:31.172674Z","role":"admin"}]}
{"invites":[]}
```

What it does, exactly:

- It runs when a session is created for a user, on every sign-in method (a password, a code, a link, a passkey, a provider), in the transaction that creates the session. A sign-in that still owes its second factor, or whose session has a [task](../concepts/session-tasks.md) left, joins nothing yet; the full session that replaces it does. An admin impersonating the user joins nothing.
- It accepts what `accept` would and nothing else: an invitation that is pending, unexpired and addressed to a VERIFIED identity of the user. Each is accepted as `accept` does it: `BeforeAcceptInvitation`, `MaxMembers`, `BeforeAddMember`, `AfterAddMember`, the invitation's team, `AfterAcceptInvitation`, status `accepted`, and an `organization.accept` record in the [audit log](audit.md) with the user as actor when one is registered.
- A refusal never refuses the sign-in. When the organization is full (`409 organization.members_limit` from `accept`) or a hook answers an `*auth.Error`, that invitation is rolled back to how it was, pending, and logged (`organization: join on sign-in skipped`); the user is signed in, the other invitations are still tried, and `accept` gives the reason later. An error that is not a refusal (the database, a hook's plain error) fails the sign-in, as it would fail `accept`.
- An address verified while already signed in (a password sign-up that verifies afterwards) joins at the next sign-in; `invites` and `accept` work in between.
- The invitee no longer chooses. Where joining must be their decision, leave the option off and keep the invitations page.

Check: `auth.New` refuses the option beside `WithoutInvitations` (`organization: JoinOnSignIn accepts invitations, which WithoutInvitations turns off; give one or the other`). `TestOrgJoinOnSignIn_InvitedBeforeSignUp` and its neighbours run each point on the three engines; [`examples/org-join-on-sign-in`](../../examples/org-join-on-sign-in) is the runnable program.

## Step 18 — Add a member by address, with no invitation

Use this in an app installed for one company, where nobody signs up: an owner types bob@example.com on the Members page and Bob is a member at once, and a user if he was not one. No mail is sent and nothing waits to be accepted. [`organization.AddByAddress()`](ds:block?id=organization-addbyaddress-5n8kq3wt) registers the route `POST /auth/organization/add-member`; it is off by default, and without it the route does not exist. The same example wires the four options of the next three steps, and `CheckAddresses` with the address check it is given (below):

<!-- ds:block id=membersonly-neworganizations-5t8kq3wn -->
**newOrganizations** · [`examples/members-only/main.go:155-167`](../../examples/members-only/main.go#L155-L167)

```go
func newOrganizations(check email.AddressCheck) *organization.Plugin {
	return organization.New(
		organization.WithoutInvitations(),
		organization.AddByAddress(),
		organization.CheckAddresses(check),
		organization.MemberEmails(),
		organization.MemberActions(),
		organization.PreciseRefusals(),
		organization.UsersNeedMembership(),
		organization.FirstOwners(),
		organization.EnsureOwnersLock(auth.LockConfig{}),
	)
}
```
<!-- /ds:block hash=91a2cc -->

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/add-member -H "$O" \
  -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","email":"bob@example.com","role":"admin"}'
```

```json
{"member":{"user":{"id":"usr_7awtb6v2es4cukfrp26gjwqc","name":"bob","image":""},"role":"admin","joinedAt":"2026-12-02T11:49:21.995752754Z","email":"bob@example.com","actions":{"roleChoices":["member","owner"],"removable":true}},"created":true}
```

What it does, exactly:

- The caller must be a member holding the `member:create` permission (an owner or an admin, with the built-in roles), and only a holder of the creator role may add one: the rules `invite` follows. A caller who is not a member gets `404 organization.not_member`, as for an organization that does not exist.
- The address is normalized by the email plugin first; a malformed one is `400 auth.identifier_invalid`. A role that does not exist is `400 organization.bad_role`.
- The person is looked up by a VERIFIED email identity. When nobody holds the address verified, a user is made with it as their verified, primary address and the part before the `@` as their name ([`email.EnsureUser`](email.md#step-9--the-address-to-show-and-the-user-behind-an-address)); `created` says so. An address only an unverified identity holds counts as nobody's, as everywhere in the library.
- A person who is a member already is `409 organization.already_member`. `MaxMembers` and the member hooks apply, and a refusal after the user was made (a full organization, a hook) rolls the user back with everything else.
- The [audit log](audit.md) records it as `organization_member_added` with the caller as actor, the new member as subject and the address as identifier; a refused try is recorded as refused, with its code.
- From Go the same operation is `orgs.AddMemberByAddress(ctx, organization.AddByAddressRequest{…})`, called with the request's context so the caller is the signed-in user.
- With [`organization.CheckAddresses(checks...)`](ds:block?id=organization-checkaddresses-3m8wq2kd) the address goes through each check after the caller's permission and before anything is written, here and in `invite`. The example passes [`email.AddressChecker`](email.md#tell-the-person-which-part-they-mistyped-emailaddresschecker) with the public suffix list, so `dsfaf@dsfa.sdfasdascom` is `400 email.address_unreachable`, its error naming the domain ("No email can reach dsfa.sdfasdascom: check the spelling."), a domain with no mail server the same, and `pat@example.com.` `400 email.address_format`. The address is checked whether or not it is a user's already, so the answer tells nothing about accounts; a caller who may not add is refused before any DNS lookup. When DNS does not answer, the person is added and the answer says so: `"addressUnchecked":true` (`AddByAddressResult.AddressUnchecked` from Go), and `invite` answers the same (`InviteResult.AddressUnchecked`, read from Go with `InviteWithResult`; `Invite` still returns only an error), so a page can tell the person "we could not check that this address receives mail; check the spelling". Notes the caller put on `email.WithCheckNotes(ctx)` around the call hear the address too. Off by default.

> **It makes users with a verified address on someone's word.** Whoever can later sign in as that address (a provider that vouches for it, a link mailed to it) is that member. A mistyped address lets a stranger in, and no confirmation mail catches the mistake. Use it where members are trusted to name their colleagues, say so on the form, and keep invitations (Step 3), which the invitee must accept with the address verified, where they are not. It needs the email plugin, and it only makes sense with a sign-in method that signs a person in by a verified address (a mailed link or code, a provider): a person made this way has no password.

Check: `TestOrgPeople_AddByAddress` runs every refusal on the three engines and counts the users before and after; `TestAddMember_MakesAPersonWhoCanSignIn` in [examples/members-only](../../examples/members-only) adds bob over the route and signs him in with a mailed link. `TestOrgAddressCheck_AddMember`, `TestOrgAddressCheck_Invite` and `TestOrgAddressCheck_NoLookupBeforePermission` run the address checks against a table of DNS answers, and `TestAddMember_RefusesAnAddressNoMailCanReach` posts mistyped addresses to the example's route.

## Step 19 — Tell the page what the caller may do to each member

Use this so a Members page offers exactly the actions the server will allow, without the rules copied into the browser. With [`organization.MemberActions()`](ds:block?id=organization-memberactions-2v7wq9km) every member row a signed-in member reads (`members`, `get-full-organization`, and `Members`, `ListMembers` and `GetFull` from Go) carries `actions`. Without it, the default, there is no `actions` key. `MembersFor`, which has no caller, never fills it.

```sh
curl -s -b bob.txt 'localhost:8081/auth/organization/members?orgId=org_72q6bvfcoqrzujcn3jsvllod'
```

```json
{"members":[{"user":{"id":"usr_nabs3cgsfzbdzvrwj5dzsmd7","name":"alice","image":""},"role":"owner","joinedAt":"2026-12-02T11:49:21.537801867Z","email":"alice@example.com","actions":{"roleChoices":[],"removable":false,"locked":"organization.owners_only"}},{"user":{"id":"usr_7awtb6v2es4cukfrp26gjwqc","name":"bob","image":""},"role":"admin","joinedAt":"2026-12-02T11:49:21.995752754Z","email":"bob@example.com","actions":{"roleChoices":["member"],"removable":true}},{"user":{"id":"usr_spdwikmfu6st5wqlumnvaruo","name":"carol","image":""},"role":"member","joinedAt":"2026-12-02T11:49:22.007216392Z","email":"carol@example.com","actions":{"roleChoices":["admin"],"removable":true}}],"total":3,"page":1,"limit":50,"caller":{"inviteRoles":[],"addRoles":["member","admin"]}}
```

| Field | What it says |
|---|---|
| `roleChoices` | The roles the caller may give this member now, the one they hold left out: the built-in roles from least to most privileged, then your own static roles (`WithRoles`) by name. Roles an organization created at run time (Step 13) are not listed |
| `removable` | The caller may remove this member, or leave when the row is their own |
| `locked` | The code of the rule that offers neither: `organization.last_owner` on the last owner's own row, `organization.owners_only` when a caller without the creator role looks at a holder of it. Absent otherwise, also for a caller who manages nobody |

The same results carry one more part, `caller`, for what is not about a row: the roles the caller may give a NEW person. A page reads it to decide whether to show the add or invite form at all, and which roles its menu holds:

```json
"caller":{"inviteRoles":[],"addRoles":["member","admin"]}
```

| Field | What it says |
|---|---|
| `addRoles` | The roles the caller may add a person by address with (Step 18), in `roleChoices`' order. Empty when they may not, and when `AddByAddress` is off |
| `inviteRoles` | The roles the caller may invite with (Step 3). Empty when they may not, and under `WithoutInvitations` |

It is in the answers of `members` and `get-full-organization` (`MembersResult.Caller`, `FullOrg.Caller`; from Go `ListMembers` and `GetFull`), under the same option. Each list is decided by what the operation itself asks: `invite` and `add-member` hand the authorizer one request value each (`invitation:create`, `member:create`), `caller` hands it the same value, and both then apply the creator-role rule per role, so the menu and the server cannot drift. With the built-in roles an owner is offered `member`, `admin`, `owner`, an admin `member`, `admin`, and a member nothing.

They come from the checks `set-role` and `remove-member` make (the `member:update` and `member:delete` permissions through your `Authorizer`, the creator-role rule, the last-owner rule), asked once per page whatever its size. The server still enforces every rule on the change itself: `actions` spares a person a click that would be refused, it grants nothing.

By default the member operations answer `403 organization.forbidden` for every "your role does not allow this" and `404 organization.not_member` for a person who is not a member. [`organization.PreciseRefusals()`](ds:block?id=organization-preciserefusals-8t4nx6qd) makes `remove-member`, `set-role` and `add-member` say which rule refused, so the page can show the right sentence:

| Code | Status | When |
|---|---|---|
| `organization.owners_only` | 403 | A caller without the creator role changes or removes a holder of it, or tries to grant it |
| `organization.role_above_yours` | 403 | The role given holds a permission the caller's own role lacks (set-role, invite, add-member, a domain's role, approving a membership request) |
| `organization.members_role` | 403 | The caller's role does not manage members at all |
| `organization.member_gone` | 404 | The person named is not a member (any more); the caller is |

A caller who is not a member still gets `organization.not_member`, and the last owner still gets `organization.last_owner`. The option is off by default so the codes an existing page is keyed on do not change.

Check: `TestOrgPeople_MemberRules` compares what each row offers with what the server then answers, for an owner, an admin and a member, on the three engines; `TestOrgPeople_CallerActions` tries every role as every caller, by address and by invitation, and finds the server allowing exactly the roles `caller` listed; `TestOrgPeople_OffByDefault` pins the JSON without the key and the unchanged codes; `TestMembersPage_OffersWhatTheServerAllows` in [examples/members-only](../../examples/members-only) reads both over HTTP.

## Step 20 — Users who exist only as members

Use this when being a user means being in an organization: an app for one company, with sign-up closed. There a person removed from their last organization must stop being a user, or they could still sign in to an app that no longer has a place for them. [`organization.UsersNeedMembership()`](ds:block?id=organization-usersneedmembership-6k2mw8vx) deletes the user with the membership. It is off by default: a removed member stays a user.

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" \
  -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","userId":"usr_spdwikmfu6st5wqlumnvaruo"}'
curl -s -b carol.txt localhost:8081/auth/organization/list
```

```json
{"ok":true,"userDeleted":true}
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

What it does, exactly:

- A person removed from an organization, or leaving it, who is then a member of no organization is deleted with [`auth.DeleteUser`](../concepts/sessions.md): their identities, their sessions and every plugin's rows of theirs, in the transaction that removes the membership. Both happen or neither: when a `User` `BeforeDelete` hook refuses the deletion, the removal is refused with it.
- Someone who is still in another organization loses only this one, and keeps their user and their sessions.
- Deleting an organization does the same for every member whose only organization it was, except the signed-in person deleting it, who stays a user with no organization (they just proved they are still there, and they can create another).
- The answers say so: `remove-member` returns `userDeleted`, `delete` returns `usersDeleted` (the ids). From Go, `orgs.RemoveMemberReport(ctx, in)` and `orgs.DeleteReport(ctx, orgID)` return them; `RemoveMember` and `Delete` are unchanged. The platform calls `RemoveMemberFor` and `DeleteFor` follow the same rule.
- A user who was never a member of anything is never touched: only the end of a membership deletes.
- Under `MemberEmails`, the audit rows of `remove-member` and `set-role` carry the member's address as `identifier`, so the log still says who was removed after their user is gone.

Some people are users for another reason than a membership: the app's own operators, who run the whole app and may hold no organization at all. An organization's owner may remove such a person from their organization, but must not delete them from the app. [`organization.KeepUsers`](ds:block?id=organization-keepusers-5r8wq2mz) exempts them: a person the function answers true for stays a user with no organization, sessions included, when their last membership ends, by a removal, by leaving or by the organization's deletion, and the answers leave them out (`userDeleted` false, not in `usersDeleted`). With the admin plugin it is one line:

```go
ad := admin.New(admin.WithoutRoutes(), admin.AdminEmails(operatorEmails...))
orgs := organization.New(organization.UsersNeedMembership(), organization.KeepUsers(ad.IsAdmin))
```

The function runs inside the removal's transaction, once per user the rule would delete, and reads through the context it is given. An error refuses the removal (or the deletion) with that error and changes nothing, so a user is never deleted on a guess. Without `UsersNeedMembership` it is never asked.

> **It deletes accounts.** It is wrong for an app where people sign up for themselves: there a removed member must keep their account. Turn it on only where an organization is the only way to be a user, and tell the person removing someone what it does to them. The removed person can be added again by address (Step 18) and is then a new user.

Check: `TestOrgPeople_RemovalEndsAccess`, `TestOrgPeople_RemovalIsOneTransaction` and `TestOrgPeople_DeletedOrganizationEndsItsOnlyMembers` run each point on the three engines; `TestRemoval_EndsTheUser` in [examples/members-only](../../examples/members-only) removes carol while her browser is open and lets bob leave.

## Step 21 — Bring the first owners in at start

Use this when the first people of an app are configuration: the operator sets `OWNER_EMAILS=alice@example.com` and, with sign-up closed, alice must exist before anyone can sign in. [`organization.FirstOwners()`](ds:block?id=organization-firstowners-3q9tk5nw) turns on [`EnsureOwners`](ds:block?id=organization-ensureowners-4w6kt9nm), a Go-only call for the app's start, and creates the table it needs:

<!-- ds:block id=membersonly-bringownersin-7k4wm2xq -->
**bringOwnersIn** · [`examples/members-only/main.go:233-239`](../../examples/members-only/main.go#L233-L239)

```go
func bringOwnersIn(ctx context.Context, a *auth.Auth, addresses []string) (organization.EnsureOwnersResult, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return organization.EnsureOwnersResult{}, err
	}
	return orgs.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: addresses, OrgName: firstOrgName})
}
```
<!-- /ds:block hash=984fc2 -->

`EnsureOwners` makes each address that is not a user one ([`email.EnsureUser`](email.md#step-9--the-address-to-show-and-the-user-behind-an-address)) and adds them to the app's first organization, the oldest one, with the creator role. When the app has no organization it creates it, named `OrgName`, with the slug `OrgSlug` or, when that is empty, `organization.SlugOf(OrgName)`. It is safe at every start:

| Situation | What happens | In the result |
|---|---|---|
| The address is no user and was never brought in | A user is made and joins the first organization as an owner | `Created`, `Joined` |
| The address is a user already | Left alone, in whatever organizations they are in: a person an owner removed from the first organization is not put back | `Existing` |
| The address was brought in before and its user is gone since | Not made again: a person removed for good stays removed while the setting still names them | `NotPutBack` |
| The address was taken out of the setting | Nothing: the setting adds people, it removes nobody | |

The third row is what the table `auth_org_first_owners` is for: one row per address brought in, which outlives the person's user. An app that brought its owners in with its own code before can copy its record into it (`address`, `first_user_id`, `brought_in_at`); a user who existed before the record did is recorded on the next run without being made or joined. Each person made is written to the [audit log](audit.md), when one is registered, as `organization.ensure-owner` (type `organization_first_owner_added`) with the address and the organization. A malformed address is refused before anything is written, and everything runs in one transaction.

[`organization.SlugOf(name)`](ds:block?id=organization-slugof-7m3xq8vk) is the slug a name gives by the plugin's own rule: `"Acme  Data!"` is `acme-data`. It returns `""` when the name holds no letter or digit, or only one, so your code decides what stands in; it does not check that the slug is free (`check-slug` does).

Two copies of the app that start at the same moment on an empty database can both find nobody and both try to make the same user; without a lock the second fails on the address's unique index with nothing written. [`organization.EnsureOwnersLock(auth.LockConfig{})`](ds:block?id=organization-ensureownerslock-8v2nq5wk) makes `EnsureOwners` serialize itself: its transaction holds a cross-process lock ([`a.LockedTx`](../concepts/migrations-and-maintenance.md#your-own-start-up-work-lockedtx)) under `organization.FirstOwnersLockName`, so the copies take turns and each after the first finds the owners there. The default lock is Postgres's transaction-level advisory lock (it works behind a connection pooler in transaction mode), MySQL's `GET_LOCK` in the connection's database, and SQLite's write lock; the `LockConfig` fields choose another name, a wait (`auth.ErrLocked` when it runs out), another kind or a lock of your own. Called inside your own transaction, `EnsureOwners` takes the lock in it on Postgres and SQLite, and is refused with `auth.ErrBadOperation` on MySQL, whose lock belongs to a connection. The option is off by default; without it, run `EnsureOwners` under your own start-up lock or let that copy start again. `New` refuses it without `FirstOwners`.

> The addresses are stored as verified on the operator's word, like Step 18's.

Check: `TestOrgPeople_EnsureOwnersTogether` starts four instances at once, five times, under `EnsureOwnersLock` on the three engines: every start succeeds, each address is made exactly once and one organization is created (without the lock the second start fails); `TestStart_CopiesAtOnce` in the example does the same over the example's wiring. `TestOrgPeople_EnsureOwners` walks four starts (the first, a repeat, one after a removal, one after the record was lost) on the three engines; without the option `EnsureOwners` answers `organization.ErrFirstOwnersOff` and no migration creates the table (`TestOrgPeople_OffByDefault`). [`examples/members-only`](../../examples/members-only) is the runnable program for Steps 18 to 21.

## Step 22 — Reserved words, your router's rule, and old slugs after a rename

Use this when organizations live at the top of your own URLs, `example.com/acme/reports`. Three options keep those addresses sound; each is off by default, and [examples/org-addresses](../../examples/org-addresses) uses all three:

<!-- ds:block id=orgaddresses-neworganizations-2k8wq5nx -->
**newOrganizations** · [`examples/org-addresses/main.go:108-114`](../../examples/org-addresses/main.go#L108-L114)

```go
func newOrganizations() *organization.Plugin {
	return organization.New(
		organization.ReservedSlugs(appWords...),
		organization.SlugRule(routableSlug),
		organization.KeepFormerSlugs(),
	)
}
```
<!-- /ds:block hash=f8493a -->

- [`organization.ReservedSlugs(slugs...)`](ds:block?id=organization-reservedslugs-8q3wn5kx) names words no organization may take: the first segments your own pages use (`auth`, `admin`, `settings`). Create (the request, `CreateFor` and the organization `EnsureOwners` makes), a rename and `check-slug` refuse them after the usual folding (trimmed, lower-cased); the refusal is `409 organization.slug_reserved` (`ErrSlugReserved`) and `check-slug` answers `available: false`. Several calls add up, and an entry the slug pattern never accepts (`-`, `_internal`) is allowed and changes nothing, so you can pass the one list your router uses. An organization that already holds a word you reserve later keeps it until it is renamed.
- [`organization.SlugRule(fn)`](ds:block?id=organization-slugrule-5k9wq2nx) adds your rule to the plugin's pattern: a slug must match both. The plugin's pattern accepts `acme-` and `a--b`; a router that serves only letters and digits joined by single dashes passes ``regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString``. A slug the rule refuses is `400 organization.bad_slug` on create, on a rename and when a Before hook sets it, and `check-slug` answers `available: false`. Looking an organization up by slug is not held to the rule, so one created before it is still found.
- [`organization.KeepFormerSlugs()`](ds:block?id=organization-keepformerslugs-3n7xk4qw) keeps a renamed organization's old slugs for it, in the table `auth_org_former_slugs` (migration `0009_organization_former_slugs`, created only under the option). Nobody else may take a former slug: create, a rename and `check-slug` treat it as in use (`409 organization.slug_taken`), so a link the organization shared can never open a stranger's pages. The organization itself may take a former slug back with another rename, which removes it from the record. Deleting the organization releases its former slugs with its other rows; a product that must keep names after a delete keeps the organization for a while instead (a grace period before the delete).

Two Go-only calls read the record, and answer `organization.ErrFormerSlugsOff` without the option: [`FormerSlugOwner(ctx, slug)`](ds:block?id=organization-formerslugowner-6w2kq9xn) is the organization an old slug belongs to (`ok` false when it is nobody's former slug), and [`FormerSlugs(ctx, orgID)`](ds:block?id=organization-formerslugs-9x4nw7kq) lists an organization's, the most recent first, for its settings page. The example sends an old link on to the current address before it serves the page:

<!-- ds:block id=orgaddresses-sendoldlink-7n3xk9wq -->
**sendOldLink** · [`examples/org-addresses/main.go:162-177`](../../examples/org-addresses/main.go#L162-L177)

```go
func sendOldLink(w http.ResponseWriter, r *http.Request, orgs *organization.Plugin, slug, rest string) (bool, error) {
	orgID, ok, err := orgs.FormerSlugOwner(r.Context(), slug)
	if err != nil || !ok {
		return false, err
	}
	o, err := orgs.GetFor(r.Context(), orgID)
	if err != nil {
		return false, err
	}
	target := "/" + o.Slug + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusPermanentRedirect)
	return true, nil
}
```
<!-- /ds:block hash=908c45 -->

Check: `TestOrg_ReservedSlugs`, `TestOrg_ReservedSlugsEnsureOwners`, `TestOrg_SlugRule`, `TestOrg_KeepFormerSlugs` (a rename, the refusals for everyone else, taking a slug back, a delete releasing it) and `TestOrg_SlugOptionsOffByDefault` on the three engines, and `TestOrg_KeepFormerSlugsFaults`, which fails each database call of create, rename, check-slug, delete and the two lookups in turn. The example's tests walk the same flow over HTTP.

## Options you may want

| Option | What it does | Default |
|---|---|---|
| `organization.WithInviteTTL(d)` | How long an invitation stays acceptable | a week (`organization.DefaultInviteTTL`) |
| `organization.InviteLink(func() string)` | The page the mail links to; called per mail | `BaseURL` + `/invitations` |
| `organization.InviteBy(kinds...)` | The identifier kinds an invitation may be addressed to, such as `phone.KindPhone`; the first is used when a request names no kind | email |
| `organization.InviteInApp()` | Invitations are stored and never sent; the invitee finds them in the app (with no mail or SMS service, or to address a kind that cannot deliver) | off: every invitation is sent |
| `organization.WithoutInvitations()` | No invitation routes; members are added from Go only (`AddMember`). Requires no identifier plugin | invitations on |
| `organization.JoinOnSignIn()` | A sign-in accepts every pending invitation addressed to a verified address of the user, as `accept` would (Step 17); the invitation link can then point at any sign-in page | off: an invitation waits for `accept` |
| `organization.InviteMessage(func(organization.InviteMail) (subject, text string))` | Word the mail yourself from the invitation, the organization, the inviter and the link ("Alice invited you to Acme") | the plugin's wording |
| `email.Templates(fn)` on the email plugin | Your own wording for `organization.PurposeInvite`, which wins over `InviteMessage`; `m.Data.(organization.InvitationData)` gives it the invitation's fields | the plugin's wording |
| `organization.InviteLimit(n, window)` | How many invitations one client address may send per window | 50 per hour |
| `organization.ReplacePendingInvites()` | Inviting an address again withdraws its pending invitations to that organization and sends one fresh mail | off: each invite adds a pending invitation |
| `organization.RefuseRepeatInvites()` | Inviting an address that already has a pending invitation is `409 organization.already_invited`, unless the request sets `resend` | off: each invite adds a pending invitation |
| `organization.CreateGate(func(ctx, auth.User) (bool, error))` | Who may create an organization, for example only on a paid plan; `false` answers `403 organization.create_forbidden` | everyone signed in |
| `organization.MaxOwned(n)` | How many organizations one user may own; the next create is `409 organization.limit_reached` | no cap |
| `organization.MaxMembers(n)` | How many members an organization may have; accepting or `AddMember` into a full one is `409 organization.members_limit`, invitations still go out | no cap |
| `organization.InvitationLimit(n)` | Pending invitations one organization may hold; `0` is no cap | 100 |
| `organization.RejectExistingMembers()` | Refuse to invite or add someone already in the organization | off: the invitation goes out and accepting keeps the role |
| `organization.MemberEmails()` | Every members list (`members`, `get-full-organization`, `MembersFor`) carries each member's email address in `email`, for a Members page that shows "alice@example.com" beside the name and role: the primary address, else the earliest verified one, else the earliest ([`email.PrimaryOf`](email.md#step-9--the-address-to-show-and-the-user-behind-an-address)), else none. Every member who may list the members sees the addresses | off: no `email` key |
| `organization.AddByAddress()` | `POST /organization/add-member`: a member with `member:create` adds a person by email address, who becomes a user at once when they are not one (Step 18). It makes users with a verified address on the caller's word | off: no route |
| `organization.CheckAddresses(checks...)` | Every address given to add-member and invite (email kind) goes through the checks, after the caller's permission, before anything is written or mailed; the first refusal is the operation's error (Step 18). `email.AddressChecker{…}.AddressCheck()` refuses a malformed address, an unknown top-level domain and a domain that receives no mail with a sentence naming the domain, and lets an address through when DNS does not answer, with `addressUnchecked: true` in the answer. Not checked: `EnsureOwners` (the operator's setting) and domain auto-invitations | off: any address the email plugin accepts |
| `organization.MemberActions()` | Every member row a signed-in member reads carries `actions`: the roles the caller may give, whether they may remove, and the code of the rule that locks the row; the result carries `caller`, the roles the caller may give a new member by invitation and by address (Step 19) | off: no `actions` and no `caller` key |
| `organization.PreciseRefusals()` | `remove-member`, `set-role` and `add-member` answer `organization.owners_only`, `organization.role_above_yours`, `organization.members_role` and `organization.member_gone` instead of `organization.forbidden` and `organization.not_member` (Step 19) | off: the two general codes |
| `organization.AllowGrantingStrongerRoles()` | A member who may manage members gives any non-creator role, also one holding permissions their own role lacks (the behaviour before the ceiling) | off: only roles within the caller's own permissions |
| `organization.ConfirmDeleteWithName()` | `delete` refuses with `400 organization.confirm_name` unless `confirmName` is the organization's name exactly (no trimming, case-sensitive), checked after membership and permission; covers the route, `Delete`, `DeleteReport` and `DeleteConfirmed`, not `DeleteFor` (Step 8) | off: `confirmName` is not read |
| `organization.UsersNeedMembership()` | A person removed from, or leaving, their last organization stops being a user, in the same transaction; deleting an organization does the same for its only-members, except the person deleting it (Step 20). It deletes accounts | off: a removed member stays a user |
| `organization.KeepUsers(fn)` | Under `UsersNeedMembership`, a person `fn` answers true for stays a user with no organization instead of being deleted, such as the app's operators (Step 20) | none |
| `organization.FirstOwners()` | Turns on `EnsureOwners`, which brings the operator's first owners in at every start, and creates `auth_org_first_owners` (Step 21) | off: no table |
| `organization.EnsureOwnersLock(auth.LockConfig{})` | `EnsureOwners` holds a cross-process lock for its transaction, so copies starting at once take turns instead of the second failing; zero `LockConfig` is the default lock under `ubgo_auth_org_first_owners`. Needs `FirstOwners` (Step 21) | off: a plain transaction |
| `organization.ReservedSlugs(slugs...)` | Words no organization may take as its slug: create, a rename and `check-slug` refuse them with `409 organization.slug_reserved` (Step 22) | none reserved |
| `organization.SlugRule(func(slug string) bool)` | Your own rule on top of the slug pattern, such as no trailing or double dash; a slug it refuses is `400 organization.bad_slug` (Step 22) | the pattern alone |
| `organization.KeepFormerSlugs()` | A renamed organization keeps its old slugs, nobody else may take them, `FormerSlugOwner` and `FormerSlugs` read them; creates `auth_org_former_slugs` (Step 22) | off: a rename frees the old slug at once |
| `organization.CreatorRole(r)` | The role the creator gets, and the one the owner protections guard | `owner` |
| `organization.WithAccessControl(ac)`, `organization.WithRoles(map)` | Your permission vocabulary and roles (Step 11) | `DefaultStatements`, `DefaultRoles()` |
| `organization.Teams(organization.TeamsConfig{…})` | Teams (Step 12): `MaxTeams`, `MaxMembersPerTeam`, `AllowRemovingAllTeams`, `NoDefaultTeam`, `DefaultTeamName` | off |
| `organization.DynamicRoles(organization.DynamicRolesConfig{MaxRoles: n})` | Roles created per organization at run time (Step 13) | off |
| `organization.Domains(organization.DomainsConfig{…})` | Verified domains (Step 16): `Verifier`, `RecordPrefix`, `TrustVerifiedEmail`, `IsPublicDomain`, `MaxDomains` | off |
| `organization.WithHooks(organization.Hooks{…})` | Lifecycle hooks (Step 14) | none |
| `organization.WithHooksFrom(func(a *auth.Auth) organization.Hooks)` | The same hooks, built once at start-up with the `*auth.Auth`, for hooks that write through `a.Conn(ctx)`; not with `WithHooks` | none |
| `organization.WithFields(organization.FieldsConfig{…})` | Extra columns on the plugin's tables (Step 15) | none |

A Members page that shows "alice@example.com" beside each name and role sets `organization.MemberEmails()`; the address then arrives with every members result, loaded for the whole page in one query, and the page looks nothing up:

<!-- ds:block id=orgadminscreen-neworganizations-4q7mx2vk -->
**newOrganizations** · [`examples/org-admin-screen/main.go:113-115`](../../examples/org-admin-screen/main.go#L113-L115)

```go
func newOrganizations() *organization.Plugin {
	return organization.New(organization.MemberEmails())
}
```
<!-- /ds:block hash=7967e7 -->

Check: `TestMembersPage_CarriesEachMembersAddress` in [examples/org-admin-screen](../../examples/org-admin-screen) reads `members` as an ordinary member and finds both addresses; `TestOrg_MemberEmailsOffByDefault` pins that the JSON has no `email` key without the option.

Three more reads help a frontend: `GET /auth/organization/check-slug?slug=` answers `{slug, available}` before the create form submits; `GET /auth/organization/role?orgId=` is the caller's own role; `GET /auth/organization/invite?inviteId=` is one of the caller's pending invitations, for an accept page. `members` takes `page` and `limit` (default 50, at most 200) and returns `total` (each member carries `email` too under `organization.MemberEmails()`), and orders and narrows with `sortBy` (`joinedAt` or its other name `createdAt`, `name`, `role`, `userId`), `sortDirection` (`asc`, `desc`), `filterField`, `filterOperator` and `filterValue`: on `role`, `userId` and `name` the operators `eq`, `ne`, `in` and `not_in` (comma-separated values), `contains`, `starts_with` and `ends_with`, which keep case on every engine; on `joinedAt` or `createdAt` an RFC 3339 time with `eq`, `ne`, `lt`, `lte`, `gt` and `gte` ("members who joined after the first of October"); anything else is `400 organization.bad_query`; `remove-member` takes `email` instead of `userId` for a page that lists addresses, or `kind` and `identifier` for any other verified identifier.

From Go only, for a seed or an import: `org.CreateFor(ctx, userID, organization.CreateRequest{…})` creates an organization owned by a user without the gate or the cap, and `org.AddMember(ctx, orgID, userID, role)` adds a member without an invitation (an existing member keeps their role; `MaxMembers` and the hooks apply). Each runs in one transaction, joining the caller's when there is one.

For an operator's own admin screen, over every organization of the app: `org.ListAll(ctx, organization.AllOrgsRequest{Page, Limit, Search})` pages through all organizations with their member counts, `org.UserOrgsFor(ctx, userIDs...)` gives the organizations of each of a page of users with their role in each (a map by user id, each list ordered by name, one query; a user in none is absent; at most `MaxMembersPage` ids, more is `organization.bad_query`), [`org.FirstOrg(ctx)`](ds:block?id=organization-firstorg-7k3wq9dn) reads the app's first organization (the oldest, the one `EnsureOwners` brings the first owners into; `organization.not_member` when there is none), and `GetFor`, `UpdateFor`, `DeleteFor`, `MembersFor`, `SetRoleFor`, `RemoveMemberFor`, `InvitationsFor` and `CancelFor` act on any one of them. They check no session or membership, so put them behind your admin check (the admin plugin's `RequireAdmin`, for example); the last owner still cannot be demoted or removed, and the hooks run.

The same example's operator page lists one page of the app's users with each one's organizations and roles. The admin plugin's user list is the gate and gives the page of users; `UserOrgsFor` then answers for all of them in one query:

<!-- ds:block id=orgadminscreen-people-9k3wz6tn -->
**people** · [`examples/org-admin-screen/main.go:197-219`](../../examples/org-admin-screen/main.go#L197-L219)

```go
func people(ctx context.Context, ad *admin.Plugin, orgs *organization.Plugin, in admin.UsersRequest) (peopleAnswer, error) {
	users, err := ad.Users(ctx, in)
	if err != nil {
		return peopleAnswer{}, err
	}
	ids := make([]string, 0, len(users.Users))
	for _, u := range users.Users {
		ids = append(ids, u.ID)
	}
	byUser, err := orgs.UserOrgsFor(ctx, ids...)
	if err != nil {
		return peopleAnswer{}, err
	}
	out := peopleAnswer{People: make([]personRow, 0, len(users.Users)), Total: users.Total}
	for _, u := range users.Users {
		row := personRow{ID: u.ID, Name: u.Name, Email: u.Email, Orgs: []membership{}}
		for _, o := range byUser[u.ID] { // absent for a person in no organization
			row.Orgs = append(row.Orgs, membership{Org: o.Name, Slug: o.Slug, Role: o.Role})
		}
		out.People = append(out.People, row)
	}
	return out, nil
}
```
<!-- /ds:block hash=29576a -->

Check: `TestPeoplePage_ListsEachPersonsOrganizations` (Alice: owner of Acme, admin of Widgets; Bob: member of Acme, owner of Widgets; Carol, in no organization, has an empty list) and `TestPeoplePage_OnlyAnAdminSeesIt` in the example.

The `/invitations` page is yours to build: it lists `GET /auth/organization/invites` and posts the chosen id to `accept`. With `JoinOnSignIn` (Step 17) it is optional: point `InviteLink` at your sign-in page instead.

## Test fixtures

`github.com/ubgo/auth/plugin/organization/orgtest` creates organizations, saves them and adds members for an `authtest.Env` whose Auth has this plugin: `f := orgtest.New(env)`, then `fix := f.NewOrganization(ownerID, "")` builds one in memory (`orgtest.DefaultOrgName`, a random slug), `fix.Members` lists who else joins, and `f.SaveOrganization(fix)` writes it through `CreateFor` and `AddMember`, so every rule and hook runs. `f.AddMember(orgID, userID, role)` adds one more. Any refusal fails the test. It lives in this module because the core's `authtest` cannot import the plugin, and like `authtest` it imports no database driver.

[`examples/org-workspace`](../../examples/org-workspace) builds its organizations this way. The fixtures go through `CreateFor` and `AddMember`, so the example's create hook gives a fixture organization its default project, exactly as the HTTP route does:

<!-- ds:block id=orgworkspace-fixtures-3m9xw5kd -->
**TestOrgWorkspace_RolesGuardTheData** · [`examples/org-workspace/main_test.go:121-148`](../../examples/org-workspace/main_test.go#L121-L148)

```go
func TestOrgWorkspace_RolesGuardTheData(t *testing.T) {
	a := newApp(t)
	alice, bob, eve := a.env.CreateUser("Alice"), a.env.CreateUser("Bob"), a.env.CreateUser("Eve")
	fix := a.f.NewOrganization(alice.ID, "Acme")
	fix.Members = []orgtest.Member{{UserID: bob.ID, Role: organization.RoleMember}}
	org := a.f.SaveOrganization(fix)

	asBob := a.env.Browser(a.h)
	asBob.SetSession(a.env.SignIn(bob.ID))
	var list listResponse
	asBob.Get("/orgs/" + org.ID + "/projects").Expect(http.StatusOK).Decode(&list)
	if len(list.Projects) != 1 || list.Projects[0].Name != defaultProject {
		t.Fatalf("a fixture organization's projects = %+v", list.Projects)
	}
	if code := asBob.Post("/orgs/"+org.ID+"/projects", createRequest{Name: "Roadmap"}).Expect(http.StatusForbidden).ErrorCode(); code != organization.ErrForbidden.Code {
		t.Fatalf("a member creating: %q", code)
	}

	asEve := a.env.Browser(a.h)
	asEve.SetSession(a.env.SignIn(eve.ID))
	if code := asEve.Get("/orgs/" + org.ID + "/projects").Expect(http.StatusNotFound).ErrorCode(); code != organization.ErrNotMember.Code {
		t.Fatalf("a stranger reading: %q", code)
	}

	// Adding Eve as an admin with the fixture lets her create.
	a.f.AddMember(org.ID, eve.ID, organization.RoleAdmin)
	asEve.Post("/orgs/"+org.ID+"/projects", createRequest{Name: "Roadmap"}).Expect(http.StatusCreated)
}
```
<!-- /ds:block hash=8e7f73 -->

## From TypeScript

Use this when the workspace switcher, the members page and the invitations page run in a browser or an app. The [typed client](../client/README.md) has every route of this guide on `client.organization`; list `organization()` in `plugins`. Creating an organization, inviting, listing and switching are in [Flows › Organizations](../client/flows.md#organizations-a-first-tour); the blocks here are the pages after that.

The page the invitation mail links to (Step 4) lists the invitations for the user's verified addresses and accepts them by id:

<!-- ds:block id=tsp-org-invitations-5kq2wx8m -->
**acceptAllInvitations** · [`clients/ts/examples/plugin-organization.ts:14-22`](../../clients/ts/examples/plugin-organization.ts#L14-L22)

```typescript
export async function acceptAllInvitations(): Promise<string[]> {
  const { data } = await auth.organization.invites();
  const joined: string[] = [];
  for (const invitation of data?.invites ?? []) {
    const { data: org, error } = await auth.organization.accept({ inviteId: invitation.id });
    if (!error) joined.push(`${org.name} as ${invitation.role}`);
  }
  return joined;
}
```
<!-- /ds:block hash=b34441 -->

Members and a role change:

<!-- ds:block id=tsp-org-members-8mw3qk2x -->
**promote** · [`clients/ts/examples/plugin-organization.ts:27-33`](../../clients/ts/examples/plugin-organization.ts#L27-L33)

```typescript
export async function promote(orgId: string, userId: string): Promise<string> {
  const { data } = await auth.organization.members({ orgId, limit: "100" });
  if (!(data?.members ?? []).some((m) => m.user.id === userId)) return "Not a member.";
  const { error } = await auth.organization.setRole({ orgId, userId, role: "admin" });
  if (!error) return "Promoted.";
  return error.code === "organization.forbidden" ? "Only an owner or admin can change roles." : error.message;
}
```
<!-- /ds:block hash=4cc921 -->

A permission check to hide a button the caller could not use (Step 11's vocabulary):

<!-- ds:block id=tsp-org-permission-3nx7wk9q -->
**canInvite** · [`clients/ts/examples/plugin-organization.ts:38-41`](../../clients/ts/examples/plugin-organization.ts#L38-L41)

```typescript
export async function canInvite(orgId: string): Promise<boolean> {
  const { data } = await auth.organization.hasPermission({ orgId, permissions: { invitation: ["create"] } });
  return data?.success ?? false;
}
```
<!-- /ds:block hash=50b127 -->

The active organization (Step 9) and teams (Step 12):

<!-- ds:block id=tsp-org-active-6qk2mw4n -->
**switchTo** · [`clients/ts/examples/plugin-organization.ts:46-51`](../../clients/ts/examples/plugin-organization.ts#L46-L51)

```typescript
export async function switchTo(slug: string): Promise<string | null> {
  const switched = await auth.organization.setActive({ orgSlug: slug });
  if (switched.error) return null; // organization.not_member
  const { data } = await auth.organization.active();
  return data?.organization?.name ?? null;
}
```
<!-- /ds:block hash=d75e86 -->

<!-- ds:block id=tsp-org-teams-9wq4kx7m -->
**teamWith** · [`clients/ts/examples/plugin-organization.ts:55-60`](../../clients/ts/examples/plugin-organization.ts#L55-L60)

```typescript
export async function teamWith(orgId: string, name: string, userId: string): Promise<string | null> {
  const team = await auth.organization.createTeam({ orgId, name });
  if (team.error) return null;
  const added = await auth.organization.addTeamMember({ teamId: team.data.id, userId });
  return added.error ? null : team.data.id;
}
```
<!-- /ds:block hash=3814bb -->

The codes a frontend handles, explained in [What can go wrong](#what-can-go-wrong): `organization.forbidden` (the caller's role does not allow it), `organization.not_member`, `organization.slug_taken` (check first with `checkSlug`), `organization.bad_slug`, `organization.name_required`, `organization.bad_role`, `organization.last_owner`, `organization.already_member`, `organization.already_invited`, `organization.invite_invalid`, `organization.gone` (deleted by someone else meanwhile), `organization.limit_reached` and the other `*_limit` codes, `organization.no_active` when a call relies on an active organization that is not set.

Try it: `examples/ts-client-flows` creates an organization, invites a colleague (who gets a mail), lists the caller's organizations with their role and makes one active, from Node ([Flows › Try it](../client/flows.md#try-it)).

Pitfalls:

- **An invitation is accepted only by a verified address.** A user who signed up with the invited address but has not verified it sees no invitations; send them to verify first.
- **`orgId` is optional wherever the server falls back to the active organization.** `setActive` takes `orgId` or `orgSlug` (neither clears the selection), `removeMember` takes `userId`, `email` or `kind` with `identifier`, `updateRole` takes `roleId` or `roleName`; send the one you have. Operations on an organization (`invite`, `removeMember`, `setRole`, `hasPermission`, `createTeam`, `update`, `createRole`, `updateRole`) act on the session's active organization when `orgId` is left out, and answer `organization.no_active` when there is none.
- **Paging and filter inputs of list routes are strings** (`members({ orgId, limit: "100" })`), because they travel in the query string.
- **Teams and dynamic roles exist only when the server enables them** (`Teams()`, `DynamicRoles()`); the prebuilt client has their methods because it was generated with both, and a server without them answers `auth.unknown_operation`.

Every method with its route and types: [TypeScript client reference › organization](../reference/ts-client.md#organization).

With `MemberActions` the members rows carry what the caller may do, and the page draws from that instead of knowing the rules (Step 19):

<!-- ds:block id=tsp-org-actions-7q3wk5xn -->
**memberRows** · [`clients/ts/examples/plugin-organization.ts:67-76`](../../clients/ts/examples/plugin-organization.ts#L67-L76)

```typescript
export async function memberRows(orgId: string): Promise<string[]> {
  const { data } = await auth.organization.members({ orgId });
  return (data?.members ?? []).map((m) => {
    const can = m.actions;
    if (!can) return `${m.email ?? m.user.name}: ${m.role}`; // the option is off
    const offers = [...(can.roleChoices ?? []).map((r) => `make ${r}`), ...(can.removable ? ["remove"] : [])];
    const locked = can.locked === "organization.owners_only" ? "only an owner manages an owner" : can.locked === "organization.last_owner" ? "the last owner stays" : "";
    return `${m.email ?? m.user.name}: ${m.role} (${offers.join(", ") || locked || "nothing to do"})`;
  });
}
```
<!-- /ds:block hash=41990a -->

`addMember` is Step 18's route; the codes of `PreciseRefusals` let the form say what went wrong:

<!-- ds:block id=tsp-org-addmember-4n8xq2wm -->
**addByAddress** · [`clients/ts/examples/plugin-organization.ts:82-97`](../../clients/ts/examples/plugin-organization.ts#L82-L97)

```typescript
export async function addByAddress(orgId: string, email: string): Promise<string> {
  const { data, error } = await auth.organization.addMember({ orgId, email, role: "member" });
  if (!error) return data.created ? `${data.member.email} can now sign in.` : `${data.member.email} was added.`;
  switch (error.code) {
    case "organization.already_member":
      return "This person is already a member.";
    case "organization.members_role":
      return "Only owners and admins add members.";
    case "organization.owners_only":
      return "Only an owner adds an owner.";
    case "auth.identifier_invalid":
      return "Enter an email address such as name@example.com.";
    default:
      return error.message;
  }
}
```
<!-- /ds:block hash=9850eb -->

The add or invite form reads its roles from the same answer:

<!-- ds:block id=tsp-org-caller-5w9kq3xm -->
**newMemberRoles** · [`clients/ts/examples/plugin-organization.ts:116-119`](../../clients/ts/examples/plugin-organization.ts#L116-L119)

```typescript
export async function newMemberRoles(orgId: string): Promise<{ add: string[]; invite: string[] }> {
  const { data } = await auth.organization.members({ orgId, limit: "1" });
  return { add: data?.caller?.addRoles ?? [], invite: data?.caller?.inviteRoles ?? [] };
}
```
<!-- /ds:block hash=b3b49e -->

Two checks the client package exports so a page does not copy them from the server: `ORGANIZATION_SLUG_PATTERN` is the plugin's `SlugPattern` (a Go test fails when they drift), and `safeReturnPath(raw, fallback?)` follows only a path of your own site after sign-in, the first of two layers (the server refuses a bad one again):

<!-- ds:block id=tsp-org-slug-returnpath-9k2wm6qx -->
**slugProblem** · [`clients/ts/examples/plugin-organization.ts:103-105`](../../clients/ts/examples/plugin-organization.ts#L103-L105)

```typescript
export function slugProblem(slug: string): string | null {
  return ORGANIZATION_SLUG_PATTERN.test(slug) ? null : "Use 2 to 48 lowercase letters, digits and dashes, not starting with a dash.";
}
```
<!-- /ds:block hash=b2865a -->

## What can go wrong

- `auth: plugin dependency not registered: "organization" requires "email"` — the email plugin is missing from `auth.WithPlugins`. Add it, or invite by another kind (`organization.InviteBy`) or not at all (`organization.WithoutInvitations`).
- `auth: plugin "organization": organization: invitations are addressed by "phone", which no plugin registers` — `InviteBy` names a kind whose identifier plugin is not in `auth.WithPlugins`.
- `auth: plugin "organization": organization: invitations are addressed by "username", whose plugin cannot deliver messages: auth: the identifier kind's plugin cannot deliver messages` — `InviteBy` names a kind nobody can send an invitation to; address invitations by email or phone instead, or make them in-app only (`organization.InviteInApp()`).
- `auth: plugin "organization": organization: invitation links need auth.WithBaseURL or organization.InviteLink` — no page for the mail to link to.
- `400 organization.bad_slug` ("Use lowercase letters, digits and dashes.") — the slug does not match the pattern above.
- `409 organization.slug_taken` ("This address is already in use.") — another organization has the slug.
- `400 organization.name_required` ("Give the organization a name.") — the name is empty or only whitespace, on create or update, or a `Before` hook left it so.
- `400 organization.team_name_required` ("Give the team a name.") — a team name is empty or only whitespace, on create-team, update-team or the default team (a `DefaultTeamName` that answers blank fails the organization's create).
- `400 organization.bad_role` ("This role does not exist.") — a role that is neither a static role (built-in or `WithRoles`) nor a dynamic role of the organization.
- `404 organization.not_member` ("Not found.") — the caller, or the target of remove-member or set-role, is not a member. Also what a stranger sees from `RequireRole`.
- `403 organization.forbidden` ("Your role does not allow this.") — the caller's roles lack the permission the operation checks (a member inviting, an admin deleting the organization), a non-owner granting the owner role or touching an owner, or a role below the one `RequireRole` asks for, or a permission `RequirePermission` asks for.
- `409 organization.last_owner` ("An organization needs at least one owner.") — demoting or removing the only owner. Make someone else an owner first.
- `404 organization.invite_invalid` ("This invitation is not valid any more.") — the id is unknown, expired, already accepted, or addressed to an address the caller has not verified. One error for all four, so a guessed id reveals nothing.
- `429 auth.rate_limited` on `invite` — more than 50 invitations in an hour from one address, or whatever `organization.InviteLimit` set.
- `403 organization.create_forbidden` ("You cannot create an organization.") — the `CreateGate` said no for this user.
- `409 organization.limit_reached` ("You have reached the number of organizations you can own.") — `MaxOwned`; promote someone else to owner and leave, or raise the cap.
- `409 organization.gone` ("This organization has been deleted.") — another request deleted it while this one added a member or deleted it too (Step 8). Nothing was written.
- `409 organization.members_limit` ("This organization is full.") — `MaxMembers`; the invitation stays pending until there is room.
- `auth: plugin "organization": organization: InviteLimit needs a positive limit and window` — `InviteLimit` with a zero limit or window.
- `400 organization.no_active` ("No organization is active.") — the request left out `orgId` and its session has no active organization (Step 9).
- `400 organization.bad_metadata` — metadata that is not a JSON object, or over 16 KiB.
- `400 organization.bad_query` — a members sort or filter outside the lists above.
- `409 organization.invitation_limit`, `409 organization.already_member` — Step 10.
- `404 organization.team_not_found`, `409 organization.teams_limit`, `409 organization.team_members_limit`, `409 organization.last_team` — Step 12.
- `404 organization.role_not_found`, `409 organization.role_taken`, `409 organization.roles_limit`, `409 organization.role_in_use`, `400 organization.bad_permission` — Step 13.
- `400 organization.bad_domain`, `400 organization.public_domain`, `409 organization.domain_taken`, `409 organization.domains_limit`, `409 organization.domain_not_verified`, `503 organization.domain_check_failed`, `400 organization.bad_enrollment`, `400 organization.domain_role`, `404 organization.domain_not_found`, `404 organization.request_invalid` — Step 16.
- A colleague at the domain was not enrolled — their address is not verified yet, the domain is not verified (`verified: false` in `list-domains`), the mode is `manual_invitation`, or they verified before the domain was proved (they still see it as a suggestion in suggestion mode).
- `auth: plugin "organization": organization: CreatorRole "…" is not a static role`, `organization: role "…": access: unknown resource …` — a creator role or a `WithRoles` role that does not fit the access control.
- A hook's own error — a `Before` or `After` hook returned it, and the whole operation was rolled back. An `*auth.Error` keeps its code and status (`400 app.team_name_reserved` in the example); any other error is answered `500 auth.internal` with no detail, so give a refusal the client should see an `auth.NewError` code.
- `auth: plugin "organization": organization: JoinOnSignIn accepts invitations, which WithoutInvitations turns off; give one or the other` — both options were given (Step 17).
- With `JoinOnSignIn`, an invited user signed in and is not a member — their address is not verified yet (verify, then the next sign-in joins, or call `accept`), the invitation expired or was canceled, or the organization refused (`MaxMembers`, a hook): the log line `organization: join on sign-in skipped` carries the code, and `accept` answers it.
- The invited user sees no invitation — their address is not verified yet, or it differs from the invited one after normalization. Verification first, then the list fills.

## Next

- [Bring your own authorization](../extending/11-authorization.md): decide every organization permission with your own model; [`examples/authorizer`](../../examples/authorizer) runs a policy table in place of the roles.
- [Enterprise SSO](sso.md): attach a customer's identity provider to their organization, so their people join it on first sign-in.
- [Email](email.md): verification, which is what makes an invitation acceptable.
- [Databases](../concepts/databases.md): the composite user and joining plugin tables.
- [Migrations and maintenance](../concepts/migrations-and-maintenance.md): `auth sweep`, which clears expired invitations.
- The plugin's [README](../../plugin/organization/README.md) is the reference for its routes, tables and errors.
