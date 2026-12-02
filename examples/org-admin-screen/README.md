# Organization screens: members with their addresses, and every user's organizations

Two screens that need more than the signed-in person's own view. A Members page shows each member's email address beside their name and role: a members result carries only the user's id, name and image, so every app looked the addresses up itself, until `organization.MemberEmails()` put them in the result. And an operator's page, behind the app's admin gate, lists the app's users with the organizations each belongs to and their role in each: `List` answers only for the signed-in user, so the page asks `UserOrgsFor` for the whole page of users in one query.

The guide is [docs/plugins/organization.md](../../docs/plugins/organization.md), "Options you may want"; the admin gate is [docs/plugins/admin.md](../../docs/plugins/admin.md).

## Run it

```sh
cd examples
go run ./org-admin-screen
```

It creates `org-admin-screen.db` (SQLite) and listens on `http://localhost:8081`. Mail is printed to the log instead of sent. Run the tests with `go test ./org-admin-screen`.

## Walkthrough

Alice, Bob and Carol have signed up, and Alice and Bob have verified their addresses from the mailed links. Alice creates Acme and invites Bob, who accepts; Bob creates Widgets and makes Alice an admin of it the same way:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H 'Origin: http://localhost:8081' -d '{"name":"Acme","slug":"acme"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H 'Origin: http://localhost:8081' -d '{"orgId":"org_2yz4qhz6zmxuiqpbhxnltbhe","email":"bob@example.com","role":"member"}'
curl -s -b bob.txt localhost:8081/auth/organization/invites
curl -s -b bob.txt -X POST localhost:8081/auth/organization/accept -H 'Origin: http://localhost:8081' -d '{"inviteId":"inv_z7ldhkj4z3ltgdcybh72vve5"}'
```

```json
{"id":"org_2yz4qhz6zmxuiqpbhxnltbhe","slug":"acme","name":"Acme","createdAt":"2026-12-02T07:50:05.136732448Z"}
{"ok":true}
{"invites":[{"id":"inv_z7ldhkj4z3ltgdcybh72vve5","orgId":"org_2yz4qhz6zmxuiqpbhxnltbhe","orgName":"Acme","email":"bob@example.com","kind":"email","identifier":"bob@example.com","role":"member","expiresAt":"2026-12-09T07:50:05.177492748Z"}]}
{"id":"org_2yz4qhz6zmxuiqpbhxnltbhe","slug":"acme","name":"Acme","createdAt":"2026-12-02T07:50:05.136732448Z"}
```

Bob, an ordinary member, opens the Members page. Each member carries `email`:

```sh
curl -s -b bob.txt 'localhost:8081/auth/organization/members?orgId=org_2yz4qhz6zmxuiqpbhxnltbhe&sortBy=name'
```

```json
{"members":[{"user":{"id":"usr_mfcktn5poyftche6bycqmv3n","name":"Alice","image":""},"role":"owner","joinedAt":"2026-12-02T07:50:05.136834499Z","email":"alice@example.com"},{"user":{"id":"usr_odmrruzbzyiothkz6bjn7uj2","name":"Bob","image":""},"role":"member","joinedAt":"2026-12-02T07:50:05.218995223Z","email":"bob@example.com"}],"total":2,"page":1,"limit":50}
```

The operator's page refuses Alice until she is an admin. The first admin is made from the command line:

```sh
curl -s -b alice.txt localhost:8081/admin/people
go run ./org-admin-screen grant alice@example.com
curl -s -b alice.txt localhost:8081/admin/people
```

```text
{"error":{"code":"admin.forbidden","message":"Only an administrator can do this."}}
alice@example.com (usr_mfcktn5poyftche6bycqmv3n) is an admin
{"people":[{"id":"usr_udsyimnibao5iaof4kwd4gzi","name":"Carol","email":"carol@example.com","orgs":[]},{"id":"usr_odmrruzbzyiothkz6bjn7uj2","name":"Bob","email":"bob@example.com","orgs":[{"org":"Acme","slug":"acme","role":"member"},{"org":"Widgets","slug":"widgets","role":"owner"}]},{"id":"usr_mfcktn5poyftche6bycqmv3n","name":"Alice","email":"alice@example.com","orgs":[{"org":"Acme","slug":"acme","role":"owner"},{"org":"Widgets","slug":"widgets","role":"admin"}]}],"total":3}
```

Carol belongs to no organization, so her list is empty.

## How it works

- `newOrganizations` is `organization.New(organization.MemberEmails())`. With it `MemberView.Email` is filled in every result that lists members (`members`, `get-full-organization`, `MembersFor`): the member's primary address, else their earliest email identity, else none, loaded for the whole page in one query. It is off by default because every member who may list the members then sees every other member's address.
- `people` is the operator's page. `ad.Users(ctx, …)` is the admin plugin's own list, called with the request's context: it answers only an admin, which makes it the gate, and returns one page of users with their addresses. `orgs.UserOrgsFor(ctx, ids...)` then returns `map[string][]OrgWithRole` for all of them in one query, each list ordered by name; a user in no organization is absent from the map.
- `UserOrgsFor`, like `ListAll`, `GetFor` and `MembersFor`, checks no session and no membership. It is a call for the app's own operator tooling, so the example calls it only after the admin list succeeded. More than `organization.MaxMembersPage` ids in one call is `organization.bad_query`; the admin list returns at most 200 users a page (`admin.MaxPageSize`), which is that limit.
- `grantByEmail` makes the owner of a verified address an admin, as in [admin-ops](../admin-ops).

## What the tests prove

| Test | What it checks |
|---|---|
| `TestMembersPage_CarriesEachMembersAddress` | An ordinary member reads `members` and gets each member's address |
| `TestPeoplePage_ListsEachPersonsOrganizations` | Alice is owner of Acme and admin of Widgets, Bob member of Acme and owner of Widgets, Carol in none; each list is ordered by name |
| `TestPeoplePage_OnlyAnAdminSeesIt` | A signed-in user who is no admin gets `admin.forbidden`; a signed-out caller gets 401 |
