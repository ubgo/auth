# An app for one company: members by address, no sign-up

An app installed for one company has no sign-up page. The people who can sign in are the first owners the operator named in configuration, and whoever an owner or admin adds on the Members page; a person removed from their last organization must stop being a user, or they could still sign in. Every app of this shape wrote the same glue: make a user from an address, decide which actions a Members row offers, delete the user with the last membership, bring the owners in at start without putting a removed one back, record its own actions in the audit log, run the sweep once a day. This example does all of it with options of the library and no glue of its own.

The guides: [organization › Steps 18 to 21](../../docs/plugins/organization.md#step-18--add-a-member-by-address-with-no-invitation), [audit › Steps 7 and 8](../../docs/plugins/audit.md#step-7--record-your-apps-own-actions), [email › Step 9](../../docs/plugins/email.md#step-9--the-address-to-show-and-the-user-behind-an-address), [migrations and maintenance › Step 6](../../docs/concepts/migrations-and-maintenance.md#once-a-day-whichever-process-looks) and [oauth › Steps 21 and 22](../../docs/plugins/oauth.md#step-21--show-redirect-addresses-and-relay-callbacks-before-any-provider-exists).

## Run it

```sh
cd examples
OWNER_EMAILS=alice@example.com CHECK_MAIL_DOMAIN=off go run ./members-only
```

`CHECK_MAIL_DOMAIN=off` is there for the walkthrough: every address an owner adds is checked (`addressCheck`), and the last step asks DNS whether the domain receives mail; example.com publishes the null MX record, so without the setting adding bob@example.com is refused with "No email can reach example.com: check the spelling.". With it the format and the top-level domain are still checked.

It creates `members-only.db` (SQLite), makes alice@example.com a user and the owner of a new organization "Acme", and listens on `http://localhost:8081`. Mail is printed to the log instead of sent. Run the tests with `go test ./members-only`.

## Walkthrough

Alice signs in with a mailed link: `POST /auth/magiclink/send` prints the link to the log, and its token signs her in. Nobody else can: a link is mailed only to a user.

```sh
O='Origin: http://localhost:8081'
curl -s -X POST localhost:8081/auth/magiclink/send -H "$O" -d '{"identifier":"alice@example.com"}'
curl -s -c alice.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"…"}'
```

```json
{"user":{"id":"usr_nabs3cgsfzbdzvrwj5dzsmd7","name":"alice","image":""},"created":false,"secondFactorRequired":false}
```

She adds Bob as an admin and Carol as a member, by address. Each becomes a user at once (`created`), and the row says what Alice may do next:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/add-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","email":"bob@example.com","role":"admin"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/add-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","email":"carol@example.com","role":"member"}'
```

```json
{"member":{"user":{"id":"usr_7awtb6v2es4cukfrp26gjwqc","name":"bob","image":""},"role":"admin","joinedAt":"2026-12-02T11:49:21.995752754Z","email":"bob@example.com","actions":{"roleChoices":["member","owner"],"removable":true}},"created":true}
{"member":{"user":{"id":"usr_spdwikmfu6st5wqlumnvaruo","name":"carol","image":""},"role":"member","joinedAt":"2026-12-02T11:49:22.007216392Z","email":"carol@example.com","actions":{"roleChoices":["admin","owner"],"removable":true}},"created":true}
```

Bob signs in the same way and opens the Members page. Every row carries the address and `actions`: he cannot touch the owner, may make Carol an admin or remove her, and may step down or leave himself. `caller` says which roles he may give a new person:

```sh
curl -s -b bob.txt 'localhost:8081/auth/organization/members?orgId=org_72q6bvfcoqrzujcn3jsvllod'
```

```json
{"members":[{"user":{"id":"usr_nabs3cgsfzbdzvrwj5dzsmd7","name":"alice","image":""},"role":"owner","joinedAt":"2026-12-02T11:49:21.537801867Z","email":"alice@example.com","actions":{"roleChoices":[],"removable":false,"locked":"organization.owners_only"}},{"user":{"id":"usr_7awtb6v2es4cukfrp26gjwqc","name":"bob","image":""},"role":"admin","joinedAt":"2026-12-02T11:49:21.995752754Z","email":"bob@example.com","actions":{"roleChoices":["member"],"removable":true}},{"user":{"id":"usr_spdwikmfu6st5wqlumnvaruo","name":"carol","image":""},"role":"member","joinedAt":"2026-12-02T11:49:22.007216392Z","email":"carol@example.com","actions":{"roleChoices":["admin"],"removable":true}}],"total":3,"page":1,"limit":50,"caller":{"inviteRoles":[],"addRoles":["member","admin"]}}
```

The server answers a refused change with the rule that refused it: Bob, an admin, removing the owner; Carol, a member, removing anyone; Alice, the last owner, leaving:

```sh
curl -s -b bob.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","userId":"usr_nabs3cgsfzbdzvrwj5dzsmd7"}'
curl -s -b carol.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","userId":"usr_nabs3cgsfzbdzvrwj5dzsmd7"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","userId":"usr_nabs3cgsfzbdzvrwj5dzsmd7"}'
```

```json
{"error":{"code":"organization.owners_only","message":"Only an owner can change or remove an owner, or make someone an owner."}}
{"error":{"code":"organization.members_role","message":"Your role does not allow managing members."}}
{"error":{"code":"organization.last_owner","message":"An organization needs at least one owner."}}
```

Alice removes Carol. It was Carol's only organization, so her user goes with it, and her open browser is signed out:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/remove-member -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","userId":"usr_spdwikmfu6st5wqlumnvaruo"}'
curl -s -b carol.txt localhost:8081/auth/organization/list
```

```json
{"ok":true,"userDeleted":true}
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

The history still names Carol, by the address the audit rows kept:

```sh
curl -s -b alice.txt 'localhost:8081/settings/history?orgId=org_72q6bvfcoqrzujcn3jsvllod'
```

```json
[{"at":"2026-12-02T11:49:22.74505524Z","text":"alice@example.com removed carol@example.com"},{"at":"2026-12-02T11:49:22.007565554Z","text":"alice@example.com added carol@example.com"},{"at":"2026-12-02T11:49:21.996097174Z","text":"alice@example.com added bob@example.com"},{"at":"2026-12-02T11:49:21.537814707Z","text":"alice@example.com became an owner when the app started"}]
```

The owners' page of sign-ins lists those of the organization's members, and any try that named nobody the app knows (there is none here), in one query; Bob, no owner, is refused it:

```sh
curl -s -b alice.txt 'localhost:8081/settings/sign-ins?orgId=org_72q6bvfcoqrzujcn3jsvllod'
curl -s -b bob.txt 'localhost:8081/settings/sign-ins?orgId=org_72q6bvfcoqrzujcn3jsvllod'
```

```json
{"events":[{"id":"aud_3g5l364uf2xgcdpfytjoznwi","at":"2026-12-02T11:49:22.339634822Z","op":"magiclink.sign-in","plugin":"magiclink","transport":"http","ok":true,"actorId":"usr_7awtb6v2es4cukfrp26gjwqc","sessionId":"ses_tmhidah6njsl7bje5izvcjri","ip":"127.0.0.1","userAgent":"curl/8.18.0","severity":"info","type":"user_signed_in"},{"id":"aud_f677qpugjvwtfg5wv4agqfys","at":"2026-12-02T11:49:21.97385608Z","op":"magiclink.sign-in","plugin":"magiclink","transport":"http","ok":true,"actorId":"usr_nabs3cgsfzbdzvrwj5dzsmd7","sessionId":"ses_67ggbcxxuj5z3vrhdce2kwaa","ip":"127.0.0.1","userAgent":"curl/8.18.0","severity":"info","type":"user_signed_in"}],"total":2,"page":1,"limit":50}
{"error":{"code":"widgets.sign_ins_owners_only","message":"Only the organization's owners see its sign-ins."}}
```

Started with `CALLBACK_ORIGIN=http://localhost:2350`, the set-up page shows the redirect address to register for each kind of provider before any is configured, and a callback arriving on that origin is relayed to the base URL:

```sh
curl -s localhost:8081/setup/redirects
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Host: localhost:2350' 'localhost:8081/auth/oauth/google/callback?code=c1&state=s1'
```

```text
{"google":"http://localhost:2350/auth/oauth/google/callback","sso":"http://localhost:2350/auth/oauth/sso/callback"}
302 http://localhost:8081/auth/oauth/google/callback?code=c1&state=s1
```

Then Alice, an owner, sets up Google on the settings page. Its button is there at once, with no restart, and its start sends the browser to Google with the redirect address the set-up page showed; Bob, an admin, may not change sign-in; removed, Google is gone at once:

```sh
curl -s -b alice.txt -X POST localhost:8081/settings/sign-in -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","kind":"google","clientId":"123.apps.googleusercontent.com","clientSecret":"…"}'
curl -s localhost:8081/auth/oauth/providers
curl -s -b bob.txt -X POST localhost:8081/settings/sign-in -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","kind":"google","clientId":"x","clientSecret":"y"}'
curl -s -b alice.txt -X POST localhost:8081/settings/sign-in/remove -H "$O" -d '{"orgId":"org_72q6bvfcoqrzujcn3jsvllod","kind":"google"}'
curl -s localhost:8081/auth/oauth/google/start
```

```json
{"ok":true}
{"providers":[{"id":"google","name":"Google","icon":"google"}]}
{"error":{"code":"widgets.sign_in_owners_only","message":"Only an owner sets up sign-in."}}
{"ok":true}
{"error":{"code":"oauth.provider_not_set_up","message":"This way of signing in is not set up."}}
```

Nobody signs up through a provider either (`oauth.NoSignUp`): Google signs in only a person who is already a user, by the address Google vouches for.

Stop the app and start it again: Alice is a user already, so nothing is made. Had she been removed from her last organization in between, the log would name her under "not put back".

```text
first owners: made [alice@example.com], already users [], not put back []
first owners: made [], already users [alice@example.com], not put back []
```

## How it works

| Piece | In `main.go` | What the library does |
|---|---|---|
| The options | `newOrganizations` | `WithoutInvitations`, `AddByAddress`, `CheckAddresses`, `MemberEmails`, `MemberActions`, `PreciseRefusals`, `UsersNeedMembership`, `FirstOwners` |
| A mistyped address is refused | `addressCheck` | `email.AddressChecker` with `publicsuffix.KnownTopLevelDomain`: one plain address, a top-level domain that exists, a domain that receives mail, refused with `email.address_format` or `email.address_unreachable` and a sentence naming the domain; `TestAddMember_RefusesAnAddressNoMailCanReach` answers DNS from a table |
| First owners | `bringOwnersIn` | `EnsureOwners` at every start; the record in `auth_org_first_owners` keeps a removed owner from coming back |
| The app's own action in the audit log | `rename` | `audit.RecordRequest` fills the actor, session, impersonator, client address and user agent from the request; `audit.ImpersonatedSeverity` ranks what an admin does as someone else |
| Sign-ins of an organization | `signIns` | `audit.Query.UserIDs`, `Identifiers` and `AboutNobody`: the events about any of several people, and the tries of strangers |
| History in sentences | `history` | The member's address is on the audit row (`MemberEmails`); the actors' addresses come from `email.PrimaryOf` in one query |
| The daily sweep | `sweepOnce` | `auth.WithSweepSchedule` and `SweepIfDue`: once a day whichever process looks |
| Redirect addresses with no provider | `redirects`, `newHandler` | `oauth.NewCallbacks`: the redirect URI of any provider name, the relay, and the start-up check of the callback origin |
| Providers an owner sets up while the app runs | `signInSettings`, `saveSignIn`, `plugins` | `oauth.WithProviderSource`: the routes of `google` and `sso` exist from the start and ask `signInSettings` for the provider at every request; `oauth.FromSettings` checks what the owner typed; `oauth.NoSignUp` keeps sign-up closed |
| An issuer the owner typed is never on the app's own network | `plugins` | `oauth.PublicNetworkOnly`: every call to a provider reaches public addresses over https only, checked after DNS; `TestSignInSettings_InternalIssuerIsNeverCalled` saves an issuer on this machine, the cloud metadata address and a plain-http one, and sees each start fail with `oauth.provider_failed` and nothing connected to |

Sign-up stays closed because nothing opens it: the mailed link signs in and never signs up (`magiclink.New()` without `magiclink.SignUp()`), the providers are built with `oauth.NoSignUp()`, and there is no password plugin.

## What can go wrong

- A mistyped address in `add-member` or `OWNER_EMAILS` makes a user for whoever holds that address. The address check catches a domain no mail can reach (`acme.exmaple`, `acme.com.`), not a wrong name at a real domain (`bbo@example.com`), and `OWNER_EMAILS` is not checked. There is no confirmation step; the form must say so.
- The example keeps the sign-in settings in memory, so a restart forgets them and a second process does not see them. A real app keeps them in its database with the client secret sealed, and its `ProviderSource` builds a provider again only when the row changed.
- In development, with an identity provider running on your own machine, the network guard refuses it: leave `oauth.PublicNetworkOnly()` out of a development build only.
- `UsersNeedMembership` deletes accounts. In an app where people sign up for themselves, leave it off.
- `SweepIfDue` without `auth.WithSweepSchedule()` answers `auth.ErrSweepScheduleOff`; `EnsureOwners` without `organization.FirstOwners()` answers `organization.ErrFirstOwnersOff`.
