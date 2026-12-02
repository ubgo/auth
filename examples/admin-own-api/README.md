# Admins by address, and an admin API of your own

The operators of an install are named in configuration by email address, and the app serves its own admin API instead of the library's routes. `admin.AdminEmails` makes whoever signs in holding a listed address verified an admin, with no grant step and before the user exists; `admin.WithoutRoutes` takes the admin plugin's HTTP routes away, so its operations are reached only through its Go methods, from handlers the app mounts where it wants them.

Why it exists: an install handed to a customer has to come up with its operators already able to administer it, and a product whose API is its own (GraphQL, an RPC framework) does not want a second, JSON-shaped admin surface under `/auth/admin` that it must remember to close.

## Run it

```sh
cd examples
ADMIN_EMAILS=alice@example.com go run ./admin-own-api
```

It creates `admin-own-api.db` (SQLite) and listens on `http://localhost:8081`. Mail is printed to the log instead of sent. Run the tests with `go test ./admin-own-api`.

## Walkthrough

Alice and Bob each sign in with a mailed link; the first link to an address creates its account with the address verified. Nobody is granted anything:

```sh
O='Origin: http://localhost:8081'
curl -s -X POST localhost:8081/auth/magiclink/send -H "$O" -d '{"identifier":"alice@example.com"}'
curl -s -c alice.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"<token from the logged link>"}'
curl -s -X POST localhost:8081/auth/magiclink/send -H "$O" -d '{"identifier":"bob@example.com"}'
curl -s -c bob.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"<token from the logged link>"}'
```

Alice is an admin on her first request, by her address alone; the app's own route answers her and refuses Bob with the plugin's own error:

```sh
curl -s -b alice.txt localhost:8081/api/admin/users
curl -s -b bob.txt localhost:8081/api/admin/users
```

```json
{"users":[{"id":"usr_brxpfstcs2mpj62k4fr4tqqg","name":"","createdAt":"2026-12-02T07:50:33.465745561Z","admin":true,"banned":false,"email":"alice@example.com","roles":["admin"],"lastActiveAt":"2026-12-02T07:50:33.466195082Z"},{"id":"usr_h7665evwnx5d7xntior4idnd","name":"","createdAt":"2026-12-02T07:50:33.896120152Z","admin":false,"banned":false,"email":"bob@example.com","roles":["user"],"lastActiveAt":"2026-12-02T07:50:33.896653486Z"}],"total":2,"page":1,"limit":50,"offset":0}
{"error":{"code":"admin.forbidden","message":"Only an administrator can do this."}}
```

The library's admin routes do not exist, for an admin either:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -b alice.txt localhost:8081/auth/admin/users
```

```text
404
```

Alice bans Bob through the app's route. The audit log records it with her as the actor, although no library route served it:

```sh
curl -s -b alice.txt -X POST localhost:8081/api/admin/ban -H "$O" -d '{"userId":"usr_h7665evwnx5d7xntior4idnd","reason":"spam"}'
curl -s -b alice.txt localhost:8081/api/admin/audit
```

```json
{"ok":true}
{"events":[{"id":"aud_ybdmprznpkibsrtbqhhfgj7b","at":"2026-12-02T07:50:33.939046135Z","op":"admin.ban","plugin":"admin","transport":"http","ok":true,"actorId":"usr_brxpfstcs2mpj62k4fr4tqqg","sessionId":"ses_mijpp3y2lviwbimjxlcjtghq","subjectId":"usr_h7665evwnx5d7xntior4idnd","ip":"127.0.0.1","userAgent":"curl/8.18.0","severity":"alert","type":"user_banned"}],"total":1,"page":1,"limit":50}
```

## The code

Two options on the admin plugin:

```go
admin.New(admin.AdminEmails(admins...), admin.WithoutRoutes()),
```

The app's handlers call the plugin's Go methods with the request's context. `authhttp.Middleware` put the session there; the method runs the same operation the library's route would (signed in, permitted, rate rule, hooks, audit), so the handler carries no check of its own:

```go
mux.Handle("GET "+routeUsers, mw(users(ad)))

page, err := ad.Users(r.Context(), admin.UsersRequest{Sort: admin.UserSortNameAsc})
```

What to know before using them:

- Only a VERIFIED email identity counts. Signing up with a listed address grants nothing until the address is verified, so keep verification on for the email kind (the default). Here a mailed link proves the mailbox, so the account starts verified.
- It is decided at each call, never stored: remove an address from the list, or the address from the account, and the next call is refused. There is no grant row to clean up.
- A listed admin is protected like any admin: no ban, removal, impersonation, or password and address change through the admin operations.
- `WithoutRoutes` removes routes, not checks. An operation is still found by `a.Operation(id)` for a transport of the app's own.

`main_test.go` runs this flow with the list written in other case and with a stray comma, and checks a signed-out caller is refused by the app's route.

## What this used

- [`plugin/admin`](https://pkg.go.dev/github.com/ubgo/auth/plugin/admin): `AdminEmails`, `WithoutRoutes`, `Users`, `Ban`, `Audit`
- [`plugin/audit`](https://pkg.go.dev/github.com/ubgo/auth/plugin/audit): `New`, `Query`
- [`authhttp`](https://pkg.go.dev/github.com/ubgo/auth/authhttp): `Middleware`, `WriteErrorFor`
- Related: [admin-ops](../admin-ops) (the library's own admin routes end to end), [authorizer](../authorizer) (a support role beside admin), [handoff](../handoff) (another plugin with a Go-only operation).
