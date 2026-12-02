# Audit sign-ins: who was turned away, and which account was deleted

An internal tool whose people are added by an administrator and sign in through the company's identity provider, with sign-up closed. Its operators ask two things of the audit log. Who was turned away at sign-in, and why? A provider's callback is a read (a GET), so by default a refused one leaves no row; `audit.AllSignIns()` records every sign-in, refused ones included, with the address the provider vouched for. And which account was deleted, once it is gone? The row carries the user's id, which then names nobody; a data hook writes the address into the row with `auth.Annotate`. The access log reads both kinds of event in one query and pages by position, so a sign-in recorded while an operator reads does not shift the pages.

The guide is [docs/plugins/audit.md](../../docs/plugins/audit.md), Step 3; annotations are in [docs/concepts/plugins-and-pipeline.md](../../docs/concepts/plugins-and-pipeline.md), Step 2.

It needs no provider account. A stand-in identity provider for development runs in the same process at `/dev-idp`: its page asks who signs in and vouches for that address without checking anything, which is why it is for development only. Replace `devProvider` with `oauth.Google`, `oauth.OIDC` or any other provider.

## Run it

```sh
cd examples
go run ./audit-sign-ins add-person alice@example.com Alice
go run ./audit-sign-ins add-person bob@example.com Bob
go run ./audit-sign-ins
```

```text
alice@example.com (usr_e2soybveivnlwpqd6myqnixl) may sign in
bob@example.com (usr_b4kh5elrxjgvpayqmgwmh5q4) may sign in
2026/12/02 07:49:08 listening on http://localhost:8081; sign in at http://localhost:8081/auth/oauth/corp/start
```

It creates `audit-sign-ins.db` (SQLite). Alice is on the operators list in `main.go`. Run the tests with `go test ./audit-sign-ins`.

## Walkthrough

A sign-in is three hops: the app's start route sends the browser to the provider, the provider sends it back to the callback, and the callback signs in. With curl, take the provider's URL from the first redirect and name the person:

```sh
URL=$(curl -s -c alice.txt -o /dev/null -w '%{redirect_url}' 'localhost:8081/auth/oauth/corp/start?returnTo=/me')
curl -s -b alice.txt -c alice.txt -L "$URL&who=alice@example.com"
```

```json
{"id":"usr_e2soybveivnlwpqd6myqnixl","name":"Alice"}
```

Mallory, whom nobody added, is refused at the callback:

```sh
URL=$(curl -s -c mallory.txt -o /dev/null -w '%{redirect_url}' 'localhost:8081/auth/oauth/corp/start?returnTo=/me')
curl -s -b mallory.txt -c mallory.txt -L "$URL&who=mallory@example.com"
```

```json
{"error":{"code":"oauth.sign_up_disabled","message":"Sign-up with this provider is not open. Sign in to an existing account first."}}
```

Bob signs in the same way (`bob.txt`, `who=bob@example.com`) and deletes his account:

```sh
curl -s -b bob.txt -X POST localhost:8081/auth/account/delete -H 'Origin: http://localhost:8081'
```

```json
{"deleted":true,"confirmationSent":false}
```

Alice reads the access log, two events a page. The newest is Bob's deletion, which still names his address although his user and identities are gone:

```sh
curl -s -b alice.txt localhost:8081/access-log
```

```json
{"events":[{"at":"2026-12-02T07:49:10.0692416Z","type":"user_deleted","ok":true,"identifier":"bob@example.com"},{"at":"2026-12-02T07:49:10.058106971Z","type":"user_signed_in","ok":true,"identifier":"bob@example.com"}],"next":{"before":"2026-12-02T07:49:10.058106971Z","beforeId":"aud_urwftbt7xpwu2ec3zrohg4ji"}}
```

The next page starts at the position the first one ended on, and holds Mallory's refusal with its reason:

```sh
curl -s -b alice.txt 'localhost:8081/access-log?before=2026-12-02T07%3A49%3A10.058106971Z&beforeId=aud_urwftbt7xpwu2ec3zrohg4ji'
```

```json
{"events":[{"at":"2026-12-02T07:49:10.030938093Z","type":"user_signed_in","ok":false,"code":"oauth.sign_up_disabled","identifier":"mallory@example.com"},{"at":"2026-12-02T07:49:10.009350693Z","type":"user_signed_in","ok":true,"identifier":"alice@example.com"}],"next":{"before":"2026-12-02T07:49:10.009350693Z","beforeId":"aud_ge76kn3hcr2a6h6gsi4okmf4"}}
```

Anyone without a session is refused before the operators list is asked:

```sh
curl -s -b mallory.txt localhost:8081/access-log
```

```json
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

## How it works

- `newAudit` is `audit.New(audit.AllSignIns(), audit.Types(...))`. `AllSignIns` records every operation marked as a sign-in, whatever its kind and outcome. The address in the row comes from the oauth plugin, which annotates the call with what the provider sent before it decides anything. `Types` names this app's immediate deletion `user_deleted`; the built-in mapping gives that type to the confirm step of a deletion by mailed link.
- `oauth.NoSignUp()` closes sign-up: the callback signs in a person whose verified address matches an account `addPerson` made, and refuses everyone else with `oauth.sign_up_disabled`.
- `nameDeletedAccount` is a `BeforeDelete` data hook on the user. It reads the account's verified address while it still exists and calls `auth.Annotate(ctx, auth.AnnotationIdentifier, address)`; the audit plugin records an annotated identifier when the operation's input names none. Outside an operation (a job calling `a.DeleteUser`) `Annotate` reports false and records nothing.
- `accessLog` is one `Events` call: `Types` for the two event types, `Before` and `BeforeID` for the position, `Limit` for the page size. The last event of a page is the cursor of the next. These fields are Go only; the plugin's routes page by number.
- `requireOperator` is the app's own gate for its own page; a real app asks its roles, such as the admin plugin's.

## What the tests prove

| Test | What it checks |
|---|---|
| `TestAccessLog_NamesWhoWasTurnedAwayAndWhoWasDeleted` | Four rows, newest first: Bob's deletion with his address after his account is gone, his sign-in, Mallory's refusal with `oauth.sign_up_disabled` and her address, Alice's sign-in |
| `TestAccessLog_APageIsNotShiftedByNewEvents` | A page read from the position the previous one ended on repeats nothing after a new sign-in was recorded, where page 2 by number repeats an event |
| `TestAccessLog_OnlyAnOperatorReadsIt` | Alice reads the log; Bob gets 403, a signed-out caller 401, and a position that is not a time 400 |
