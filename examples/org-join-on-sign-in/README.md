# Join on sign-in: invited before the first sign-in, a member at once

Alice creates an organization and invites `bob@example.com`, who has no account. Bob asks for a sign-in link at that address; his first session already holds the membership. No invitations page and no accept call: `organization.JoinOnSignIn()` accepts every pending invitation addressed to a verified address of the user inside the sign-in itself.

Why it exists: an invitee who has to sign up, find an invitations page and press accept often stops halfway, and an app that hides organizations behind membership has nothing to show them in between. With this option the invitation mail only has to bring the person to the app.

## Run it

```sh
cd examples
go run ./org-join-on-sign-in
```

It creates `org-join-on-sign-in.db` (SQLite) and listens on `http://localhost:8081`. Mail is printed to the log instead of sent. Run the tests with `go test ./org-join-on-sign-in`.

## Walkthrough

Alice signs in with a mailed link (the first link to an address creates its account, with the address verified, because the link proved the mailbox) and creates Acme:

```sh
O='Origin: http://localhost:8081'
curl -s -X POST localhost:8081/auth/magiclink/send -H "$O" -d '{"identifier":"alice@example.com"}'
curl -s -c alice.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"<token from the logged link>"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme","slug":"acme"}'
```

```json
{"ok":true}
{"user":{"id":"usr_t5ulls4wk7utwkp2ygdri6fy","name":"","image":""},"created":true,"secondFactorRequired":false}
{"id":"org_ueeh2ns7mr4oy3aerf77lnmv","slug":"acme","name":"Acme","createdAt":"2026-12-02T07:50:31.172674Z"}
```

She invites Bob as an admin. The mail links to the sign-in page, not to an invitations page:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/invite -H "$O" \
  -d '{"orgId":"org_ueeh2ns7mr4oy3aerf77lnmv","email":"bob@example.com","role":"admin"}'
```

```text
{"ok":true,"addressUnchecked":false}

2026/12/02 07:50:31 mail to=bob@example.com subject="You are invited to join a team"
You were invited to join an organization. Sign in with this address and you are in:

http://localhost:8081/sign-in
```

Bob signs in for the first time. The first page he loads lists Acme with the invited role, and nothing is left to accept:

```sh
curl -s -X POST localhost:8081/auth/magiclink/send -H "$O" -d '{"identifier":"bob@example.com"}'
curl -s -c bob.txt -X POST localhost:8081/auth/magiclink/sign-in -H "$O" -d '{"token":"<token from the logged link>"}'
curl -s -b bob.txt localhost:8081/home
curl -s -b bob.txt localhost:8081/auth/organization/invites
```

```json
{"ok":true}
{"user":{"id":"usr_5nqjb2yep7cdj6zfzi7bet6o","name":"","image":""},"created":true,"secondFactorRequired":false}
{"user":"usr_5nqjb2yep7cdj6zfzi7bet6o","organizations":[{"id":"org_ueeh2ns7mr4oy3aerf77lnmv","slug":"acme","name":"Acme","createdAt":"2026-12-02T07:50:31.172674Z","role":"admin"}]}
{"invites":[]}
```

## The code

One option turns it on; `InviteLink` points the invitation mail at the sign-in page, since no page has to call accept:

```go
organization.New(
	organization.JoinOnSignIn(),
	organization.InviteLink(func() string { return baseURL + signInPage }),
),
```

The app's home page only lists the caller's organizations. The membership is there on the first request because it was written in the transaction that created the session:

```go
list, err := orgs.List(r.Context())
```

What the option does and does not do:

- It accepts exactly what `accept` would: an invitation that is pending, unexpired and addressed to a VERIFIED identity of the user, with the same hooks, `MaxMembers`, team and audit record. An unverified address joins nothing, so keep verification on for the kind you invite by.
- It runs when a session is created, on every sign-in method, and after the second factor rather than before it. It does not run for an impersonation.
- A refusal never refuses the sign-in: a full organization or a hook that says no leaves that invitation pending, logged, for `accept` to answer later. A database error fails the sign-in.
- An address verified while already signed in (a password sign-up that verifies afterwards) joins at the next sign-in; `accept` works in between.

`main_test.go` runs this flow and checks that Carol, never invited, signs in to an empty list.

Limits of this example: the `/sign-in` page the invitation links to is not built here (the app would show a form that posts to `magiclink/send`); the link page a sign-in mail opens is.

## What this used

- [`plugin/organization`](https://pkg.go.dev/github.com/ubgo/auth/plugin/organization): `JoinOnSignIn`, `InviteLink`, `List`, `PurposeInvite`
- [`plugin/magiclink`](https://pkg.go.dev/github.com/ubgo/auth/plugin/magiclink): `New`, `SignUp`
- [`plugin/email`](https://pkg.go.dev/github.com/ubgo/auth/plugin/email): `Templates`, `DefaultTemplates`
- Related: [organizations](../organizations) (accept by hand, pages guarded by role), [org-domains](../org-domains) (joining by a verified email domain), [magic-link](../magic-link).
