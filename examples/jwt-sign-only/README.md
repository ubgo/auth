# JWT sign-only: tokens only your own code signs

An app whose JWTs say more than "this user has a session": a person gets a token for the export service only after the app's own rule says they may export, and the export service trusts any token the app's key signed. Wired the usual way, the jwt plugin serves `POST /auth/jwt/token`, so every signed-in user could mint a token under that key and the rule would mean nothing. `jwt.SignOnly()` makes the plugin a signer for Go callers only: it serves no route, and the app's call to `Sign` is the single way a token comes to exist.

The guide is [docs/plugins/jwt.md](../../docs/plugins/jwt.md), Step 16; minting without a session is Step 9.

## Run it

```sh
cd examples
go run ./jwt-sign-only
```

It creates `jwt-sign-only.db` (SQLite) and listens on `http://localhost:8081`. The signing key is generated at start; load yours from a secret store. Mail is printed to the log instead of sent. Run the tests with `go test ./jwt-sign-only`.

## Walkthrough

Alice and Bob sign up. Only a verified address counts for the rule, so Alice opens the link from her mail (the log prints it):

```sh
curl -s -c alice.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' -d '{"identifier":"alice@example.com","password":"correct horse battery staple","name":"Alice"}'
curl -s -c bob.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' -d '{"identifier":"bob@example.com","password":"correct horse battery staple","name":"Bob"}'
curl -s -b alice.txt -X POST localhost:8081/auth/email/verify -H 'Origin: http://localhost:8081' -d '{"token":"MsnphTiHIYu_mactN8VqxxrV-pkWhDM8kB1C2X1LK0k"}'
```

```json
{"user":{"id":"usr_3yjx6tk2y3loai42dciegjxz","name":"Alice","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"user":{"id":"usr_dyfgstlx2y67ppzcfzcezhr2","name":"Bob","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"email":"alice@example.com"}
```

The jwt plugin's routes do not exist, signed in or not:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -b alice.txt -X POST localhost:8081/auth/jwt/token -H 'Origin: http://localhost:8081'
curl -s -o /dev/null -w '%{http_code}\n' localhost:8081/auth/jwt/jwks
```

```text
404
404
```

The app's own route signs a token for Alice, who is on the exporters list, and refuses Bob before anything is signed:

```sh
curl -s -b alice.txt -X POST localhost:8081/export-token -H 'Origin: http://localhost:8081'
curl -s -b bob.txt -X POST localhost:8081/export-token -H 'Origin: http://localhost:8081'
```

```text
{"token":"eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6Il82LVJEN1RrQVNlcV9aVUMifQ.…","expiresAt":"2026-12-02T07:50:50.323702614Z"}
{"error":{"code":"app.not_exporter","message":"You are not allowed to export."}}
```

The export service accepts Alice's token and nothing else:

```sh
curl -s localhost:8081/export -H "Authorization: Bearer $JWT"
curl -s localhost:8081/export
```

```json
{"subject":"usr_3yjx6tk2y3loai42dciegjxz","rows":3}
{"error":"no token"}
```

## How it works

- `newJWT` wires `jwt.SignOnly()` beside the key and the audience. The plugin then lists no operation, so no transport mounts a route for it; `Sign`, `PublicKeys` and `Verifier` are unchanged.
- `exportToken` is the app's route: it checks the origin itself (it is a cookie-authenticated POST of the app's own), asks `mayExport`, and only then calls `signExportToken`, which is `jw.Sign` with the subject, a two-minute lifetime and a `scope` claim.
- `newVerifier` gives the export service the public keys from `jw.PublicKeys()`, because no key set is published. Here the service is a route of the same program; in a deployment it is another process that holds the public key from its configuration.
- `SignOnly` together with `IssueOnSession` is refused at `auth.New` (`jwt.ErrSignOnlyIssue`): that option hands a token out on every session read, which is what `SignOnly` exists to prevent.

## What the tests prove

| Test | What it checks |
|---|---|
| `TestSignOnly_NoRouteMintsAToken` | A signed-in person gets 404 from the token, template and key-set routes |
| `TestSignOnly_TheAppsOwnRuleDecides` | Alice gets a token the export service accepts; Bob is refused with `app.not_exporter`; a POST from another site is refused; the export service refuses a call with no token |
| `TestSignOnly_RefusesIssueOnSession` | `auth.New` fails with `jwt.ErrSignOnlyIssue` when both options are set |
