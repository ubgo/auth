# Fresh sign-in for adding a way in

The backend of an account page that adds another email address or a phone number. Adding a way to sign in needs a fresh session of the user's own: signed in or re-authenticated within the fresh window (ten minutes by default), never an API key and never an admin acting as the user. Whoever finds a session left open on a shared laptop therefore cannot add an address or number of their own and keep signing in as its owner. Once the new address or number is verified, every address and number the user had already verified gets a "new way to sign in" message.

The guide is [Fresh sign-in for adding sign-in methods](../../docs/concepts/fresh-sign-in-for-new-methods.md).

## Run it

```sh
cd examples
go run ./fresh-sign-in
```

It creates `fresh-sign-in.db` (SQLite) in the current directory and listens on `http://localhost:8081`. Mail and texts are printed to the log. Run the tests with `go test ./fresh-sign-in`.

## Walkthrough

Sign up and verify the address with the token from the mailed link (the log prints it):

```sh
curl -s -c c.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery"}'
curl -s -b c.txt -c c.txt -X POST localhost:8081/auth/email/verify -H 'Origin: http://localhost:8081' -d '{"token":"<the token from the mail>"}'
```

```json
{"user":{"id":"usr_nfnanicegjqhhzzxahnedbmd","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
{"email":"alice@example.com"}
```

The session is a minute old, so adding a number is allowed. Verify it with the texted code:

```sh
curl -s -b c.txt -X POST localhost:8081/auth/phone/add -H 'Origin: http://localhost:8081' -d '{"phone":"+14155550101"}'
curl -s -b c.txt -X POST localhost:8081/auth/phone/verify -H 'Origin: http://localhost:8081' -d '{"phone":"+14155550101","code":"677653"}'
```

```json
{"ok":true}
{"ok":true}
```

The log shows the text, then the message to the address alice already verified:

```text
sms to=+14155550101 "Your code is 677653. It expires in 10 minutes."
mail to=alice@example.com subject="A new way to sign in was added to your account"
A new way to sign in was added to your account: the phone number +14155550101. It can now be used to sign in as you.

Device: curl/8.18.0
IP address: 127.0.0.1
Time: Mon, 07 Dec 2026 09:15:38 UTC

If this was you, you can ignore this message. If it was not, sign in, remove it from your account, change your password and sign out every other session.
```

Eleven minutes later the same `phone/add` or `email/add` answers `403` with `{"error":{"code":"auth.fresh_session_required",…}}` and sends nothing, until the user proves it is them on the same session with `POST /auth/password/reauthenticate` `{"password":"…"}`. The test moves the clock instead of waiting.

## What the tests check

- `TestFresh_AddNeedsARecentSignIn`: an add right after sign-in passes; eleven minutes later an address and a number are refused with `auth.fresh_session_required` and nothing is sent; after re-authentication on the same session the add passes.
- `TestFresh_TheOtherAddressesAreTold`: verifying a second address sends the notice to the first one, and the new address is not told about itself.
- `TestFresh_LegacyOptionsRestoreTheOldRule`: with `email.AddWithoutFreshSignIn()` and `phone.AddWithoutFreshSignIn()` the stale session adds both again.

## What this used

- [`plugin/email`](https://pkg.go.dev/github.com/ubgo/auth/plugin/email): `Multiple`, `AddWithoutFreshSignIn`
- [`plugin/phone`](https://pkg.go.dev/github.com/ubgo/auth/plugin/phone): `AddWithoutFreshSignIn`
- [`plugin/password`](https://pkg.go.dev/github.com/ubgo/auth/plugin/password): `reauthenticate`
- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `WithFreshWindow`, `WithoutSignInMethodNotices`, `PurposeSignInMethodAdded`
- Related: [multi-email](../multi-email) for the rest of the address list, [account-settings](../account-settings) for the fresh window on account deletion.
