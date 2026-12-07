# Fresh sign-in for adding sign-in methods

You will make every way to add a sign-in method (another email address, a phone number, a linked provider account) need a fresh session of the user's own, and tell the user's other addresses and numbers when one is added. Both are the library's defaults since v0.1.17; this guide shows what that means for your account page, how the user proves it is them again on the session they hold, and how to turn each rule back for an app that cannot follow it yet.

Why it matters: alice leaves her laptop signed in at a café. bob, who picks it up two hours later, cannot change her password or her address, which already needed a fresh sign-in. But if he could add his own address, verify it from his own mailbox and sign in with it from then on, he would keep her account however often she changed her password. An admin impersonating a user, and a script holding one of the user's API keys, must not add a way back in either.

## Before you start

- [Sessions › Require a recent sign-in](sessions.md#require-a-recent-sign-in-withfreshwindow): what the fresh window is (ten minutes by default, [`auth.DefaultFreshWindow`](ds:block?id=defaultfreshwindow-5mt8jqw7)), and re-authentication, which refreshes it on the same session.
- The example is [`examples/fresh-sign-in`](../../examples/fresh-sign-in/): email and password sign-in, several addresses per account and a phone number. `go run ./fresh-sign-in` in `examples/` serves it on `localhost:8081`; `go test ./fresh-sign-in` runs the checks below.
- Upgrading from v0.1.16: [Upgrading to v0.1.17](../start/upgrading-to-v0.1.17.md) lists these defaults with the rest of the batch.

## What needs a fresh session

| Way in | Operation | Since | Refused with a stale session, an API key, an impersonation |
|---|---|---|---|
| Another email address | `email.add` (`POST /auth/email/add`) | v0.1.17 (was `SignedIn`) | yes |
| A phone number | `phone.add` (`POST /auth/phone/add`); `phone.verify` refuses an impersonation | v0.1.17 (was `SignedIn`) | yes |
| A provider account linked by the redirect flow | `GET /auth/oauth/<provider>/start?link=true`, checked again at the callback | v0.1.17 | yes |
| A provider account linked from a native app's ID token | `POST /auth/oauth/<provider>/id-token` with `"link": true` | v0.1.17 | yes |
| A passkey, a wallet, an API key, a changed address or password | their own operations | earlier releases | yes |

A refusal answers what any `FreshSignIn` operation answers: `403 auth.fresh_session_required` for a session past the window, `auth.api_key_refused` for an API key, `auth.impersonation_refused` for an admin acting as the user, `auth.signed_out` with no session. Nothing is sent and nothing is stored.

Two related rules hold with no option: a session made from another one (the hand-off plugin's `verify`, `IssueOnNewSession`) is never fresher than the session it came from, and a guest of the anonymous plugin may add the address that makes them an account however long they stayed, since a guest has nothing to prove again.

## Step 1 — Wire the plugins

Nothing in the wiring is about freshness: the requirement and the notice are defaults.

<!-- ds:block id=freshsignin-plugins-4wq8nk2v -->
**plugins** · [`examples/fresh-sign-in/main.go:103-109`](../../examples/fresh-sign-in/main.go#L103-L109)

```go
func plugins(m email.Mailer, sms phone.SMSSender) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.Multiple(), email.WithMailer(m)),
		password.New(),
		phone.New(phone.WithSMS(sms)),
	}
}
```
<!-- /ds:block hash=03241f -->

`email.Multiple()` lets an account hold several addresses; without it `add` refuses a second one. Under `Multiple()` an account holds at most ten addresses by default (`email.MaxAddresses(n)` sets another cap), and `add` is rate limited per address and per user.

## Step 2 — Add right after signing in

A session that signed in, signed up or re-authenticated within the window adds an address or a number at once. The new address gets its verification link, the new number its code; nothing is a way in until it is verified.

[`TestFresh_AddNeedsARecentSignIn`](ds:block?id=testfreshsignin-addneedsarecentsignin-6wn2kq8d&assert=true) adds the work address right after sign-up:

<!-- ds:block id=testfreshsignin-addneedsarecentsignin-6wn2kq8d -->
**TestFresh_AddNeedsARecentSignIn** · [`examples/fresh-sign-in/main_test.go:53-73`](../../examples/fresh-sign-in/main_test.go#L53-L73)

```go
func TestFresh_AddNeedsARecentSignIn(t *testing.T) {
	e, b := newEnv(t, plugins)
	signUp(t, e, b)

	b.Post("/auth/email/add", map[string]string{"email": aliceWork}).Expect(http.StatusOK)

	e.Clock.Advance(past)
	stale := b.Post("/auth/email/add", map[string]string{"email": bob}).Expect(http.StatusForbidden)
	if stale.ErrorCode() != auth.ErrFreshSessionRequired.Code {
		t.Fatalf("a stale session adding an address = %s", stale.Body)
	}
	if b.Post("/auth/phone/add", map[string]string{"phone": bobPhone}).Expect(http.StatusForbidden).ErrorCode() != auth.ErrFreshSessionRequired.Code {
		t.Fatal("a stale session must not add a number either")
	}
	if len(e.Mail.To(bob)) != 0 || len(e.SMS.To(bobPhone)) != 0 {
		t.Fatal("a refused add must send nothing")
	}

	b.Post("/auth/password/reauthenticate", map[string]string{"password": secret}).Expect(http.StatusOK)
	b.Post("/auth/phone/add", map[string]string{"phone": alicePhone}).Expect(http.StatusOK)
}
```
<!-- /ds:block hash=9cd200 -->

## Step 3 — Re-authenticate when the session is older

Eleven minutes later the same session is refused with `auth.fresh_session_required`, and neither the address nor the number gets anything. Your page answers that code by asking for the password (or a passkey, or a round trip to a linked provider) and posting it to the re-authentication route of that method, on the session the user already holds: `POST /auth/password/reauthenticate` `{"password":"…"}`. No second session is created and the cookie does not change; the next `add` passes. A user with a second factor is asked for the code too, as at sign-in. [Sessions › Re-authenticate](sessions.md#require-a-recent-sign-in-withfreshwindow) lists the routes for every method.

From the TypeScript client, `fresh_session_required` is a typed error code, so the page can catch it, show the password prompt and retry the call.

## Step 4 — The user's other addresses and numbers are told

When the new address or number is verified, or a provider, SSO or directory account is linked to an existing account, every address and number the user had already verified receives the message of purpose [`auth.PurposeSignInMethodAdded`](ds:block?id=core-purposesigninmethodadded-4wq9nk2v) ("A new way to sign in was added to your account"), naming what was added, the device, the address and the time. The new address itself is not told, and a sign-up's own verification tells nobody, since nothing else was verified yet. [`TestFresh_TheOtherAddressesAreTold`](ds:block?id=testfreshsignin-theotheraddressesaretold-3kq7wn5v&assert=true):

<!-- ds:block id=testfreshsignin-theotheraddressesaretold-3kq7wn5v -->
**TestFresh_TheOtherAddressesAreTold** · [`examples/fresh-sign-in/main_test.go:80-96`](../../examples/fresh-sign-in/main_test.go#L80-L96)

```go
func TestFresh_TheOtherAddressesAreTold(t *testing.T) {
	e, b := newEnv(t, plugins)
	signUp(t, e, b)

	b.Post("/auth/email/add", map[string]string{"email": aliceWork}).Expect(http.StatusOK)
	b.Post("/auth/email/verify", map[string]string{"token": e.Mail.LastToken(aliceWork).Reveal()}).Expect(http.StatusOK)

	notice, ok := e.Mail.Last(alice)
	if !ok || notice.Subject != noticeSubject || !strings.Contains(notice.Text, aliceWork) {
		t.Fatalf("alice's first address got %+v, want the sign-in-method-added notice naming %s", notice, aliceWork)
	}
	for _, m := range e.Mail.To(aliceWork) {
		if m.Subject == noticeSubject {
			t.Fatal("the new address must not be told about itself")
		}
	}
}
```
<!-- /ds:block hash=cdf3c0 -->

The text is English unless your templates say otherwise: an app with its own templates (`auth.WithMessages`, a mailer's own wording, translated templates) adds one for the purpose `sign_in_method_added`, with the fields of [`auth.SignInMethodAddedData`](ds:block?id=core-signinmethodaddeddata-7nk3wq5v). A message sent through the delivery outbox is restored like any other.

## Step 5 — Link a provider account

Linking is a sign-in method too. The redirect flow starts with `GET /auth/oauth/google/start?link=true` from a fresh session and is checked again at the callback, so a session that went stale on the provider's page does not link. The native route (`POST /auth/oauth/google/id-token`) links only when the request asks for it with `"link": true` ([`IDTokenRequest`](ds:block?id=idtokenrequest-g7mw4ztk)); without it, a signed-in caller who posts an ID token is signed in to that token's own user. Before v0.1.17 any signed-in caller was linked, so a second person's One Tap on a shared device attached their account to whoever was signed in. The [OAuth guide](../plugins/oauth.md) has both flows.

## Step 6 — A plugin of your own

An operation that adds a way in declares `Require: auth.FreshSignIn`. An operation that is `Public` or `SignedIn` but one of whose paths adds a way in (as the oauth callback does when it links) calls [`a.CheckFresh(c)`](ds:block?id=core-checkfresh-5nq8wk2v) on that path; it answers exactly what a `FreshSignIn` operation would. A plugin whose users have nothing to prove again (a guest) implements [`auth.FreshnessWaiver`](ds:block?id=core-freshnesswaiver-3kx7mq9w). After the new way in is verified, call [`a.NotifySignInMethodAdded`](ds:block?id=core-notifysigninmethodadded-9vw3kq7n) in the operation's transaction. The [security checklist](../extending/12-security-checklist.md#1-session-freshness) has the test this needs.

## Opt back, one rule at a time

Each default has a named option that restores the old behaviour. Use it while your page learns to re-authenticate, and take it out after.

| Default | Option that restores the old behaviour | An admin acting as the user |
|---|---|---|
| `email.add` needs a fresh session | [`email.AddWithoutFreshSignIn()`](ds:block?id=email-addwithoutfreshsignin-7d3kq9vx) | still refused |
| `phone.add` needs a fresh session | [`phone.AddWithoutFreshSignIn()`](ds:block?id=phone-addwithoutfreshsignin-4m8wz2qt) | still refused |
| The ID-token route links only with `"link": true` | [`oauth.LinkIDTokenWhenSignedIn()`](ds:block?id=oauth-linkidtokenwhensignedin-6p2xv9kd) (the link still needs a fresh session) | still refused |
| Verified addresses and numbers are told | [`auth.WithoutSignInMethodNotices()`](ds:block?id=opt-withoutsigninmethodnotices-2kq8wn5v), for an app that tells its users itself or adds identities in bulk from server code | not applicable |

The example's legacy list, and [`TestFresh_LegacyOptionsRestoreTheOldRule`](ds:block?id=testfreshsignin-legacyoptions-8vm4kw2q&assert=true), which adds both from a stale session:

<!-- ds:block id=freshsignin-legacyplugins-7kd3wq5m -->
**legacyPlugins** · [`examples/fresh-sign-in/main.go:118-124`](../../examples/fresh-sign-in/main.go#L118-L124)

```go
func legacyPlugins(m email.Mailer, sms phone.SMSSender) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.Multiple(), email.WithMailer(m), email.AddWithoutFreshSignIn()),
		password.New(),
		phone.New(phone.WithSMS(sms), phone.AddWithoutFreshSignIn()),
	}
}
```
<!-- /ds:block hash=c15fc9 -->

## Try it

```sh
cd examples
go test -v ./fresh-sign-in
```

```text
--- PASS: TestFresh_AddNeedsARecentSignIn (0.30s)
--- PASS: TestFresh_TheOtherAddressesAreTold (0.20s)
--- PASS: TestFresh_LegacyOptionsRestoreTheOldRule (0.17s)
PASS
ok  	github.com/ubgo/auth/examples/fresh-sign-in	0.688s
```

With the server running (`go run ./fresh-sign-in`), sign up, verify the address with the token from the log, add and verify a number; the log then shows the notice to the first address:

```text
sms to=+14155550101 "Your code is 677653. It expires in 10 minutes."
mail to=alice@example.com subject="A new way to sign in was added to your account"
A new way to sign in was added to your account: the phone number +14155550101. It can now be used to sign in as you.

Device: curl/8.18.0
IP address: 127.0.0.1
Time: Mon, 07 Dec 2026 09:15:38 UTC

If this was you, you can ignore this message. If it was not, sign in, remove it from your account, change your password and sign out every other session.
```

The [example's README](../../examples/fresh-sign-in/README.md) has the full transcript.

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `403 auth.fresh_session_required` on `email/add` or `phone/add` after the upgrade | The settings page adds from a session older than the window | Catch the code, ask for the password and call the method's re-authentication route, then retry; or set `AddWithoutFreshSignIn()` while you build that |
| A signed-in user's One Tap signs them in to another account instead of linking | The native ID-token route links only with `"link": true` | Send `link: true` from the "link your Google account" button; never on a sign-in button |
| Users get an English "new way to sign in" mail in a localized app | No template for the purpose `sign_in_method_added` | Add one to your templates or mailer |
| A bulk import of identities mails every user | Server code adds verified identities through the plugins | Run the import in an `auth.Quiet(ctx)` context, or set `auth.WithoutSignInMethodNotices()` |
| A handed-off session is refused as stale right after `verify` | It is no fresher than the session that minted the token | Re-authenticate on the new session; this is the rule, not a fault |
| `auth.impersonation_refused` on `add` during support | An admin acting as the user never adds a way in, under either requirement | Let the user add it, or add it from the operator's own Go code |

## Next

- [Sessions](sessions.md): the fresh window, re-authentication and every route that refreshes it.
- [email](../plugins/email.md), [phone](../plugins/phone.md), [oauth](../plugins/oauth.md): each plugin's add and link flows.
- [Security checklist › Session freshness](../extending/12-security-checklist.md#1-session-freshness): the test a new operation that adds a way in needs.
