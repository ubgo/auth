# Security review, step by step

You will take one change (a new plugin, option, route or hook, or a fix) through the [security checklist](12-security-checklist.md): decide whether it is security-relevant, write the attack down as a use case, prove each property with an adversarial test, break the code on purpose to see each test fail, choose a safe default with a named way back, and answer the pull request's "Security review". The checklist says what to check; this guide is the order to do it in, with one real change worked through.

The worked change is the v0.1.17 rule that adding an email address needs a fresh session ([Fresh sign-in for adding sign-in methods](../concepts/fresh-sign-in-for-new-methods.md)): before it, `email.add` was `SignedIn`, so whoever found a session left open could add their own address and keep signing in as its owner.

## Before you start

- [Security checklist](12-security-checklist.md): the ten items and the model test for each.
- [Testing a plugin](09-testing-plugins.md): the `authtest` harness, its movable clock and its guarded pool.
- [AGENTS.md](../../AGENTS.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md): the repository's rules, which this guide follows.
- The worked example's test is in [`examples/fresh-sign-in`](../../examples/fresh-sign-in/); `go test ./fresh-sign-in` in `examples/` runs it.

## Step 1 — Decide whether the change is security-relevant

It is when it touches who a caller is, what a session, token or key may do, a limit, an origin or a redirect, a fetch of an address a caller chose, a secret, or code that runs inside the library's transaction. A new route that adds a way to sign in touches the first two. When in doubt, treat it as relevant: the cost is a few tests.

## Step 2 — Write the attack as a use case

Name the parties and what the attacker gains, with synthetic names, in the words the CHANGELOG entry will use: "alice leaves her laptop signed in at a café; bob adds his own address with `email.add`, verifies it from his mailbox, and signs in as alice from then on, even after she resets her password." A use case that cannot be written down usually means the change does not defend against anything yet. It also tells you which checklist items apply: here freshness (item 1), impersonation (item 2), rate limits (item 3, `add` sends mail) and the default (item 8).

## Step 3 — Write one adversarial test per item that applies

Each test plays the attacker, with the real mechanism, never a stand-in:

| Item | The real attack | How the test makes it |
|---|---|---|
| 1. Freshness | A session left open | Move the harness clock past the fresh window |
| 2. Impersonation | An admin acting as the user | Start an impersonation with the admin plugin |
| 3. Rate limits | Many guesses or sends | Send the limit plus one, then move the clock past the window |
| 4. CSRF and origin | A page on another site | `Origin: https://evil.example` and `Origin: null`, no cookie |
| 5. SSRF | A URL into your network | `127.0.0.1`, `169.254.169.254`, `::ffff:10.0.0.5`, a name that resolves to loopback |
| 7. Pool | N requests on a pool of N | Real goroutines on a real pool; the harness's pool guard |
| 9. Enumeration | Probing for accounts | Compare the two answers byte for byte, and their timing |

For the worked change, the freshness test signs up, adds an address at once (allowed), moves the clock eleven minutes, and requires `auth.fresh_session_required` with nothing sent, then re-authenticates on the same session and adds again. [`TestFresh_AddNeedsARecentSignIn`](ds:block?id=testfreshsignin-addneedsarecentsignin-6wn2kq8d&assert=true):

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

Assert that nothing happened, not only the status: no mail was sent, no row was written, no cookie was set. A refusal that still sends the mail is a refusal in name only.

## Step 4 — Break-verify every test

Change one line so the protection is gone, run only the named test, see it fail for the reason it names, then undo that one edit by hand (never `git checkout` or `git restore`, which also throw away your work). For the worked change, the line is the requirement in `plugin/email/email.go`:

```go
addRequire := auth.SignedIn // was auth.FreshSignIn: the protection removed on purpose
```

```sh
cd examples
go test -count=1 -run TestFresh_AddNeedsARecentSignIn ./fresh-sign-in
```

```text
--- FAIL: TestFresh_AddNeedsARecentSignIn (0.22s)
    main_test.go:60: authtest: POST /auth/email/add: status 200, want 403: {"ok":true}
FAIL
FAIL	github.com/ubgo/auth/examples/fresh-sign-in	0.235s
```

It fails at the stale add, for the reason the test names. Restore `auth.FreshSignIn`, run it again, and see it pass. A test that still passes with the protection removed tests something else, often the happy path through another branch: rewrite it until breaking the protection makes it fail. Note the line you broke; the pull request lists it beside the test.

## Step 5 — A safe default, and a named way back

The new behaviour is the default. When it changes what an existing app sees, the change is **[breaking] [security]** and ships with an option that restores the old behaviour by name, here `email.AddWithoutFreshSignIn()`. The option is opt-in, says what it removes, keeps whatever part of the protection costs the app nothing (an admin acting as the user is still refused), and has its own test ([`TestFresh_LegacyOptionsRestoreTheOldRule`](ds:block?id=testfreshsignin-legacyoptions-8vm4kw2q&assert=true)). An escape hatch that weakens a protection for the whole app is logged at every start while it is on. A limit whose 0 would remove a protection fails `auth.New` naming the option. Where an old behaviour was itself the hole (an answer that told a guesser which codes were live), there is no way back, and the docs say why.

## Step 6 — Write it down where people will look

- CHANGELOG, under Unreleased: the use case, the entry tagged **[breaking] [security]**, "What an app that relied on the old default must set", the tests.
- The feature's own guide and its plugin README: the new default and the opt-back, at the place the feature is described, not only in the CHANGELOG.
- The options tables ([Limits and options](../reference/options.md), the README's), [troubleshooting](../reference/troubleshooting.md) for the error an upgraded app will see, and the release's upgrading guide ([Upgrading to v0.1.17](../start/upgrading-to-v0.1.17.md) is the model).
- `task docs:drift` (`ds check`) lists every sentence whose cited code changed; read each against the code before you ack it.

## Step 7 — Answer the pull request's "Security review"

The pull request template lists the ten items. Answer each with the test and the line you broke, or one line on why it does not apply:

```text
## Security review

- Session freshness: TestFresh_AddNeedsARecentSignIn; broke it by declaring email.add SignedIn.
- Impersonation: TestFresh_EmailAddNeedsAFreshOwnSession (integration); broke it by removing the ImpersonatedBy check in doAdd.
- Rate limits on every path: TestEmailAdd_RateLimitedPerAddressAndUser; broke it by removing the add rules from RateLimits().
- CSRF and origin: not applicable beyond the pipeline: add is a Mutation behind the cookie origin check, and sets no session.
- SSRF: not applicable: no fetch.
- Open redirect: not applicable: no redirect target.
- No second pool connection: the change adds no code inside the transaction outside Conn(ctx); the harness guards the pool.
- Secure defaults: FreshSignIn by default; email.AddWithoutFreshSignIn() restores SignedIn (TestFresh_LegacyOptionsRestoreTheOldRule); [breaking] [security] in CHANGELOG with the opt-back.
- Timing and enumeration: not applicable: the answer does not depend on whether the address exists elsewhere.
- Secrets in logs: not applicable: no new secret.
```

Each name is a real test of the repository; in your pull request, each is a test of your change. "Not applicable" needs its reason: a read-only route has no CSRF surface only if it is a `Query` and changes nothing.

## Step 8 — Before a minor release

A patch release needs the per-change review above. A minor release gets a full audit as well: every route, operation, option and hook added or changed since the last minor release against the checklist, the escape hatches (opt-in, named, logged, listed), the security tests added since then break-verified again, `task fuzz FUZZTIME=10m` and `govulncheck ./...` in every module, the CHANGELOG's **[security]** and **[breaking]** entries and the open advisories. A maintainer and a reviewer who wrote none of the changes do it; the results go in a "Security audit for vX.Y.0" tracking issue, and a vulnerability goes in a private advisory as [SECURITY.md](../../SECURITY.md) says, never in that issue.

## Try it

Run the worked example's tests, then break and restore the line from Step 4 yourself:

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

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| The test passes with the protection removed | It exercises another branch, or asserts only the status | Assert what must not happen (no mail, no row, no cookie); rewrite until the break fails it |
| The concurrency test passes on SQLite in memory and hangs on Postgres | The pool had connections to spare | Give the pool N connections for N requests; run it on every engine (`task ci`) |
| A reviewer asks for an answer on an item you skipped | Every item needs an answer or a reason | Add the line; "not applicable" with its reason |
| An upgraded app breaks with no CHANGELOG hint | The default changed without **[breaking]** and an opt-back | Tag it, name the option, add the upgrading row |
| You lost work restoring the broken line | `git checkout` or `git restore` reverted the whole file | Undo the one edit by hand; commit or stash before anything destructive |

## Next

- [Security checklist](12-security-checklist.md): the ten items and their model tests.
- [Ship a plugin](10-ship-a-plugin.md): the README's "Security notes" name the test behind each guarantee.
- [Security](../concepts/security.md): what the library defends against, from an app author's side.
