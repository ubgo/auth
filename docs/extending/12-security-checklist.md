# Security checklist for a plugin, option or route

Every new plugin, option, route (an operation) or hook passes this list before it is merged, in this repository and in a plugin of your own. Each item says what to check, what the library already does for you, and the test that proves the property: an adversarial test (it plays the attacker, not the happy path) that has been break-verified (you broke the code on purpose, saw that named test fail, and restored it). A pull request answers every item in its "Security review" section, or says in one line why the item does not apply.

## Before you start

- [Security](../concepts/security.md) explains what the library defends against; this page is the reviewer's side of it.
- [Operations](02-operations.md), [hooks](03-hooks.md) and [testing a plugin](09-testing-plugins.md): the checks below run in the operation pipeline, and the tests use the harness from the testing guide.
- How to break-verify: change one line so the protection is gone (skip the check, widen the comparison, drop the limit), run only the named test and see it fail for the reason it names, then undo that one edit by hand. A test that still passes with the protection removed proves nothing, however many assertions it has. Name the test and the line you broke in the pull request.

## 1. Session freshness

Check: an operation that changes what proves the user is them (a password, an address, a factor, a passkey, a linked provider), hands out a long-lived credential (an API key, a client secret) or deletes the account declares `Require: auth.FreshSignIn`, not `auth.SignedIn`. A flow that spans several requests (a confirm link, a consent page, a second step) checks it on the request that acts, not only on the first.

The library: the pipeline checks the requirement before the input is decoded. [`checkRequirement`](ds:block?id=core-checkrequirement-anbysega) refuses a `FreshSignIn` operation when the later of the sign-in and the last re-authentication is older than the fresh window ([ten minutes](ds:block?id=defaultfreshwindow-5mt8jqw7) by default), and when the session is pending a second factor, is an API key or is an impersonation; a cached session is looked up again first.

The test: a stale session (move the test clock past the window) is refused with `auth.fresh_session_required` and nothing changes; [`TestDeleteAccount_NeedsAFreshSession`](ds:block?id=testdeleteaccount-needsafreshsession-vza6uwsm&assert=true) is the model. Break it by declaring the operation `SignedIn`.

## 2. Impersonation

Check: an admin acting as a user may look, never change what proves the user is them, and never act as an admin from the impersonated session. A new operation that changes credentials is `FreshSignIn` (item 1), which refuses impersonation; an operation that is `SignedIn` but still sensitive (granting roles, creating keys for another service) checks `Session.ImpersonatedBy` itself. Audit and "last activity" features do not count an impersonation as the user's own activity.

The library: an impersonation session lasts at most [an hour](ds:block?id=maximpersonationttl-3f39wbus), shows in the user's own session list, and is refused by [`checkRequirement`](ds:block?id=core-checkrequirement-anbysega) on every `FreshSignIn` operation with `auth.ErrImpersonationRefused`.

The test: start an impersonation and call the new operation with that session; it is refused and nothing changes. [`TestAdmin_ImpersonationIsVisibleLimitedAndStoppable`](ds:block?id=testadmin-impersonationisvisiblelimitedandstoppable-rtetc569&assert=true) does this for a password change. Break it by removing the `ImpersonatedBy` check.

## 3. Rate limits on every path

Check: every operation that can be used to guess (a code, a token, a password, whether an account exists) or that sends something (a mail, an SMS, a webhook) has a rule per client address (`ByIP`) and, where it names an account, per account (`ByIdentifier`, or `ByFunc` keyed on the signed-in user). The same budget covers every way in: the HTTP route, GraphQL, the Go call an app route makes, a second route into the same check (a re-authentication, a native token route), and an internal retry. A counter that must survive a refusal is counted where a rollback cannot undo it.

The library: a plugin declares its rules through [`auth.RateLimiter`](ds:block?id=core-ratelimiter-fw2aw5xj) as [`auth.RateRule`](ds:block?id=core-raterule-m3gp9xc5) values; the pipeline counts per account before the operation's transaction opens, also for an app's Go calls unless the app turned that off (logged at every start as [`WarnServerCallLimitsOff`](ds:block?id=core-warnservercalllimitsoff-4nd8qw2k)), and `auth.WithRateLimit` puts a floor under every operation.

The test: send the limit plus one guesses and see the next refused with `auth.ErrRateLimited`, then the window pass and the right answer accepted. [`TestReauth_RateLimitedPerAccount`](ds:block?id=testreauth-ratelimitedperaccount-ppsjxrks&assert=true) is the model for a per-account rule and [`TestWithRateLimit_IsAFloorUnderEveryOperation`](ds:block?id=testwithratelimit-isafloorundereveryoperation-xtxc54wx&assert=true) for the floor. Break it by removing the rule from `RateLimits()`.

## 4. CSRF and origin

Check: a route a browser can reach with a cookie is a `Mutation` when it changes anything, never a `GET`; a route that signs a user in (no cookie yet) hands the browser its session through the pipeline, so the core's login CSRF check sees it, and never sets a session cookie of its own; a page that posts back (a consent page, a confirm form) binds the answer to the session that saw it. A new escape hatch is not added for convenience.

The library: [`Auth.TrustsOrigin`](ds:block?id=core-trustsorigin-pvpqhgyd) decides, and the pipeline refuses every cookie-carrying mutation whose `Origin` (or `Referer`) is not trusted, before any lookup. Since v0.1.17 it also refuses a mutation that arrives with no session cookie and would hand the browser one when the request names an untrusted origin, [`OpaqueOrigin`](ds:block?id=core-opaqueorigin-3wq8nz5k) (`null`) included: the check runs after the operation, inside its transaction, so the session it created is rolled back and no cookie is sent. A request with no `Origin` and no `Referer`, a bearer sign-in and a `CrossSiteForm` operation are left alone; the app's own Go call after its own check passes [`WithOriginChecked`](ds:block?id=core-withoriginchecked-7hd2kq9v). [`WithFetchMetadata`](ds:block?id=opt-withfetchmetadata-5rn7kq8z) adds a refusal of every cross-site mutation on top. Turning the check off takes [`WithoutCSRFCheck`](ds:block?id=opt-withoutcsrfcheck-6tw2mz9k), which `New` logs at every start.

The test: a cookie request with `Origin: https://evil.example` answers 403 `auth.origin_not_trusted` and changes nothing; [`TestHandler_OriginCheckOnCookieMutations`](ds:block?id=testhandler-origincheckoncookiemutations-bmyqzbtm&assert=true) is the model. For a new sign-in route, post it with no cookie from `https://evil.example` and from `Origin: null` and see 403 with no `Set-Cookie`, as `TestLoginCSRF_TextPlainSignInFromAnotherSite` does in `integration/`. Break it by marking the operation a `Query`, or by setting the cookie outside the pipeline.

## 5. SSRF

Check: every URL the server fetches that a caller can choose (a webhook endpoint, a client's JWKS or metadata document, an agent's keys, an avatar) is fetched through a client that refuses non-public addresses after DNS, on every connection, with a timeout, a size cap and no redirects it does not check again. Checking the URL when it is saved is a convenience, not the defence: a name can resolve anywhere later.

The library: one guard for every fetcher. [`auth.PublicAddr`](ds:block?id=core-publicaddr-3vk8qm2n) is the list of non-public ranges (loopback, private, link-local, carrier-grade NAT, NAT64, 6to4, the special-purpose ranges, IPv4-mapped IPv6 judged as IPv4), and [`auth.DialPublicOnly`](ds:block?id=core-dialpubliconly-8nw2kq5t), a `net.Dialer` `Control` hook, applies it after DNS on every connection. Webhook delivery, back-channel logout, client metadata documents and JWKS, agent JWKS and SSO metadata use it, and so do OAuth and OIDC provider calls under `oauth.PublicNetworkOnly()` (for issuers an owner sets); `auth.PublicOnlyClient(hc)` guards a client of your own; each fetcher's escape hatch (`webhook.AllowPrivateNetworks`, `oauthprovider.AllowPrivateBackchannel`, `sso.WithTrustedOrigins`) is opt-in and named for what it removes. [The SSRF guard](../concepts/ssrf-guard.md) lists them. A new fetcher uses the same hook; it does not keep a list of its own.

The test: point the fetch at `127.0.0.1`, `169.254.169.254`, `10.0.0.5` and `::ffff:10.0.0.5` (and a name that resolves to one) and see each refused before any byte is sent; [`TestPost_DialGuard`](ds:block?id=testpost-dialguard-zsmtnwnn&assert=true) and [`TestSSRF_InternalAddressesAreRefused`](ds:block?id=testssrfguard-internaladdressesarerefused-5nw8kq2v&assert=true) are the models. Break it by dialling without the guard.

## 6. Open redirect

Check: every address the browser is sent to afterwards (a `redirectTo`, a `next`, a callback, a link in a mail) is checked by `TrustsReturnURL` or `IsSameSitePath`, never by a prefix or a `//` test of your own, and a link that carries a token goes only to a trusted origin. A registered redirect URI is compared exactly, not as a prefix.

The library: [`Auth.TrustsReturnURL`](ds:block?id=core-trustsreturnurl-9tk2mq4w) accepts a same-site path ([`IsSameSitePath`](ds:block?id=core-issamesitepath-7qp3vz9k): one leading `/`, no control character, backslash or slash look-alike, also after decoding) or an absolute URL on a trusted origin. Turning it off takes `WithoutOriginCheck`, logged at every start.

The test: feed the new parameter `//evil.example`, `/\evil.example`, `https://evil.example`, a tab or a line break inside `//`, and their percent-encoded forms, and see each refused; [`TestTrustsReturnURL_PathVectors`](ds:block?id=testtrustsreturnurl-pathvectors-vmgcefxz&assert=true) holds the shared vectors. Break it by passing the parameter through unchecked.

## 7. A second pool connection inside the library's transaction

Check: code that runs while the library holds a request's transaction (a `Mutation`'s body, an operation hook, a data hook, a provider or OAuth hook, anything inside `a.Tx`) reads and writes through `a.Conn(ctx)`, `a.One`, `a.Each` or `a.Exec`, never through `a.DB()` or an `*sql.DB` of its own. Such a read takes a second connection while the transaction holds one; N concurrent requests on a pool of N then wait for each other forever. A write that must survive a rollback goes in `a.AfterTx`.

The library: [`Auth.Conn`](ds:block?id=core-conn-5kq2wn8x) returns the open transaction for `ctx`, or the pool when there is none; [Transactions › Step 6](../concepts/transactions.md#step-6--hooks-run-inside-the-transaction) lists every hook that runs inside the transaction.

The test: give the pool N connections, run N concurrent calls that each reach the new code while all N transactions are open, and require that all answer within a deadline; [`TestHookConn_PoolOfNDoesNotDeadlock`](ds:block?id=testhookconn-poolofndoesnotdeadlock-t7dujbaj&assert=true) is the model. Break it by reading through `a.DB()`. Every pool a test opens through `authtest` runs under [`auth.PoolGuard`](ds:block?id=core-poolguard-7mw4kc2r), which fails the test with `auth.ErrSecondPoolConn` the moment code takes a second pool connection while the request's transaction is held, whatever the concurrency; a test that opens its own pool wraps it with [`authtest.OpenGuardedDB`](ds:block?id=authtest-openguardeddb-dk96v4nj) or [`authtest.GuardDB`](ds:block?id=authtest-guarddb-mhavmbr2).

## 8. Secure defaults, with a documented way back

Check: a new option defaults to the safe behaviour. When the safe behaviour changes what an existing app sees, the change is tagged **[breaking] [security]** and ships with an option that restores the old behaviour by name, documented in the CHANGELOG under "what an app that relied on the old default must set". A limit whose 0 would remove a protection makes `New` fail at start, naming the option, instead of reading 0 as off. A switch that weakens a protection is opt-in, named for what it removes, and logged as a warning at every start while it is on.

The library: option errors are collected by [`auth.OptionErrors`](ds:block?id=core-optionerrors-3ukpz7e7) and returned by `New` naming the option; the escape hatches log constants such as [`WarnCSRFCheckOff`](ds:block?id=core-warncsrfcheckoff-8vq3nk2w) ([the full table](../concepts/security.md#escape-hatches-and-what-each-one-opens)); [Limits and options](../reference/options.md) lists every default, what 0 means and what is refused.

The test: the default refuses the attack; the opt-back restores the old behaviour and logs its warning; 0 and nil are refused at `New` with the option's name. [`TestWithoutCSRFCheck`](ds:block?id=testwithoutcsrfcheck-jhf6kxqm&assert=true) is the model for a switch; `TestConfigEdge` and `TestGuard_OptionsRefuseNil` check every option's edge values and nil for you. Break it by flipping the default, or by dropping the start-up warning.

## 9. Timing and enumeration

Check: an answer, its status and its timing are the same whether or not an account, address, client or token exists: a wrong password and an unknown account, a used and an expired code, a reset for an address nobody has. Every comparison of a secret is constant-time. Work that costs time on the found path (a password hash, a mail) costs the same on the not-found path or happens after the response.

The library: tokens are compared by their [hash](ds:block?id=core-hashtoken-4dghp6j6) in constant time; sign-in hashes a password for an unknown account too; codes and tokens answer one error for wrong, used, expired and wrong-purpose.

The test: [`TestGuard_SecretsAreComparedInConstantTime`](ds:block?id=testguard-secretsarecomparedinconstanttime-wvxnadg3&assert=true) reads the syntax tree and fails on a plain comparison of a secret; [`TestPassword_UnknownAccountCostsAHash`](ds:block?id=testpassword-unknownaccountcostsahash-qbmfb3b2&assert=true) times the two paths. A new route that answers "not found" needs a test comparing the two answers byte for byte. Break it by returning early on the not-found path.

## 10. Secrets in logs

Check: a token, code, password, secret or sealed value never reaches a log line, an error message, a JSON body it was not meant for, a URL that is logged, or the database in plain form. A secret held in memory is an `auth.Token` (or a type that redacts itself), and one meant for the client is an `auth.WireToken`.

The library: [`auth.Token`](ds:block?id=core-token-ha3zshdn) prints `[redacted]` through every `fmt` verb, `slog` and JSON; only `Reveal` reads it, which a review can grep for. `New` refuses an operation whose output would carry a `Token` where JSON writes it.

The test: [`TestToken_NeverPrints`](ds:block?id=testtoken-neverprints-556jpjvu&assert=true) and [`TestNew_RefusesARedactedTokenInAnOutput`](ds:block?id=testnew-refusesaredactedtokeninanoutput-yma2cfzq&assert=true) pin the type. For a new feature, capture the log and the responses of a full run and assert that the secret's value appears in neither. Break it by logging the raw value (`Reveal()`) or by holding the secret in a plain `string`.

## What can go wrong

- A reviewer finds an item unanswered: the pull request is not ready, whatever its tests say. "Not applicable" needs its reason (a read-only route has no CSRF surface only if it is a `Query` and changes nothing).
- A security test passes with the protection removed: it tests something else, often the happy path through a different branch. Rewrite it until breaking the protection makes it fail.
- The test needs the real attack, not a stand-in: a stale session is made by moving the clock, an impersonation by the admin plugin, concurrency by real goroutines on a real pool, a wrong audience by a token issued for another resource.

## Next

- [Security review, step by step](13-security-review.md): how to work through this list for one change, from the threat to the break-verified tests and the pull request's "Security review".
- [Ship a plugin](10-ship-a-plugin.md): the README's "Security notes" section names the test behind each guarantee from this list.
- [Security](../concepts/security.md): what the library defends against, for an app author.
- [SECURITY.md](../../SECURITY.md): how to report a vulnerability.
