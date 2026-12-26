# Known browsers

Password sign-in allows [5](ds:block?id=signinaccountlimit-yz756w5r) attempts per account in 15 minutes, counted before the password is checked. Before this change that count was shared by everyone, so a stranger who knew an address could keep its owner locked out by sending a wrong password every three minutes. A known browser fixes that: after a good sign-in the browser holds a signed cookie for that account, and its attempts are counted apart from strangers' attempts. Strangers keep their limit, and the known browser has its own, so a stolen cookie is not unlimited guessing either.

This page is the design and the guide in one. The mechanism lives in the core (`auth.KnownBrowserRateRules`, `Call.RememberBrowser`), and `plugin/password` uses it for sign-in and change-expired.

## Before you start

- [Rate limits](rate-limits.md): what a `ByFunc` rule is and when the per-account rules are counted (step 5 of the pipeline, before any transaction).
- The feature needs `auth.WithSecret`, which signs the cookie. Without a secret nothing is issued or recognised and every attempt is counted as before. No new setting is required.

## Step 1 — Know how one attempt is counted

The per-account rule of an operation is replaced by two `ByFunc` rules with the same limit and window. For each attempt exactly one of them counts:

| The browser | Counted under | What it stops |
|---|---|---|
| Sends no cookie, a cookie that does not verify, or a cookie for other accounts only | the account (`identifier`), shared by every stranger | a guess spread over many addresses, as before |
| Sends a valid known-browser cookie for the account the attempt names | the account and that browser's random id | guessing with a stolen cookie; copies of one cookie share one counter |

So a stranger who exhausts the shared counter gets `429 auth.rate_limited` as before, and the owner's own browser still signs in. The `ByIP` rules are unchanged and count both.

An app that states its own rule for `password.sign_in` with `auth.WithRateRules` replaces both rules, as it replaced the one before; `auth.KnownBrowserRateRules` builds the pair for an app rule that wants the split with other numbers.

## Step 2 — Know what the cookie holds

The cookie is `__Host-auth_known_browser` (under the app's `CookiePrefix`), set through the same path as every plugin cookie: `HttpOnly`, `Secure`, `Path=/`, `SameSite=Lax`, no `Domain`, so the `__Host-` prefix holds. A cross-site POST does not carry it, so a page on another site cannot spend the owner's counter. Its value is signed the way [`Call.SetSignedCookie`](../../cookies.go) signs: HMAC-SHA256 over the cookie name, the expiry and the value under the `WithSecret` key for `cookies`, checked in constant time against every key, current and previous.

The value is a version byte, a random 16-byte browser id, and up to [5](ds:block?id=core-maxknownbrowseraccounts-6vm2pq8k) entries, one per account signed in on this browser, newest first. An entry is three fields and nothing else:

| Field | Value | Why |
|---|---|---|
| account tag | the first 16 bytes of HMAC-SHA256(key, `"identifier"`, normalized identifier) | finds the entry for the account an attempt names without a database read; reveals no address |
| binding tag | the first 16 bytes of HMAC-SHA256(key, `"binding"`, user id, credential fingerprint) | binds the entry to one account and to its current password |
| issued at | Unix milliseconds | compared with the user's `sessions_valid_after` |

The key for both tags is derived from `WithSecret` under the label `known_browser`, so the tags can be computed only by the server. No email address and no readable account id is in the cookie. For password sign-in the credential fingerprint is the stored password hash, which never leaves the server.

## Step 3 — Know when it starts, renews and ends

A good password sign-in (the password matched and a session was issued, including a session still waiting for a second factor, since the cookie proves only that this browser knew the password) calls `c.RememberBrowser(userID, fingerprint)`. It keeps the browser id of a valid cookie (or draws a new one), puts this account's entry first with a new issued-at, drops entries that ended, keeps at most five accounts, and sets the cookie to expire [180 days](ds:block?id=core-defaultknownbrowserlifetime-3qk8wn5t) later. Every good sign-in renews it. `auth.WithKnownBrowserLifetime(d)` changes the lifetime; `0` switches the feature off.

An entry stops counting as known, and the attempt is counted as a stranger's, when any of these holds:

| Event | Why the entry ends |
|---|---|
| The password is changed or reset | the binding tag covers the stored hash, which every change replaces |
| "Sign out everywhere", a reset, a ban, an admin revoking every session | they set `sessions_valid_after`, and the entry was issued before it |
| The account is switched off (banned or refused by a `SessionChecker`) or deleted | `CheckedUser` refuses it |
| The identifier now belongs to another account | the binding tag names the old account's id |
| The entry or the cookie is older than the lifetime | the signed expiry and the entry's issued-at are both checked by the server's clock |
| The cookie was changed, forged, or signed with a key no longer in `WithSecret` | the signature does not verify |

A client that asks for its token in the response (`Auth-Token-Mode: bearer` or refresh mode: a mobile app, a script) receives no cookie of any kind, so it never becomes known and stays on the strangers' counter.

A plain sign-out keeps the cookie: the browser is still the owner's. The browser that changes the password loses its entry too, like every other; it keeps its session, and its next good sign-in makes it known again.

## Step 4 — Know what an answer reveals

The cookie changes which counter an attempt is charged to and nothing else. The answer's text and status are the same for a known and an unknown browser, for an existing and a missing account, until a counter is over its limit, and then both answer the same `429`. No header says whether the browser was recognised.

The check reads the database only when the cookie verifies and holds an entry whose account tag matches the identifier typed, that is only for an account this browser has already signed in to. A stranger's attempt, an attempt for another account and an attempt with a forged cookie cost no read at all. The extra reads of a known browser (the identity, the password row, the user) are small beside the password hash every attempt computes, and they happen whether or not the password is right.

## Step 5 — Know the other flows

Other per-identifier limits share the shape of the weakness: anyone who knows the address spends the owner's counter.

| Flow | Rule | What a stranger can do | Here |
|---|---|---|---|
| Password change-expired | `password.change_expired`, per account | keep the owner from replacing an expired password | fixed with the same rules |
| Password forgot | `password.forgot`, 3 an hour per identifier | spend the owner's reset mails | listed, not changed: the limit protects the owner's inbox, and a known-browser budget for it is a separate decision |
| Password reset code | `password.reset_code`, per identifier | spend the attempts at the mailed code | listed, not changed: the person resetting has usually lost the password and so the known browser too |
| Email or phone sign-in codes, magic links (`plugin/email`, `plugin/phone`, `plugin/emailchallenge`, `plugin/magiclink`) | send and verify, per identifier | spend the owner's codes and attempts | listed, not changed: the same rules fit only once each plugin has a credential fingerprint, a separate design step |
| Two-factor verify, re-authentication | per pending session or per signed-in user | nothing: the caller must already hold the password or a session | not affected |

## Step 6 — Know what changed for an app

Nothing is required. The public API gains `auth.KnownBrowserRateRules`, `auth.KnownBrowserLookup`, `Call.RememberBrowser`, `auth.WithKnownBrowserLifetime`, `auth.KnownBrowserCookie`, `auth.KeyLabelKnownBrowser`, `auth.DefaultKnownBrowserLifetime` and `auth.MaxKnownBrowserAccounts`; nothing is removed or changes signature. `known_browser` joins the core's reserved cookie names, so a plugin cookie of that name is now refused at `SetCookie`. The password plugin's per-account rules for sign-in and change-expired are now the two `ByFunc` rules above, so their counters start empty after the upgrade, as after a restart.
