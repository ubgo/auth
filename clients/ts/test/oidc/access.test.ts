// accessToken: the session's access token for a server-side call to an API
// as the signed-in person. Live tokens are handed over as they are; a
// missing or expiring one is renewed with the refresh token through the
// re-check's single-flight; every refusal of the gate still applies.

import { Decision, EventKind, RefusalKind, RefusalReason, recheckByIntrospection } from "../../src/oidc/index.ts";
import { SUBJECT } from "./fake-provider.ts";
import { check, equal, test } from "./harness.ts";
import { Jar, MINUTE, SECOND, appRequest, signIn, startLogin, world, type World } from "./helpers.ts";

/** The fake login server's access tokens live five minutes (`expires_in: 300`). */
const ACCESS_TTL = 5 * MINUTE;

/** A re-check interval longer than the access token's life, so a fresh session can hold an expired token. */
const LONG_RECHECK = 10 * MINUTE;

/** `accessToken` for GET `path`, taking the cookies it set, as the app's server function would. */
async function token(w: World, jar: Jar, path = "/api/report", accept = "application/json") {
  const g = await w.oidc.accessToken(appRequest(path, jar, { accept }));
  if (g.allowed) jar.take(g.commit(new Response("ok")));
  else jar.take(g.response);
  return g;
}

test("accessToken: a live token is handed over without a call to the login server, as a Secret", async () => {
  const w = await world();
  const jar = new Jar();
  await signIn(w, jar);
  const g = await token(w, jar);
  check(g.allowed, "allowed");
  if (!g.allowed) return;
  check(g.accessToken.reveal().startsWith("at_"), "the session's access token");
  equal(g.accessExpiresAt, w.clock.now() + ACCESS_TTL, "expiry from expires_in");
  equal(g.user.subject, SUBJECT, "the user");
  equal(g.setCookies.length, 0, "nothing rewritten");
  equal(w.fake.calls.refresh, 0, "no refresh");
  check(!JSON.stringify(g).includes(g.accessToken.reveal()), "JSON of the gate does not carry the token");
});

test("accessToken: an expired token in a fresh session is renewed once and the rotated cookie is sent", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  const first = await token(w, jar);
  check(first.allowed, "first");
  w.clock.advance(ACCESS_TTL + SECOND);
  const before = jar.cookies.get("__Host-oidc_session");
  const g = await token(w, jar);
  check(g.allowed, "renewed");
  equal(w.fake.calls.refresh, 1, "one refresh");
  check(g.allowed && first.allowed && g.accessToken.reveal() !== first.accessToken.reveal(), "a new token");
  check(g.allowed && (g.accessExpiresAt ?? 0) > w.clock.now(), "the new token is live");
  check(jar.cookies.get("__Host-oidc_session") !== before, "cookie rewritten with the rotated tokens");
  equal(w.events.filter((e) => e.kind === EventKind.refresh).length, 1, "observed as a refresh");
  // Past the re-check reuse window, so only the cookie the renewal wrote can serve it.
  w.clock.advance(11 * SECOND);
  const again = await token(w, jar);
  check(again.allowed && g.allowed && again.accessToken.reveal() === g.accessToken.reveal(), "the next call uses the renewed token");
  equal(w.fake.calls.refresh, 1, "no second refresh");
});

test("accessToken: a token expiring within the clock skew is renewed before it is handed over", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL - 31 * SECOND);
  check((await token(w, jar)).allowed, "31 s left");
  equal(w.fake.calls.refresh, 0, "outside the skew: kept");
  w.clock.advance(2 * SECOND);
  const g = await token(w, jar);
  check(g.allowed && (g.accessExpiresAt ?? 0) - w.clock.now() === ACCESS_TTL, "29 s left: renewed");
  equal(w.fake.calls.refresh, 1, "one refresh");
});

test("accessToken: requireSession is unchanged; it hands out no token and renews nothing", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  const g = await w.oidc.requireSession(appRequest("/x", jar));
  check(g.allowed && !("accessToken" in g), "no token on the plain gate");
  equal(w.fake.calls.refresh, 0, "no refresh for a fresh session");
});

test("accessToken: concurrent requests with an expired token spend the refresh token once", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  let release = (): void => undefined;
  w.fake.refreshGate = new Promise((r) => (release = r));
  const pending = Array.from({ length: 8 }, () => w.oidc.accessToken(appRequest("/api/x", jar)));
  await new Promise((r) => setTimeout(r, 20));
  release();
  const gates = await Promise.all(pending);
  check(gates.every((g) => g.allowed), "all allowed");
  equal(w.fake.calls.refresh, 1, "one refresh for eight requests");
  equal(new Set(gates.map((g) => (g.allowed ? g.accessToken.reveal() : ""))).size, 1, "one token");
  equal(w.fake.revokedFamilies.size, 0, "no reuse detected");
});

test("accessToken: a late request with the cookie from before a renewal reuses its outcome, not the refresh token", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  const old = jar.copy();
  const g = await token(w, jar);
  w.clock.advance(5 * SECOND);
  const late = await token(w, old);
  check(g.allowed && late.allowed && late.accessToken.reveal() === g.accessToken.reveal(), "the same renewed token");
  equal(w.fake.calls.refresh, 1, "no second refresh");
  equal(w.fake.revokedFamilies.size, 0, "no reuse detected");
});

test("accessToken: a stale session's re-check and the token share one refresh (re-check every minute)", async () => {
  const w = await world();
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  const [page, api] = await Promise.all([w.oidc.requireSession(appRequest("/x", jar)), w.oidc.accessToken(appRequest("/api/x", jar))]);
  check(page.allowed && api.allowed, "both allowed");
  equal(w.fake.calls.refresh, 1, "the re-check's refresh brought the token");
  equal(w.fake.revokedFamilies.size, 0, "no reuse detected");
});

test("accessToken: with a rechecker that does not refresh, an expired token is still renewed", async () => {
  const w = await world((b) => ({ ...b, rechecker: recheckByIntrospection() }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  const g = await token(w, jar);
  check(g.allowed && (g.accessExpiresAt ?? 0) > w.clock.now(), "renewed after the introspection re-check");
  equal(w.fake.calls.introspect, 1, "re-checked by introspection");
  equal(w.fake.calls.refresh, 1, "renewed by one refresh");
});

test("accessToken: removed at the login server, the renewal is refused and the session ends", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.fake.allowed.delete(SUBJECT);
  w.clock.advance(ACCESS_TTL + SECOND);
  const g = await token(w, jar);
  check(!g.allowed && g.refusal.kind === RefusalKind.loginRequired && g.refusal.reason === RefusalReason.serverRefused, "refused");
  check(!g.allowed && g.response.status === 401, "401 for an API call");
  check(!jar.cookies.has("__Host-oidc_session"), "cookie deleted");
  check(!(await w.oidc.requireSession(appRequest("/x", jar))).allowed, "the session is gone");
});

test("accessToken: without a refresh token an expired token is no_access_token and the session is kept", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  w.fake.grantRefresh = false;
  const jar = new Jar();
  await signIn(w, jar);
  check((await token(w, jar)).allowed, "a live token first");
  w.clock.advance(ACCESS_TTL + SECOND);
  const g = await token(w, jar);
  check(!g.allowed && g.refusal.kind === RefusalKind.loginRequired && g.refusal.reason === RefusalReason.noAccessToken, "no_access_token");
  equal(w.fake.calls.refresh, 0, "nothing to refresh with");
  check(jar.cookies.has("__Host-oidc_session"), "session kept");
  check((await w.oidc.requireSession(appRequest("/x", jar))).allowed, "the plain gate still lets the person in");
});

test("accessToken: the login server down during a renewal is unavailable at once and keeps the session", async () => {
  const w = await world((b) => ({ ...b, recheckIntervalMs: LONG_RECHECK }));
  const jar = new Jar();
  await signIn(w, jar);
  w.fake.down = true;
  w.clock.advance(ACCESS_TTL + SECOND);
  const g = await token(w, jar);
  check(!g.allowed && g.refusal.kind === RefusalKind.unavailable && g.response.status === 503, "unavailable within the outage grace");
  check(jar.cookies.has("__Host-oidc_session"), "session kept");
  w.fake.down = false;
  check((await token(w, jar)).allowed, "back when the server is");
});

test("accessToken: no session is login_required, as for requireSession", async () => {
  const w = await world();
  const g = await w.oidc.accessToken(appRequest("/api/x", undefined, { accept: "application/json" }));
  check(!g.allowed && g.refusal.reason === RefusalReason.noSession && g.response.status === 401, "401");
});

test("accessToken: the authorizer runs after a renewal, on the user it mapped", async () => {
  const seen: string[] = [];
  const w = await world((b) => ({
    ...b,
    recheckIntervalMs: LONG_RECHECK,
    mapUser: ({ identity, reason }) => ({ id: identity.subject, issuer: identity.issuer, subject: identity.subject, email: identity.email, emailVerified: identity.emailVerified, name: reason, roles: [] }),
    authorize: ({ user }) => {
      seen.push(user.name);
      return Decision.allow;
    },
  }));
  const jar = new Jar();
  await signIn(w, jar);
  w.clock.advance(ACCESS_TTL + SECOND);
  check((await token(w, jar)).allowed, "allowed");
  equal(seen.at(-1), "refresh", "the authorizer saw the user mapped at the renewal");
});

test("authParams: resource (RFC 8707) reaches the authorization request", async () => {
  const w = await world((b) => ({ ...b, authParams: { resource: "https://api.example.com/" } }));
  const auth = await startLogin(w, new Jar());
  equal(auth.searchParams.get("resource"), "https://api.example.com/", "resource");
});
