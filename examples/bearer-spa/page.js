// The page's whole session handling, with no library: sign in by navigation,
// redeem the hand-off code from the fragment, keep the pair, call the API
// with the access token, refresh, sign out.
//
// The access token lives in memory only. The refresh token is kept in
// sessionStorage so a reload of this tab stays signed in; an app with
// several tabs keeps one store for all of them and refreshes under one lock
// (navigator.locks), because a refresh token works once.
"use strict";

const auth = "/auth";
const verifierKey = "handoff-verifier";
const refreshKey = "refresh-token";
let access = "";

const $ = (id) => document.getElementById(id);
const show = (status, body) => {
  $("status").textContent = status;
  $("out").textContent = body === undefined ? "" : JSON.stringify(body, null, 2);
};

// base64url without padding.
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// keep reads the pair from a response's headers.
function keep(res) {
  const a = res.headers.get("Set-Auth-Token");
  const r = res.headers.get("Set-Auth-Refresh-Token");
  if (a !== null) access = a;
  if (r !== null) {
    if (r === "") sessionStorage.removeItem(refreshKey);
    else sessionStorage.setItem(refreshKey, r);
  }
}

async function post(path, body, bearer) {
  const headers = { "Content-Type": "application/json", "Auth-Token-Mode": "refresh" };
  if (bearer) headers.Authorization = "Bearer " + bearer;
  const res = await fetch(auth + path, { method: "POST", headers, body: JSON.stringify(body || {}) });
  keep(res);
  return { res, body: await res.json().catch(() => ({})) };
}

// signIn starts the flow with a challenge only this tab can answer.
async function signIn() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  sessionStorage.setItem(verifierKey, verifier);
  const q = new URLSearchParams({ delivery: "handoff", challenge, returnTo: "/" });
  location.assign(auth + "/oauth/dev/start?" + q);
}

// redeem turns the fragment's code into the pair, once.
async function redeem() {
  const code = new URLSearchParams(location.hash.slice(1)).get("handoff");
  if (!code) return false;
  history.replaceState(null, "", location.pathname + location.search); // the code leaves the address bar
  const verifier = sessionStorage.getItem(verifierKey) || undefined;
  sessionStorage.removeItem(verifierKey);
  const { res, body } = await post("/redeem", { code, verifier });
  show(res.ok ? "Signed in." : "Sign-in failed.", body);
  return true;
}

async function refresh() {
  const refreshToken = sessionStorage.getItem(refreshKey);
  if (!refreshToken) return show("Signed out.");
  const { res, body } = await post("/token/refresh", { refreshToken });
  show(res.ok ? "New pair, expires " + res.headers.get("Set-Auth-Token-Expires") : "Refresh failed.", body);
}

async function me() {
  if (!access) await refresh();
  let res = await fetch("/me", { headers: { Authorization: "Bearer " + access } });
  if (res.status === 401 && sessionStorage.getItem(refreshKey)) {
    await refresh();
    res = await fetch("/me", { headers: { Authorization: "Bearer " + access } });
  }
  show(res.ok ? "Signed in." : "Signed out.", await res.json().catch(() => ({})));
}

async function signOut() {
  const refreshToken = sessionStorage.getItem(refreshKey);
  if (refreshToken) await post("/token/revoke", { refreshToken });
  access = "";
  sessionStorage.removeItem(refreshKey);
  show("Signed out.");
}

document.addEventListener("DOMContentLoaded", async () => {
  $("sign-in").addEventListener("click", signIn);
  $("me").addEventListener("click", me);
  $("refresh").addEventListener("click", refresh);
  $("sign-out").addEventListener("click", signOut);
  if (!(await redeem()) && sessionStorage.getItem(refreshKey)) await refresh();
});
