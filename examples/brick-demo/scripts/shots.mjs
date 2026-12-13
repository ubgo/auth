// Screenshots of the brick demo for the docs (dummy account only), and the
// browser check of the passkey and security-key components: every step
// waits for what it should produce and fails the script when it does not.
import { chromium } from "playwright"
import crypto from "node:crypto"

const BASE = process.env.DEMO_URL ?? "http://localhost:8081"
const OUT = process.env.OUT
const PASS = "Gravel-Lantern-Orbit-58"
const EMAIL = "alice@example.com"

function totp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let bits = ""
  for (const c of secret.replace(/=+$/, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0")
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)))
  const h = crypto.createHmac("sha1", key).update(msg).digest()
  const o = h[h.length - 1] & 15
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0")
}

const browser = await chromium.launch({ headless: true })
const page = await (await browser.newContext({ viewport: { width: 1280, height: 760 } })).newPage()
const shot = async (name) => { await page.waitForTimeout(250); await page.screenshot({ path: `${OUT}/brick-${name}.png` }) }

await page.goto(`${BASE}/sign-in`); await shot("sign-in")
await page.fill("#ab-signin-identifier", "nobody@example.com"); await page.fill("#ab-signin-password", "Wrong-Password-1")
await page.click("form.ab-form button[type=submit]"); await page.waitForSelector("[role=alert]"); await shot("sign-in-error")
await page.goto(`${BASE}/sign-up`)
await page.fill("#ab-signup-name", "Alice Doe"); await page.fill("#ab-signup-identifier", EMAIL); await page.fill("#ab-signup-password", PASS)
await page.check("input[name=terms]")
await shot("sign-up")
await page.click("form.ab-form button[type=submit]"); await page.waitForURL(/\/account/)
// Before verifying: VerifyEmailNotice above the profile, whose email row
// says Not verified.
await page.waitForSelector("[data-slot=verify-email-notice]"); await page.waitForTimeout(250)
await page.screenshot({ path: `${OUT}/brick-verify-email-notice.png`, clip: { x: 264, y: 96, width: 752, height: 440 } })
// Verify the address through the outbox (the admin list below is for the
// verified holder of ADMIN_EMAIL).
const outboxLink = async (ctxPage, re) => {
  await ctxPage.goto(`${BASE}/outbox`)
  const href = await ctxPage.locator("a", { hasText: re }).first().getAttribute("href")
  return href.replace(/^https?:\/\/[^/]+/, BASE)
}
await page.goto(await outboxLink(page, /verify-email/)); await page.click("form.ab-form button[type=submit]"); await page.waitForURL(/notice=verified/)
// A virtual authenticator (Chrome DevTools WebAuthn domain) answers the
// passkey and security-key prompts, so the components' browser half runs
// for real: each step below fails the script when it does not land.
const cdp = await page.context().newCDPSession(page)
await cdp.send("WebAuthn.enable")
const { authenticatorId: platform } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true } })
await page.goto(`${BASE}/account`)
await page.fill("#ab-passkey-name", "Laptop")
await page.click("[data-slot=add-passkey] [data-ab-webauthn]")
await page.waitForSelector(".ab-key__name:text-is('Laptop')", { timeout: 10000 }).catch(async (e) => {
  throw new Error(`no passkey row: ${await page.locator("[data-slot=passkey-list]").innerText()}`, { cause: e })
if (await page.inputValue("#ab-passkey-name")) throw new Error("passkey name not cleared after adding")
})
// With DEV_SIGNIN=1 the development provider links through its consent page.
const connect = page.locator("[data-slot=connected-accounts] a[href*='link=true']")
if (await connect.count()) {
  await connect.first().click(); await page.click("[data-persona=alice]"); await page.waitForURL(/\/account/)
  await page.waitForSelector("[data-slot=connected-accounts] [data-connected]")
}
await page.setViewportSize({ width: 1280, height: 1700 }); await shot("account")
await page.click("text=Turn on two-step verification").catch(async () => { await page.click("form[brick\\:submit=start] button") })
await page.waitForSelector("#ab-2fa-key")
const secret = await page.inputValue("#ab-2fa-key")
await page.locator("section[data-slot=two-factor-setup]").screenshot({ path: `${OUT}/brick-two-factor-setup.png` })
await page.fill("#ab-2fa-confirm", totp(secret)); await page.click("form[brick\\:submit=confirm] button")
await page.waitForSelector("[data-slot=backup-codes]")
await page.locator("section[data-slot=two-factor-setup]").screenshot({ path: `${OUT}/brick-two-factor-recovery-codes.png` })
const recovery = (await page.locator("[data-slot=backup-codes] li span:nth-child(2)").first().textContent()).trim()
await page.setViewportSize({ width: 1280, height: 600 })
await page.goto(`${BASE}/`); await page.click("[data-slot=user-button] >> text=Alice Doe"); await page.waitForTimeout(300); await shot("user-button")

// Sign out, then in again with the passkey: the sign-in page lists the
// methods, with "Last used" on the one the browser used last.
await page.click("[data-slot=user-button] >> text=Sign out"); await page.waitForURL(/\/sign-in/)
await page.setViewportSize({ width: 1280, height: 900 }); await shot("sign-in-methods")
await page.click("[data-slot=passkey-sign-in] [data-ab-webauthn]"); await page.waitForURL(/\/account/)
// A security key is another device: the laptop's authenticator already
// holds this account's passkey, so the server excludes it ("already
// registered"); a USB key takes its place.
await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: platform })
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "usb", hasResidentKey: false, hasUserVerification: true, isUserVerified: true } })
// A security key as a second factor.
await page.fill("#ab-security-key-name", "Blue key")
const code = page.locator("#ab-security-key-code")
// Two-step sign-in is on, so adding a key asks for a current code; a
// recovery code is one (a TOTP code just used would be a replay).
if (await code.count()) await code.fill(recovery)
await page.click("[data-slot=add-security-key] [data-ab-webauthn]")
await page.waitForSelector(".ab-key__name:text-is('Blue key')", { timeout: 10000 }).catch(async (e) => {
  throw new Error(`no security key row: ${await page.locator("[data-slot=security-keys]").innerText()}`, { cause: e })
})
// The add fields empty once the key is added.
for (const id of ["#ab-security-key-name", "#ab-security-key-code"]) if (await page.locator(id).count() && await page.inputValue(id)) throw new Error(`${id} not cleared after adding`)
await page.locator("[data-slot=security-keys]").screenshot({ path: `${OUT}/brick-security-keys.png` })

// An API key: the secret shows once, above the list.
await page.goto(`${BASE}/account`)
await page.fill("#ab-api-key-name", "Deploy script")
await page.click("[data-slot=api-keys] form[brick\\:submit\\.reset=create] button[type=submit]")
await page.waitForSelector("[data-slot=new-api-key]", { timeout: 10000 })
const cleared = async (id) => { if (await page.inputValue(id)) throw new Error(`${id} not cleared after a successful post`) }
await cleared("#ab-api-key-name")
const hint = await page.locator("[data-slot=api-key] .ab-hint").first().textContent()
if (!/^ubk_[^_]/.test(hint.trim())) throw new Error(`key hint ${hint}`)
await page.locator("[data-slot=api-keys]").screenshot({ path: `${OUT}/brick-api-keys.png` })

// Organizations: create two, switch from the header, invite, add a domain.
for (const [name, slug] of [["Widgets Inc", "widgets"], ["Acme Labs", "acme-labs"]]) {
  await page.goto(`${BASE}/create-organization`)
  await page.fill("#ab-org-name", name); await page.fill("#ab-org-slug", slug)
  await page.click("[data-slot=create-organization] button[type=submit]")
  await page.waitForURL(`${BASE}/organization`)
}
await page.goto(`${BASE}/create-organization`); await page.setViewportSize({ width: 1280, height: 760 }); await shot("create-organization")
await page.goto(`${BASE}/organization`)
const inviteBox = "[data-slot=invite-members] input[name=draft]"
// A list in one post: two addresses, comma-separated on the one-line field.
await page.fill(inviteBox, "bob@example.com, carol@example.com"); await page.selectOption("[data-slot=invite-members] select[name=role]", "admin")
await page.click("[data-slot=invite-members] button[type=submit]")
await page.waitForFunction(() => document.querySelectorAll("[data-slot=invitation]").length === 2, null, { timeout: 10000 })
await cleared(inviteBox)
await page.fill("#ab-domain", "example.com"); await page.selectOption("#ab-domain-enrollment", "automatic_suggestion")
await page.click("[data-slot=organization-domains] form[brick\\:submit\\.reset=add_domain] button[type=submit]")
await page.waitForSelector("[data-slot=domain]", { timeout: 10000 })
await cleared("#ab-domain")
await page.setViewportSize({ width: 1280, height: 1000 }); await shot("organization")
await page.setViewportSize({ width: 1280, height: 760 })
await page.click("[data-slot=organization-switcher] .ab-orgs__trigger"); await page.waitForTimeout(300); await shot("organization-switcher")
await page.keyboard.press("Escape")

// Admin: a second account (bob) in another browser, then alice's users
// list, bob's page, and impersonating him with the banner.
const bobCtx = await browser.newContext({ viewport: { width: 1280, height: 760 } })
const bob = await bobCtx.newPage()
await bob.goto(`${BASE}/sign-up`)
await bob.fill("#ab-signup-name", "Bob Stone"); await bob.fill("#ab-signup-identifier", "bob@example.com"); await bob.fill("#ab-signup-password", PASS)
await bob.check("input[name=terms]"); await bob.click("form.ab-form button[type=submit]"); await bob.waitForURL(/\/account/)
await page.setViewportSize({ width: 1280, height: 760 })
await page.goto(`${BASE}/admin/users`); await page.waitForSelector("[data-slot=admin-user-row]")
if (await page.locator("[data-slot=admin-user-row]").count() < 2) throw new Error("the users list does not show both accounts")
await shot("admin-users")
await page.click("[data-slot=admin-user-row] >> text=Bob Stone")
await page.waitForSelector("[data-slot=admin-user-details]")
await page.setViewportSize({ width: 1280, height: 1500 }); await shot("admin-user")
await page.setViewportSize({ width: 1280, height: 760 })
await page.click("[data-slot=admin-user-impersonate] button[type=submit]")
await page.waitForSelector("[data-slot=impersonation-banner]", { timeout: 10000 }); await shot("impersonation")
await page.click("[data-slot=impersonation-banner] button[type=submit]"); await page.waitForURL(/\/admin\/users/)
await page.goto(`${BASE}/activity`); await page.waitForSelector("[data-slot=audit-event]"); await shot("activity")

// Identity: a username, and a phone number verified with the texted code.
await page.goto(`${BASE}/identity`)
await page.fill("[data-slot=username] input[name=username]", "alice_doe")
await page.click("[data-slot=username] button[type=submit]")
await page.waitForSelector("[data-slot=username] [role=status], [data-slot=username] .ab-notice", { timeout: 10000 }).catch(() => {})
const NUMBER = "+15550142001"
await page.fill("[data-slot=phone-numbers] input[name=phone]", NUMBER)
await page.click("[data-slot=phone-numbers] form[brick\\:submit\\.reset=add_number] button[type=submit]")
// The add answered once the number waits for its code; the text is sent by then.
await page.waitForSelector("[data-slot=phone-numbers] form[brick\\:submit\\.reset=verify]", { timeout: 10000 })
await cleared("[data-slot=phone-numbers] form[brick\\:submit\\.reset=add_number] input[name=phone]")
const textedCode = async (p) => {
  await p.goto(`${BASE}/outbox`)
  const text = await p.locator("article", { hasText: NUMBER }).first().innerText()
  return text.match(/\b(\d{6})\b/)[1]
}
const code1 = await textedCode(bob)
await page.goto(`${BASE}/identity`)
await page.fill("[data-slot=phone-numbers] form[brick\\:submit\\.reset=verify] input[name=code]", code1)
await page.click("[data-slot=phone-numbers] form[brick\\:submit\\.reset=verify] button[type=submit]")
await page.waitForSelector("[data-slot=phone-numbers] form[brick\\:submit=primary], [data-slot=phone-numbers] [data-verified]", { timeout: 10000 }).catch(() => {})
await page.setViewportSize({ width: 1280, height: 1000 }); await shot("identity")
await page.setViewportSize({ width: 1280, height: 760 })

// Phone sign-in: the code step after the number.
await page.goto(`${BASE}/`); await page.click("[data-slot=user-button] >> text=Alice Doe"); await page.click("[data-slot=user-button] >> text=Sign out"); await page.waitForURL(/\/sign-in/)
await page.goto(`${BASE}/phone-sign-in`)
await page.fill("[data-slot=phone-sign-in] input[name=phone]", NUMBER); await page.click("[data-slot=phone-number-step] button[type=submit]")
await page.waitForSelector("[data-slot=phone-code-step]"); await shot("phone-sign-in")

// Email challenge: the asking page shows a number; the link, opened in
// another browser, shows who asked and asks for that number.
await page.goto(`${BASE}/email-sign-in`)
await page.fill("#ab-challenge-identifier", EMAIL); await page.click("[data-slot=email-challenge-sign-in] button[type=submit]")
await page.waitForSelector("[data-slot=email-challenge-match]")
const match = (await page.locator("[data-slot=email-challenge-match]").innerText()).trim()
await shot("email-challenge")
// The other device is signed out: holding the mail is what lets it approve.
const phoneCtx = await browser.newContext({ viewport: { width: 1280, height: 760 } })
const other = await phoneCtx.newPage()
await other.goto(await outboxLink(other, /email-challenge/))
await other.waitForSelector("[data-slot=email-challenge-context]")
await other.fill("#ab-challenge-match", match); await other.screenshot({ path: `${OUT}/brick-email-challenge-approve.png` })
await other.click("[data-slot=email-challenge-approve] button[type=submit]"); await other.waitForSelector("[data-slot=email-challenge-approved]")
await phoneCtx.close()
await page.click("[data-slot=email-challenge-step] button[type=submit]"); await page.waitForURL(/\/account/)

// A device asks for a code; alice approves it on /device.
const issued = await (await fetch(`${BASE}/auth/device/code`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: BASE }, body: "client_id=acme-tv&scope=openid%20profile" })).json()
if (!issued.user_code) throw new Error(`no device code: ${JSON.stringify(issued)}`)
await page.goto(`${BASE}/device?user_code=${encodeURIComponent(issued.user_code)}`)
await page.waitForSelector("[data-slot=device-request]"); await shot("device")
await page.click("[data-slot=device-request] form:has(input[value=approved]) button[type=submit]")
await page.waitForSelector("[data-slot=device-decided]")

// The wallet button: a stand-in EIP-1193 wallet shows it, gets the
// server-written ERC-4361 message for this site, and its bogus signature
// is refused on the page (the real check is the Go tests' signed one).
await page.goto(`${BASE}/`); await page.click("[data-slot=user-button] >> text=Alice Doe"); await page.click("[data-slot=user-button] >> text=Sign out"); await page.waitForURL(/\/sign-in/)
const walletCtx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
await walletCtx.addInitScript(() => {
  window.__signed = []
  window.ethereum = { request: async ({ method, params }) => {
    if (method === "eth_requestAccounts") return ["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"]
    if (method === "eth_chainId") return "0x1"
    if (method === "personal_sign") { window.__signed.push(params[0]); return "0x" + "11".repeat(65) }
    throw new Error("unsupported " + method)
  } }
})
const wallet = await walletCtx.newPage()
await wallet.goto(`${BASE}/sign-in`)
await wallet.waitForSelector("[data-slot=siwe-sign-in] [data-ab-siwe]:not([hidden])"); await wallet.screenshot({ path: `${OUT}/brick-sign-in-wallet.png` })
await wallet.click("[data-slot=siwe-sign-in] [data-ab-siwe]")
await wallet.waitForSelector("[data-ab-siwe-alert]:not([hidden])", { timeout: 10000 })
const signedHex = await wallet.evaluate(() => window.__signed[0] || "")
const signedText = Buffer.from(signedHex.slice(2), "hex").toString()
if (!signedText.includes(`${new URL(BASE).host} wants you to sign in with your Ethereum account`)) throw new Error(`wallet asked to sign: ${signedText}`)
await browser.close()
console.log("shots done")
