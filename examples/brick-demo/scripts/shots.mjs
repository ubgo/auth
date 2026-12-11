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
await shot("sign-up")
await page.click("form.ab-form button[type=submit]"); await page.waitForURL(/\/account/)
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
await page.click("[data-slot=api-keys] form[brick\\:submit=create] button[type=submit]")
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
await page.fill("#ab-invite-email", "bob@example.com"); await page.selectOption("#ab-invite-role", "admin")
await page.click("[data-slot=organization-invitations] form[brick\\:submit=invite] button[type=submit]")
await page.waitForSelector("[data-slot=invitation]", { timeout: 10000 })
await cleared("#ab-invite-email")
await page.fill("#ab-domain", "example.com"); await page.selectOption("#ab-domain-enrollment", "automatic_suggestion")
await page.click("[data-slot=organization-domains] form[brick\\:submit=add_domain] button[type=submit]")
await page.waitForSelector("[data-slot=domain]", { timeout: 10000 })
await cleared("#ab-domain")
await page.setViewportSize({ width: 1280, height: 1000 }); await shot("organization")
await page.setViewportSize({ width: 1280, height: 760 })
await page.click("[data-slot=organization-switcher] .ab-orgs__trigger"); await page.waitForTimeout(300); await shot("organization-switcher")
await browser.close()
console.log("shots done")
