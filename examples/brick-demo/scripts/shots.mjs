// Screenshots of the brick demo for the docs (dummy account only).
import { chromium } from "playwright"
import crypto from "node:crypto"

const BASE = process.env.DEMO_URL ?? "http://localhost:8095"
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
await page.goto(`${BASE}/account`); await page.setViewportSize({ width: 1280, height: 1100 }); await shot("account")
await page.click("text=Turn on two-step verification").catch(async () => { await page.click("form[brick\\:submit=start] button") })
await page.waitForSelector("#ab-2fa-key")
const secret = await page.inputValue("#ab-2fa-key")
await page.locator("section[data-slot=two-factor-setup]").screenshot({ path: `${OUT}/brick-two-factor-setup.png` })
await page.fill("#ab-2fa-confirm", totp(secret)); await page.click("form[brick\\:submit=confirm] button")
await page.waitForSelector("[data-slot=backup-codes]")
await page.locator("section[data-slot=two-factor-setup]").screenshot({ path: `${OUT}/brick-two-factor-recovery-codes.png` })
await page.setViewportSize({ width: 1280, height: 600 })
await page.goto(`${BASE}/`); await page.click("[data-slot=user-button] >> text=Alice Doe"); await page.waitForTimeout(300); await shot("user-button")
await browser.close()
console.log("shots done")
