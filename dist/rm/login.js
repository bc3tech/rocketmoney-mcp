import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { addExtra } from "puppeteer-extra";
import Stealth from "puppeteer-extra-plugin-stealth";
import vanilla from "rebrowser-puppeteer-core";
import { seedSession, sessionStatus } from "./session.js";
import { currentTotpCode, parseTotpSecret } from "./totp.js";
// Auth0/Cloudflare bot-detection flags plain headless Chromium (the CDP
// Runtime.enable leak + navigator.webdriver + headless signals). rebrowser-
// puppeteer-core patches the CDP leak; the stealth plugin patches the fingerprint;
// and we launch HEADFUL (headless is itself the tell - verified: headless is
// blocked, headful reaches the MFA screen). On Fly the process runs under Xvfb so
// "headful" works without a real display.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const puppeteer = addExtra(vanilla);
puppeteer.use(Stealth());
// ── Headless auto-login (Fly-side) ─────────────────────────────────
//
// Rocket Money's web session is a short-lived rolling cookie with no offline
// refresh token (see session.ts). The normal way to keep it alive is the
// rotating cookie jar + RefreshAuthToken keepalive. This module is the FALLBACK
// for when the session has fully died: it drives Auth0's login form in a headless
// Chromium and seeds a fresh `tb.auth0.sid` back into the same jar.
//
// Hard-won constraints — the hugin-2 RM spike chain (git.bc3.tech/bc3tech/
// hugin-2 #20, #22 + phase3a evidence 2026-12-22) and the #165 harness runs
// (2026-12-24):
//   * The login is Auth0's hosted form on `auth.rocketaccount.com`: email +
//     password, no CAPTCHA on load, no device wall, no bot detection on a
//     fresh residential-IP Chromium (#22 gate 5).
//   * MFA is an Auth0 OTP challenge (`/u/mfa-otp-challenge`) fed by an
//     AUTHENTICATOR-APP TOTP — not an SMS text (#20, #22 gate 5). With
//     ROCKETMONEY_TOTP_SECRET set, this server computes the code itself
//     (RFC 6238, see totp.ts) and the whole login runs unattended — the
//     hugin-2 harness proved the flow end to end in ~18s with zero owner
//     input (#22 gate 6). Without a secret, the run parks and waits for a
//     code from /auth (manual entry or the SMS-forwarder webhook) — the
//     old fallback, kept for accounts whose MFA we cannot automate.
//   * Auth0 can RESUME STRAIGHT AT MFA when a prior attempt already passed
//     the password step (#165 run): skip the fill steps whenever the bounce
//     lands on an MFA path — probing for the email form first would burn the
//     run on "no login form".
//   * The MFA page HYDRATES AFTER the challenge path appears (#165 run):
//     poll for the code field, never probe it once.
//   * A transient anti-abuse wall ("Unfortunately, we detected something
//     unusual...") can appear on the login host after repeated logins from
//     one environment (#165 run). It is NOT a CAPTCHA and NOT a credentials
//     problem: the exponential backoff below is the cooldown, and one
//     bounded retry clears it. Escalate only if it persists across retries.
//   * We keep a PERSISTENT Chromium profile on the volume so, once seeded,
//     Auth0 recognizes the device and silently renews (prompt=none) with no
//     MFA at all. The profile also holds the app-origin IndexedDB that is
//     half of the login-state chain — cookie + IndexedDB + auth-origin
//     silent renew (#32/#33 teardown): clearing cookies alone re-issues the
//     session, and "logged out" must be verified by content, not hostname.
//   * Auth0 Attack Protection blocks high-velocity auth from one IP. So this is
//     rate-limited with exponential backoff and only ever runs on a dead session.
//   * The persistent profile must be seeded from the SAME egress IP it will run
//     on (here: Fly), or Auth0 treats the IP change as suspicious.
const EMAIL = () => process.env.ROCKETMONEY_EMAIL ?? "";
const PASSWORD = () => process.env.ROCKETMONEY_PASSWORD ?? "";
// The MFA secret from the RM enrollment QR (profile → Security → Multi-Factor
// Authentication → Authenticator App). Bare base32 or a whole otpauth:// URI —
// parseTotpSecret takes either. Set it and MFA needs no human.
const TOTP_SECRET = () => process.env.ROCKETMONEY_TOTP_SECRET ?? "";
const CHROMIUM = () => process.env.CHROMIUM_PATH ?? "/usr/bin/chromium";
// Optional SOCKS5/HTTP proxy for Chromium's egress. Auth0 attack-protection
// hard-blocks datacenter IPs, so on Fly we route the login browser through a
// residential exit (a SOCKS5 proxy on the home Mac Mini, reached over Tailscale)
// e.g. ROCKETMONEY_LOGIN_PROXY=socks5://100.93.15.8:7333. Empty = direct.
const PROXY = () => process.env.ROCKETMONEY_LOGIN_PROXY ?? "";
const STATE_DIR = () => process.env.ROCKETMONEY_STATE_DIR ?? "/data/rocketmoney";
const PROFILE_DIR = () => join(STATE_DIR(), "chrome-profile");
const USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";
const APP_URL = "https://app.rocketmoney.com/";
/** Auto-login is only attempted when explicitly enabled AND creds are present. */
export function autoLoginConfigured() {
    return process.env.ROCKETMONEY_AUTO_LOGIN === "1" && !!EMAIL() && !!PASSWORD();
}
/** True when a TOTP secret is set — MFA then needs no human at all. */
export function totpConfigured() {
    return !!TOTP_SECRET().trim();
}
// The Auth0 hosted-login host (spike-observed 2026-12-22, hugin-2 #22): the
// public client id NNg96vKQwwVfQEotsYS2i7zNm7rHJ8B rides in every login URL.
// Landing here with no sid means the saved session did not hold.
export const LOGIN_HOST_MARKER = "auth.rocketaccount.com";
// The MFA challenge path on the Auth0 host. Observed shapes:
// `/u/mfa-otp-challenge` (authenticator-app TOTP — what RM's tenant issues
// today) and `mfa-sms-challenge` (an earlier observation). One broad match
// covers both; the TOTP/manual split is decided by whether a secret is
// configured.
export function isMfaChallenge(url) {
    return /mfa/i.test(url);
}
// The identifier field of Auth0's universal prompt (RM's tenant shows email +
// password on one "Welcome back" form; identifier-first tenants split them).
const EMAIL_SELECTORS = [
    "input[name='username']",
    "input[type='email']",
    "input#username",
    "input[autocomplete='username']",
];
// The MFA code field on the Auth0 Universal Prompt. The challenge page
// HYDRATES AFTER the path appears (hugin-2 #165 run), so every lookup is a
// poll, never a one-shot probe.
const MFA_CODE_SELECTORS = [
    "input[name='mfa-code']",
    "input#mfa-code",
    "input[autocomplete='one-time-code']",
    "input[name='code']",
    "input#code",
    "input[inputmode='numeric']",
    "input[type='text']",
];
// Auth0's transient anti-abuse wall (hugin-2 #165 run, 2026-12-24): repeated
// logins from one environment can trigger "Unfortunately, we detected
// something unusual...". Not a CAPTCHA, not a credentials problem — the
// caller's backoff is the cooldown and one bounded retry clears it.
const ANTI_ABUSE_RE = /detected something unusual/i;
// Auth0's wrong-credentials message on the universal prompt. Retrying a bad
// password only feeds attack protection, so name it and stop.
const BAD_CREDS_RE = /wrong email or password/i;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let pendingOtp = null;
// A code can arrive (via the SMS webhook) a moment BEFORE the run parks, or after.
// Buffer it briefly so ordering never loses a code: submitOtp resolves a waiter if
// one is parked, else stashes the code; waitForOtp consumes a fresh buffered code
// on arm. TTL keeps a stale code from satisfying a much-later run.
let bufferedCode = null;
const OTP_BUFFER_TTL = 120_000;
/** True while a login run is blocked waiting for the user to submit an MFA code. */
export function otpPending() {
    return pendingOtp !== null;
}
/**
 * Provide an MFA code (from the /auth box or the SMS webhook). Resolves a parked
 * waiter if there is one; otherwise buffers it (TTL) so a code that races ahead of
 * the park still gets used. Returns { consumed } = whether a waiter took it now.
 */
export function submitOtp(code) {
    const c = code.trim();
    if (!c)
        return { accepted: false, consumed: false };
    if (pendingOtp) {
        const w = pendingOtp;
        pendingOtp = null;
        w.resolve(c);
        return { accepted: true, consumed: true };
    }
    bufferedCode = { code: c, at: Date.now() };
    return { accepted: true, consumed: false };
}
/** Disarm an OTP waiter when the run ends, so it can't outlive the browser. */
function cancelOtp() {
    if (!pendingOtp)
        return;
    const w = pendingOtp;
    pendingOtp = null;
    w.resolve(null);
}
function waitForOtp(timeoutMs) {
    // A code that arrived just before we parked is waiting in the buffer - use it.
    if (bufferedCode && Date.now() - bufferedCode.at < OTP_BUFFER_TTL) {
        const c = bufferedCode.code;
        bufferedCode = null;
        return Promise.resolve(c);
    }
    bufferedCode = null; // drop anything stale
    return new Promise((resolve) => {
        pendingOtp = { resolve, since: Date.now() };
        setTimeout(() => {
            if (pendingOtp) {
                pendingOtp = null;
                resolve(null);
            }
        }, timeoutMs);
    });
}
let inFlight = null;
let lastAttempt = 0;
let failures = 0;
function recordResult(reason, r) {
    try {
        const dir = STATE_DIR();
        if (!existsSync(dir))
            mkdirSync(dir, { recursive: true });
        const row = { at: new Date().toISOString(), reason, ...r };
        writeFileSync(join(dir, "login-last.json"), JSON.stringify(row, null, 2));
    }
    catch {
        /* never let bookkeeping break a login */
    }
}
/** The last login run's outcome (survives restarts). Null if none recorded. */
export function lastLoginResult() {
    try {
        return JSON.parse(readFileSync(join(STATE_DIR(), "login-last.json"), "utf8"));
    }
    catch {
        return null;
    }
}
const MIN_INTERVAL_MS = 15 * 60 * 1000; // never re-login more than ~4x/hour
const MAX_BACKOFF_MS = 6 * 60 * 60 * 1000; // cap backoff at 6h
function backoffMs() {
    // 15m, 30m, 60m, ... capped. Keeps us well under Auth0's attack-protection radar.
    return Math.min(MIN_INTERVAL_MS * 2 ** failures, MAX_BACKOFF_MS);
}
/** Human-readable reason the next attempt is (not) allowed yet. */
export function loginCooldownMs() {
    return Math.max(0, backoffMs() - (Date.now() - lastAttempt));
}
/**
 * Attempt a headless login. Deduped (concurrent callers share one run) and
 * rate-limited with exponential backoff on failure. `force` bypasses the
 * cooldown (used by the manual "Log in now" button on /auth).
 */
export function attemptLogin(reason, force = false) {
    if (inFlight)
        return inFlight;
    if (!autoLoginConfigured()) {
        return Promise.resolve({ ok: false, error: "auto-login not configured (set ROCKETMONEY_AUTO_LOGIN=1 + creds)" });
    }
    if (!force && loginCooldownMs() > 0) {
        return Promise.resolve({
            ok: false,
            error: `rate-limited; next attempt in ${Math.ceil(loginCooldownMs() / 60000)}m`,
        });
    }
    inFlight = doLogin(reason)
        .then((r) => {
        failures = r.ok ? 0 : failures + 1;
        recordResult(reason, r);
        return r;
    })
        .catch((e) => {
        failures += 1;
        const r = { ok: false, error: String(e?.message ?? e) };
        recordResult(reason, r);
        return r;
    })
        .finally(() => {
        lastAttempt = Date.now();
        inFlight = null;
    });
    return inFlight;
}
// ── DOM helpers ────────────────────────────────────────────────────
async function firstVisible(page, selectors, timeout = 12000) {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
        for (const sel of selectors) {
            try {
                const el = await page.$(sel);
                if (el && (await el.boundingBox()))
                    return el;
            }
            catch {
                // "Execution context was destroyed" - page is mid-navigation. Skip this
                // tick; the element (if any) will be there once navigation settles.
            }
        }
        await sleep(250);
    }
    return null;
}
/** Read the app-domain cookies and return {sid, header}. Tolerant of a navigating page. */
async function readSession(page) {
    try {
        // page.cookies(url) is deprecated in favor of the CDP-backed browser context,
        // but remains the simplest per-URL read and is stable for our use.
        const cookies = await page.cookies(APP_URL);
        const sid = cookies.find((c) => c.name === "tb.auth0.sid")?.value ?? null;
        const header = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
        return { sid, header };
    }
    catch {
        return { sid: null, header: "" }; // navigating; try again next tick
    }
}
/** Best-effort visible page text ("" mid-navigation). Used to tell Auth0's
 *  anti-abuse wall and wrong-credentials states apart from a slow render. */
async function pageText(page) {
    try {
        return await page.$eval("body", (el) => el.innerText ?? "");
    }
    catch {
        return "";
    }
}
// ── The login run ──────────────────────────────────────────────────
async function doLogin(reason) {
    const profile = PROFILE_DIR();
    if (!existsSync(profile))
        mkdirSync(profile, { recursive: true });
    // Clear a stale singleton lock from a crashed prior run so launch doesn't hang.
    for (const lock of ["SingletonLock", "SingletonCookie", "SingletonSocket"]) {
        try {
            rmSync(join(profile, lock), { force: true });
        }
        catch {
            /* best effort */
        }
    }
    const proxy = PROXY();
    console.log(`[auto-login] starting (${reason})${proxy ? ` via proxy ${proxy}` : ""}`);
    let browser = null;
    try {
        const args = [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1280,900",
        ];
        // Route all of Chromium's traffic (incl. remote DNS) through the proxy so
        // Auth0 sees the residential exit IP, not Fly's. --proxy-bypass-list=<-loopback>
        // keeps the SOCKS handshake itself direct while sending every real host out.
        if (proxy) {
            args.push(`--proxy-server=${proxy}`, "--proxy-bypass-list=<-loopback>");
        }
        browser = (await puppeteer.launch({
            executablePath: CHROMIUM(),
            headless: false, // headful (under Xvfb on Fly): headless is what gets bot-flagged
            userDataDir: profile,
            args,
            defaultViewport: { width: 1280, height: 900 },
            protocolTimeout: 120000,
        }));
        const page = (await browser.pages())[0] ?? (await browser.newPage());
        await page.setUserAgent(USER_AGENT);
        // Detect a browser/tab death so the poll loop fails fast instead of spinning
        // against a dead page for the full timeout (a headful Chrome can get OOM-killed
        // mid-run). The loop checks this flag every tick.
        let browserDead = false;
        browser.on("disconnected", () => {
            browserDead = true;
        });
        page.on("error", (e) => {
            browserDead = true;
            console.warn(`[auto-login] page crashed: ${e.message}`);
        });
        // domcontentloaded, NOT networkidle2: the app fires a constant stream of
        // analytics/tracker requests (__ps_*, Segment, Datadog, Stripe, Intercom), so
        // over the proxied residential link the network never goes quiet and
        // networkidle2 burns its full timeout and throws.
        //
        // And the goto is non-fatal: over the home SOCKS link the app->Auth0 redirect
        // chain intermittently exceeds the nav budget, but the page usually loaded
        // fine anyway. Catching it lets firstVisible() below poll for the form rather
        // than the whole run dying on a slow (but successful) navigation.
        try {
            await page.goto(APP_URL, { waitUntil: "domcontentloaded", timeout: 90000 });
        }
        catch (e) {
            console.warn(`[auto-login] initial nav slow (${e.message}); polling for the form anyway`);
        }
        await sleep(3000);
        // Path 1: trusted profile silently renewed -> already have a session.
        {
            const s = await readSession(page);
            if (s.sid) {
                seedSession(s.header);
                console.log("[auto-login] warm renewal succeeded (no login form, no MFA)");
                return { ok: true };
            }
        }
        // Path 2: what did the bounce land on? Auth0's redirect chain can resume
        // the transaction STRAIGHT AT MFA when a prior attempt already passed the
        // password step (hugin-2 #165 run learning) — so probe for the MFA path
        // first and skip the fill steps entirely when it is already there.
        // Otherwise fill the identifier-first Auth0 login form.
        // Generous: every hop here is proxied through the home SOCKS exit, so Auth0's
        // JS can take far longer to render its inputs than on a direct link. A 12s
        // wait raced the render and reported "no login form" while the page was still
        // painting (the failure screenshot showed a fully-rendered form).
        let emailEl = null;
        if (!isMfaChallenge(page.url())) {
            emailEl = await firstVisible(page, EMAIL_SELECTORS, 45000);
            // The wait may have ended on a late MFA redirect (the chain through the
            // proxy is slow): re-check the URL before declaring failure.
            if (!emailEl && !isMfaChallenge(page.url())) {
                // Read the page before blaming attack protection: Auth0's transient
                // anti-abuse wall and its wrong-credentials error are both real states
                // that need different responses (backoff retry vs. fix the creds).
                const text = await pageText(page);
                await snapshot(page, "noform");
                const onLoginHost = page.url().includes(LOGIN_HOST_MARKER);
                if (ANTI_ABUSE_RE.test(text)) {
                    return {
                        ok: false,
                        error: "Auth0 anti-abuse wall (transient; NOT a credentials problem - the backoff retry clears it; see noform.png)",
                    };
                }
                if (BAD_CREDS_RE.test(text)) {
                    return {
                        ok: false,
                        error: "Auth0 rejected the credentials (wrong email or password). Fix ROCKETMONEY_EMAIL/ROCKETMONEY_PASSWORD - retrying only feeds attack protection.",
                    };
                }
                return {
                    ok: false,
                    error: `no session and no login form${onLoginHost ? ` (on the Auth0 login host ${LOGIN_HOST_MARKER})` : ""} (possible attack-protection block; see noform.png)`,
                };
            }
        }
        if (emailEl) {
            await emailEl.click({ count: 3 });
            await emailEl.type(EMAIL(), { delay: 30 });
            let pwEl = await firstVisible(page, ["input[type='password']", "input#password"], 4000);
            if (!pwEl) {
                const cont = await firstVisible(page, ["button[type='submit']", "button[name='action']"]);
                if (cont)
                    await cont.click();
                else
                    await emailEl.press("Enter");
                await sleep(2500);
                pwEl = await firstVisible(page, ["input[type='password']", "input#password"], 30000);
            }
            if (!pwEl) {
                await snapshot(page, "nopassword");
                return { ok: false, error: "password field never appeared" };
            }
            await pwEl.click({ count: 3 });
            await pwEl.type(PASSWORD(), { delay: 30 });
            const submit = await firstVisible(page, ["button[type='submit']", "button[name='action']", "input[type='submit']"]);
            if (!submit)
                return { ok: false, error: "no submit button after password" };
            await submit.click();
            console.log("[auto-login] credentials submitted");
        }
        // Validate the TOTP secret ONCE up front: a malformed secret must fail
        // fast with a clear message, not spin the poll loop until timeout.
        let totpSecret = null;
        if (totpConfigured()) {
            try {
                totpSecret = parseTotpSecret(TOTP_SECRET());
            }
            catch (e) {
                return {
                    ok: false,
                    error: `ROCKETMONEY_TOTP_SECRET is malformed (${e.message}). Paste the bare base32 secret or the whole otpauth:// URI from the RM enrollment QR.`,
                };
            }
        }
        // Path 3: watch for success, or an MFA challenge we must satisfy.
        //
        // Two MFA shapes (hugin-2 #20/#22): with a TOTP secret the challenge is an
        // authenticator-app OTP the server computes itself (auto-fill, no human —
        // the #22 gate-6 shape: ~18s end to end, zero owner input). Without one,
        // the run parks and waits for a code from /auth (manual entry or the
        // SMS-forwarder webhook) — the old fallback.
        //
        // The manual OTP wait is ARMED but never awaited inline: the loop must keep
        // polling the page the whole time. A session can appear while an OTP is
        // outstanding - MFA satisfied out-of-band (someone types the code into the
        // window, a push approval lands, or Auth0 declines to challenge). Awaiting
        // the OTP inline blinded this loop, so a completed login sat unnoticed
        // until timeout.
        const overall = Date.now() + 5 * 60 * 1000; // generous: covers one OTP round-trip
        let otpArmed = false;
        let otpSubmitted = false;
        let inboundCode = null;
        // TOTP auto-fill pacing. The code rotates every 30s, so a submission made
        // near a window boundary can land on the wrong one: resubmit with a fresh
        // code once the window has turned. Bounded — a wrong secret or a persistent
        // reject must not loop forever (attack protection punishes velocity).
        let totpSubmittedAt = 0;
        let totpAttempts = 0;
        let onMfaSince = 0;
        const TOTP_MAX_ATTEMPTS = 3;
        const TOTP_RESUBMIT_AFTER_MS = 35_000;
        const MFA_FIELD_HYDRATION_BUDGET_MS = 90_000;
        while (Date.now() < overall) {
            await sleep(1500);
            // Bail immediately if the browser/tab died - don't spin on a dead page.
            if (browserDead || page.isClosed()) {
                return { ok: false, error: "browser crashed/disconnected mid-login (check VM memory)" };
            }
            // The whole body is best-effort: the page redirects underneath us (email->
            // password, submit->MFA, MFA->callback), and any call landing mid-navigation
            // throws "Execution context was destroyed". Since this is a poll loop, we
            // just skip the offending tick and try again once navigation settles.
            try {
                // Always check for a session FIRST, on every tick, whatever else is pending.
                const s = await readSession(page);
                if (s.sid) {
                    seedSession(s.header);
                    console.log(`[auto-login] success${totpAttempts > 0 || otpArmed ? " (MFA satisfied)" : ""}`);
                    return { ok: true };
                }
                const onMfa = isMfaChallenge(page.url());
                if (onMfa && onMfaSince === 0)
                    onMfaSince = Date.now();
                // TOTP auto-fill: the challenge page HYDRATES AFTER the path appears
                // (hugin-2 #165 run), so poll for the field instead of probing once.
                // Compute the code at submit time — it rotates every 30s. Never log
                // the code or the secret (hygiene).
                if (onMfa && totpSecret) {
                    const fresh = totpSubmittedAt === 0 || Date.now() - totpSubmittedAt > TOTP_RESUBMIT_AFTER_MS;
                    if (fresh && totpAttempts < TOTP_MAX_ATTEMPTS) {
                        const codeEl = await firstVisible(page, MFA_CODE_SELECTORS, 20_000);
                        if (codeEl) {
                            const code = currentTotpCode(totpSecret);
                            await codeEl.click({ count: 3 });
                            await codeEl.type(code, { delay: 40 });
                            const verify = await firstVisible(page, ["button[type='submit']", "button[name='action']"], 5000);
                            if (verify)
                                await verify.click();
                            totpSubmittedAt = Date.now();
                            totpAttempts += 1;
                            console.log(`[auto-login] TOTP code submitted (attempt ${totpAttempts}/${TOTP_MAX_ATTEMPTS})`);
                        }
                        else if (Date.now() - onMfaSince > MFA_FIELD_HYDRATION_BUDGET_MS) {
                            await snapshot(page, "mfa-no-field");
                            return {
                                ok: false,
                                error: "MFA challenge path appeared but the code field never hydrated (see mfa-no-field.png)",
                            };
                        }
                    }
                    // Keep polling for the session every tick; the gate above paces
                    // the resubmits. The session check runs first on every tick.
                    continue;
                }
                // No TOTP secret: manual fallback. Arm the OTP waiter once, without
                // blocking this loop.
                if (onMfa && !otpArmed) {
                    otpArmed = true;
                    console.log("[auto-login] MFA challenge, no TOTP secret configured - waiting for a code via /auth or the SMS webhook");
                    void waitForOtp(4 * 60 * 1000).then((c) => {
                        inboundCode = c;
                    });
                }
                // A code arrived (via /auth/otp or the SMS webhook) -> type it once.
                if (inboundCode && !otpSubmitted) {
                    const code = inboundCode;
                    inboundCode = null;
                    const codeEl = await firstVisible(page, MFA_CODE_SELECTORS);
                    if (codeEl) {
                        await codeEl.click({ count: 3 });
                        await codeEl.type(code, { delay: 40 });
                        const verify = await firstVisible(page, ["button[type='submit']", "button[name='action']"]);
                        if (verify)
                            await verify.click();
                        otpSubmitted = true;
                        console.log("[auto-login] MFA code submitted");
                    }
                    else {
                        // Page already moved on (e.g. MFA completed another way) - keep polling
                        // for the session rather than failing outright.
                        console.warn("[auto-login] code supplied but no code field; still watching for a session");
                    }
                }
            }
            catch (e) {
                console.warn(`[auto-login] transient (navigating): ${e.message}`);
            }
        }
        await snapshot(page, otpArmed || totpAttempts > 0 ? "mfa-timeout" : "timeout");
        return {
            ok: false,
            needsOtp: otpArmed && !otpSubmitted,
            error: totpAttempts > 0
                ? `reached the MFA challenge and submitted ${totpAttempts} TOTP code(s) but no session appeared (wrong secret? clock skew? anti-abuse wall?)`
                : otpArmed
                    ? "reached the MFA challenge but no session appeared (code not supplied in time?)"
                    : "timed out without a session cookie",
        };
    }
    finally {
        // Disarm any outstanding OTP waiter: the browser is going away, so a code
        // submitted after this point has nowhere to go (and would leave /auth
        // claiming an OTP is pending forever).
        cancelOtp();
        await browser?.close().catch(() => { });
    }
}
/** Save a debug screenshot to the volume (best effort). */
async function snapshot(page, tag) {
    try {
        await page.screenshot({ path: join(STATE_DIR(), `login-${tag}.png`), fullPage: true });
        console.warn(`[auto-login] saved debug shot login-${tag}.png`);
    }
    catch {
        /* ignore */
    }
}
/** Small status object for the /auth page and MCP session_status. */
export function loginState() {
    return {
        configured: autoLoginConfigured(),
        totpConfigured: totpConfigured(),
        inFlight: inFlight !== null,
        otpPending: otpPending(),
        cooldownMs: loginCooldownMs(),
        failures,
        sessionStatus: sessionStatus().status,
        lastResult: lastLoginResult(),
    };
}
