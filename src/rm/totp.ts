import { createHmac } from "node:crypto";

// ── RFC 6238 TOTP — the MFA factor Rocket Money's Auth0 tenant issues ──
//
// Why this lives here: the hugin-2 RM spike (git.bc3.tech/bc3tech/hugin-2
// #20 + #22, phase3a evidence 2026-12-22) proved the login MFA step is an
// Auth0 OTP challenge (`/u/mfa-otp-challenge`) fed by an authenticator-app
// TOTP — NOT an SMS text. The user enrolls an authenticator app in the RM
// app (profile → Security → Multi-Factor Authentication); the QR code
// encodes an `otpauth://` URI whose `secret=` part is the shared key.
//
// Hold that secret and this server computes the 6-digit code itself, so a
// cold login runs end to end with zero owner input (the hugin-2 harness
// proved the flow in ~18s; it fetched the same code via `bw get totp`).
//
// Scope: SHA1 / 6 digits / 30 s — the Auth0 Universal Prompt defaults
// Rocket Money's tenant issues. Hygiene: never log the secret or a code.

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Decode an RFC 4648 base32 string (case-insensitive, `=` padding tolerated). */
export function base32Decode(input: string): Buffer {
  const clean = input.replace(/=+$/g, "").replace(/\s+/g, "").toUpperCase();
  if (!clean) throw new Error("TOTP secret is empty");
  if (!/^[A-Z2-7]+$/.test(clean)) throw new Error("TOTP secret is not valid base32 (A-Z, 2-7 only)");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("TOTP secret is not valid base32 (A-Z, 2-7 only)");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length === 0) throw new Error("TOTP secret decoded to zero bytes");
  return Buffer.from(out);
}

/** Strip whitespace + '=' padding, uppercase, and check the base32 character set. */
function normalizeBase32(raw: string): string {
  const clean = raw.replace(/\s+/g, "").replace(/=+$/g, "").toUpperCase();
  if (!clean) throw new Error("empty TOTP secret");
  if (!/^[A-Z2-7]+$/.test(clean))
    throw new Error("secret is not valid base32 (A-Z, 2-7 only) - check what you pasted");
  return clean;
}

/**
 * Accept either shape the wild throws at you:
 *   - a bare base32 secret:            `JBSWY3DPEHPK3PXP`
 *   - a full otpauth URI (what the RM enrollment QR encodes):
 *     `otpauth://totp/Rocket%20Money:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Rocket%20Money`
 *
 * Returns the normalized (uppercase, de-padded) base32 secret. The character
 * set is validated here too, so a mis-paste fails fast with a clear message
 * instead of surfacing deep inside a login run. Errors are structural only -
 * the secret value never rides in a message.
 */
export function parseTotpSecret(raw: string): string {
  const s = raw.trim();
  if (!s) throw new Error("empty TOTP secret");
  if (/^otpauth:\/\//i.test(s)) {
    let url: URL;
    try {
      url = new URL(s);
    } catch {
      throw new Error("otpauth URI is not parseable");
    }
    const secret = url.searchParams.get("secret");
    if (!secret || !secret.trim()) throw new Error("otpauth URI carries no secret parameter");
    return normalizeBase32(secret);
  }
  // A bare secret with stray spaces (people paste from QR scanners).
  return normalizeBase32(s);
}

export interface TotpOptions {
  digits?: number;
  periodSeconds?: number;
  /** Override "now" in ms-epoch — tests pin the clock to RFC 6238 vectors. */
  timestampMs?: number;
}

/**
 * The RFC 6238 TOTP code as a zero-padded decimal string.
 * HOTP(K, T) where T = floor(unixSeconds / period), truncated to `digits`.
 */
export function totpCode(secretBase32: string, opts: TotpOptions = {}): string {
  const digits = opts.digits ?? 6;
  const period = opts.periodSeconds ?? 30;
  const nowMs = opts.timestampMs ?? Date.now();
  const counter = Math.floor(nowMs / 1000 / period);
  // 8-byte big-endian counter (HOTP input).
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const key = base32Decode(secretBase32);
  const hmac = createHmac("sha1", key).update(buf).digest();
  // Dynamic truncation (RFC 4226 §5.3): low nibble of the last byte picks
  // the offset; the top bit of the 4-byte window is masked off.
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const otp = bin % 10 ** digits;
  return String(otp).padStart(digits, "0");
}

/** The code for the current 30 s window — what the MFA form wants right now. */
export function currentTotpCode(secretBase32: string): string {
  return totpCode(secretBase32);
}
