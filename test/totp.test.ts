import { test } from "node:test";
import assert from "node:assert/strict";
import { base32Decode, parseTotpSecret, totpCode, currentTotpCode } from "../src/rm/totp.js";

// RFC 6238 Appendix D test vectors. The shared key is the ASCII string
// "12345678901234567890"; its base32 encoding is the secret below. The RFC
// publishes 8-digit values for SHA1; the 6-digit form (what Auth0's universal
// prompt — and therefore Rocket Money's MFA — uses) is the last 6 digits.
const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

test("base32Decode decodes the RFC 6238 key", () => {
  assert.equal(base32Decode(RFC_SECRET).toString("utf8"), "12345678901234567890");
});

test("base32Decode is case-insensitive and tolerates padding + spaces", () => {
  const a = base32Decode("gezdgnbvg y3tqojq gezdgnbvg y3tqojq");
  const b = base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ===");
  assert.equal(a.toString("utf8"), "12345678901234567890");
  assert.deepEqual(a, b);
});

test("base32Decode rejects non-base32 input", () => {
  assert.throws(() => base32Decode("not-base32!"), /not valid base32/);
  assert.throws(() => base32Decode(""), /empty/);
});

test("RFC 6238 vectors — 8 digits (the RFC's own table)", () => {
  // T (unix seconds) -> expected 8-digit code. Verbatim from RFC 6238
  // Appendix B, SHA1 column (table re-checked against rfc-editor.org
  // 2026-12-25): 94287082 / 07081804 / 89005924 / 69279037.
  const vectors: Array<[number, string]> = [
    [59, "94287082"], // 1970-01-01 00:00:59 UTC
    [1111111109, "07081804"], // 2005-03-18 01:58:29 UTC
    [1234567890, "89005924"], // 2009-02-13 23:31:30 UTC
    [2000000000, "69279037"], // 2033-05-18 03:33:20 UTC
  ];
  for (const [t, expected] of vectors) {
    assert.equal(totpCode(RFC_SECRET, { digits: 8, timestampMs: t * 1000 }), expected, `T=${t}`);
  }
});

test("RFC 6238 vectors — 6 digits (what Auth0/RM MFA consumes)", () => {
  // Same timestamps; the 6-digit code is the same truncated value mod 10^6
  // (the RFC table prints the 8-digit mod-10^8 form).
  const vectors: Array<[number, string]> = [
    [59, "287082"],
    [1111111109, "081804"],
    [1234567890, "005924"],
    [2000000000, "279037"],
  ];
  for (const [t, expected] of vectors) {
    assert.equal(totpCode(RFC_SECRET, { timestampMs: t * 1000 }), expected, `T=${t}`);
  }
});

test("totpCode is deterministic within a 30s window and rotates across it", () => {
  const base = 1_234_567_890_000; // pinned epoch-ms
  const withinWindow = totpCode(RFC_SECRET, { timestampMs: base });
  const laterSameWindow = totpCode(RFC_SECRET, { timestampMs: base + 29_000 });
  const nextWindow = totpCode(RFC_SECRET, { timestampMs: base + 30_000 });
  assert.equal(withinWindow, laterSameWindow);
  assert.notEqual(withinWindow, nextWindow);
});

test("parseTotpSecret accepts a bare base32 secret", () => {
  assert.equal(parseTotpSecret(" jbswy3dpehpk3pxp "), "JBSWY3DPEHPK3PXP");
});

test("parseTotpSecret extracts the secret from an otpauth:// URI (the RM enrollment QR shape)", () => {
  const uri =
    "otpauth://totp/Rocket%20Money:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Rocket%20Money";
  assert.equal(parseTotpSecret(uri), "JBSWY3DPEHPK3PXP");
});

test("parseTotpSecret rejects malformed input with structural errors only", () => {
  assert.throws(() => parseTotpSecret(""), /empty/);
  assert.throws(
    () => parseTotpSecret("otpauth://totp/Rocket%20Money:me@x.com?issuer=Rocket%20Money"),
    /no secret parameter/,
  );
  assert.throws(() => parseTotpSecret("otpauth://not a url"), /not parseable/);
  // The error must not carry the secret value itself.
  assert.throws(() => parseTotpSecret("abc!"), (e: Error) => !e.message.includes("abc!"));
});

test("currentTotpCode returns a 6-digit code for a valid secret", () => {
  const code = currentTotpCode(RFC_SECRET);
  assert.match(code, /^\d{6}$/);
});
