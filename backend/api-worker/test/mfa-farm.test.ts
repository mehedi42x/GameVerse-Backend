import { test } from "node:test";
import assert from "node:assert/strict";
import {
  base32Encode, base32Decode, generateTotpSecret, otpauthUri,
  hotpCode, totpCode, verifyTotp,
  generateRecoveryCodes, hashRecoveryCodes, verifyRecoveryCode,
  consumeRecoveryCode,
} from "../src/mfa.ts";
import {
  verifyPackageClient, signaturePolicyDecision,
  verifyEd25519PackageSignature, ed25519PackageVerifier,
} from "../src/package-verify.ts";
import { sha256HexBytes, signPackageHash } from "../src/security-hardening.ts";
import { hashPassword, hashToken } from "../src/auth.ts";
import worker from "../src/index.ts";

// ---------------------------------------------------------------------------
// MFA: base32 + RFC 4226/6238 vectors
// ---------------------------------------------------------------------------

test("base32: RFC 4648 vectors, tolerant decode, invalid rejected", () => {
  const vectors: [string, string][] = [
    ["f", "MY"], ["fo", "MZXQ"], ["foo", "MZXW6"],
    ["foob", "MZXW6YQ"], ["fooba", "MZXW6YTB"], ["foobar", "MZXW6YTBOI"],
  ];
  for (const [plain, encoded] of vectors) {
    assert.equal(base32Encode(new TextEncoder().encode(plain)), encoded);
    assert.deepEqual(base32Decode(encoded), new TextEncoder().encode(plain));
  }
  assert.deepEqual(base32Decode("mzxw6ytb oi======"),
    new TextEncoder().encode("foobar"));
  assert.equal(base32Decode("MZXW6YT!"), null);
  assert.equal(base32Decode("M"), null); // impossible length
  assert.equal(base32Decode(""), null);
  assert.equal(base32Decode(42), null);
});

// RFC 6238 Appendix B secret: ASCII "12345678901234567890".
const RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

test("totp: RFC 6238 SHA-1 test vectors (8 digits)", async () => {
  const vectors: [number, string][] = [
    [59, "94287082"], [1111111109, "07081804"], [1111111111, "14050471"],
    [1234567890, "89005924"], [2000000000, "69279037"],
    [20000000000, "65353130"],
  ];
  for (const [sec, expected] of vectors) {
    assert.equal(
      await totpCode(RFC_SECRET_B32, sec * 1000, { digits: 8 }), expected,
      `T=${sec}`);
  }
  assert.equal(await totpCode(RFC_SECRET_B32, 59_000), "287082");
  assert.equal(await hotpCode(RFC_SECRET_B32, 1), "287082");
});

test("totp verify: ±1 window, counter returned, malformed fails closed", async () => {
  const t = 1_700_000_010_000; // mid-step
  const code = await totpCode(RFC_SECRET_B32, t);
  const now = await verifyTotp(RFC_SECRET_B32, code, t);
  assert.equal(now.ok, true);
  if (now.ok) {
    assert.equal(now.offset, 0);
    assert.equal(now.counter, Math.floor(t / 30_000));
  }
  const prevStep = await verifyTotp(RFC_SECRET_B32, code, t + 30_000);
  assert.deepEqual(prevStep.ok && prevStep.offset, -1);
  const nextStep = await verifyTotp(RFC_SECRET_B32, code, t - 30_000);
  assert.deepEqual(nextStep.ok && nextStep.offset, 1);
  assert.equal((await verifyTotp(RFC_SECRET_B32, code, t + 60_000)).ok, false);
  assert.equal((await verifyTotp(RFC_SECRET_B32, "12345", t)).ok, false);
  assert.equal((await verifyTotp(RFC_SECRET_B32, "abcdef", t)).ok, false);
  assert.equal((await verifyTotp(RFC_SECRET_B32, 287082, t)).ok, false);
  assert.equal((await verifyTotp("not!base32", code, t)).ok, false);
  // Spaces in the typed code are tolerated.
  assert.equal((await verifyTotp(
    RFC_SECRET_B32, `${code.slice(0, 3)} ${code.slice(3)}`, t)).ok, true);
});

test("secret generation + otpauth URI", () => {
  const a = generateTotpSecret();
  const b = generateTotpSecret();
  assert.notEqual(a, b);
  assert.match(a, /^[A-Z2-7]{32}$/);
  assert.equal(base32Decode(a)?.length, 20);
  const uri = otpauthUri({ secret: a, account: "mehedi@example.com" });
  assert.ok(uri.startsWith("otpauth://totp/GameVerse:mehedi%40example.com?"));
  assert.ok(uri.includes(`secret=${a}`));
  assert.ok(uri.includes("issuer=GameVerse"));
  assert.ok(uri.includes("algorithm=SHA1"));
  assert.ok(uri.includes("digits=6"));
  assert.ok(uri.includes("period=30"));
});

test("recovery codes: hashed, single-use, format tolerant", async () => {
  const codes = generateRecoveryCodes();
  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);
  for (const c of codes) assert.match(c, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  const hashes = await hashRecoveryCodes(codes);
  assert.ok(hashes.every((h) => /^[0-9a-f]{64}$/.test(h)));
  assert.ok(!hashes.join().includes(codes[0].replace(/-/g, "")));
  // Lowercase without separators still matches.
  assert.equal(await verifyRecoveryCode(
    codes[3].toLowerCase().replace(/-/g, ""), hashes), 3);
  assert.equal(await verifyRecoveryCode("AAAA-AAAA-AAAA", hashes), -1);
  assert.equal(await verifyRecoveryCode("short", hashes), -1);
  const consumed = await consumeRecoveryCode(codes[3], hashes);
  assert.equal(consumed.ok, true);
  if (consumed.ok) {
    assert.equal(consumed.remainingHashes.length, 9);
    // Reuse of the consumed code fails.
    assert.equal((await consumeRecoveryCode(
      codes[3], consumed.remainingHashes)).ok, false);
  }
});

// ---------------------------------------------------------------------------
// Package verify contract
// ---------------------------------------------------------------------------

test("package verify: hash recompute + signature presence policy", async () => {
  const data = new TextEncoder().encode("scene-bytes-v1");
  const hash = await sha256HexBytes(data);
  const hmacSig = await signPackageHash("server-only-secret", hash);

  // Optional + missing signature: hash-only pass, status says so.
  let r = await verifyPackageClient(
    { data, expectedContentHash: hash, mode: "optional" });
  assert.deepEqual([r.ok, r.hashOk, r.signatureStatus], [true, true, "missing"]);

  // Required + missing: fail.
  r = await verifyPackageClient(
    { data, expectedContentHash: hash, mode: "required" });
  assert.deepEqual([r.ok, r.signatureStatus], [false, "missing"]);

  // HMAC signature present but client has no verifier (secret cannot
  // ship in the APK): optional passes hash-only, required fails.
  r = await verifyPackageClient(
    { data, expectedContentHash: hash, signature: hmacSig, mode: "optional" });
  assert.deepEqual([r.ok, r.signatureStatus], [true, "unverifiable"]);
  r = await verifyPackageClient(
    { data, expectedContentHash: hash, signature: hmacSig, mode: "required" });
  assert.deepEqual([r.ok, r.signatureStatus], [false, "unverifiable"]);

  // Malformed signature fails in both modes.
  for (const mode of ["optional", "required"] as const) {
    r = await verifyPackageClient(
      { data, expectedContentHash: hash, signature: "zzzz", mode });
    assert.deepEqual([r.ok, r.signatureStatus], [false, "malformed"]);
  }

  // Tampered bytes fail in both modes even with a signature present.
  for (const mode of ["optional", "required"] as const) {
    r = await verifyPackageClient({
      data: new TextEncoder().encode("scene-bytes-EVIL"),
      expectedContentHash: hash, signature: hmacSig, mode,
      signatureVerifier: async () => true,
    });
    assert.deepEqual([r.ok, r.hashOk], [false, false]);
  }

  // Present signature + verifier: must actually verify.
  r = await verifyPackageClient({
    data, expectedContentHash: hash, signature: hmacSig, mode: "required",
    signatureVerifier: async (h, s) => h === hash && s === hmacSig,
  });
  assert.deepEqual([r.ok, r.signatureStatus], [true, "verified"]);
  r = await verifyPackageClient({
    data, expectedContentHash: hash, signature: hmacSig, mode: "optional",
    signatureVerifier: async () => false,
  });
  assert.deepEqual([r.ok, r.signatureStatus], [false, "invalid"]);
  r = await verifyPackageClient({
    data, expectedContentHash: hash, signature: hmacSig, mode: "required",
    signatureVerifier: async () => { throw new Error("boom"); },
  });
  assert.deepEqual([r.ok, r.signatureStatus], [false, "invalid"]);

  // Sync pre-check policy agrees.
  assert.equal(signaturePolicyDecision(
    { mode: "required", signature: null, verifierAvailable: true }).allowed, false);
  assert.equal(signaturePolicyDecision(
    { mode: "optional", signature: null, verifierAvailable: false }).allowed, true);
});

test("package verify: Ed25519 asymmetric reference verifier", async () => {
  const data = "published-scene-json";
  const hash = await sha256HexBytes(data);
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey));
  const pubHex = [...rawPub].map((b) => b.toString(16).padStart(2, "0")).join("");
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(hash)));
  const sigHex = [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");

  assert.equal(await verifyEd25519PackageSignature(pubHex, hash, sigHex), true);
  // Signature over a different hash, garbage inputs: fail closed.
  const otherHash = await sha256HexBytes("other");
  assert.equal(
    await verifyEd25519PackageSignature(pubHex, otherHash, sigHex), false);
  assert.equal(await verifyEd25519PackageSignature("zz", hash, sigHex), false);
  assert.equal(await verifyEd25519PackageSignature(pubHex, hash, "abcd"), false);
  assert.equal(await verifyEd25519PackageSignature(null, hash, sigHex), false);

  const r = await verifyPackageClient({
    data, expectedContentHash: hash, signature: sigHex, mode: "required",
    signatureVerifier: ed25519PackageVerifier(pubHex),
  });
  assert.deepEqual([r.ok, r.signatureStatus], [true, "verified"]);
});

// ---------------------------------------------------------------------------
// MFA endpoints + login enforcement (fake D1)
// ---------------------------------------------------------------------------

const PASSWORD = "Str0ngPassw0rd";

async function fakeEnv(opts: { mfaTableMissing?: boolean } = {}) {
  const user = {
    id: "user-1", email: "mehedi@example.com", username: "Mehedi",
    password_hash: await hashPassword(PASSWORD),
    character_type: "boy", developer_enabled: 1, is_admin: 0,
    suspended_at: null, created_at: "2026-12-15", avatar_url: null,
    display_name: null, bio: null,
    profile_display_name: null, profile_bio: null,
  };
  const sessions = new Map<string, string>(); // token_hash -> user_id
  const token = "session-token-0123456789abcdef";
  sessions.set(await hashToken(token), user.id);
  const mfa = new Map<string, Record<string, unknown>>();
  const loginAttempts: { email: string; success: number }[] = [];

  const stmt = (sql: string) => ({
    args: [] as unknown[],
    bind(...a: unknown[]) { this.args = a; return this; },
    async first() {
      const a = this.args;
      if (sql.includes("mfa_secrets")) {
        if (opts.mfaTableMissing) throw new Error("no such table: mfa_secrets");
        return mfa.get(a[0] as string) ?? null;
      }
      if (sql.includes("FROM sessions")) {
        return sessions.get(a[0] as string) === user.id ? { ...user } : null;
      }
      if (sql.includes("COUNT(*)") && sql.includes("login_attempts")) {
        return { n: loginAttempts.filter((x) => x.success === 0).length };
      }
      if (sql.includes("FROM users u")) {
        return a[0] === user.email ? { ...user } : null;
      }
      throw new Error("unhandled first: " + sql);
    },
    async run() {
      const a = this.args;
      if (sql.includes("mfa_secrets") && opts.mfaTableMissing) {
        throw new Error("no such table: mfa_secrets");
      }
      if (sql.includes("INSERT INTO login_attempts")) {
        loginAttempts.push({ email: a[1] as string, success: a[3] as number });
      } else if (sql.includes("INSERT INTO sessions")) {
        sessions.set(a[0] as string, a[1] as string);
      } else if (sql.includes("INSERT INTO mfa_secrets")) {
        mfa.set(a[0] as string, {
          user_id: a[0], secret_base32: a[1], enabled: 0,
          recovery_code_hashes_json: a[2], last_used_counter: null,
        });
      } else if (sql.includes("UPDATE mfa_secrets SET enabled = 1")) {
        const row = mfa.get(a[1] as string)!;
        row.enabled = 1; row.last_used_counter = a[0];
      } else if (sql.includes("UPDATE mfa_secrets SET last_used_counter")) {
        mfa.get(a[1] as string)!.last_used_counter = a[0];
      } else if (sql.includes("UPDATE mfa_secrets SET recovery_code_hashes_json")) {
        mfa.get(a[1] as string)!.recovery_code_hashes_json = a[0];
      } else if (sql.includes("DELETE FROM mfa_secrets")) {
        mfa.delete(a[0] as string);
      } else if (sql.includes("INSERT INTO security_events")) {
        // best-effort audit sink
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true };
    },
    async all() { return { results: [] }; },
  });
  const env = {
    DB: {
      prepare: stmt,
      batch: async (stmts: { run: () => Promise<unknown> }[]) => {
        for (const s of stmts) await s.run();
      },
    },
  } as never;
  const post = async (path: string, bodyObj: unknown, withSession = true) => {
    const res = await worker.fetch(new Request(`https://api.example${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(withSession ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(bodyObj),
    }), env);
    return { status: res.status, data: await res.json() as Record<string, any> };
  };
  const login = (extra: Record<string, unknown> = {}) => post(
    "/api/auth/login",
    { email: user.email, password: PASSWORD, ...extra }, false);
  return { env, post, login, mfa, user };
}

test("mfa endpoints: enroll -> verify -> login enforced -> disable", async () => {
  const { post, login, mfa } = await fakeEnv();

  // No session / wrong password cannot enroll.
  assert.equal((await post("/api/auth/mfa/enroll",
    { password: PASSWORD }, false)).status, 401);
  assert.equal((await post("/api/auth/mfa/enroll",
    { password: "wrong-password" })).status, 401);

  // Login works normally before MFA exists.
  assert.equal((await login()).status, 200);

  const enroll = await post("/api/auth/mfa/enroll", { password: PASSWORD });
  assert.equal(enroll.status, 200);
  assert.equal(enroll.data.enabled, false);
  assert.match(enroll.data.secret, /^[A-Z2-7]{32}$/);
  assert.ok(enroll.data.otpauthUri.startsWith("otpauth://totp/GameVerse:Mehedi?"));
  assert.equal(enroll.data.recoveryCodes.length, 10);
  const secret = enroll.data.secret as string;
  const recoveryCodes = enroll.data.recoveryCodes as string[];
  // Only hashes stored, never plaintext recovery codes.
  assert.ok(!String(mfa.get("user-1")!.recovery_code_hashes_json)
    .includes(recoveryCodes[0].replace(/-/g, "")));

  // Pending enrollment does not affect login yet.
  assert.equal((await login()).status, 200);

  // Wrong code cannot enable; correct code enables.
  assert.equal((await post("/api/auth/mfa/verify",
    { password: PASSWORD, code: "000000" })).status, 401);
  const code = await totpCode(secret);
  const verify = await post("/api/auth/mfa/verify",
    { password: PASSWORD, code });
  assert.deepEqual([verify.status, verify.data.enabled], [200, true]);

  // Re-enroll while enabled is refused.
  assert.equal((await post("/api/auth/mfa/enroll",
    { password: PASSWORD })).status, 409);

  // Login now requires a fresh code: missing -> mfaRequired, wrong -> 401,
  // and the enrollment code itself is burned (replay guard).
  const noCode = await login();
  assert.deepEqual([noCode.status, noCode.data.mfaRequired], [401, true]);
  assert.equal((await login({ mfaCode: "000000" })).status, 401);
  assert.equal((await login({ mfaCode: code })).status, 401);

  // Recovery code logs in once, then is consumed.
  assert.equal((await login({ recoveryCode: recoveryCodes[0] })).status, 200);
  assert.equal((await login({ recoveryCode: recoveryCodes[0] })).status, 401);

  // Next-step TOTP code (within ±1 window, fresh counter) logs in.
  const nextCode = await totpCode(secret, Date.now() + 30_000);
  assert.equal((await login({ mfaCode: nextCode })).status, 200);

  // Disable needs password + a valid proof.
  assert.equal((await post("/api/auth/mfa/disable",
    { password: PASSWORD })).status, 401);
  assert.equal((await post("/api/auth/mfa/disable",
    { password: "wrong-password", recoveryCode: recoveryCodes[1] })).status, 401);
  const disable = await post("/api/auth/mfa/disable",
    { password: PASSWORD, recoveryCode: recoveryCodes[1] });
  assert.deepEqual([disable.status, disable.data.enabled], [200, false]);
  assert.equal(mfa.has("user-1"), false);

  // Back to password-only login; disabling again is an idempotent no-op.
  assert.equal((await login()).status, 200);
  assert.equal((await post("/api/auth/mfa/disable",
    { password: PASSWORD })).status, 200);
});

test("mfa pre-migration degrade: login unaffected, endpoints 503", async () => {
  const { post, login } = await fakeEnv({ mfaTableMissing: true });
  assert.equal((await login()).status, 200);
  assert.equal((await post("/api/auth/mfa/enroll",
    { password: PASSWORD })).status, 503);
  assert.equal((await post("/api/auth/mfa/verify",
    { password: PASSWORD, code: "123456" })).status, 503);
  assert.equal((await post("/api/auth/mfa/disable",
    { password: PASSWORD })).status, 503);
});
