import { test } from "node:test";
import assert from "node:assert/strict";
import {
  resolveEmailConfig, resolveCaptchaConfig, emailCaptchaStatus,
  sendEmail, verifyCaptcha, buildTurnstileVerifyRequest,
  parseTurnstileVerifyResponse, generateAuthToken, parseAuthToken,
  hashAuthToken, evaluateAuthToken, consumeAuthToken,
  evaluateRateLimit, authRateLimitKey, hashedAuthRateLimitKey,
  type FetchLike,
} from "../src/email-captcha.ts";
import {
  extractAssetRefs, resolveAssetRefs, validateAssetDownloadRow,
  assetDownloadHeaders, assetR2Key, type GameAssetRow,
} from "../src/assets.ts";
import { sha256HexBytes } from "../src/security-hardening.ts";
import { hashToken } from "../src/auth.ts";
import worker from "../src/index.ts";

// ---------------------------------------------------------------------------
// Email + captcha: disabled by default, gating matrix
// ---------------------------------------------------------------------------

const emailEnv = {
  EMAIL_ENABLED: "true", EMAIL_PROVIDER: "owner-provider",
  EMAIL_API_KEY: "test-key", EMAIL_API_URL: "https://mail.example/send",
  EMAIL_FROM: "no-reply@example.com",
};
const captchaEnv = { CAPTCHA_ENABLED: "true", CAPTCHA_SECRET_KEY: "test-secret" };

test("email/captcha config: only exact 'true' + secret/config enables", () => {
  assert.equal(resolveEmailConfig({}).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_ENABLED: "1" }).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_ENABLED: "TRUE" }).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_API_KEY: "" }).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_PROVIDER: undefined }).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_FROM: "nope" }).enabled, false);
  assert.equal(resolveEmailConfig({ ...emailEnv, EMAIL_API_URL: "http://x.example" }).enabled, false);
  assert.equal(resolveEmailConfig(emailEnv).enabled, true);

  assert.equal(resolveCaptchaConfig({}).enabled, false);
  assert.equal(resolveCaptchaConfig({ CAPTCHA_ENABLED: "true" }).enabled, false);
  assert.equal(resolveCaptchaConfig({ ...captchaEnv, CAPTCHA_ENABLED: "yes" }).enabled, false);
  assert.equal(resolveCaptchaConfig({ ...captchaEnv, CAPTCHA_PROVIDER: "other" }).enabled, false);
  assert.equal(resolveCaptchaConfig(captchaEnv).enabled, true);
  assert.equal(resolveCaptchaConfig({
    CAPTCHA_ENABLED: "true", TURNSTILE_SECRET_KEY: "s",
  }).enabled, true);

  // Status never leaks secrets.
  const status = emailCaptchaStatus({ ...emailEnv, ...captchaEnv });
  assert.deepEqual(status, {
    email: { enabled: true, provider: "owner-provider" },
    captcha: { enabled: true, provider: "turnstile" },
  });
  assert.ok(!JSON.stringify(status).includes("test-key"));
  assert.ok(!JSON.stringify(status).includes("test-secret"));
  assert.deepEqual(emailCaptchaStatus({}), {
    email: { enabled: false, provider: null },
    captcha: { enabled: false, provider: null },
  });
});

test("sendEmail: disabled is a no-op without network; enabled posts generic shape", async () => {
  let calls = 0;
  const fakeFetch: FetchLike = async (url, init) => {
    calls++;
    assert.equal(url, "https://mail.example/send");
    assert.equal(init.headers.authorization, "Bearer test-key");
    const body = JSON.parse(init.body);
    assert.deepEqual(Object.keys(body).sort(),
      ["from", "subject", "text", "to"]);
    return { ok: true, status: 202, json: async () => ({}) };
  };
  const msg = { to: "a@example.com", subject: "Hi", text: "hello" };
  const disabled = await sendEmail({}, msg, fakeFetch);
  assert.deepEqual([disabled.ok, !disabled.ok && disabled.disabled],
    [false, true]);
  assert.equal(calls, 0); // no network call while disabled

  assert.deepEqual(await sendEmail(emailEnv, msg, fakeFetch),
    { ok: true, provider: "owner-provider" });
  assert.equal(calls, 1);

  // Header injection / bad message rejected before any call.
  const bad = await sendEmail(emailEnv,
    { to: "a@example.com", subject: "x\r\nBcc: evil@example.com", text: "y" },
    fakeFetch);
  assert.equal(bad.ok, false);
  assert.equal(calls, 1);

  const failing: FetchLike = async () =>
    ({ ok: false, status: 500, json: async () => ({}) });
  const failed = await sendEmail(emailEnv, msg, failing);
  assert.deepEqual([failed.ok, !failed.ok && failed.disabled], [false, false]);
});

test("captcha: Turnstile builder/parser, disabled no-op, injectable verify", async () => {
  const req = buildTurnstileVerifyRequest("sekret", "tok123", "1.2.3.4");
  assert.equal(req.url,
    "https://challenges.cloudflare.com/turnstile/v0/siteverify");
  const params = new URLSearchParams(req.init.body);
  assert.equal(params.get("secret"), "sekret");
  assert.equal(params.get("response"), "tok123");
  assert.equal(params.get("remoteip"), "1.2.3.4");

  assert.equal(parseTurnstileVerifyResponse(
    { success: true, hostname: "example.com", action: "login" }).ok, true);
  assert.equal(parseTurnstileVerifyResponse(
    { success: true, hostname: "evil.example" }, "example.com").ok, false);
  const failed = parseTurnstileVerifyResponse(
    { success: false, "error-codes": ["invalid-input-response"] });
  assert.deepEqual([failed.ok, !failed.ok && failed.errorCodes],
    [false, ["invalid-input-response"]]);
  assert.equal(parseTurnstileVerifyResponse(null).ok, false);
  assert.equal(parseTurnstileVerifyResponse({ success: "true" }).ok, false);

  let calls = 0;
  const fakeFetch: FetchLike = async () => {
    calls++;
    return { ok: true, status: 200,
      json: async () => ({ success: true, hostname: "example.com" }) };
  };
  const disabled = await verifyCaptcha({}, "tok", { fetchFn: fakeFetch });
  assert.deepEqual([disabled.ok, !disabled.ok && disabled.disabled],
    [false, true]);
  assert.equal(calls, 0);
  assert.equal((await verifyCaptcha(captchaEnv, "tok",
    { fetchFn: fakeFetch })).ok, true);
  assert.equal((await verifyCaptcha(captchaEnv, "",
    { fetchFn: fakeFetch })).ok, false);
  const down: FetchLike = async () => { throw new Error("down"); };
  assert.equal((await verifyCaptcha(captchaEnv, "tok",
    { fetchFn: down })).ok, false);
});

test("auth tokens: hashed only, purpose-bound, expiring, single-use", async () => {
  const now = 1_700_000_000_000;
  const { token, record } = await generateAuthToken("password_reset", now);
  assert.match(token, /^gv1\.password_reset\.[0-9a-f]{64}$/);
  assert.equal(record.tokenHash, await hashAuthToken(token));
  assert.ok(!JSON.stringify(record).includes(token.split(".")[2]));
  assert.equal(record.expiresAtMs - now, 60 * 60 * 1000);
  assert.deepEqual(parseAuthToken(token), { purpose: "password_reset" });
  assert.equal(parseAuthToken("garbage"), null);

  assert.equal((await evaluateAuthToken(record, token, now + 1000)).ok, true);
  const expired = await evaluateAuthToken(record, token, record.expiresAtMs);
  assert.deepEqual([expired.ok, !expired.ok && expired.code],
    [false, "expired"]);
  const other = await generateAuthToken("email_verify", now);
  const wrongPurpose = await evaluateAuthToken(record, other.token, now);
  assert.deepEqual([wrongPurpose.ok, !wrongPurpose.ok && wrongPurpose.code],
    [false, "wrong_purpose"]);
  const mismatch = await evaluateAuthToken(record,
    `gv1.password_reset.${"0".repeat(64)}`, now);
  assert.deepEqual([mismatch.ok, !mismatch.ok && mismatch.code],
    [false, "mismatch"]);

  const consumed = await consumeAuthToken(record, token, now + 5);
  assert.equal(consumed.ok, true);
  if (consumed.ok) {
    assert.equal(consumed.record.usedAtMs, now + 5);
    const reuse = await consumeAuthToken(consumed.record, token, now + 6);
    assert.deepEqual([reuse.ok, !reuse.ok && reuse.code], [false, "used"]);
  }
});

test("rate-limit hooks: fixed window decision + hashed keys", async () => {
  const start = 1_000_000;
  assert.equal(evaluateRateLimit({ action: "passwordResetRequest",
    count: 4, windowStartMs: start, nowMs: start + 1000 }).allowed, true);
  const blocked = evaluateRateLimit({ action: "passwordResetRequest",
    count: 5, windowStartMs: start, nowMs: start + 1000 });
  assert.deepEqual([blocked.allowed, blocked.remaining], [false, 0]);
  assert.ok(blocked.retryAfterMs > 0);
  assert.equal(evaluateRateLimit({ action: "passwordResetRequest",
    count: 99, windowStartMs: start,
    nowMs: start + 60 * 60 * 1000 }).allowed, true);
  assert.equal(authRateLimitKey("captchaVerify", " 1.2.3.4 "),
    "captchaVerify:1.2.3.4");
  const hashed = await hashedAuthRateLimitKey(
    "passwordResetRequest", "a@example.com");
  assert.match(hashed, /^passwordResetRequest:[0-9a-f]{64}$/);
  assert.ok(!hashed.includes("a@example.com"));
});

// ---------------------------------------------------------------------------
// Asset references (pure)
// ---------------------------------------------------------------------------

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);

async function assetRow(over: Partial<GameAssetRow> = {}): Promise<GameAssetRow> {
  const sha256 = await sha256HexBytes(PNG);
  return {
    id: "asset-1", game_id: "game-1", developer_id: "user-1",
    name: "textures/hero.png", kind: "texture", content_type: "image/png",
    size_bytes: PNG.length, sha256,
    r2_key: assetR2Key("game-1", sha256, "hero.png"),
    created_at: "2026-12-15", ...over,
  };
}

test("assetRefs: extract shapes, resolve own/foreign/unknown/mismatch", async () => {
  const row = await assetRow();
  const foreign = await assetRow({ id: "asset-2", game_id: "game-2",
    sha256: "a".repeat(64),
    r2_key: assetR2Key("game-2", "a".repeat(64), "hero.png") });

  assert.deepEqual(extractAssetRefs(null, null), { ok: true, refs: [] });
  assert.deepEqual(extractAssetRefs({ title: "x" }, {}),
    { ok: true, refs: [] });
  const extracted = extractAssetRefs(
    { assetRefs: [{ assetId: "asset-1", sha256: row.sha256 }] },
    { assetRefs: [{ sha256: row.sha256 }, { assetId: "asset-1",
      sha256: row.sha256 }] });
  assert.equal(extracted.ok, true);
  if (!extracted.ok) return;
  assert.equal(extracted.refs.length, 2); // deduped across manifest+scene

  const resolved = resolveAssetRefs(extracted.refs, [row, foreign], "game-1");
  assert.equal(resolved.ok, true);
  if (resolved.ok) {
    assert.equal(resolved.resolved[0].downloadUrl,
      "/api/games/game-1/assets/asset-1/download");
    assert.equal(resolved.resolved[0].sha256, row.sha256);
  }
  // Foreign asset (by id and by sha) rejected.
  for (const ref of [{ assetId: "asset-2", sha256: null, name: null },
                     { assetId: null, sha256: "a".repeat(64), name: null }]) {
    const r = resolveAssetRefs([ref], [row, foreign], "game-1");
    assert.deepEqual([r.ok, !r.ok && /different game/.test(r.reason)],
      [false, true]);
  }
  // Unknown + mismatched sha/name rejected.
  assert.equal(resolveAssetRefs(
    [{ assetId: "nope", sha256: null, name: null }], [row], "game-1").ok,
    false);
  assert.equal(resolveAssetRefs(
    [{ assetId: "asset-1", sha256: "b".repeat(64), name: null }],
    [row], "game-1").ok, false);
  assert.equal(resolveAssetRefs(
    [{ assetId: "asset-1", sha256: null, name: "other.png" }],
    [row], "game-1").ok, false);
  // Malformed refs.
  assert.equal(extractAssetRefs({ assetRefs: [{}] }, null).ok, false);
  assert.equal(extractAssetRefs(
    { assetRefs: [{ sha256: "xyz" }] }, null).ok, false);
  assert.equal(extractAssetRefs({ assetRefs: "asset-1" }, null).ok, false);
  assert.equal(extractAssetRefs(
    { assetRefs: Array(201).fill({ assetId: "a" }) }, null).ok, false);
});

test("asset download guards + headers", async () => {
  const row = await assetRow();
  assert.equal(validateAssetDownloadRow(row, "game-1"), null);
  assert.ok(validateAssetDownloadRow(row, "game-2"));
  assert.ok(validateAssetDownloadRow(
    { ...row, content_type: "text/html" }, "game-1"));
  assert.ok(validateAssetDownloadRow(
    { ...row, size_bytes: 3 * 1024 * 1024 }, "game-1"));
  assert.ok(validateAssetDownloadRow(
    { ...row, r2_key: "assets/game-2/x.png" }, "game-1"));
  const pub = assetDownloadHeaders(row, { publicRead: true });
  assert.equal(pub["x-content-sha256"], row.sha256);
  assert.equal(pub.etag, `"${row.sha256}"`);
  assert.match(pub["cache-control"], /immutable/);
  assert.match(assetDownloadHeaders(row, { publicRead: false })["cache-control"],
    /no-store/);
});

// ---------------------------------------------------------------------------
// Endpoints (fake D1 + fake R2)
// ---------------------------------------------------------------------------

const goodScene = {
  spawn: { x: 60, y: 360 },
  platforms: [{ x: 0, y: 420, w: 260, h: 24 }],
  checkpoints: [], finish: { x: 400, y: 300, w: 80, h: 120 },
  voidY: 700,
};

async function fakeEnv() {
  const users = new Map<string, any>();
  const sessions = new Map<string, string>();
  const games = new Map<string, any>();
  const versions = new Map<string, any>();
  const assets: GameAssetRow[] = [];
  const r2 = new Map<string, Uint8Array>();

  const mkUser = async (id: string, username: string) => {
    users.set(id, { id, email: `${username}@example.com`, username,
      password_hash: "x", character_type: "boy", developer_enabled: 1,
      is_admin: 0, suspended_at: null, created_at: "2026-12-15",
      avatar_url: null, display_name: null, bio: null,
      profile_display_name: null, profile_bio: null });
    const token = `token-${id}`;
    sessions.set(await hashToken(token), id);
    return token;
  };
  const owner = await mkUser("user-1", "Mehedi");
  const other = await mkUser("user-2", "Other");

  games.set("game-1", { id: "game-1", developer_id: "user-1",
    title: "Farm", status: "published", current_version_id: "v1",
    max_players: 6 });
  versions.set("v1", { id: "v1", game_id: "game-1", version: "1.0.0",
    status: "published", manifest_json: JSON.stringify({ title: "Farm" }),
    scene_json: JSON.stringify(goodScene), content_hash: null,
    package_size: null, engine_version: null, min_runtime_version: null,
    offline_supported: 1, published_at: "2026-12-15" });
  games.set("game-2", { id: "game-2", developer_id: "user-1",
    title: "Draft Game", status: "draft", current_version_id: null,
    max_players: 20 });
  games.set("game-3", { id: "game-3", developer_id: "user-2",
    title: "Foreign", status: "published", current_version_id: null,
    max_players: 20 });

  const own = await assetRow();
  const foreign = await assetRow({ id: "asset-foreign", game_id: "game-3",
    developer_id: "user-2", sha256: "c".repeat(64),
    r2_key: assetR2Key("game-3", "c".repeat(64), "hero.png") });
  const draftAsset = await assetRow({ id: "asset-draft", game_id: "game-2",
    r2_key: assetR2Key("game-2", own.sha256, "hero.png") });
  assets.push(own, foreign, draftAsset);
  r2.set(own.r2_key, PNG);
  r2.set(draftAsset.r2_key, PNG);

  const stmt = (sql: string) => ({
    args: [] as any[],
    bind(...a: any[]) { this.args = a; return this; },
    async first() {
      const a = this.args;
      if (sql.includes("FROM sessions")) {
        const uid = sessions.get(a[0]);
        return uid ? { ...users.get(uid) } : null;
      }
      if (sql.includes("SELECT * FROM games WHERE id")) {
        return games.get(a[0]) ?? null;
      }
      if (sql.includes("FROM game_versions WHERE id")) {
        return versions.get(a[0]) ?? null;
      }
      if (sql.includes("FROM game_assets WHERE id")) {
        return assets.find((r) => r.id === a[0] && r.game_id === a[1])
          ?? null;
      }
      throw new Error("unhandled first: " + sql);
    },
    async all() {
      const a = this.args;
      if (sql.includes("FROM game_assets WHERE")) {
        // checkAssetRefs: id IN (...) OR sha256 IN (...)
        return { results: assets.filter((r) =>
          a.includes(r.id) || a.includes(r.sha256)) };
      }
      throw new Error("unhandled all: " + sql);
    },
    async run() {
      const a = this.args;
      let changes = 1;
      if (sql.startsWith("INSERT INTO game_versions")) {
        versions.set(a[0], { id: a[0], game_id: a[1], version: a[2],
          manifest_json: a[3], scene_json: a[4], status: "in_review",
          content_hash: a[5], package_size: a[6], offline_supported: a[9],
          published_at: null });
      } else if (sql.includes("status = 'superseded'")) {
        for (const v of versions.values()) {
          if (v.game_id === a[0] && v.status === "published"
            && v.id !== a[1]) v.status = "superseded";
        }
      } else if (sql.includes("SET status = 'published', published_at")) {
        versions.get(a[0]).status = "published";
      } else if (sql.startsWith("UPDATE games SET status = 'published'")) {
        const g = games.get(a[2]);
        g.status = "published"; g.current_version_id = a[0];
        if (a[1] != null) g.max_players = a[1];
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true, meta: { changes } };
    },
  });

  const env = {
    DB: { prepare: stmt,
      batch: async (stmts: any[]) => {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        return out;
      } },
    PACKAGES: {
      put: async (key: string, bytes: Uint8Array) => { r2.set(key, bytes); },
      get: async (key: string) => {
        const bytes = r2.get(key);
        return bytes ? { size: bytes.length,
          arrayBuffer: async () => bytes.buffer.slice(
            bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }
          : null;
      },
    },
  } as never;

  const call = async (method: string, path: string,
    opts: { token?: string; body?: unknown; headers?: Record<string, string> }
      = {}) => {
    const res = await worker.fetch(new Request(`https://api.example${path}`, {
      method,
      headers: { "content-type": "application/json",
        ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
        ...opts.headers },
      ...(opts.body !== undefined
        ? { body: JSON.stringify(opts.body) } : {}),
    }), env);
    const text = await res.text();
    let data: any = null;
    try { data = JSON.parse(text); } catch { /* binary */ }
    return { status: res.status, data, text, headers: res.headers };
  };
  return { env, call, owner, other, games, versions, assets, r2,
    own };
}

test("endpoints: email/captcha status honest, actions 503 while disabled", async () => {
  const { call, owner } = await fakeEnv();
  const status = await call("GET", "/api/auth/email-captcha/status");
  assert.deepEqual([status.status, status.data.email, status.data.captcha],
    [200, { enabled: false, provider: null },
     { enabled: false, provider: null }]);
  for (const [path, body] of [
    ["/api/auth/captcha/verify", { token: "x" }],
    ["/api/auth/email/verify-request", {}],
    ["/api/auth/email/verify", { token: "x" }],
    ["/api/auth/password-reset/request", { email: "a@example.com" }],
    ["/api/auth/password-reset/confirm",
      { token: "x", newPassword: "long-enough-password" }],
  ] as const) {
    const r = await call("POST", path, { token: owner, body });
    assert.deepEqual([r.status, r.data.disabled], [503, true], path);
  }
});

test("endpoints: asset download public/owner-only, hash headers, integrity", async () => {
  const { call, owner, other, r2, own } = await fakeEnv();
  // Published game: public read, exact bytes + hash header.
  const pub = await call("GET", "/api/games/game-1/assets/asset-1/download");
  assert.equal(pub.status, 200);
  assert.equal(pub.headers.get("x-content-sha256"), own.sha256);
  assert.equal(pub.headers.get("content-type"), "image/png");
  assert.match(pub.headers.get("cache-control") ?? "", /immutable/);
  // ETag revalidation.
  const etag = await call("GET", "/api/games/game-1/assets/asset-1/download",
    { headers: { "if-none-match": `"${own.sha256}"` } });
  assert.equal(etag.status, 304);
  // Foreign asset under this game id: 404. Unknown game: 404.
  assert.equal((await call("GET",
    "/api/games/game-1/assets/asset-foreign/download")).status, 404);
  assert.equal((await call("GET",
    "/api/games/nope/assets/asset-1/download")).status, 404);
  // Unpublished game: anonymous + non-owner 404, owner 200 private.
  assert.equal((await call("GET",
    "/api/games/game-2/assets/asset-draft/download")).status, 404);
  assert.equal((await call("GET",
    "/api/games/game-2/assets/asset-draft/download",
    { token: other })).status, 404);
  const ownerRead = await call("GET",
    "/api/games/game-2/assets/asset-draft/download", { token: owner });
  assert.equal(ownerRead.status, 200);
  assert.match(ownerRead.headers.get("cache-control") ?? "", /no-store/);
  // Corrupted stored bytes are never served.
  r2.set(own.r2_key, new Uint8Array(PNG.length).fill(7));
  const corrupt = await call("GET",
    "/api/games/game-1/assets/asset-1/download");
  assert.equal(corrupt.status, 502);
});

test("endpoints: deploy/publish validate assetRefs (own ok, foreign rejected)", async () => {
  const { call, owner, versions, own } = await fakeEnv();
  // Own ref by id+sha deploys and publishes; refs echoed resolved.
  const deployed = await call("POST",
    "/api/developer/games/game-2/versions", {
      token: owner,
      body: { version: "1.0.0", scene: goodScene,
        manifest: { title: "Draft Game",
          assetRefs: [{ assetId: "asset-draft", sha256: own.sha256 }] } },
    });
  // asset-draft belongs to game-2: ok.
  assert.equal(deployed.status, 201, JSON.stringify(deployed.data));
  assert.equal(deployed.data.version.assetRefs[0].downloadUrl,
    "/api/games/game-2/assets/asset-draft/download");
  // Previously approved version (publish gate: publish-gate.test.ts).
  versions.get(deployed.data.version.id).status = "superseded";
  const published = await call("POST",
    "/api/developer/games/game-2/publish", {
      token: owner, body: { versionId: deployed.data.version.id } });
  assert.equal(published.status, 200, JSON.stringify(published.data));
  assert.equal(published.data.assetRefs.length, 1);

  // Foreign ref (game-3's asset) rejected at deploy.
  const foreignDeploy = await call("POST",
    "/api/developer/games/game-2/versions", {
      token: owner,
      body: { version: "1.0.1", scene: goodScene,
        manifest: { title: "Draft Game",
          assetRefs: [{ assetId: "asset-foreign" }] } },
    });
  assert.equal(foreignDeploy.status, 400);
  assert.match(foreignDeploy.data.error, /different game/);
  // Unknown ref rejected; scene-level refs checked too.
  const unknownDeploy = await call("POST",
    "/api/developer/games/game-2/versions", {
      token: owner,
      body: { version: "1.0.2",
        scene: { ...goodScene, assetRefs: [{ sha256: "d".repeat(64) }] } },
    });
  assert.equal(unknownDeploy.status, 400);
  // No refs: existing deploy flow untouched.
  const plain = await call("POST", "/api/developer/games/game-2/versions", {
    token: owner, body: { version: "1.0.3", scene: goodScene } });
  assert.equal(plain.status, 201);
  assert.deepEqual(plain.data.version.assetRefs, []);
  // A version whose stored refs went foreign/unknown cannot publish:
  // simulate by tampering the stored manifest after deploy.
  const v = versions.get(plain.data.version.id);
  v.manifest_json = JSON.stringify({ title: "Draft Game",
    assetRefs: [{ assetId: "asset-foreign" }] });
  const blocked = await call("POST", "/api/developer/games/game-2/publish", {
    token: owner, body: { versionId: plain.data.version.id } });
  assert.equal(blocked.status, 400);
  assert.match(blocked.data.error, /different game/);
});
