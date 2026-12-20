import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  resolvePushConfig, pushStatus, validatePushSubscription,
  validatePushMessage, buildPushSendRequest, sendPush,
  publicPushSubscription, MAX_PUSH_SUBSCRIPTIONS_PER_USER,
  type PushFetchLike,
} from "../src/push.ts";
import { hashToken } from "../src/auth.ts";
import worker from "../src/index.ts";

// ---------------------------------------------------------------------------
// Push: disabled by default, validation, no fake send
// ---------------------------------------------------------------------------

const pushEnv = {
  PUSH_ENABLED: "true", PUSH_PROVIDER: "owner-provider",
  PUSH_API_KEY: "test-push-key", PUSH_API_URL: "https://push.example/send",
};

test("push config: only exact 'true' + provider/key/https enables", () => {
  assert.equal(resolvePushConfig({}).enabled, false);
  assert.equal(resolvePushConfig({ ...pushEnv, PUSH_ENABLED: "1" }).enabled,
    false);
  assert.equal(resolvePushConfig({ ...pushEnv, PUSH_ENABLED: "TRUE" })
    .enabled, false);
  assert.equal(resolvePushConfig({ ...pushEnv, PUSH_API_KEY: undefined })
    .enabled, false);
  assert.equal(resolvePushConfig({ ...pushEnv, PUSH_PROVIDER: undefined })
    .enabled, false);
  assert.equal(resolvePushConfig(
    { ...pushEnv, PUSH_API_URL: "http://push.example/send" }).enabled,
    false);
  assert.equal(resolvePushConfig(pushEnv).enabled, true);
  assert.deepEqual(pushStatus(pushEnv),
    { enabled: true, provider: "owner-provider" });
  assert.deepEqual(pushStatus({}), { enabled: false, provider: null });
  assert.ok(!JSON.stringify(pushStatus(pushEnv)).includes("test-push-key"));
});

test("push subscriptions: platform validation, token never in public view", () => {
  const android = validatePushSubscription({
    platform: "android", token: "fcm-token_ABC:1234567890",
    deviceLabel: " Mehedi's M12 " });
  assert.equal(android.ok, true);
  if (android.ok) {
    assert.equal(android.subscription.deviceLabel, "Mehedi's M12");
    assert.equal(android.subscription.keysJson, null);
  }
  assert.equal(validatePushSubscription({
    platform: "ios", token: "a".repeat(64) }).ok, true);
  const web = validatePushSubscription({
    platform: "web", token: "https://push.example/sub/abc123",
    keys: { p256dh: "B".repeat(40), auth: "c".repeat(16) } });
  assert.equal(web.ok, true);
  if (web.ok) assert.ok(web.subscription.keysJson?.includes("p256dh"));

  for (const bad of [
    { platform: "windows", token: "x".repeat(32) },
    { platform: "android", token: "short" },
    { platform: "android", token: "has space in token value" },
    { platform: "android", token: "line\nbreak-token-value" },
    { platform: "web", token: "http://push.example/sub/abc123",
      keys: { p256dh: "B".repeat(40), auth: "c".repeat(16) } },
    { platform: "web", token: "https://push.example/sub/abc123" },
    { platform: "android", token: "fcm-token_ABC:1234567890",
      deviceLabel: "x".repeat(65) },
    null, "token",
  ]) {
    assert.equal(validatePushSubscription(bad).ok, false, JSON.stringify(bad));
  }

  // Extra row fields must not leak through the mapper.
  const row = {
    id: "s1", user_id: "u1", platform: "android", device_label: "M12",
    created_at: "2026-12-15", updated_at: "2026-12-15",
    last_seen_at: null, token: "secret-token", token_hash: "abc",
    keys_json: "{}",
  };
  const view = publicPushSubscription(row);
  assert.deepEqual(Object.keys(view).sort(),
    ["createdAt", "deviceLabel", "id", "lastSeenAt", "platform",
     "updatedAt"]);
  assert.ok(!JSON.stringify(view).includes("secret-token"));
});

test("sendPush: disabled is a no-network no-op; enabled never fakes ok", async () => {
  const sub = { platform: "android" as const,
    token: "fcm-token_ABC:1234567890", keysJson: null, deviceLabel: "" };
  const message = { title: "Crop ready", body: "Carrots are ready",
    data: { gameId: "game-1" } };
  let calls = 0;
  const okFetch: PushFetchLike = async (url, init) => {
    calls++;
    assert.equal(url, "https://push.example/send");
    assert.equal(init.headers.authorization, "Bearer test-push-key");
    const body = JSON.parse(init.body);
    assert.deepEqual([body.provider, body.platform, body.token,
      body.notification.title],
    ["owner-provider", "android", sub.token, "Crop ready"]);
    return { ok: true, status: 202, json: async () => ({}) };
  };

  const disabled = await sendPush({}, sub, message, okFetch);
  assert.deepEqual([disabled.ok, !disabled.ok && disabled.disabled],
    [false, true]);
  assert.equal(calls, 0);
  assert.equal(buildPushSendRequest({}, sub, validatePushMessage(message)!),
    null);

  assert.deepEqual(await sendPush(pushEnv, sub, message, okFetch),
    { ok: true, provider: "owner-provider", status: 202 });
  assert.equal(calls, 1);

  const failing: PushFetchLike = async () =>
    ({ ok: false, status: 410, json: async () => ({}) });
  const failed = await sendPush(pushEnv, sub, message, failing);
  assert.deepEqual([failed.ok, !failed.ok && failed.disabled,
    !failed.ok && "status" in failed && failed.status],
  [false, false, 410]);

  const down: PushFetchLike = async () => { throw new Error("down"); };
  assert.equal((await sendPush(pushEnv, sub, message, down)).ok, false);

  // Invalid message is rejected before any call.
  const invalid = await sendPush(pushEnv, sub, { title: " " }, okFetch);
  assert.equal(invalid.ok, false);
  assert.equal(calls, 1);
  assert.equal(validatePushMessage({ title: "x".repeat(121) }), null);
  assert.equal(validatePushMessage(
    { title: "Hi", data: { blob: "x".repeat(2000) } }), null);
});

test("migration 0019: push subscriptions", () => {
  const sql = readFileSync(new URL(
    "../../../database/migrations/0019_push_farm_plot_groups.sql",
    import.meta.url), "utf8");
  assert.match(sql, /CREATE TABLE IF NOT EXISTS push_subscriptions/);
  assert.match(sql, /token_hash TEXT NOT NULL UNIQUE/);
  assert.match(sql, /CHECK \(platform IN \('android', 'ios', 'web'\)\)/);
});

// ---------------------------------------------------------------------------
// Endpoints (fake D1)
// ---------------------------------------------------------------------------

async function fakeEnv(opts: {
  pushEnabled?: boolean;
  missingPushTable?: boolean;
} = {}) {
  const users: Record<string, Record<string, unknown>> = {};
  const tokens: Record<string, string> = {};
  for (const [id, username] of [["user-1", "Mehedi"], ["user-2", "Two"],
    ["user-3", "Three"], ["user-4", "Four"], ["user-9", "Outsider"]]) {
    users[id] = { id, email: `${id}@example.com`, username,
      password_hash: "x", character_type: "boy", developer_enabled: 1,
      is_admin: 0, suspended_at: null, created_at: "2026-12-15",
      avatar_url: null, display_name: null, bio: null,
      profile_display_name: null, profile_bio: null };
    tokens[id] = `session-token-${id}-0123456789`;
  }
  const byHash = new Map<string, Record<string, unknown>>();
  for (const [id, token] of Object.entries(tokens)) {
    byHash.set(await hashToken(token), users[id]);
  }
  const pushSubs: Record<string, any>[] = [];
  const missingPush = () => {
    if (opts.missingPushTable) {
      throw new Error("no such table: push_subscriptions");
    }
  };

  const stmt = (sql: string) => ({
    args: [] as unknown[],
    bind(...a: unknown[]) { this.args = a; return this; },
    async first() {
      const a = this.args as any[];
      if (sql.includes("FROM sessions")) return byHash.get(a[0]) ?? null;
      if (sql.includes("FROM push_subscriptions")
        && sql.includes("COUNT")) {
        missingPush();
        return { n: pushSubs.filter((r) => r.user_id === a[0]).length };
      }
      if (sql.includes("FROM push_subscriptions")) {
        missingPush();
        return pushSubs.find((r) => r.token_hash === a[0]) ?? null;
      }
      throw new Error("unhandled first: " + sql);
    },
    async run() {
      const a = this.args as any[];
      let changes = 1;
      if (sql.includes("INSERT INTO push_subscriptions")) {
        missingPush();
        const existing = pushSubs.find((r) => r.token_hash === a[4]);
        if (existing) {
          Object.assign(existing, { user_id: a[1], platform: a[2],
            token: a[3], keys_json: a[5], device_label: a[6],
            last_seen_at: "now" });
        } else {
          pushSubs.push({ id: a[0], user_id: a[1], platform: a[2],
            token: a[3], token_hash: a[4], keys_json: a[5],
            device_label: a[6], created_at: "2026-12-15 11:00:00",
            updated_at: "2026-12-15 11:00:00", last_seen_at: "now" });
        }
      } else if (sql.includes("DELETE FROM push_subscriptions")) {
        missingPush();
        const i = pushSubs.findIndex(
          (r) => r.id === a[0] && r.user_id === a[1]);
        if (i === -1) changes = 0;
        else pushSubs.splice(i, 1);
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true, meta: { changes } };
    },
    async all() {
      const a = this.args as any[];
      if (sql.includes("FROM push_subscriptions")) {
        missingPush();
        return { results: pushSubs
          .filter((r) => r.user_id === a[0]).slice(0, a[1]) };
      }
      throw new Error("unhandled all: " + sql);
    },
  });
  const env = {
    DB: {
      prepare: stmt,
      batch: async (stmts: { run: () => Promise<unknown> }[]) => {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        return out;
      },
    },
    ...(opts.pushEnabled ? pushEnv : {}),
  } as never;
  const call = async (method: string, path: string,
    callOpts: { user?: string; body?: unknown } = {}) => {
    const res = await worker.fetch(new Request(`https://api.example${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        ...(callOpts.user
          ? { authorization: `Bearer ${tokens[callOpts.user]}` } : {}),
      },
      ...(callOpts.body !== undefined
        ? { body: JSON.stringify(callOpts.body) } : {}),
    }), env);
    return { status: res.status,
      data: await res.json() as Record<string, any> };
  };
  return { env, call, tokens, pushSubs };
}

test("endpoints: push disabled by default (503, stores nothing)", async () => {
  const { call, pushSubs } = await fakeEnv();
  const status = await call("GET", "/api/push/status");
  assert.deepEqual([status.status, status.data.enabled,
    status.data.provider], [200, false, null]);

  assert.equal((await call("POST", "/api/push/subscriptions",
    { body: { platform: "android",
      token: "fcm-token_ABC:1234567890" } })).status, 401);
  const register = await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android",
      token: "fcm-token_ABC:1234567890" } });
  assert.deepEqual([register.status, register.data.disabled,
    register.data.code], [503, true, "push_disabled"]);
  assert.equal(pushSubs.length, 0);

  const list = await call("GET", "/api/push/subscriptions",
    { user: "user-1" });
  assert.deepEqual([list.status, list.data.enabled,
    list.data.subscriptions], [200, false, []]);
  assert.equal((await call("DELETE", "/api/push/subscriptions/nope",
    { user: "user-1" })).status, 404);
});

test("endpoints: push enabled stores, dedupes, caps, owner-only delete", async () => {
  const { call, pushSubs } = await fakeEnv({ pushEnabled: true });
  const token = "fcm-token_ABC:1234567890";
  const created = await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android", token,
      deviceLabel: "M12" } });
  assert.deepEqual([created.status, created.data.created,
    created.data.subscription.platform,
    created.data.subscription.deviceLabel], [201, true, "android", "M12"]);
  assert.ok(!JSON.stringify(created.data).includes(token));
  const subId = created.data.subscription.id;

  // Same device again: idempotent, still one row.
  const again = await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android", token } });
  assert.deepEqual([again.status, again.data.created], [200, false]);
  assert.equal(pushSubs.length, 1);

  // Invalid registration is a 400 and stores nothing.
  assert.equal((await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android",
      token: "bad token" } })).status, 400);
  assert.equal(pushSubs.length, 1);

  // Another account cannot delete (or probe) it.
  assert.equal((await call("DELETE", `/api/push/subscriptions/${subId}`,
    { user: "user-2" })).status, 404);
  const list = await call("GET", "/api/push/subscriptions",
    { user: "user-1" });
  assert.equal(list.data.subscriptions.length, 1);
  assert.ok(!JSON.stringify(list.data).includes(token));

  // Re-registering the device under another account moves it.
  const moved = await call("POST", "/api/push/subscriptions",
    { user: "user-2", body: { platform: "android", token } });
  assert.equal(moved.status, 200);
  assert.equal((await call("GET", "/api/push/subscriptions",
    { user: "user-1" })).data.subscriptions.length, 0);
  assert.equal((await call("DELETE", `/api/push/subscriptions/${subId}`,
    { user: "user-2" })).status, 200);
  assert.equal(pushSubs.length, 0);

  // Per-account cap.
  for (let i = 0; i < MAX_PUSH_SUBSCRIPTIONS_PER_USER; i++) {
    const r = await call("POST", "/api/push/subscriptions",
      { user: "user-1", body: { platform: "android",
        token: `fcm-token-device-${i}-0123456789` } });
    assert.equal(r.status, 201);
  }
  const over = await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android",
      token: "fcm-token-device-over-012345" } });
  assert.deepEqual([over.status, over.data.code],
    [409, "subscription_limit"]);
});

test("endpoints: push pre-0019 degrades honestly", async () => {
  const { call } = await fakeEnv(
    { pushEnabled: true, missingPushTable: true });
  const register = await call("POST", "/api/push/subscriptions",
    { user: "user-1", body: { platform: "android",
      token: "fcm-token_ABC:1234567890" } });
  assert.equal(register.status, 503);
  assert.match(register.data.error, /migration 0019/);
  const list = await call("GET", "/api/push/subscriptions",
    { user: "user-1" });
  assert.deepEqual([list.status, list.data.subscriptions,
    list.data.unavailable], [200, [], true]);
  assert.equal((await call("DELETE", "/api/push/subscriptions/x",
    { user: "user-1" })).status, 503);
});
