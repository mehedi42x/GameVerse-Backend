import { test } from "node:test";
import assert from "node:assert/strict";
import { handleEconomyRequest } from "../src/index.ts";

// The monetization gate must be enforced on the real routes, not just
// exist as a module: purchase order, payment webhook, payout request
// and forward payout transitions all fail closed (503
// monetization_disabled) with no MONETIZATION_* config. The fake D1
// only answers the session lookup; the gate throws before any store
// access on these paths.
function fakeDb() {
  const stmt = () => ({
    bind() { return this; },
    async first() {
      return { id: "u1", is_admin: 1, developer_enabled: 1, suspended_at: null };
    },
    async all() { return { results: [] }; },
    async run() { return { success: true }; },
  });
  return {
    prepare: (_sql: string) => stmt(),
    batch: async (stmts: { run(): Promise<unknown> }[]) => {
      for (const s of stmts) await s.run();
      return [];
    },
  };
}

const call = (path: string, body: unknown, envExtra: Record<string, string> = {}) =>
  handleEconomyRequest(
    new Request(`https://api.test${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer test-token",
      },
      body: JSON.stringify(body),
    }),
    { DB: fakeDb() as any, ...envExtra },
  );

test("real-money routes are gated off by default", async () => {
  for (const [path, body] of [
    ["/api/economy/payment-webhook", {}],
    ["/api/economy/gv-purchase-order", { packageId: "p1", idempotencyKey: "k1" }],
    ["/api/developer/payouts/request",
      { payoutAccountId: "a1", amountMinor: 1000, idempotencyKey: "k2" }],
    ["/api/admin/economy/payouts/po1/transition", { status: "approved" }],
    ["/api/admin/economy/payouts/po1/transition", { status: "paid" }],
  ] as const) {
    const res = await call(path, body);
    assert.equal(res.status, 503, path);
    const data = await res.json() as any;
    assert.equal(data.code, "monetization_disabled", path);
    assert.equal(data.reason, "disabled_by_default", path);
  }
});

test("one flag alone does not open the gate", async () => {
  const res = await call(
    "/api/developer/payouts/request",
    { payoutAccountId: "a1", amountMinor: 1000, idempotencyKey: "k3" },
    { MONETIZATION_ENABLED: "true", PAYMENT_PROVIDER: "ExamplePay" },
  );
  assert.equal(res.status, 503);
  assert.equal((await res.json() as any).reason, "owner_approval_missing");
});

test("gate open still cannot purchase: no provider is wired", async () => {
  const res = await call(
    "/api/economy/gv-purchase-order",
    { packageId: "p1", idempotencyKey: "k4" },
    {
      MONETIZATION_ENABLED: "true",
      MONETIZATION_OWNER_APPROVED: "true",
      PAYMENT_PROVIDER: "ExamplePay",
    },
  );
  assert.equal(res.status, 503);
  assert.equal((await res.json() as any).code, "payments_not_configured");
});
