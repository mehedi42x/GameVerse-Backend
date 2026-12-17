import { test } from "node:test";
import assert from "node:assert/strict";
import {
  scrubText, logEvent, healthSummary, validateCrashReport,
  buildBackupManifest, retentionPlan,
} from "../src/ops.ts";
import {
  monetizationStatus, assertMonetizationEnabled,
  publicMonetizationStatus, MonetizationDisabledError,
} from "../src/monetization.ts";

test("scrubText redacts tokens, emails, long hex; bounds length", () => {
  const s = scrubText(
    "Bearer abc.def-123 mail me@example.com token=xyz " +
    "a".repeat(64) + " ok");
  assert.ok(!s.includes("abc.def"));
  assert.ok(!s.includes("me@example.com"));
  assert.ok(!s.includes("xyz"));
  assert.ok(s.includes("[redacted]"));
  assert.ok(scrubText("x".repeat(900)).length <= 501);
});

test("logEvent drops secret-named fields and scrubs values", () => {
  const e = logEvent("error", "room join rejected",
    { token: "secret-value", reason: "full", count: 50 });
  assert.equal(e.event, "room_join_rejected");
  assert.ok(!("token" in e.fields));
  assert.equal(e.fields.count, 50);
  assert.ok(!JSON.stringify(e).includes("secret-value"));
});

test("healthSummary reflects db/rooms and monetization state", () => {
  assert.equal(healthSummary({ dbOk: true, version: "0.1.0",
    monetizationEnabled: false }).ok, true);
  assert.equal(healthSummary({ dbOk: false, version: "0.1.0",
    monetizationEnabled: false }).ok, false);
  assert.equal(healthSummary({ dbOk: true, version: "0.1.0",
    monetizationEnabled: false }).monetization, "disabled");
});

test("crash report validation scrubs and bounds", () => {
  const ok = validateCrashReport({
    platform: "android", appVersion: "1.0", buildStamp: "b1",
    message: "Crash for user@example.com Bearer abc123",
    stack: "at foo (token=zzz)",
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.ok(!JSON.stringify(ok.report).includes("user@example.com"));
    assert.ok(!JSON.stringify(ok.report).includes("zzz"));
  }
  assert.equal(validateCrashReport(null).ok, false);
  assert.equal(validateCrashReport({ message: "" }).ok, false);
  assert.equal(validateCrashReport(
    { message: "x", stack: "y".repeat(20_001) }).ok, false);
});

test("backup manifest validates entries and totals bytes", () => {
  const sha = "a".repeat(64);
  const ok = buildBackupManifest([
    { name: "d1/a.sql", bytes: 100, sha256: sha,
      createdAt: "2026-12-17T00:00:00Z" },
    { name: "r2/b.tar", bytes: 50, sha256: sha,
      createdAt: "2026-12-17T00:00:00Z" },
  ]);
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.manifest.totalBytes, 150);
  assert.equal(buildBackupManifest([]).ok, false);
  assert.equal(buildBackupManifest([{ name: "../evil", bytes: 1,
    sha256: sha, createdAt: "2026-12-17T00:00:00Z" }]).ok, false);
  assert.equal(buildBackupManifest([{ name: "d1/a.sql", bytes: 1,
    sha256: "nothex", createdAt: "2026-12-17T00:00:00Z" }]).ok, false);
});

test("retentionPlan keeps newest daily + weekly, never deletes newest", () => {
  const backups = Array.from({ length: 30 }, (_, i) => ({
    name: `b${i}`,
    createdAt: new Date(Date.UTC(2026, 11, 17) - i * 86_400_000).toISOString(),
  }));
  const plan = retentionPlan(backups, 7, 4);
  assert.ok(plan.keep.includes("b0"));
  assert.ok(plan.keep.length >= 7 && plan.keep.length <= 11);
  assert.equal(plan.keep.length + plan.delete.length, 30);
  assert.deepEqual(retentionPlan([], 7, 4), { keep: [], delete: [] });
});

test("monetization is disabled by default and fail-closed", () => {
  assert.deepEqual(monetizationStatus({}),
    { enabled: false, reason: "disabled_by_default" });
  assert.deepEqual(
    monetizationStatus({ MONETIZATION_ENABLED: "true" }),
    { enabled: false, reason: "owner_approval_missing" });
  assert.deepEqual(monetizationStatus({
    MONETIZATION_ENABLED: "true", MONETIZATION_OWNER_APPROVED: "true",
  }), { enabled: false, reason: "provider_not_configured" });
  assert.deepEqual(monetizationStatus({
    MONETIZATION_ENABLED: "true", MONETIZATION_OWNER_APPROVED: "true",
    PAYMENT_PROVIDER: "test-provider",
  }), { enabled: false, reason: "test_provider_forbidden" });
  assert.throws(() => assertMonetizationEnabled({}),
    MonetizationDisabledError);
  assert.equal(publicMonetizationStatus({}).enabled, false);
});

test("monetization opens only with flag + approval + real provider", () => {
  const env = {
    MONETIZATION_ENABLED: "true",
    MONETIZATION_OWNER_APPROVED: "true",
    PAYMENT_PROVIDER: "ExamplePay",
  };
  assert.deepEqual(monetizationStatus(env),
    { enabled: true, provider: "examplepay" });
  assert.equal(assertMonetizationEnabled(env), "examplepay");
});
