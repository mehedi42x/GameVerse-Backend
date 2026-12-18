# Changelog

Per-module entries; tag `<module>/v<version>` (see docs/VERSIONING.md).

## Unreleased
- Production-readiness audit (local, no deploy): monetization gate
  now enforced on gv-purchase-order/payment-webhook/payouts-request/
  forward payout transitions (was module-only); voice-service treats
  REPLACE_WITH_SFU_APP_ID as not configured; .gvpkg readers reject a
  claimed reserved signature section/unknown sections; new
  docs/PRODUCTION_READINESS.md; stale KNOWN_LIMITATIONS replaced.
  Companion-Worker placeholder ids, TURN/SFU, payments, email/domain
  remain owner-gated (see that doc).
- README cutover status corrected (split repos are source;
  monorepo is not the shipping source). check_modules synced
  byte-identical from canonical GameVerse-Tools copy.

## v0.1.0 — 2026-12-17 (initial extraction)
- api-worker/v0.1.0, economy-service/v0.1.0, multiplayer-worker/v0.1.0,
  room-durable-object/v0.1.0, voice-service/v0.1.0,
  upload-service/v0.1.0, queue-consumers/v0.1.0, admin-service/v0.1.0.
- database/v0.1.0 — sequential D1 migrations + seed, numbering checked
  by `tools/check_migrations.py`.
- shared-types/v0.1.0, game-package/v0.1.0, game-sdk/v0.1.0, engine-networking/v0.1.0.
- CI: typecheck + tests + migration check; no deploy job.
  Extracted locally; not published.
