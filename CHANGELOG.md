# Changelog

Per-module entries; tag `<module>/v<version>` (see docs/VERSIONING.md).

## Unreleased
- Developer .gv upload: POST /api/developer/gv-upload (any
  developer_enabled user; admins too) accepts a compiled .gv but
  never publishes it directly — the version lands in_review (new
  games stay draft and require title + banner; existing games keep
  status/current_version), and an auditor job bound to the version
  id + content hash is created automatically from a synthesised ZIP
  of the decoded package (manifest/scene/logic source) and
  dispatched when the auditor is configured. Publish still requires
  audit PASS + admin approval; no R2/audit storage fails closed
  (503, nothing created). Native v2 content hash is the package
  SHA-256 in the publish gate, with the scene hash pinned in the
  manifest.
- Admin direct .gv upload: POST /api/admin/gv-upload (admin session
  only) publishes a compiled .gv live immediately — no audit, no
  compile, no publish review. Native v2 bytes served from R2 as-is;
  v1/bare-scene uploads serve the extracted scene. Version auto-bumps
  on collision; container hash + scene validation still enforced.
- Package extension renamed `.gvpkg` -> `.gv` (same container/magic;
  legacy `.gvpkg` files keep loading/uploading). New builds/uploads
  use `.gv`; Termux compile supported (stdlib-only builder).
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
