# Changelog

Per-module entries; tag `<module>/v<version>` (see docs/VERSIONING.md).

## Unreleased
- Removed the unused server-authoritative growGrid endpoint layer
  (GET/POST /api/player/games/:id/systems/growGrid/* and legacy
  /farm/*, backend/api-worker/src/farm-authority.ts): no Android or
  Web client calls it, and all farm_state/farm_ledger rows were
  already deleted (migration 0025). New migration
  0026_drop_farm_authority.sql drops both tables — prepared locally,
  NOT applied to live D1 and NOT deployed; needs Mehedi's explicit
  deploy approval. The generic scene.systems.growGrid declaration
  (validation + legacy scene.farming alias) and the generic save
  system (player_game_saves) are unchanged.
- Package encryption (format v2.1): game-package buildNativePackage
  encrypt option + parseNativePackage kek/cek options
  (ChaCha20-Poly1305, HKDF-SHA256, wrapped per-package content key,
  Ed25519 signer verification), byte-compatible with gvpack.py and
  the C++ reader. Plaintext packages unchanged. Server KEK secret
  provisioning + CEK delivery to the app are the remaining wiring
  (GameVerse-Tools docs/PACKAGE_ENCRYPTION.md).
- Developer character schema (scene.runtime.character) expanded
  Roblox-style: walkSpeed/sprintSpeed/scale/design/animations plus
  jumpHeight, jumpPower/useJumpPower, gravity (positive magnitude),
  maxHealth/health, autoJump/canSit/canProne and a bounded dynamic
  speedRule {variable, perPoint, baseSpeed?, maxSpeed (required),
  appliesTo?} for Egg-style speed training. One shared strict
  validator (shared-types validateRuntimeCharacter) gates Studio
  deploy, developer .gv upload and admin .gv upload; model/rig/
  movement/controls/protected asset paths stay rejected and every
  number is range-bounded.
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
