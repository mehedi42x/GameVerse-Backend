# Changelog

Per-module entries; tag `<module>/v<version>` (see docs/VERSIONING.md).

## Unreleased

## v0.1.0 — 2026-12-17 (initial extraction)
- api-worker/v0.1.0, economy-service/v0.1.0, multiplayer-worker/v0.1.0,
  room-durable-object/v0.1.0, voice-service/v0.1.0,
  upload-service/v0.1.0, queue-consumers/v0.1.0, admin-service/v0.1.0.
- database/v0.1.0 — sequential D1 migrations + seed, numbering checked
  by `tools/check_migrations.py`.
- shared-types/v0.1.0, game-package/v0.1.0, game-sdk/v0.1.0, engine-networking/v0.1.0.
- CI: typecheck + tests + migration check; no deploy job.
  Extracted locally; not published.
