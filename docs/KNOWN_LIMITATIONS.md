# Known Limitations

Updated 2026-12-18 (the old Phase-1 text here was stale: the platform
is live and this repo is the extracted backend). Full checklist:
`docs/PRODUCTION_READINESS.md`.

- One backend only: `gameverse-api` (economy merged in). Companion
  Workers (multiplayer, upload, queue-consumers, voice, admin) carry
  `REPLACE_WITH_*` placeholder ids and are not deployed; filling them
  is an owner decision, not a default. Staging bindings are likewise
  intentionally incomplete (separate staging D1/R2 required).
- Voice is WebRTC mesh/STUN only; no TURN/SFU is provisioned and the
  voice-service SFU adapter is not wired (503, fail-closed).
- Real-money purchases/payouts are disabled at two layers
  (monetization gate + no provider wired). Owner approval + verified
  provider required.
- Email verification/captcha disabled until a provider is configured.
- 50 players/room is a target, not a load-tested claim.
- Password hashing is PBKDF2-HMAC-SHA256 because Argon2id is not
  available in Cloudflare Workers; format is versioned for migration.
