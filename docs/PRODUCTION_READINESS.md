# Production readiness — honest checklist (audited locally 2026-12-18)

Local code audit only. Nothing here was deployed, uploaded, or
configured in Cloudflare; items marked **owner** need Mehedi's explicit
approval and/or secrets/resources only he can create. Never touch the
existing Cloudflare `zkl-*` resources.

## Backend resource ids / placeholder Workers

- `backend/api-worker` (`gameverse-api`, the one backend) has real
  bindings in `wrangler.toml`: D1 `gameverse`, R2 `gameverse-packages`,
  Durable Object `ROOMS`/`RoomServer`. Economy is merged into it.
- Companion Workers are **not deployable as-is** and most should not be
  deployed at all without an owner decision, because their function is
  already served by `gameverse-api` (one backend only):
  - `backend/multiplayer-worker` — `REPLACE_WITH_D1_DATABASE_ID`;
    rooms/tickets are served by the api Worker's `RoomServer` DO.
    Also needs `ROOM_TICKET_SECRET` and a DO `script_name` decision.
  - `backend/room-durable-object` — no placeholder id, but it is the
    separate `gameverse-rooms`/`RoomDurableObject` design; deploying it
    beside the api Worker's `RoomServer` would split room state.
  - `backend/upload-service` — `REPLACE_WITH_*` D1/R2/queue names.
  - `backend/queue-consumers` — `REPLACE_WITH_*` D1/R2/queue/DLQ names.
  - `backend/voice-service` — `REPLACE_WITH_SFU_APP_ID` +
    `REPLACE_WITH_D1_DATABASE_ID` (see TURN/SFU below).
  - `apps/admin` — `REPLACE_WITH_D1_DATABASE_ID`; the live admin UI/API
    is served by the website + api Worker, this Worker is not deployed.
  - `backend/economy-service` — carries the real D1 id but the
    standalone Worker is deprecated; do not deploy it.
- The placeholders were deliberately **not** filled with the production
  D1 id: that would make an accidental second-backend deploy succeed.
  **Owner decision** if any companion Worker is ever to go live: create
  its resources, fill ids, set its secrets, deploy staging first.
- Staging (`[env.staging]` in api-worker) is intentionally incomplete:
  `ALLOWED_ORIGIN = "https://staging.example.com"` and commented-out
  D1/R2/DO bindings with `TODO_OWNER_STAGING_D1_ID`. **Owner** must
  create separate staging D1/R2 (never reuse production, never `zkl-*`)
  before any `--env staging` deploy. See `docs/GAMEVERSE_STAGING.md`.

## Voice: TURN / SFU

- Live today: proximity voice is WebRTC **mesh, STUN only**
  (`stun.l.google.com` in the Android client; signaling mailbox in the
  api Worker). Strict/symmetric NAT pairs may fail to connect; that is
  reported, not hidden. Mesh does not scale to a full 50-player lobby.
- `backend/voice-service` has the SFU adapter seam + auth/proximity
  logic, but **no live Cloudflare Realtime SFU integration is wired**
  and no SFU credentials exist. Its default entry returns 503
  (`not configured` — including for the `REPLACE_WITH_SFU_APP_ID`
  placeholder — or `adapter is not wired yet`). It never fakes a call.
- **Owner**: choose/provision TURN and/or Realtime SFU (account, app id,
  secret via `wrangler secret put SFU_APP_SECRET`), then wire the real
  adapter + room directory and device-test two clients. No code change
  can substitute for those credentials.

## Payments / payouts gating

- Real-money purchases and live payouts are **disabled**, fail-closed,
  at two layers:
  1. Monetization gate (`backend/api-worker/src/monetization.ts`):
     opens only with `MONETIZATION_ENABLED="true"` +
     `MONETIZATION_OWNER_APPROVED="true"` + a non-test
     `PAYMENT_PROVIDER`. None are set in `wrangler.toml`, so production
     is `disabled_by_default`. Enforced on `gv-purchase-order`,
     `payment-webhook`, `payouts/request`, and forward payout
     transitions (reject/reverse stay allowed so reserved funds are
     never trapped). In-game GV/G Coin economy is not gated.
  2. No payment provider is wired (`PaymentService` gets a null
     provider; `TestProvider` is test-only), so even with the gate open
     orders/webhooks return `payments_not_configured`.
- **Owner**: explicit approval + a verified provider (country
  availability, KYC/tax, fees, payout identity checks, refund policy)
  before any of this is enabled. Also move cross-isolate wallet
  concurrency to a per-wallet Durable Object before real-money launch.

## Other known production gaps

- Email verification/password reset + captcha: disabled
  (`EMAIL_ENABLED="false"`, `CAPTCHA_ENABLED="false"` in wrangler.toml)
  until the **owner** configures a real provider + secrets.
- Domain/official email and `/.well-known/assetlinks.json` for Android
  App Link verification: **owner** (domain purchase/approval).
- 50 players/room is a target, not load-tested; two-client device test
  (voice, private rooms, gifts, nameplates) still pending.
- Package authenticity: server-published Ed25519 manifest signature,
  pinned in the Android app with required mode on. The in-package
  `.gvpkg` signature section is reserved/unused in format v2.0 and
  readers now reject packages claiming one (see GameVerse-SDK docs).
