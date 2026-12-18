# GameVerse Backend

One backend only: the `gameverse-api` Cloudflare Worker (economy merged
in; the standalone economy Worker is deprecated) plus its companion
Workers/Durable Object, D1 migrations, and the admin service. No
separate economy backend. Production deployment requires the owner's
explicit approval; CI here never deploys.


> **Source of truth (cutover done):** the split `GameVerse-*` repos are
> the source for their areas; deploy sources were repointed to them
> (verified 2026-12-17). The main `Gameverse` repo holds only
> docs/games/packages/scripts (pre-split tree at tag `monorepo-final`)
> and is not the live runtime or shipping source. Local edits in this
> checkout are not uploaded or deployed until the owner approves a
> publish; production deployment always needs that explicit approval.

## Modules (deploy only what you need)

Each module is versioned separately (SemVer + `<module>/v<version>`
tag; `modules.json`, `docs/VERSIONING.md`).

| Module | Path | What it does |
|---|---|---|
| api-worker | `backend/api-worker/` | Main API: auth, games, packages, saves, wallet, auditor dispatch |
| economy-service | `backend/economy-service/` | GV/G Coin ledger logic (merged into api-worker at deploy) |
| multiplayer-worker | `backend/multiplayer-worker/` | Join tickets + WebSocket forwarding |
| room-durable-object | `backend/room-durable-object/` | Authoritative rooms (developer-chosen lobby 1-50) |
| voice-service | `backend/voice-service/` | Proximity voice signalling (lobby-scoped) |
| upload-service | `backend/upload-service/` | Package upload intake |
| queue-consumers | `backend/queue-consumers/` | Package validation queue |
| admin-service | `apps/admin/` | Admin Worker behind the web Admin UI |
| database | `database/` | D1 migrations (sequential) + seed |
| shared-types / game-package / game-sdk / engine-networking | `packages/`, `engine/` | Shared contracts (paths preserved from the pre-split tree) |
| docs | `docs/` | Backend/database/multiplayer/staging/auditor docs |

External repos: **GameVerse-Android** and **GameVerse-Web** are API
clients; **GameVerse-SDK** packages pass the publish gate here;
**GameVerse-Infrastructure** holds runbooks/audit tooling. The source
auditor itself lives only in its separate auditor repo, never here.
Never touch the owner's existing Cloudflare `zkl-*` resources.
Secrets are set in Cloudflare/CI secret stores, never committed.

## Build and test

```sh
python3 tools/check_modules.py
python3 tools/check_migrations.py
npm install --ignore-scripts
npm run typecheck && npm test
```

Deploy is a manual, owner-approved `wrangler deploy` per Worker
(staging first, its own D1/R2; see `docs/GAMEVERSE_STAGING.md`).

## Status / honest limits

Extracted from the GameVerse monorepo (2026-12-17); cutover is done
and this split repo is the backend source (see banner above). Some companion
Workers still carry placeholder resource ids in `wrangler.toml`
(fill at deploy time); voice is WebRTC mesh/STUN until TURN/SFU lands;
real-money purchases/payouts stay disabled without owner approval and
a verified provider. Game-content tests (`farmverse*.test.ts`,
`native-package.test.ts`, via `npm run test:games`) read the published
game packages from a sibling checkout — `../GameVerse-Android/games`
(legacy `../Gameverse/games` and a local `games/` also work), or
`GAMEVERSE_GAMES_DIR=/path/to/games` — never a copy in this repo,
since games are published packages, never inbuilt here. With no games
checkout they skip with that reason instead of failing, and they stay
excluded from `npm test`/CI in this repo.
