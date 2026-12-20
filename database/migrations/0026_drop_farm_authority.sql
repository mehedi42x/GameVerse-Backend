-- Drop the unused server-authoritative growGrid storage
-- (Mehedi cleanup order 2026-12-20: no duplicate/unnecessary data
-- or code, fresh save system).
--
-- Proof before writing this: the Android app and the website make
-- no calls to /api/player/games/:id/systems/growGrid/* or the legacy
-- /farm/* routes (source grep, 2026-12-20), and migration 0025
-- already deleted every row (farm_state 2 -> 0, farm_ledger
-- 137 -> 0 in live D1). The endpoint code and farm-authority.ts
-- were removed from the Worker in the same cleanup; game progress
-- lives only in the generic save system (player_game_saves).
-- The generic scene.systems.growGrid DECLARATION (validation,
-- legacy scene.farming alias) is NOT touched by this migration.
--
-- NOT applied to live D1 yet: apply only with Mehedi's explicit
-- deploy approval, together with the Worker deploy that removes
-- the routes. Old migrations 0016/0018/0019 stay as history.
DROP TABLE IF EXISTS farm_ledger;
DROP TABLE IF EXISTS farm_state;
