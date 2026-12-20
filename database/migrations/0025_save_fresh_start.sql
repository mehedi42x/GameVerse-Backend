-- Fresh save system (Mehedi final decision 2026-12-20: delete all
-- old, everything new). One canonical save: player_game_saves,
-- ONE row per (user_id, game_id) PK, new generic format only
-- {version,vars,items,currencies,quests,savedAtEpoch}.
-- Deletes ALL old save/progress rows (audit found
-- player_game_saves 3, farm_state 2, game_datastores 0).
-- Accounts, games, packages, GV wallets untouched.
DELETE FROM player_game_saves;
DELETE FROM farm_state;
DELETE FROM farm_ledger;
DELETE FROM game_datastores;
