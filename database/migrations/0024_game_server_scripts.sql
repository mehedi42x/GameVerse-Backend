-- Package-declared server scripts (scene.serverScripts).
--
-- On .gv upload / Studio deploy the backend extracts server scripts
-- from the entry scene, compiles them with the sandboxed clogic
-- compiler, strips them from the client scene/package payload, and
-- stores them here keyed by game version. Rows in this table are
-- SERVER-ONLY: no client route ever selects from it. The room
-- Durable Object loads the published version's scripts, recompiles
-- the source (program_json is only a cache; a tampered cache never
-- runs), registers the declared remotes on ServerAuthority and
-- executes them server-side.
--
-- Additive only. The Worker fails CLOSED for uploads/deploys that
-- declare server scripts while this migration is missing (nothing
-- stored/published); games without server scripts are untouched.
-- Apply BEFORE deploying the Worker build that contains server
-- script wiring. No secret values are stored.

CREATE TABLE IF NOT EXISTS game_server_scripts (
  version_id TEXT NOT NULL REFERENCES game_versions(id) ON DELETE CASCADE,
  game_id TEXT NOT NULL REFERENCES games(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  language TEXT NOT NULL CHECK (language IN ('c', 'cpp', 'visual')),
  source TEXT NOT NULL,
  program_json TEXT NOT NULL,
  remotes_json TEXT NOT NULL DEFAULT '[]',
  source_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (version_id, name)
);
CREATE INDEX IF NOT EXISTS idx_game_server_scripts_game
  ON game_server_scripts(game_id, version_id);
