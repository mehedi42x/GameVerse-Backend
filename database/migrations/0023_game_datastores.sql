-- Generic per-game DataStore key-value storage for server scripts.
-- Namespaced by game_id: one game's stores can never read another's keys.
-- `version` is the compare-and-swap counter used by DataStoreService
-- (backend/api-worker/src/server-authority.ts); lock_* implements the
-- session lock (one live session may write a key, lease expiry is the
-- crash-recovery takeover path). value_json NULL is a tombstone delete.
-- Economy balances are NEVER stored here; they stay in the economy ledger.
CREATE TABLE game_datastores (
  game_id TEXT NOT NULL REFERENCES games(id) ON DELETE CASCADE,
  store_name TEXT NOT NULL,
  key TEXT NOT NULL,
  value_json TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  lock_owner TEXT,
  lock_token TEXT,
  lock_expires_at INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (game_id, store_name, key)
);
