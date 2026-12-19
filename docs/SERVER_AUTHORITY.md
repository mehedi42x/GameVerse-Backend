# Server-authoritative foundation

Original GameVerse implementation in
`backend/api-worker/src/server-authority.ts`. No game concept lives here:
games declare nodes, remotes and stores; the platform validates shape,
audience and rate, and replicates. Nothing is deployed by this document —
the D1 migrations `0023_game_datastores.sql` and
`0024_game_server_scripts.sql` still need an owner-approved apply, and
no client build speaks the new envelopes yet.

## Instance tree (authoritative room state)

One `ServerAuthority` per room (Durable Object). Fixed service roots:
`Workspace`, `Players`, `ReplicatedStorage` (replicated) and
`ServerStorage`, `ServerScriptService` (server-only). Only server code can
mutate the tree (`createInstance`, `setProperty`, `setAttribute`,
`reparent`, `setVisibility`, `destroy`) — there is no client message that
writes the tree. A node may be `serverOnly` or owned by one user
(`ownerUserId`); audience is inherited, so anything under a server-only
parent or another user's node never replicates. Player presence is a
`Player` node under `Players` (`player:<userId>`).

## Replication diffs

Every mutation appends to a bounded journal with a revision number.
`snapshotFor(userId)` is the full client-visible tree (welcome/resync);
`diffSince(rev, userId)` coalesces to the latest state per node, emitting
`removes` for nodes that were visible and no longer are (destroyed,
hidden, moved under a server-only parent, re-owned). If the journal no
longer reaches back, `resyncRequired` is set instead of sending a wrong
diff. `flushReplication(recipients)` sends each member only its own diff
(`{type:"replication", revision, upserts, removes}` or
`replication_snapshot`). High-frequency state already covered by the
binary movement snapshot can use `setProperty(..., {replicate:false})`.

## RemoteEvent / RemoteFunction

Server code registers channels with declared argument schemas
(`registerRemoteEvent` / `registerRemoteFunction`: string/number/integer/
boolean/null/enum/vec3/array/object, bounds, undeclared object fields
rejected). Client calls (`{type:"remote_event"|"remote_function", name,
args, callId?}` over the room WebSocket) are rate-limited per user+remote,
schema-validated, and dispatched with the server-verified userId — the
protocol has no client-claimed identity field. Function results are
schema-checked and replied as `{type:"remote_result", callId, ok, value|code}`;
event failures reply `{type:"remote_error", name, code}`. Handler error
text never reaches clients. Server→client fires (`fireClient`,
`fireAllClients`, `fireAllExcept`) are schema-checked too. The platform
registers no handlers itself, so undeclared remotes are refused.

## Server script context separation

`partitionDeclarations` splits package declarations: top-level `shared` +
`client` merge into the client view; `server`, `serverScripts`,
`serverScriptService`, `serverStorage`, `serverOnly` keys and any object
marked `context:"server"` / `visibility:"serverOnly"` / `serverOnly:true`
exist only in the server view. The same stripping is applied to replicated
node props/attributes as defence in depth. `clientDeclarations()` is the
only declaration view ever serialised to a client (sent in `welcome`).

## DataStore

`DataStoreService` over an injected adapter (`D1DataStoreAdapter` on
`game_datastores`, namespaced by game; `MemoryDataStoreAdapter` for
tests). `get/set/update/remove/increment` with compare-and-swap version
retries and a 256 KiB value cap. Session lock per key:
`acquireSessionLock(key, sessionId, ttl)` → token; writes to a locked key
require the token; `heartbeatSessionLock` extends the lease;
`releaseSessionLock` frees it; an expired lease may be taken over (crash
recovery) and the old token then fails. Server-only by construction: no
client route reaches it, and economy balances never live here.

## Integration points

- Live `RoomServer` DO (`backend/api-worker/src/index.ts`): authority per
  room, player nodes on join/leave, welcome carries replication snapshot
  + client declarations, diffs flushed on the 20 Hz loop and after remote
  calls, remote messages handled, movement keeps the player node position
  current without journal spam.
- Standalone `Room` (`backend/room-durable-object`): same authority and
  player nodes, `handleRemoteEvent/Function` entry points; its strict
  wire protocol is unchanged, so replication envelopes are flushed by the
  transport with raw senders.

## Package-declared server scripts

`backend/api-worker/src/server-scripts.ts`. A game declares server
logic in its entry scene as `serverScripts: [{name, language:
"c"|"cpp"|"visual", source, remotes: [{name, kind, entry, args,
result?, maxCalls?, windowMs?}]}]` (max 16 scripts / 32 remotes /
64 KiB source each). On admin `.gv` upload, developer `.gv` upload
and Studio deploy the scripts are extracted, compiled with the
sandboxed clogic compiler (banned APIs blocked, capability API only,
step/depth limits at runtime) and stored in `game_server_scripts`
(migration 0024) keyed by version — atomically with the version row.
Any invalid/blocked script rejects the whole upload (fail-closed);
a missing 0024 table rejects script-declaring uploads with 503.

The client scene is stripped of every server-only declaration before
storage, and scene/package endpoints strip again as defence in depth
for legacy rows. A native v2 package declaring scripts is rebuilt
server-side with the stripped scene/declarations and that rebuilt
container is what clients download; the original uploaded bytes are
never stored or served. The developer audit archive carries the
script source under `server-scripts/<name>.c|.cpp|.json` (the stored
scene is stripped), and the audit binds the original package hash
while `content_hash` covers the served payload
(`manifest.servedPackageSha256`). Publish re-validates: stored scene
must be stripped and every stored script must still compile, with
the count matching `manifest.serverScriptCount`.

In a room, `RoomServer` loads the published version's scripts from D1
once, recompiles from source (the stored program is only a cache; a
tampered cache never runs, a tampered source installs nothing),
registers the declared remotes on `ServerAuthority` and runs each
`gv_on_start`. Handlers execute the bytecode VM server-side with
room-lifetime globals; capability effects (`gv_add_score`,
`gv_message`, `gv_win`, `gv_teleport`, …) land on a replicated
`ServerState` node and the calling player's node, so clients receive
results through replication — never source or program. The standalone
`Room` accepts the same scripts via `RoomOptions.serverScripts`.

## Limits (honest)

- Server scripts run the safe C/C++/visual subset over the existing
  `gv_*` capability API only (no DataStore/economy access from script
  code yet, numeric/string remote args, numeric results). Encrypted
  native packages cannot be stripped/rebuilt, so declaring server
  scripts in one is rejected until the KEK path is wired.
- Authority state is in-memory per DO; after hibernation only player
  nodes are rebuilt from socket attachments (declared game nodes are not
  persisted/rebuilt yet).
- DataStore D1 adapter is unit-tested via the memory adapter only; the
  migration is not applied and no live D1 write has been proven.
- No Android/desktop client consumes `replication`/`remote_*` envelopes
  yet; existing clients ignore the additive welcome fields.
