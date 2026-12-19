/**
 * Package-declared server scripts (original GameVerse implementation).
 *
 * A game declares server logic in its entry scene:
 *
 *   "serverScripts": [{
 *     "name": "main", "language": "c" | "cpp" | "visual",
 *     "source": "<safe C/C++ subset source, or visual graph object>",
 *     "remotes": [{
 *       "name": "BuyItem", "kind": "event" | "function",
 *       "entry": "on_buy",            // C function to run (default: name)
 *       "args": [<ArgSchema>, ...],   // validated before dispatch
 *       "result": <ArgSchema>,        // functions only, optional
 *       "maxCalls": 30, "windowMs": 1000
 *     }]
 *   }]
 *
 * On upload/deploy the scripts are extracted, compiled with the same
 * sandboxed clogic compiler as client logic (banned APIs, step/depth
 * limits, capability API only) and stored server-side in
 * `game_server_scripts` (migration 0024) keyed by version. The client
 * scene/package payload is stripped of every server-only declaration
 * before it is stored or served, so script source/program never reach
 * a client. In a room, `installServerScripts` registers the declared
 * remotes on the room's ServerAuthority and runs `gv_on_start`; remote
 * handlers execute the bytecode VM server-side with a capability API
 * bound to authoritative room state.
 *
 * Fail-closed everywhere: an invalid script rejects the whole upload,
 * a stored script that no longer compiles is never installed, and a
 * missing 0024 table rejects uploads that declare scripts.
 */
import {
  compileC, compileCpp, compileVisual, runC,
  type CProgram, type CompileResult,
} from "./clogic.ts";
import {
  AuthorityError, type ArgSchema, type JsonValue, type ServerAuthority,
} from "./server-authority.ts";

export const MAX_SERVER_SCRIPTS = 16;
export const MAX_SERVER_REMOTES = 32;
export const MAX_SERVER_SCRIPT_SOURCE = 65_536;

const NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const SERVER_ONLY_KEYS = new Set([
  "server", "serverOnly", "serverScripts", "serverScriptService",
  "serverStorage",
]);

export type ServerScriptLanguage = "c" | "cpp" | "visual";

export interface ServerRemoteDecl {
  name: string;
  kind: "event" | "function";
  entry: string;
  args: ArgSchema[];
  result?: ArgSchema;
  maxCalls?: number;
  windowMs?: number;
}

export interface CompiledServerScript {
  name: string;
  language: ServerScriptLanguage;
  /** Source text (visual graphs are stored as JSON text). Server-only. */
  source: string;
  program: CProgram;
  remotes: ServerRemoteDecl[];
}

export type ExtractResult =
  | { ok: true; scripts: CompiledServerScript[];
      clientScene: Record<string, unknown> }
  | { ok: false; error: string; errors?: CompileResult["errors"];
      flags?: CompileResult["flags"] };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isServerMarked(v: Record<string, unknown>): boolean {
  return v.context === "server" || v.visibility === "serverOnly"
    || v.serverOnly === true;
}

/**
 * Deep-strip every server-only declaration from a client-bound value:
 * server-marked keys at any depth and server-marked objects inside
 * arrays/objects. Used on the stored client scene and, as defence in
 * depth, on legacy rows at serve time.
 */
export function stripServerDeclarations<T>(value: T, depth = 0): T {
  if (depth > 64 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value
      .filter((item) => !(isRecord(item) && isServerMarked(item)))
      .map((item) => stripServerDeclarations(item, depth + 1)) as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, item] of Object.entries(value as Record<string, unknown>)) {
    if (SERVER_ONLY_KEYS.has(k)) continue;
    if (isRecord(item) && isServerMarked(item)) continue;
    out[k] = stripServerDeclarations(item, depth + 1);
  }
  return out as T;
}

/** True when a scene declares (or carries) any server-only content. */
export function sceneHasServerDeclarations(scene: unknown): boolean {
  if (!isRecord(scene)) return false;
  return Object.keys(scene).some((k) => SERVER_ONLY_KEYS.has(k));
}

/* ------------------------------------------------------------------ */
/* Declaration validation + compilation                                */
/* ------------------------------------------------------------------ */

const ARG_TYPES = new Set([
  "string", "number", "integer", "boolean", "null", "anyJson",
  "enum", "vec3", "array", "object",
]);

function argSchemaProblem(schema: unknown, at: string, depth = 0): string | null {
  if (depth > 8) return `${at} schema is nested too deep`;
  if (typeof schema === "string") {
    return ARG_TYPES.has(schema) ? null : `${at} has unknown schema type ${schema}`;
  }
  if (!isRecord(schema) || typeof schema.type !== "string"
      || !ARG_TYPES.has(schema.type)) {
    return `${at} must be an argument schema`;
  }
  const num = (v: unknown) => typeof v === "number" && Number.isFinite(v);
  switch (schema.type) {
    case "string":
      if (schema.maxLength !== undefined
          && (!num(schema.maxLength) || (schema.maxLength as number) < 0
            || (schema.maxLength as number) > 65_536)) {
        return `${at}.maxLength must be 0-65536`;
      }
      if (schema.pattern !== undefined) {
        if (typeof schema.pattern !== "string" || schema.pattern.length > 256) {
          return `${at}.pattern must be a short string`;
        }
        try { new RegExp(schema.pattern); } catch {
          return `${at}.pattern is not a valid regular expression`;
        }
      }
      return null;
    case "number":
    case "integer":
      if ((schema.min !== undefined && !num(schema.min))
          || (schema.max !== undefined && !num(schema.max))) {
        return `${at}.min/max must be finite numbers`;
      }
      return null;
    case "enum":
      return Array.isArray(schema.values) && schema.values.length >= 1
        && schema.values.length <= 64
        && schema.values.every((v) =>
          ["string", "number", "boolean"].includes(typeof v))
        ? null : `${at}.values must be 1-64 string/number/boolean values`;
    case "vec3":
      return schema.maxAbs === undefined || num(schema.maxAbs)
        ? null : `${at}.maxAbs must be a finite number`;
    case "array":
      if (schema.maxItems !== undefined
          && (!num(schema.maxItems) || (schema.maxItems as number) < 0
            || (schema.maxItems as number) > 1024)) {
        return `${at}.maxItems must be 0-1024`;
      }
      return argSchemaProblem(schema.items, `${at}.items`, depth + 1);
    case "object": {
      if (!isRecord(schema.fields)
          || Object.keys(schema.fields).length > 64) {
        return `${at}.fields must be an object of at most 64 fields`;
      }
      for (const [k, field] of Object.entries(schema.fields)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") {
          return `${at}.fields.${k} is forbidden`;
        }
        const problem = argSchemaProblem(field, `${at}.fields.${k}`, depth + 1);
        if (problem) return problem;
      }
      if (schema.required !== undefined
          && (!Array.isArray(schema.required)
            || schema.required.some((r) => typeof r !== "string"
              || !(r in (schema.fields as Record<string, unknown>))))) {
        return `${at}.required must name declared fields`;
      }
      return null;
    }
    default:
      return null;
  }
}

/**
 * Shape-only validation of `scene.serverScripts` (no compile), for
 * validateScene. Returns a problem string or null.
 */
export function validateServerScriptsShape(value: unknown): string | null {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length < 1
      || value.length > MAX_SERVER_SCRIPTS) {
    return `scene.serverScripts must be an array of 1-${MAX_SERVER_SCRIPTS} scripts`;
  }
  const names = new Set<string>();
  const remoteNames = new Set<string>();
  let remoteCount = 0;
  for (const [i, raw] of value.entries()) {
    const at = `scene.serverScripts[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    for (const key of Object.keys(raw)) {
      if (!["name", "language", "source", "remotes"].includes(key)) {
        return `${at}.${key} is not a declared server-script field`;
      }
    }
    if (typeof raw.name !== "string" || !NAME_RE.test(raw.name)) {
      return `${at}.name must be an identifier`;
    }
    if (names.has(raw.name)) return `${at}.name duplicates ${raw.name}`;
    names.add(raw.name);
    const language = raw.language ?? "c";
    if (language !== "c" && language !== "cpp" && language !== "visual") {
      return `${at}.language must be "c", "cpp" or "visual"`;
    }
    if (language === "visual") {
      if (!isRecord(raw.source)) return `${at}.source must be a visual graph object`;
      if (JSON.stringify(raw.source).length > MAX_SERVER_SCRIPT_SOURCE) {
        return `${at}.source is over ${MAX_SERVER_SCRIPT_SOURCE} bytes`;
      }
    } else if (typeof raw.source !== "string" || !raw.source.trim()
        || raw.source.length > MAX_SERVER_SCRIPT_SOURCE) {
      return `${at}.source must be 1-${MAX_SERVER_SCRIPT_SOURCE} characters of code`;
    }
    const remotes = raw.remotes ?? [];
    if (!Array.isArray(remotes)) return `${at}.remotes must be an array`;
    remoteCount += remotes.length;
    if (remoteCount > MAX_SERVER_REMOTES) {
      return `scene.serverScripts declares over ${MAX_SERVER_REMOTES} remotes`;
    }
    for (const [j, remote] of remotes.entries()) {
      const rat = `${at}.remotes[${j}]`;
      if (!isRecord(remote)) return `${rat} must be an object`;
      for (const key of Object.keys(remote)) {
        if (!["name", "kind", "entry", "args", "result",
              "maxCalls", "windowMs"].includes(key)) {
          return `${rat}.${key} is not a declared remote field`;
        }
      }
      if (typeof remote.name !== "string" || !NAME_RE.test(remote.name)) {
        return `${rat}.name must be an identifier`;
      }
      if (remoteNames.has(remote.name)) {
        return `${rat}.name duplicates remote ${remote.name}`;
      }
      remoteNames.add(remote.name);
      if (remote.kind !== "event" && remote.kind !== "function") {
        return `${rat}.kind must be "event" or "function"`;
      }
      const entry = remote.entry ?? remote.name;
      if (typeof entry !== "string" || !NAME_RE.test(entry)) {
        return `${rat}.entry must be a function identifier`;
      }
      const args = remote.args ?? [];
      if (!Array.isArray(args) || args.length > 16) {
        return `${rat}.args must be an array of at most 16 schemas`;
      }
      for (const [k, schema] of args.entries()) {
        const problem = argSchemaProblem(schema, `${rat}.args[${k}]`);
        if (problem) return problem;
      }
      if (remote.result !== undefined) {
        if (remote.kind !== "function") {
          return `${rat}.result is only for remote functions`;
        }
        const problem = argSchemaProblem(remote.result, `${rat}.result`);
        if (problem) return problem;
      }
      if (remote.maxCalls !== undefined
          && (!Number.isInteger(remote.maxCalls)
            || (remote.maxCalls as number) < 1
            || (remote.maxCalls as number) > 600)) {
        return `${rat}.maxCalls must be an integer 1-600`;
      }
      if (remote.windowMs !== undefined
          && (!Number.isInteger(remote.windowMs)
            || (remote.windowMs as number) < 100
            || (remote.windowMs as number) > 60_000)) {
        return `${rat}.windowMs must be an integer 100-60000`;
      }
    }
  }
  return null;
}

function compileScript(
  language: ServerScriptLanguage, source: string,
): CompileResult {
  if (language === "cpp") return compileCpp(source);
  if (language === "visual") {
    let graph: unknown = null;
    try { graph = JSON.parse(source); } catch { /* handled below */ }
    return compileVisual(graph as never);
  }
  return compileC(source);
}

/**
 * Extract + compile `scene.serverScripts` and return the stripped
 * client scene. Any invalid/blocked script fails the whole extraction
 * (fail-closed: callers reject the upload, nothing is stored).
 */
export function extractServerScripts(
  scene: Record<string, unknown>,
): ExtractResult {
  const clientScene = stripServerDeclarations(scene);
  if (scene.serverScripts === undefined) {
    return { ok: true, scripts: [], clientScene };
  }
  const shape = validateServerScriptsShape(scene.serverScripts);
  if (shape) return { ok: false, error: shape };
  const scripts: CompiledServerScript[] = [];
  for (const raw of scene.serverScripts as Record<string, unknown>[]) {
    const language = (raw.language ?? "c") as ServerScriptLanguage;
    const source = language === "visual"
      ? JSON.stringify(raw.source) : String(raw.source);
    const compiled = compileScript(language, source);
    if (!compiled.ok || !compiled.program) {
      return {
        ok: false,
        error: `Server script "${String(raw.name)}" failed the security scan/compile; nothing was uploaded`,
        errors: compiled.errors, flags: compiled.flags,
      };
    }
    const remotes: ServerRemoteDecl[] = [];
    for (const remote of (raw.remotes ?? []) as Record<string, unknown>[]) {
      const entry = String(remote.entry ?? remote.name);
      const fn = compiled.program.functions[entry];
      if (!fn) {
        return { ok: false,
          error: `Server script "${String(raw.name)}" remote "${String(remote.name)}" entry function ${entry} is not defined` };
      }
      const args = (remote.args ?? []) as ArgSchema[];
      if (fn.params !== args.length) {
        return { ok: false,
          error: `Server script "${String(raw.name)}" remote "${String(remote.name)}" entry ${entry} takes ${fn.params} argument(s) but ${args.length} arg schema(s) are declared` };
      }
      remotes.push({
        name: String(remote.name),
        kind: remote.kind as "event" | "function",
        entry, args,
        ...(remote.result !== undefined
          ? { result: remote.result as ArgSchema } : {}),
        ...(remote.maxCalls !== undefined
          ? { maxCalls: remote.maxCalls as number } : {}),
        ...(remote.windowMs !== undefined
          ? { windowMs: remote.windowMs as number } : {}),
      });
    }
    scripts.push({
      name: String(raw.name), language, source,
      program: compiled.program, remotes,
    });
  }
  return { ok: true, scripts, clientScene };
}

/* ------------------------------------------------------------------ */
/* Storage (migration 0024, server-only table)                         */
/* ------------------------------------------------------------------ */

/** Structural subset of the D1 API (same style as server-authority). */
export interface ServerScriptDb {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      all<T>(): Promise<{ results: T[] }>;
      run(): Promise<unknown>;
    };
  };
}

export interface StoredServerScriptRow {
  name: string;
  language: string;
  source: string;
  program_json: string;
  remotes_json: string;
  source_hash: string;
}

/**
 * INSERT statements for one version's scripts, for the caller's batch
 * so scripts land atomically with the version row. `hashes` maps
 * script name -> SHA-256 hex of source (computed by the caller).
 */
export function serverScriptInsertStatements<S>(
  db: { prepare(sql: string): { bind(...values: unknown[]): S } },
  versionId: string, gameId: string,
  scripts: readonly CompiledServerScript[],
  hashes: ReadonlyMap<string, string>,
): S[] {
  return scripts.map((script) => db.prepare(
    `INSERT INTO game_server_scripts
       (version_id, game_id, name, language, source, program_json,
        remotes_json, source_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(versionId, gameId, script.name, script.language, script.source,
    JSON.stringify(script.program), JSON.stringify(script.remotes),
    hashes.get(script.name) ?? ""));
}

/**
 * Load + re-validate the published version's scripts for a game.
 * Source is recompiled here and the stored program is only a cache:
 * a tampered program_json can never run. Throws on any invalid row
 * (fail-closed); callers log and install nothing.
 */
export async function loadServerScripts(
  db: ServerScriptDb, gameId: string,
): Promise<CompiledServerScript[]> {
  const { results } = await db.prepare(
    `SELECT s.name, s.language, s.source, s.program_json,
            s.remotes_json, s.source_hash
       FROM game_server_scripts s
       JOIN games g ON g.current_version_id = s.version_id
      WHERE s.game_id = ? AND g.id = ? AND g.status = 'published'
      ORDER BY s.name`,
  ).bind(gameId, gameId).all<StoredServerScriptRow>();
  return (results ?? []).map((row) => revalidateStoredScript(row));
}

/** Re-validate scripts stored for one exact version (publish gate). */
export async function loadVersionServerScripts(
  db: ServerScriptDb, versionId: string,
): Promise<CompiledServerScript[]> {
  const { results } = await db.prepare(
    `SELECT name, language, source, program_json, remotes_json, source_hash
       FROM game_server_scripts WHERE version_id = ? ORDER BY name`,
  ).bind(versionId).all<StoredServerScriptRow>();
  return (results ?? []).map((row) => revalidateStoredScript(row));
}

function revalidateStoredScript(
  row: StoredServerScriptRow,
): CompiledServerScript {
  const language = row.language as ServerScriptLanguage;
  if (language !== "c" && language !== "cpp" && language !== "visual") {
    throw new AuthorityError("invalid_server_script",
      `stored server script ${row.name} has bad language`);
  }
  let remotes: unknown = null;
  try { remotes = JSON.parse(row.remotes_json); } catch { /* below */ }
  const decl = [{
    name: row.name, language,
    source: language === "visual" ? safeJsonParse(row.source) : row.source,
    remotes: remotes ?? undefined,
  }];
  const shape = validateServerScriptsShape(decl);
  if (shape) {
    throw new AuthorityError("invalid_server_script",
      `stored server script ${row.name} is invalid: ${shape}`);
  }
  const compiled = compileScript(language, row.source);
  if (!compiled.ok || !compiled.program) {
    throw new AuthorityError("invalid_server_script",
      `stored server script ${row.name} failed the security scan`);
  }
  // Reuse extraction's entry/arity checks against the fresh program.
  const extracted = extractServerScripts({ serverScripts: decl });
  if (!extracted.ok) {
    throw new AuthorityError("invalid_server_script", extracted.error);
  }
  return extracted.scripts[0];
}

function safeJsonParse(text: string): unknown {
  try { return JSON.parse(text); } catch { return null; }
}

/* ------------------------------------------------------------------ */
/* Room execution                                                      */
/* ------------------------------------------------------------------ */

const STATE_NODE_ID = "server-state";
const SCRIPT_LIMITS = { steps: 50_000, depth: 16 };

interface ScriptRuntime {
  script: CompiledServerScript;
  globals: number[];
  initialized: boolean;
}

function argToVm(value: JsonValue): number | string {
  if (typeof value === "number" || typeof value === "string") return value;
  if (typeof value === "boolean") return value ? 1 : 0;
  return 0; // objects/arrays/null are validated but not VM-representable
}

/**
 * Install compiled server scripts into a room authority: registers
 * every declared remote (schema/rate validation stays in
 * ServerAuthority) and runs each script's `gv_on_start` once.
 * Capability API effects land on a replicated `ServerState` node
 * (score/lives/message/status) and the calling player's node, so
 * clients see results through replication — never the script itself.
 * A script that throws at start is reported in `errors` and its
 * remotes stay registered but fail closed per call.
 */
export function installServerScripts(
  authority: ServerAuthority,
  scripts: readonly CompiledServerScript[],
  options: { now?: () => number; random?: () => number } = {},
): { installed: number; remotes: string[]; errors: string[] } {
  const errors: string[] = [];
  const remotes: string[] = [];
  if (!scripts.length) return { installed: 0, remotes, errors };
  if (!authority.getNode(STATE_NODE_ID)) {
    authority.createInstance({
      id: STATE_NODE_ID, className: "ServerState", name: "ServerState",
      parentId: "workspace",
      props: { score: 0, lives: 3, message: "", status: "playing",
        collected: 0, lastSound: "" },
    });
  }
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const startedAt = now();

  const stateNum = (key: string): number => {
    const v = authority.getNode(STATE_NODE_ID)?.props[key];
    return typeof v === "number" ? v : 0;
  };
  const setState = (key: string, value: JsonValue) =>
    authority.setProperty(STATE_NODE_ID, key, value);

  const run = (
    runtime: ScriptRuntime, entry: string,
    args: (number | string)[], userId: string | null,
  ): number => {
    const api = (name: string, a: (number | string)[]): number => {
      const n = (i: number) => typeof a[i] === "number" ? a[i] as number : 0;
      const s = (i: number) => typeof a[i] === "string" ? a[i] as string : "";
      switch (name) {
        case "gv_message": setState("message", s(0).slice(0, 256)); return 0;
        case "gv_score": return stateNum("score");
        case "gv_add_score":
          setState("score", stateNum("score") + n(0)); return 0;
        case "gv_lives": return stateNum("lives");
        case "gv_heal": setState("lives", stateNum("lives") + n(0)); return 0;
        case "gv_damage": setState("lives", stateNum("lives") - n(0)); return 0;
        case "gv_win": setState("status", "won"); return 0;
        case "gv_lose": setState("status", "lost"); return 0;
        case "gv_collected": return stateNum("collected");
        case "gv_play_sound": setState("lastSound", s(0).slice(0, 128)); return 0;
        case "gv_time": return (now() - startedAt) / 1000;
        case "gv_random": {
          const max = Math.floor(n(0));
          return max > 0 ? Math.floor(random() * max) : 0;
        }
        case "gv_abs": return Math.abs(n(0));
        case "gv_min": return Math.min(n(0), n(1));
        case "gv_max": return Math.max(n(0), n(1));
        case "gv_sqrt": return n(0) > 0 ? Math.sqrt(n(0)) : 0;
        case "gv_sin": return Math.sin(n(0));
        case "gv_cos": return Math.cos(n(0));
        case "gv_player_x": case "gv_player_y": case "gv_player_z": {
          const pos = userId
            ? authority.getNode(`player:${userId}`)?.props.position
            : null;
          const axis = name.slice(-1) as "x" | "y" | "z";
          const v = (pos as Record<string, JsonValue> | null)?.[axis];
          return typeof v === "number" ? v : 0;
        }
        case "gv_teleport": {
          if (userId && authority.getNode(`player:${userId}`)) {
            authority.setProperty(`player:${userId}`, "position",
              { x: n(0), y: n(1), z: n(2) });
          }
          return 0;
        }
        default: return 0;
      }
    };
    return runC(runtime.script.program, entry,
      args, api, SCRIPT_LIMITS, runtime);
  };

  let installed = 0;
  for (const script of scripts) {
    const runtime: ScriptRuntime = {
      script,
      globals: new Array(script.program.globals).fill(0),
      initialized: false,
    };
    for (const remote of script.remotes) {
      const handler = (ctx: { userId: string }, ...args: JsonValue[]) =>
        run(runtime, remote.entry, args.map(argToVm), ctx.userId);
      const def = {
        args: remote.args,
        ...(remote.result ? { result: remote.result } : {}),
        ...(remote.maxCalls ? { maxCalls: remote.maxCalls } : {}),
        ...(remote.windowMs ? { windowMs: remote.windowMs } : {}),
        handler,
      };
      if (remote.kind === "function") {
        authority.registerRemoteFunction(remote.name, def);
      } else {
        authority.registerRemoteEvent(remote.name, def);
      }
      remotes.push(remote.name);
    }
    installed += 1;
    if (script.program.functions.gv_on_start) {
      try {
        run(runtime, "gv_on_start", [], null);
      } catch (e) {
        errors.push(`server script ${script.name} gv_on_start failed: ${
          e instanceof Error ? e.message : String(e)}`);
      }
    }
  }
  return { installed, remotes, errors };
}
