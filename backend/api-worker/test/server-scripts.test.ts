import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { hashToken } from "../src/auth.ts";
import { ServerAuthority } from "../src/server-authority.ts";
import {
  extractServerScripts, installServerScripts, loadServerScripts,
  loadVersionServerScripts, serverScriptInsertStatements,
  stripServerDeclarations,
} from "../src/server-scripts.ts";
import { buildDeveloperGvAuditZip } from "../src/developer-gv.ts";
import { buildPackage } from "../../../packages/game-package/src/index.ts";
import {
  convertScenePackage, parseNativePackage,
} from "../../../packages/game-package/src/native.ts";

// Package-declared server scripts: extracted + compiled at upload,
// stored server-side only, stripped from every client payload, and
// executed in the room authority via declared remotes.

const SECRET = "secret_marker_424242";
const SOURCE = [
  '#include "gv.h"',
  `int ${SECRET} = 424242;`,
  "int total = 10;",
  'void gv_on_start() { gv_add_score(5); gv_message("ready"); }',
  "int on_buy(int qty) { total += qty; gv_add_score(qty * 2); return total; }",
  "void on_ping(text) { gv_message(text); }",
].join("\n");

const serverScriptsDecl = [{
  name: "main", language: "c", source: SOURCE,
  remotes: [
    { name: "BuyItem", kind: "function", entry: "on_buy",
      args: [{ type: "integer", min: 1, max: 10 }],
      result: { type: "integer", min: 0 } },
    { name: "Ping", kind: "event", entry: "on_ping",
      args: [{ type: "string", maxLength: 32 }] },
  ],
}];

const sceneWithScripts = {
  format: "3d", version: 4,
  spawn: { x: 0, y: 1, z: 0 },
  platforms: [{ x: 0, y: 0, z: 0, w: 20, d: 20, h: 1 }],
  checkpoints: [], voidY: -20,
  serverScripts: serverScriptsDecl,
  server: { rewardTable: [SECRET] },
  objects: [{ id: "a", type: "box", x: 0, y: 1, z: 0, context: "server",
      code: SECRET },
    { id: "b", type: "box", x: 2, y: 1, z: 0, label: "visible" }],
};

function assertNoSecret(label: string, payload: string) {
  assert.ok(!payload.includes(SECRET), `${label} leaked server source`);
  assert.ok(!payload.includes('"serverScripts":'),
    `${label} leaked serverScripts declaration`);
  assert.ok(!payload.includes("rewardTable"),
    `${label} leaked server declarations`);
}

test("extract: compiles, strips client scene, invalid scripts rejected", () => {
  const ok = extractServerScripts(sceneWithScripts);
  assert.equal(ok.ok, true);
  if (!ok.ok) return;
  assert.equal(ok.scripts.length, 1);
  assert.equal(ok.scripts[0].remotes.length, 2);
  assertNoSecret("client scene", JSON.stringify(ok.clientScene));
  assert.ok(JSON.stringify(ok.clientScene).includes("visible"));

  const banned = extractServerScripts({ serverScripts: [{
    name: "evil", language: "c",
    source: 'void gv_on_start() { system("rm"); }', remotes: [],
  }] });
  assert.equal(banned.ok, false, "banned API must reject the upload");

  const missingEntry = extractServerScripts({ serverScripts: [{
    name: "main", language: "c", source: "int f() { return 1; }",
    remotes: [{ name: "Go", kind: "event", entry: "nope", args: [] }],
  }] });
  assert.equal(missingEntry.ok, false);

  const arity = extractServerScripts({ serverScripts: [{
    name: "main", language: "c", source: "int f(int a) { return a; }",
    remotes: [{ name: "Go", kind: "function", entry: "f", args: [] }],
  }] });
  assert.equal(arity.ok, false);

  const badSchema = extractServerScripts({ serverScripts: [{
    name: "main", language: "c", source: "int f(int a) { return a; }",
    remotes: [{ name: "Go", kind: "function", entry: "f",
      args: [{ type: "nonsense" }] }],
  }] });
  assert.equal(badSchema.ok, false);

  assert.deepEqual(
    stripServerDeclarations({ a: 1, server: { x: SECRET } }), { a: 1 });
});

test("install: gv_on_start + remotes execute server-side, state replicates", async () => {
  const extracted = extractServerScripts(sceneWithScripts);
  assert.equal(extracted.ok, true);
  if (!extracted.ok) return;
  const auth = new ServerAuthority({ gameId: "g1", roomId: "r1" });
  auth.upsertPlayerNode("u1", { username: "u1" });
  const baseRev = auth.revision;
  const result = installServerScripts(auth, extracted.scripts);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.remotes.sort(), ["BuyItem", "Ping"]);

  // gv_on_start ran: score 5, message ready, replicated to clients.
  const state = auth.getNode("server-state");
  assert.equal(state?.props.score, 5);
  assert.equal(state?.props.message, "ready");
  const diff = auth.diffSince(baseRev, "u1");
  assertNoSecret("replication diff", JSON.stringify(diff));
  assertNoSecret("snapshot", JSON.stringify(auth.snapshotFor("u1")));
  assertNoSecret("client declarations",
    JSON.stringify(auth.clientDeclarations()));

  // Remote function: schema-validated, globals persist across calls.
  const buy1 = await auth.invokeFromClient("u1", "BuyItem", [3]);
  assert.deepEqual(buy1, { ok: true, value: 13 });
  const buy2 = await auth.invokeFromClient("u1", "BuyItem", [2]);
  assert.deepEqual(buy2, { ok: true, value: 15 });
  assert.equal(auth.getNode("server-state")?.props.score, 15);

  const invalid = await auth.invokeFromClient("u1", "BuyItem", [99]);
  assert.equal(invalid.ok, false, "out-of-schema args refused");
  const unknown = await auth.invokeFromClient("u1", "Nope", []);
  assert.equal(unknown.ok, false);

  const ping = await auth.fireFromClient("u1", "Ping", ["hello"]);
  assert.equal(ping.ok, true);
  assert.equal(auth.getNode("server-state")?.props.message, "hello");
});

/* ---- storage round-trip over a fake D1 --------------------------- */

function fakeScriptDb() {
  const rows: any[] = [];
  const games = new Map<string, any>();
  const stmt = (sql: string) => ({
    args: [] as any[],
    bind(...a: any[]) { this.args = a; return this; },
    async all() {
      if (sql.includes("JOIN games")) {
        const game = games.get(this.args[0]);
        return { results: rows.filter((r) =>
          r.game_id === this.args[0] && game
          && game.current_version_id === r.version_id
          && game.status === "published") };
      }
      if (sql.includes("FROM game_server_scripts")) {
        return { results: rows.filter(
          (r) => r.version_id === this.args[0]) };
      }
      throw new Error("unhandled all: " + sql);
    },
    async run() {
      if (sql.startsWith("INSERT INTO game_server_scripts")) {
        const a = this.args;
        rows.push({ version_id: a[0], game_id: a[1], name: a[2],
          language: a[3], source: a[4], program_json: a[5],
          remotes_json: a[6], source_hash: a[7] });
        return { success: true };
      }
      throw new Error("unhandled run: " + sql);
    },
  });
  return { rows, games, prepare: (sql: string) => stmt(sql) };
}

test("store + load: recompiled from source, tampering fails closed", async () => {
  const extracted = extractServerScripts(sceneWithScripts);
  assert.equal(extracted.ok, true);
  if (!extracted.ok) return;
  const db = fakeScriptDb();
  db.games.set("g1", { id: "g1", status: "published",
    current_version_id: "v1" });
  const hashes = new Map([["main", "abc"]]);
  for (const st of serverScriptInsertStatements(
      db as never, "v1", "g1", extracted.scripts, hashes)) {
    await (st as { run(): Promise<unknown> }).run();
  }
  assert.equal(db.rows.length, 1);
  assert.ok(db.rows[0].source.includes(SECRET), "source stored server-side");

  const loaded = await loadServerScripts(db as never, "g1");
  assert.equal(loaded.length, 1);
  const auth = new ServerAuthority({ gameId: "g1", roomId: "r1" });
  installServerScripts(auth, loaded);
  assert.equal(auth.getNode("server-state")?.props.score, 5);

  // Tampered program cache is ignored (source recompiles).
  db.rows[0].program_json = JSON.stringify({ format: "gv-c-bytecode",
    version: 1, globals: 0, globalInit: [], functions: {}, strings: [] });
  const reloaded = await loadVersionServerScripts(db as never, "v1");
  assert.ok(reloaded[0].program.functions.on_buy,
    "program must come from recompiled source, not the cache");

  // Tampered source that no longer scans clean never installs.
  db.rows[0].source = 'void gv_on_start() { system("x"); }';
  await assert.rejects(loadVersionServerScripts(db as never, "v1"));
});

test("audit zip carries server script source, scene stays stripped", () => {
  const extracted = extractServerScripts(sceneWithScripts);
  assert.equal(extracted.ok, true);
  if (!extracted.ok) return;
  const zip = buildDeveloperGvAuditZip({
    manifest: { title: "T" },
    sceneJson: JSON.stringify(extracted.clientScene),
    packageSha256: "0".repeat(64), formatVersion: 1, assetCount: 1,
    warnings: [],
    serverScripts: extracted.scripts.map((s) => ({
      name: s.name, language: s.language, source: s.source })),
  });
  const text = new TextDecoder().decode(zip);
  assert.ok(text.includes("server-scripts/main.c"));
  assert.ok(text.includes(SECRET), "auditor must see the server source");
  // The scene.json entry itself is stripped (source appears once,
  // in the server-scripts entry only).
  assert.equal(text.split(SECRET).length - 1, 1);
});

/* ---- end-to-end upload lanes ------------------------------------- */

function fakeDb() {
  const users = new Map<string, any>();
  const sessions = new Map<string, string>();
  const games = new Map<string, any>();
  const versions = new Map<string, any>();
  const jobs = new Map<string, any>();
  const scripts: any[] = [];
  const stmt = (sql: string) => ({
    args: [] as any[],
    bind(...a: any[]) { this.args = a; return this; },
    async first() {
      const a = this.args;
      if (sql.includes("FROM sessions")) {
        const uid = sessions.get(a[0] as string);
        return uid ? { ...users.get(uid), avatar_url: null } : null;
      }
      if (sql.includes("FROM game_categories")) {
        return a[0] === "adventure" ? { slug: "adventure" } : null;
      }
      if (sql.includes("package_r2_key")
          && sql.includes("current_version_id")) {
        const g = games.get(a[0]);
        const v = g ? versions.get(g.current_version_id) : null;
        return v ? { package_r2_key: v.package_r2_key } : null;
      }
      if (sql.includes("SELECT * FROM games WHERE id")) {
        return games.get(a[0]) ?? null;
      }
      if (sql.includes("FROM game_versions WHERE id")) {
        return versions.get(a[0]) ?? null;
      }
      if (sql.includes("SELECT * FROM audit_jobs WHERE id")) {
        return jobs.get(a[0]) ?? null;
      }
      if (sql.includes("FROM games g JOIN game_versions")) {
        const g = games.get(a[0]);
        const v = g ? versions.get(g.current_version_id) : null;
        if (!g || !v || g.status !== "published"
            || v.status !== "published") return null;
        return { id: g.id, title: g.title, version: v.version,
          manifest_json: v.manifest_json, scene_json: v.scene_json };
      }
      if (sql.includes("FROM game_assets")) return null;
      throw new Error("unhandled first: " + sql);
    },
    async all() {
      if (sql.includes("SELECT version FROM game_versions")) {
        return { results: [...versions.values()]
          .filter((v) => v.game_id === this.args[0])
          .map((v) => ({ version: v.version })) };
      }
      if (sql.includes("FROM game_server_scripts")) {
        if (sql.includes("JOIN games")) {
          const g = games.get(this.args[0]);
          return { results: scripts.filter((r) =>
            r.game_id === this.args[0] && g
            && g.current_version_id === r.version_id
            && g.status === "published") };
        }
        return { results: scripts.filter(
          (r) => r.version_id === this.args[0]) };
      }
      if (sql.includes("FROM game_assets")) return { results: [] };
      throw new Error("unhandled all: " + sql);
    },
    async run() {
      const a = this.args;
      if (sql.startsWith("INSERT INTO games")) {
        games.set(a[0], { id: a[0], developer_id: a[1], title: a[2],
          description: a[3], category: a[4], max_players: a[5],
          thumbnail_url: a[6] ?? null, status: "draft",
          current_version_id: null });
      } else if (sql.startsWith("INSERT INTO game_versions")) {
        versions.set(a[0], { id: a[0], game_id: a[1], version: a[2],
          package_r2_key: a[3], manifest_json: a[4], scene_json: a[5],
          status: sql.includes("'in_review'") ? "in_review" : "published",
          content_hash: a[6], package_size: a[7], engine_version: a[8],
          min_runtime_version: a[9], validation_report: a[10],
          offline_supported: 1, published_at: "now" });
      } else if (sql.startsWith("INSERT INTO game_server_scripts")) {
        scripts.push({ version_id: a[0], game_id: a[1], name: a[2],
          language: a[3], source: a[4], program_json: a[5],
          remotes_json: a[6], source_hash: a[7] });
      } else if (sql.startsWith("INSERT INTO audit_jobs")) {
        jobs.set(a[0], { id: a[0], game_id: a[1], developer_id: a[2],
          source_url: a[3], status: a[4], source_sha256: a[5],
          source_r2_key: a[6], source_name: a[7], source_format: a[8],
          source_size_bytes: a[9], submission_id: a[10],
          status_detail: a[11], policy_version: a[12],
          version_id: a[13], version_content_hash: a[14],
          error: null, dispatch_attempts: 0,
          dispatch_error_category: null, created_at: "now",
          updated_at: "now", dispatched_at: null, completed_at: null });
      } else if (sql.includes("status = 'superseded'")) {
        for (const v of versions.values()) {
          if (v.game_id === a[0] && v.status === "published") {
            v.status = "superseded";
          }
        }
      } else if (sql.startsWith("UPDATE games SET status = 'published'")) {
        const g = games.get(a[6]);
        g.status = "published"; g.current_version_id = a[0];
        g.title = a[1]; g.category = a[2]; g.max_players = a[3];
        if (a[4] !== null) g.description = a[4];
        if (a[5] !== null) g.thumbnail_url = a[5];
      } else if (sql.startsWith("UPDATE games SET thumbnail_url")) {
        games.get(a[1]).thumbnail_url = a[0];
      } else if (sql.startsWith("DELETE FROM game_versions")) {
        versions.delete(a[0]);
      } else if (sql.startsWith("DELETE FROM games")) {
        games.delete(a[0]);
      } else if (sql.startsWith("INSERT INTO audit_logs")) {
        /* ignore */
      } else if (sql.startsWith("UPDATE game_versions SET content_hash")) {
        const v = versions.get(a[2]);
        if (v) { v.content_hash = a[0]; v.package_size = a[1]; }
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true, meta: { changes: 1 } };
    },
  });
  return { users, sessions, games, versions, jobs, scripts,
    prepare: (sql: string) => stmt(sql),
    batch: async (stmts: any[]) => { for (const s of stmts) await s.run(); } };
}

async function setup() {
  const db = fakeDb();
  const mkUser = async (id: string, dev: number, admin: number) => {
    db.users.set(id, { id, email: `${id}@x.com`, username: id,
      password_hash: "x", character_type: "boy", developer_enabled: dev,
      is_admin: admin, suspended_at: null, created_at: "now" });
    const token = `token-${id}`;
    db.sessions.set(await hashToken(token), id);
    return token;
  };
  const admin = await mkUser("admin1", 1, 1);
  const dev = await mkUser("dev1", 1, 0);
  const r2 = new Map<string, Uint8Array>();
  const env: any = { DB: db, ALLOWED_ORIGIN: "https://example.com",
    PACKAGES: {
      put: async (key: string, bytes: Uint8Array) => {
        r2.set(key, new Uint8Array(bytes));
      },
      get: async (key: string, opts?: any) => {
        const bytes = r2.get(key);
        if (!bytes) return null;
        const slice = opts?.range
          ? bytes.slice(opts.range.offset,
              opts.range.offset + opts.range.length)
          : bytes.slice();
        return { body: slice, size: slice.length,
          httpMetadata: { contentType: "application/octet-stream" },
          arrayBuffer: async () => slice.slice().buffer };
      },
      head: async (key: string) => (r2.has(key) ? {} : null),
      delete: async (key: string) => { r2.delete(key); },
    } };
  const call = (path: string, init: RequestInit = {}) =>
    worker.fetch(new Request(`https://api.example.com${path}`, init), env);
  const upload = async (path: string, token: string,
      bytes: Uint8Array, fields: Record<string, string> = {}) => {
    const form = new FormData();
    form.set("package", new File([bytes as BlobPart], "game.gv"));
    for (const [k, v] of Object.entries(fields)) form.set(k, v);
    return call(path, { method: "POST", body: form,
      headers: { authorization: `Bearer ${token}` } });
  };
  return { db, r2, env, admin, dev, call, upload };
}

async function nativeGv(sceneObj: unknown): Promise<Uint8Array> {
  const built = await convertScenePackage({
    gameIdHint: "script-game",
    legacyManifest: { title: "Script Game", version: "1.0.0",
      category: "adventure", maxPlayers: 8, entryScene: "scene.json" },
    sceneBytes: new TextEncoder().encode(JSON.stringify(sceneObj)),
  });
  return built.bytes;
}

test("admin .gv with server script: stored, stripped payload, executes", async () => {
  const { db, r2, env, admin, call, upload } = await setup();
  const res = await upload("/api/admin/gv-upload", admin,
    await nativeGv(sceneWithScripts));
  assert.equal(res.status, 201, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.version.serverScriptCount, 1);
  assert.equal(body.version.payloadFormat, 2);
  const gameId = body.game.id as string;

  // Stored server-side; client scene stripped.
  assert.equal(db.scripts.length, 1);
  assert.ok(db.scripts[0].source.includes(SECRET));
  const version = [...db.versions.values()][0];
  assertNoSecret("stored scene_json", version.scene_json);
  assertNoSecret("stored manifest", version.manifest_json);
  assert.equal(JSON.parse(version.manifest_json).serverScriptCount, 1);

  // Served native package is the rebuilt stripped container.
  const served = r2.get(version.package_r2_key)!;
  assert.ok(served, "served package stored");
  assertNoSecret("served .gv bytes", new TextDecoder().decode(served));
  const parsed = await parseNativePackage(served);
  assert.equal(parsed.ok, true);
  assertNoSecret("served entry scene",
    new TextDecoder().decode(parsed.files.get("scene.json")!));

  // Client endpoints exclude the script.
  const sceneRes = await call(`/api/games/${gameId}/scene`);
  assert.equal(sceneRes.status, 200);
  assertNoSecret("scene endpoint", await sceneRes.text());
  const dl = await call(`/api/games/${gameId}/package/download`);
  assert.equal(dl.status, 200);
  assertNoSecret("package download",
    new TextDecoder().decode(new Uint8Array(await dl.arrayBuffer())));
  assert.equal(dl.headers.get("x-content-sha256"), version.content_hash);

  // Room execution from stored rows.
  const loaded = await loadServerScripts(env.DB, gameId);
  assert.equal(loaded.length, 1);
  const auth = new ServerAuthority({ gameId, roomId: "lobby1" });
  installServerScripts(auth, loaded);
  const buy = await auth.invokeFromClient("u1", "BuyItem", [4]);
  assert.deepEqual(buy, { ok: true, value: 14 });
});

test("admin .gv with invalid server script: rejected, nothing stored", async () => {
  const { db, admin, upload } = await setup();
  const bad = { ...sceneWithScripts, serverScripts: [{
    name: "evil", language: "c",
    source: 'void gv_on_start() { system("x"); }', remotes: [],
  }] };
  const res = await upload("/api/admin/gv-upload", admin,
    await nativeGv(bad));
  assert.equal(res.status, 400);
  assert.equal(db.versions.size, 0);
  assert.equal(db.scripts.length, 0);
  assert.equal(db.games.size, 0);
});

test("developer .gv: in_review, audit zip has source, payload stripped", async () => {
  const { db, r2, dev, upload } = await setup();
  const built = await buildPackage(
    new Map([["scenes/main.json", JSON.stringify(sceneWithScripts)]]),
    { formatVersion: 1, gameId: "manifest-game", developerId: "dev1",
      version: "1.0.0", engineCompatibility: ">=0.1.0",
      entryScene: "scenes/main.json", maxPlayers: 8,
      gameMode: "adventure", permissions: [],
      assets: ["scenes/main.json"] });
  const png = new Uint8Array(
    [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
  const form = new FormData();
  form.set("package", new File([built.bytes as BlobPart], "game.gv"));
  form.set("banner", new File([png as BlobPart], "banner.png"));
  form.set("title", "Script Game");
  const res = await worker.fetch(new Request(
    "https://api.example.com/api/developer/gv-upload",
    { method: "POST", body: form,
      headers: { authorization: `Bearer ${dev}` } }),
    { DB: db, ALLOWED_ORIGIN: "https://example.com",
      PACKAGES: {
        put: async (k: string, b: Uint8Array) => { r2.set(k, new Uint8Array(b)); },
        get: async (k: string) => {
          const b = r2.get(k);
          return b ? { body: b.slice(), size: b.length,
            httpMetadata: {}, arrayBuffer: async () => b.slice().buffer }
            : null;
        },
        head: async (k: string) => (r2.has(k) ? {} : null),
        delete: async (k: string) => { r2.delete(k); },
      } } as never);
  assert.equal(res.status, 201, await res.clone().text());
  const body = await res.json() as any;
  assert.equal(body.status, "in_review");
  assert.equal(body.version.serverScriptCount, 1);
  const version = [...db.versions.values()][0];
  assert.equal(version.status, "in_review");
  assertNoSecret("stored scene_json", version.scene_json);
  assert.equal(db.scripts.length, 1);

  // Audit archive (private R2) contains the server source exactly once;
  // no client-bound R2 object contains it.
  const job = [...db.jobs.values()][0];
  const auditZip = new TextDecoder().decode(r2.get(job.source_r2_key)!);
  assert.ok(auditZip.includes("server-scripts/main.c"));
  assert.ok(auditZip.includes(SECRET));
  for (const [key, bytes] of r2) {
    if (key === job.source_r2_key) continue;
    assertNoSecret(`R2 ${key}`, new TextDecoder().decode(bytes));
  }
});
