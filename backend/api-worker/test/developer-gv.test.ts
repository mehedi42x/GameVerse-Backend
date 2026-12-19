import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { hashToken } from "../src/auth.ts";
import { buildStoredZip, buildDeveloperGvAuditZip, crc32 }
  from "../src/developer-gv.ts";
import { buildPackage } from "../../../packages/game-package/src/index.ts";
import { convertScenePackage } from "../../../packages/game-package/src/native.ts";

// Public developer .gv upload: any developer_enabled user, but the
// version lands in_review (never live) with a mandatory auditor job
// bound to version id + content hash. Publish still needs audit PASS
// + admin approval.

const scene = {
  format: "3d", version: 4,
  spawn: { x: 0, y: 1, z: 0 },
  platforms: [{ x: 0, y: 0, z: 0, w: 20, d: 20, h: 1 }],
  checkpoints: [], voidY: -20,
};

async function v1Gv(version = "1.0.0", sceneObj: unknown = scene,
    gameId = "manifest-game"): Promise<Uint8Array> {
  const built = await buildPackage(
    new Map([["scenes/main.json", JSON.stringify(sceneObj)]]),
    { formatVersion: 1, gameId, developerId: "dev-1",
      version, engineCompatibility: ">=0.1.0", entryScene: "scenes/main.json",
      maxPlayers: 12, gameMode: "adventure", permissions: [],
      assets: ["scenes/main.json"] },
  );
  return built.bytes;
}

const webpThumb = new Uint8Array(
  [0x52, 0x49, 0x46, 0x46, 0x10, 0, 0, 0,
   0x57, 0x45, 0x42, 0x50, 1, 2, 3, 4]);

async function v2Gv(version = "2.0.0",
    withThumbnail = false): Promise<Uint8Array> {
  const built = await convertScenePackage({
    gameIdHint: "native-game",
    legacyManifest: { title: "Native Game", version, category: "adventure",
      maxPlayers: 8, entryScene: "scene.json" },
    sceneBytes: new TextEncoder().encode(JSON.stringify(scene)),
    ...(withThumbnail
      ? { extraFiles: new Map([["thumbnail.webp", webpThumb]]) }
      : {}),
  });
  return built.bytes;
}

const pngBanner = new Uint8Array(
  [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

/** Minimal stored-zip reader: local headers only, CRC verified. */
function readStoredZip(bytes: Uint8Array): Map<string, string> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const out = new Map<string, string>();
  let pos = 0;
  while (pos + 4 <= bytes.length
      && view.getUint32(pos, true) === 0x04034b50) {
    const method = view.getUint16(pos + 8, true);
    const crc = view.getUint32(pos + 14, true);
    const size = view.getUint32(pos + 22, true);
    const nameLen = view.getUint16(pos + 26, true);
    const extraLen = view.getUint16(pos + 28, true);
    const name = new TextDecoder().decode(
      bytes.slice(pos + 30, pos + 30 + nameLen));
    const dataStart = pos + 30 + nameLen + extraLen;
    const data = bytes.slice(dataStart, dataStart + size);
    assert.equal(method, 0, `${name} must be stored`);
    assert.equal(crc32(data), crc, `${name} CRC mismatch`);
    out.set(name, new TextDecoder().decode(data));
    pos = dataStart + size;
  }
  // Central directory + end record must follow.
  assert.equal(view.getUint32(pos, true), 0x02014b50);
  assert.equal(view.getUint32(bytes.length - 22, true), 0x06054b50);
  assert.equal(view.getUint16(bytes.length - 22 + 10, true), out.size);
  return out;
}

function fakeDb(opts: { failAuditInsert?: boolean } = {}) {
  const users = new Map<string, any>();
  const sessions = new Map<string, string>();
  const games = new Map<string, any>();
  const versions = new Map<string, any>();
  const jobs = new Map<string, any>();
  const auditLogs: any[] = [];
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
      if (sql.includes("SELECT * FROM games WHERE id")) {
        return games.get(a[0]) ?? null;
      }
      if (sql.includes("FROM game_versions WHERE id")) {
        return versions.get(a[0]) ?? null;
      }
      if (sql.includes("SELECT * FROM audit_jobs WHERE id")) {
        return jobs.get(a[0]) ?? null;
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
          offline_supported: 1, published_at: null });
      } else if (sql.startsWith("INSERT INTO audit_jobs")) {
        if (opts.failAuditInsert) {
          throw new Error("no such table: audit_jobs");
        }
        jobs.set(a[0], { id: a[0], game_id: a[1], developer_id: a[2],
          source_url: a[3], status: a[4], source_kind: "archive",
          source_sha256: a[5], source_r2_key: a[6], source_name: a[7],
          source_format: a[8], source_size_bytes: a[9],
          submission_id: a[10], status_detail: a[11],
          policy_version: a[12], version_id: a[13],
          version_content_hash: a[14], error: null,
          dispatch_attempts: 0, dispatch_error_category: null,
          created_at: "now", updated_at: "now",
          dispatched_at: null, completed_at: null });
      } else if (sql.includes("UPDATE audit_jobs")
          && sql.includes("dispatched_at")) {
        const job = jobs.get(a[3]);
        job.status = a[0]; job.error = a[1];
        if (a[2] === 1) job.dispatched_at = "now";
      } else if (sql.includes("UPDATE audit_jobs")
          && sql.includes("dispatch_attempts")) {
        const job = jobs.get(a[3]);
        job.status_detail = a[0]; job.dispatch_attempts = a[1];
        job.dispatch_error_category = a[2];
      } else if (sql.startsWith("UPDATE games SET thumbnail_url")) {
        games.get(a[1]).thumbnail_url = a[0];
      } else if (sql.startsWith("DELETE FROM game_versions")) {
        versions.delete(a[0]);
      } else if (sql.startsWith("DELETE FROM games")) {
        games.delete(a[0]);
      } else if (sql.startsWith("DELETE FROM audit_jobs")) {
        jobs.delete(a[0]);
      } else if (sql.startsWith("INSERT INTO audit_logs")) {
        auditLogs.push(a);
      } else if (sql.startsWith("UPDATE game_versions SET content_hash")) {
        const v = versions.get(a[2]);
        if (v) { v.content_hash = a[0]; v.package_size = a[1]; }
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true, meta: { changes: 1 } };
    },
  });
  return { users, sessions, games, versions, jobs, auditLogs,
    prepare: (sql: string) => stmt(sql),
    batch: async (stmts: any[]) => { for (const s of stmts) await s.run(); } };
}

async function setup(opts: {
  withR2?: boolean; failAuditInsert?: boolean;
  env?: Record<string, string>;
} = {}) {
  const db = fakeDb({ failAuditInsert: opts.failAuditInsert });
  const mkUser = async (id: string, developerEnabled: number,
      isAdmin: number) => {
    db.users.set(id, { id, email: `${id}@x.com`, username: id,
      password_hash: "x", character_type: "boy",
      developer_enabled: developerEnabled, is_admin: isAdmin,
      suspended_at: null, created_at: "now" });
    const token = `token-${id}`;
    db.sessions.set(await hashToken(token), id);
    return token;
  };
  const dev = await mkUser("dev1", 1, 0);
  const dev2 = await mkUser("dev2", 1, 0);
  const player = await mkUser("player1", 0, 0);
  const admin = await mkUser("admin1", 0, 1);
  const r2 = new Map<string, { bytes: Uint8Array; contentType?: string }>();
  const env: any = { DB: db, ALLOWED_ORIGIN: "https://example.com",
    ...(opts.env ?? {}) };
  if (opts.withR2 !== false) {
    env.PACKAGES = {
      put: async (key: string, bytes: Uint8Array, putOpts?: any) => {
        r2.set(key, { bytes: new Uint8Array(bytes),
          contentType: putOpts?.httpMetadata?.contentType });
      },
      get: async (key: string, getOpts?: any) => {
        const obj = r2.get(key);
        if (!obj) return null;
        const slice = getOpts?.range
          ? obj.bytes.slice(getOpts.range.offset,
              getOpts.range.offset + getOpts.range.length)
          : obj.bytes.slice();
        return { body: slice, size: slice.length,
          httpMetadata: { contentType: obj.contentType },
          arrayBuffer: async () => slice.slice().buffer };
      },
      head: async (key: string) => (r2.has(key) ? {} : null),
      delete: async (key: string) => { r2.delete(key); },
    };
  }
  const upload = async (
    token: string | null, bytes: Uint8Array, name = "my-game.gv",
    fields: Record<string, string> = {},
    banner?: { bytes: Uint8Array; name?: string } | null,
  ) => {
    const form = new FormData();
    form.set("package", new File([bytes as BlobPart], name));
    for (const [k, v] of Object.entries(fields)) form.set(k, v);
    if (banner) {
      form.set("banner",
        new File([banner.bytes as BlobPart], banner.name ?? "banner.png"));
    }
    const res = await worker.fetch(new Request(
      "https://api.test/api/developer/gv-upload", {
        method: "POST",
        headers: token ? { authorization: `Bearer ${token}` } : {},
        body: form,
      }), env);
    return { status: res.status, data: await res.json() as any };
  };
  const get = async (path: string) => {
    const res = await worker.fetch(
      new Request(`https://api.test${path}`), env);
    return { status: res.status,
      bytes: new Uint8Array(await res.arrayBuffer()) };
  };
  return { db, r2, dev, dev2, player, admin, upload, get };
}

test("stored zip writer + audit zip contents (incl. logic source)", () => {
  const zip = buildStoredZip([
    { name: "a.txt", data: new TextEncoder().encode("hello") },
    { name: "dir/b.txt", data: new TextEncoder().encode("world!") },
  ]);
  const entries = readStoredZip(zip);
  assert.equal(entries.get("a.txt"), "hello");
  assert.equal(entries.get("dir/b.txt"), "world!");
  assert.throws(() => buildStoredZip([
    { name: "../evil.txt", data: new Uint8Array(1) }]));

  const auditZip = buildDeveloperGvAuditZip({
    manifest: { title: "Logic Game", developerGvUpload: true },
    sceneJson: JSON.stringify({ ...scene, clogic: {
      language: "c",
      source: "#include \"gv.h\"\nvoid gv_on_start(void) { gv_message(\"hi\"); }",
    } }),
    packageSha256: "a".repeat(64), formatVersion: 1, assetCount: 1,
    warnings: ["example warning"],
  });
  const audit = readStoredZip(auditZip);
  assert.deepEqual([...audit.keys()].sort(),
    ["AUDIT-README.txt", "logic.c", "manifest.json", "scene.json"]);
  assert.match(audit.get("logic.c")!, /gv_on_start/);
  assert.match(audit.get("AUDIT-README.txt")!,
    new RegExp(`packageSha256: ${"a".repeat(64)}`));
  assert.match(audit.get("AUDIT-README.txt")!, /example warning/);
  assert.equal(JSON.parse(audit.get("manifest.json")!).title, "Logic Game");
});

test("anonymous 401 and non-developer 403, nothing created", async () => {
  const { db, upload, player } = await setup();
  const bytes = await v1Gv();
  assert.equal((await upload(null, bytes, "g.gv", { title: "Cool Game" },
    { bytes: pngBanner })).status, 401);
  const denied = await upload(player, bytes, "g.gv",
    { title: "Cool Game" }, { bytes: pngBanner });
  assert.equal(denied.status, 403);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
  assert.equal(db.jobs.size, 0);
});

test("developer upload: in_review, not live, audit job bound", async () => {
  const { db, r2, upload, dev, get } = await setup();
  const bytes = await v1Gv();
  const res = await upload(dev, bytes, "cool-game.gv",
    { title: "Cool Game" }, { bytes: pngBanner });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.published, false);
  assert.equal(res.data.live, false);
  assert.equal(res.data.status, "in_review");
  assert.equal(res.data.game.isNew, true);
  assert.equal(res.data.game.status, "draft");
  assert.equal(res.data.version.status, "in_review");
  // Auditor not configured in this env: honest queued_disabled.
  assert.equal(res.data.audit.enabled, false);
  assert.equal(res.data.audit.dispatched, false);
  assert.equal(res.data.audit.status, "queued_disabled");
  assert.match(res.data.message, /not live/i);

  const game = db.games.get(res.data.game.id);
  assert.equal(game.status, "draft");
  assert.equal(game.current_version_id, null);
  assert.equal(game.developer_id, "dev1");
  assert.match(game.thumbnail_url,
    new RegExp(`^https://api\\.test/api/games/${game.id}/banner\\?v=`));
  const version = db.versions.get(res.data.version.id);
  assert.equal(version.status, "in_review");
  assert.equal(version.published_at, null);
  const manifest = JSON.parse(version.manifest_json);
  assert.equal(manifest.developerGvUpload, true);
  assert.equal(manifest.auditRequired, true);
  assert.equal(manifest.adminDirectGv, undefined);
  const report = JSON.parse(version.validation_report);
  assert.equal(report.source, "developer-gv-upload");
  assert.equal(report.audit, "pending");

  // Audit job bound to exactly this version + content hash.
  const job = db.jobs.get(res.data.audit.jobId);
  assert.ok(job);
  assert.equal(job.game_id, game.id);
  assert.equal(job.developer_id, "dev1");
  assert.equal(job.version_id, version.id);
  assert.equal(job.version_content_hash, version.content_hash);
  assert.equal(job.version_content_hash, res.data.version.contentHash);
  assert.equal(job.source_kind, "archive");
  assert.equal(job.source_format, "zip");
  assert.equal(job.source_name, "gv-source.zip");
  assert.match(job.source_r2_key,
    new RegExp(`^audit-source/${game.id}/${job.id}/[0-9a-f]{64}-gv-source\\.zip$`));
  const auditEntries = readStoredZip(r2.get(job.source_r2_key)!.bytes);
  assert.deepEqual([...auditEntries.keys()].sort(),
    ["AUDIT-README.txt", "manifest.json", "scene.json"]);
  assert.equal(JSON.parse(auditEntries.get("manifest.json")!)
    .developerGvUpload, true);
  assert.equal(JSON.parse(auditEntries.get("scene.json")!).format, "3d");
  assert.match(auditEntries.get("AUDIT-README.txt")!,
    /decoded audit source/);
  // Original .gv stored in R2; banner stored; audit log written.
  assert.deepEqual(
    r2.get(`games/${game.id}/versions/1.0.0/package.gv`)!.bytes, bytes);
  assert.deepEqual(r2.get(`games/${game.id}/banner`)!.bytes, pngBanner);
  assert.ok(db.auditLogs.some((a) => a[2] === "developer.gv_upload"));
  // Not downloadable: nothing is published.
  const dl = await get(`/api/games/${game.id}/package/download`);
  assert.equal(dl.status, 404);
});

test("other developer's game is 403 (explicit and manifest gameId)", async () => {
  const { db, upload, dev, dev2 } = await setup();
  const first = await upload(dev, await v1Gv(), "g.gv",
    { title: "Mine Game" }, { bytes: pngBanner });
  assert.equal(first.status, 201, JSON.stringify(first.data));
  const explicit = await upload(dev2, await v1Gv("1.1.0"), "g.gv",
    { gameId: first.data.game.id });
  assert.equal(explicit.status, 403);
  // Manifest gameId resolving to someone else's game is also refused.
  db.games.set("manifest-game", { id: "manifest-game",
    developer_id: "dev1", title: "Manifest Game", description: "",
    category: "adventure", max_players: 20, thumbnail_url: null,
    status: "draft", current_version_id: null });
  const viaManifest = await upload(dev2, await v1Gv("1.2.0"), "g.gv");
  assert.equal(viaManifest.status, 403);
  assert.equal(db.versions.size, 1);
  assert.equal(db.jobs.size, 1);
});

test("new game requires title and banner; invalid file creates nothing", async () => {
  const { db, upload, dev } = await setup();
  const noBanner = await upload(dev, await v1Gv(), "g.gv",
    { title: "No Banner" });
  assert.equal(noBanner.status, 400);
  assert.match(noBanner.data.error, /banner/i);
  const noTitle = await upload(dev, await v1Gv(), "g.gv", {},
    { bytes: pngBanner });
  assert.equal(noTitle.status, 400);
  assert.match(noTitle.data.error, /title/i);
  const invalid = await upload(dev, new TextEncoder().encode("{}"),
    "bad.gv", { title: "Bad Game" }, { bytes: pngBanner });
  assert.equal(invalid.status, 400);
  const badBanner = await upload(dev, await v1Gv(), "g.gv",
    { title: "Bad Banner" },
    { bytes: new TextEncoder().encode("not an image") });
  assert.equal(badBanner.status, 400);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
  assert.equal(db.jobs.size, 0);
});

test("updating a published game leaves live version untouched, auto-bumps", async () => {
  const { db, upload, dev } = await setup();
  db.games.set("live-game", { id: "live-game", developer_id: "dev1",
    title: "Live Game", description: "", category: "adventure",
    max_players: 20, thumbnail_url: "https://api.test/old-banner",
    status: "published", current_version_id: "old-version" });
  db.versions.set("old-version", { id: "old-version",
    game_id: "live-game", version: "1.0.0", status: "published",
    scene_json: JSON.stringify(scene), manifest_json: "{}",
    content_hash: "x", package_size: 1, published_at: "now" });
  // Same version number as live: auto patch-bump, no banner needed.
  const res = await upload(dev, await v1Gv("1.0.0", scene, "other"),
    "live.gv", { gameId: "live-game" });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.version.version, "1.0.1");
  assert.equal(res.data.version.versionAdjusted, true);
  assert.equal(res.data.game.status, "published");
  assert.equal(res.data.game.isNew, false);
  const game = db.games.get("live-game");
  assert.equal(game.status, "published");
  assert.equal(game.current_version_id, "old-version");
  assert.equal(game.title, "Live Game");
  assert.equal(game.thumbnail_url, "https://api.test/old-banner");
  assert.equal(db.versions.get("old-version").status, "published");
  assert.equal(db.versions.get(res.data.version.id).status, "in_review");
  assert.equal(db.jobs.size, 1);
});

test("auditor configured: dispatch with token download URL", async () => {
  const { db, upload, dev } = await setup({ env: {
    GITHUB_AUDITOR_TOKEN: "test-token",
    AUDITOR_CALLBACK_SECRET: "test-secret",
  } });
  const originalFetch = globalThis.fetch;
  const seen: { url: string; init: any }[] = [];
  try {
    globalThis.fetch = (async (url: string, init: any) => {
      seen.push({ url, init });
      return { ok: true, status: 204 };
    }) as any;
    const res = await upload(dev, await v1Gv(), "g.gv",
      { title: "Dispatch Game" }, { bytes: pngBanner });
    assert.equal(res.status, 201, JSON.stringify(res.data));
    assert.equal(res.data.audit.enabled, true);
    assert.equal(res.data.audit.dispatched, true);
    assert.equal(res.data.audit.status, "dispatched");
    const job = db.jobs.get(res.data.audit.jobId);
    assert.equal(job.status, "dispatched");
    assert.ok(job.dispatched_at);
    assert.equal(seen.length, 1);
    assert.ok(seen[0].url.includes("GameVerse-Auditor"));
    const inputs = JSON.parse(seen[0].init.body).inputs;
    assert.equal(inputs.job_id, job.id);
    assert.equal(inputs.source_object_key, job.source_r2_key);
    assert.equal(inputs.source_sha256, job.source_sha256);
    assert.match(inputs.source_url,
      new RegExp(`^https://api\\.test/api/audit/source/${job.id}\\?token=`));
    assert.equal(inputs.callback_url, "https://api.test/api/audit/callback");
    assert.ok(!JSON.stringify(res.data).includes("test-token"));
    assert.ok(!JSON.stringify(res.data).includes("test-secret"));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("no R2 storage fails closed before creating anything", async () => {
  const { db, upload, dev } = await setup({ withR2: false });
  const res = await upload(dev, await v1Gv(), "g.gv",
    { title: "No Storage" }, { bytes: pngBanner });
  assert.equal(res.status, 503);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
  assert.equal(db.jobs.size, 0);
});

test("audit job insert failure rolls back rows and R2 objects", async () => {
  const { db, r2, upload, dev } = await setup({ failAuditInsert: true });
  const res = await upload(dev, await v1Gv(), "g.gv",
    { title: "Rollback Game" }, { bytes: pngBanner });
  assert.equal(res.status, 503, JSON.stringify(res.data));
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
  assert.equal(db.jobs.size, 0);
  assert.equal(r2.size, 0, [...r2.keys()].join(","));
});

test("native v2 developer upload: payload 2, hash binds package bytes", async () => {
  const { db, upload, dev } = await setup();
  const bytes = await v2Gv();
  // Manifest carries the title; banner still required for a new game.
  const res = await upload(dev, bytes, "native.gv", {},
    { bytes: pngBanner });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.version.formatVersion, 2);
  assert.equal(res.data.version.payloadFormat, 2);
  assert.equal(res.data.game.title, "Native Game");
  const digest = await crypto.subtle.digest("SHA-256",
    bytes as BufferSource);
  const packageSha = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(res.data.version.contentHash, packageSha);
  const job = db.jobs.get(res.data.audit.jobId);
  assert.equal(job.version_content_hash, packageSha);
  const manifest = JSON.parse(
    db.versions.get(res.data.version.id).manifest_json);
  assert.match(manifest.sceneSha256, /^[0-9a-f]{64}$/);
  assert.equal(manifest.packageSha256, packageSha);
});

test("admin may use the developer lane and still goes through review", async () => {
  const { db, upload, admin } = await setup();
  const res = await upload(admin, await v1Gv(), "g.gv",
    { title: "Admin Dev Game" }, { bytes: pngBanner });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.published, false);
  assert.equal(db.games.get(res.data.game.id).status, "draft");
  assert.equal(db.versions.get(res.data.version.id).status, "in_review");
  assert.equal(db.jobs.size, 1);
});

test("developer .gv accepts runtime.character, audit zip carries it",
  async () => {
    const { db, r2, upload, dev } = await setup();
    const eggScene = { ...scene, runtime: { version: 1,
      variables: { speedPoints: 0 },
      character: { walkSpeed: 4.2, sprintSpeed: 6.5, scale: 1,
        jumpPower: 8, useJumpPower: true, gravity: 22,
        maxHealth: 150, health: 150, autoJump: true,
        canSit: false, canProne: true,
        speedRule: { variable: "speedPoints", perPoint: 0.05,
          maxSpeed: 18, appliesTo: "both" } } } };
    const res = await upload(dev, await v1Gv("1.0.0", eggScene),
      "egg.gv", { title: "Egg Game" }, { bytes: pngBanner });
    assert.equal(res.status, 201, JSON.stringify(res.data));
    // Still audit-protected: in_review, never live on upload.
    assert.equal(res.data.published, false);
    assert.equal(res.data.version.status, "in_review");
    const version = db.versions.get(res.data.version.id);
    assert.deepEqual(JSON.parse(version.scene_json).runtime.character,
      eggScene.runtime.character);
    const job = db.jobs.get(res.data.audit.jobId);
    assert.equal(job.version_id, version.id);
    const auditEntries = readStoredZip(r2.get(job.source_r2_key)!.bytes);
    assert.deepEqual(
      JSON.parse(auditEntries.get("scene.json")!).runtime.character,
      eggScene.runtime.character);
    // Invalid range: rejected before anything is created/audited.
    const badScene = JSON.parse(JSON.stringify(eggScene));
    badScene.runtime.character.speedRule.maxSpeed = 999;
    const bad = await upload(dev, await v1Gv("1.1.0", badScene),
      "egg.gv", { gameId: res.data.game.id });
    assert.equal(bad.status, 400);
    assert.match(bad.data.error, /speedRule\.maxSpeed/);
    assert.equal(db.versions.size, 1);
    assert.equal(db.jobs.size, 1);
  });

test("only .gv file: embedded thumbnail satisfies new-game banner",
  async () => {
    const { db, r2, upload, dev } = await setup();
    // No title field, no banner field: name/version/banner all
    // come from the file itself. Still audit-protected.
    const res = await upload(dev, await v2Gv("2.0.0", true),
      "native-game.gv");
    assert.equal(res.status, 201, JSON.stringify(res.data));
    assert.equal(res.data.published, false);
    assert.equal(res.data.version.status, "in_review");
    const game = db.games.get(res.data.game.id);
    assert.equal(game.title, "Native Game");
    assert.match(game.thumbnail_url,
      new RegExp(`^https://api\\.test/api/games/${game.id}/banner\\?v=[0-9a-f]{12}$`));
    assert.equal(r2.get(`games/${game.id}/banner`)?.contentType,
      "image/webp");
    assert.deepEqual(r2.get(`games/${game.id}/banner`)!.bytes, webpThumb);
  });
