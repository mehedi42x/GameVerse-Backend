import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { hashToken } from "../src/auth.ts";
import { parseAdminGvPackage, bumpPatchVersion, validateBannerImage,
  MAX_BANNER_BYTES } from "../src/admin-gv.ts";
import { buildPackage } from "../../../packages/game-package/src/index.ts";
import { convertScenePackage } from "../../../packages/game-package/src/native.ts";

// Admin direct .gv upload: admin session only, game live immediately,
// no audit / publish review. Non-admin and anonymous are refused.

const scene = {
  format: "3d", version: 4,
  spawn: { x: 0, y: 1, z: 0 },
  platforms: [{ x: 0, y: 0, z: 0, w: 20, d: 20, h: 1 }],
  checkpoints: [], voidY: -20,
};

async function v1Gv(version = "1.0.0",
    sceneObj: unknown = scene): Promise<Uint8Array> {
  const built = await buildPackage(
    new Map([["scenes/main.json", JSON.stringify(sceneObj)]]),
    { formatVersion: 1, gameId: "manifest-game", developerId: "dev-1",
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

function fakeDb() {
  const users = new Map<string, any>();
  const sessions = new Map<string, string>();
  const games = new Map<string, any>();
  const versions = new Map<string, any>();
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
      if (sql.includes("checkAssetRefs") || sql.includes("FROM game_assets")) {
        return null;
      }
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
          status: "draft", current_version_id: null, thumbnail_url: null });
      } else if (sql.startsWith("INSERT INTO game_versions")) {
        versions.set(a[0], { id: a[0], game_id: a[1], version: a[2],
          package_r2_key: a[3], manifest_json: a[4], scene_json: a[5],
          status: "published", content_hash: a[6], package_size: a[7],
          engine_version: a[8], min_runtime_version: a[9],
          validation_report: a[10], offline_supported: 1,
          published_at: "now" });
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
      } else if (sql.startsWith("INSERT INTO audit_logs")) {
        auditLogs.push(a);
      } else if (sql.startsWith("UPDATE game_versions SET content_hash")) {
        const v = versions.get(a[2]);
        if (v) { v.content_hash = a[0]; v.package_size = a[1]; }
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true };
    },
  });
  return { users, sessions, games, versions, auditLogs,
    prepare: (sql: string) => stmt(sql),
    batch: async (stmts: any[]) => { for (const s of stmts) await s.run(); } };
}

async function setup(withR2 = true) {
  const db = fakeDb();
  const mkUser = async (id: string, isAdmin: number) => {
    db.users.set(id, { id, email: `${id}@x.com`, username: id,
      password_hash: "x", character_type: "boy", developer_enabled: 1,
      is_admin: isAdmin, suspended_at: null, created_at: "now" });
    const token = `token-${id}`;
    db.sessions.set(await hashToken(token), id);
    return token;
  };
  const admin = await mkUser("admin1", 1);
  const player = await mkUser("player1", 0);
  const r2 = new Map<string, { bytes: Uint8Array; contentType?: string }>();
  const env: any = { DB: db, ALLOWED_ORIGIN: "https://example.com" };
  if (withR2) {
    env.PACKAGES = {
      put: async (key: string, bytes: Uint8Array, opts?: any) => {
        r2.set(key, { bytes, contentType: opts?.httpMetadata?.contentType });
      },
      get: async (key: string, opts?: any) => {
        const obj = r2.get(key);
        if (!obj) return null;
        const slice = opts?.range
          ? obj.bytes.slice(opts.range.offset,
              opts.range.offset + opts.range.length)
          : obj.bytes;
        return { body: slice, size: slice.length,
          httpMetadata: { contentType: obj.contentType } };
      },
      head: async (key: string) => (r2.has(key) ? {} : null),
    };
  }
  const upload = async (
    token: string | null, bytes: Uint8Array, name = "my-game.gv",
    fields: Record<string, string> = {},
    banner?: { bytes: Uint8Array; name?: string },
  ) => {
    const form = new FormData();
    form.set("package", new File([bytes as BlobPart], name));
    for (const [k, v] of Object.entries(fields)) form.set(k, v);
    if (banner) {
      form.set("banner",
        new File([banner.bytes as BlobPart], banner.name ?? "banner.png"));
    }
    const res = await worker.fetch(new Request(
      "https://api.test/api/admin/gv-upload", {
        method: "POST",
        headers: token ? { authorization: `Bearer ${token}` } : {},
        body: form,
      }), env);
    return { status: res.status, data: await res.json() as any };
  };
  const get = async (path: string) => {
    const res = await worker.fetch(
      new Request(`https://api.test${path}`), env);
    return { status: res.status, headers: res.headers,
      bytes: new Uint8Array(await res.arrayBuffer()) };
  };
  return { db, r2, admin, player, upload, get };
}

test("parseAdminGvPackage accepts v1/v2/bare scene, rejects junk", async () => {
  assert.equal((await parseAdminGvPackage(await v1Gv(), "a.gv")).ok, true);
  const v2 = await parseAdminGvPackage(await v2Gv(), "a.gv");
  assert.equal(v2.ok && v2.pkg.formatVersion, 2);
  const bare = await parseAdminGvPackage(
    new TextEncoder().encode(JSON.stringify(scene)), "a.gv");
  assert.equal(bare.ok && bare.pkg.formatVersion, 0);
  assert.equal((await parseAdminGvPackage(
    new TextEncoder().encode("nope"), "a.gv")).ok, false);
  assert.equal((await parseAdminGvPackage(await v1Gv(), "a.zip")).ok, false);
  assert.equal(bumpPatchVersion("1.2.3"), "1.2.4");
});

test("anonymous and non-admin cannot direct-upload", async () => {
  const { upload, player } = await setup();
  assert.equal((await upload(null, await v1Gv())).status, 401);
  const denied = await upload(player, await v1Gv());
  assert.equal(denied.status, 403);
});

test("admin .gv upload goes live immediately, no audit", async () => {
  const { db, upload, admin, get } = await setup();
  const res = await upload(admin, await v1Gv(), "cool-game.gv",
    { title: "Cool Game" });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.published, true);
  assert.equal(res.data.auditSkipped, true);
  assert.equal(res.data.game.updatedExisting, false);
  assert.equal(res.data.game.bannerUrl, null);
  const game = db.games.get(res.data.game.id);
  assert.equal(game.status, "published");
  assert.equal(game.title, "Cool Game");
  const version = db.versions.get(res.data.version.id);
  assert.equal(version.status, "published");
  assert.equal(game.current_version_id, version.id);
  assert.match(version.validation_report, /skipped-admin/);
  // Downloadable right away (scene payload for v1).
  const dl = await get(`/api/games/${game.id}/package/download`);
  assert.equal(dl.status, 200);
  assert.equal(JSON.parse(new TextDecoder().decode(dl.bytes)).format, "3d");
});

test("re-upload same version auto-bumps and supersedes", async () => {
  const { db, upload, admin } = await setup();
  const first = await upload(admin, await v1Gv(), "g.gv", { title: "Bump Game" });
  const second = await upload(admin, await v1Gv(), "g.gv",
    { gameId: first.data.game.id });
  assert.equal(second.status, 201, JSON.stringify(second.data));
  assert.equal(second.data.version.version, "1.0.1");
  assert.equal(second.data.version.versionAdjusted, true);
  assert.equal(second.data.game.id, first.data.game.id);
  assert.equal(second.data.game.updatedExisting, true);
  assert.equal(db.versions.get(first.data.version.id).status, "superseded");
  assert.equal(db.games.get(first.data.game.id).current_version_id,
    second.data.version.id);
});

test("native v2 .gv is served byte-for-byte from R2", async () => {
  const { upload, admin, get } = await setup();
  const bytes = await v2Gv();
  const res = await upload(admin, bytes, "native.gv");
  assert.equal(res.status, 201, JSON.stringify(res.data));
  assert.equal(res.data.version.payloadFormat, 2);
  const dl = await get(`/api/games/${res.data.game.id}/package/download`);
  assert.equal(dl.status, 200);
  assert.deepEqual(dl.bytes, bytes);
  const manifestRes = await get(
    `/api/games/${res.data.game.id}/package/manifest`);
  const manifest = JSON.parse(new TextDecoder().decode(manifestRes.bytes));
  assert.equal(manifest.manifest.formatVersion, 2);
  assert.equal(manifest.manifest.fileName, "package.gv");
  assert.equal(manifest.manifest.entryScene, "scene.json");
});

test("invalid .gv publishes nothing", async () => {
  const { db, upload, admin } = await setup();
  const res = await upload(admin, new TextEncoder().encode("{}"), "bad.gv");
  assert.equal(res.status, 400);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
});

const pngBanner = new Uint8Array(
  [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

test("validateBannerImage sniffs PNG/JPEG/WebP by magic bytes", () => {
  assert.deepEqual(validateBannerImage(pngBanner),
    { ok: true, contentType: "image/png" });
  assert.equal(validateBannerImage(
    new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0])).ok, true);
  const webp = new Uint8Array(12);
  webp.set(new TextEncoder().encode("RIFF"), 0);
  webp.set(new TextEncoder().encode("WEBP"), 8);
  assert.deepEqual(validateBannerImage(webp),
    { ok: true, contentType: "image/webp" });
  // GIF / text renamed .png is still rejected.
  assert.equal(validateBannerImage(
    new TextEncoder().encode("GIF89a......")).ok, false);
  assert.equal(validateBannerImage(new Uint8Array(0)).ok, false);
  const big = new Uint8Array(MAX_BANNER_BYTES + 1);
  big.set(pngBanner);
  const tooBig = validateBannerImage(big);
  assert.equal(tooBig.ok, false);
  assert.equal(!tooBig.ok && tooBig.status, 413);
});

test("banner upload sets thumbnail_url and GET banner serves it", async () => {
  const { db, r2, upload, admin, get } = await setup();
  const res = await upload(admin, await v1Gv(), "banner-game.gv",
    { title: "Banner Game" }, { bytes: pngBanner });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  const game = db.games.get(res.data.game.id);
  assert.match(game.thumbnail_url,
    new RegExp(`^https://api\\.test/api/games/${game.id}/banner\\?v=[0-9a-f]{12}$`));
  assert.equal(res.data.game.bannerUrl, game.thumbnail_url);
  assert.equal(r2.get(`games/${game.id}/banner`)?.contentType, "image/png");
  const served = await get(`/api/games/${game.id}/banner`);
  assert.equal(served.status, 200);
  assert.deepEqual(served.bytes, pngBanner);
  assert.equal(served.headers.get("content-type"), "image/png");
  assert.match(served.headers.get("cache-control") ?? "",
    /public, max-age=86400/);
  // Embeddable from the website, which is a different site
  // (pages.dev) than this API (workers.dev): CORP must allow it.
  assert.equal(served.headers.get("cross-origin-resource-policy"),
    "cross-origin");
  assert.equal(served.headers.get("access-control-allow-origin"), "*");
  assert.equal(served.headers.get("access-control-allow-credentials"),
    null);
  // No banner stored for an unknown game -> 404 JSON.
  const missing = await get("/api/games/no-such-game/banner");
  assert.equal(missing.status, 404);
});

test("invalid banner is rejected and publishes nothing", async () => {
  const { db, upload, admin } = await setup();
  const res = await upload(admin, await v1Gv(), "bad-banner.gv",
    { title: "Bad Banner" },
    { bytes: new TextEncoder().encode("not an image"), name: "banner.png" });
  assert.equal(res.status, 400);
  assert.match(res.data.error, /PNG, JPEG or WebP/);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
});

test("banner without R2 storage fails closed, publishes nothing", async () => {
  const { db, upload, admin } = await setup(false);
  const res = await upload(admin, await v1Gv(), "no-r2.gv",
    { title: "No R2" }, { bytes: pngBanner });
  assert.equal(res.status, 503);
  assert.equal(db.games.size, 0);
  assert.equal(db.versions.size, 0);
  // Same upload without a banner still works without R2 (scene fallback).
  const ok = await upload(admin, await v1Gv(), "no-r2.gv", { title: "No R2" });
  assert.equal(ok.status, 201, JSON.stringify(ok.data));
});

test("updating existing game replaces version; no banner keeps thumbnail", async () => {
  const { db, upload, admin, get } = await setup();
  const first = await upload(admin, await v1Gv("1.0.0"), "up.gv",
    { title: "Updatable" }, { bytes: pngBanner });
  assert.equal(first.status, 201, JSON.stringify(first.data));
  const gameId = first.data.game.id;
  const thumb = db.games.get(gameId).thumbnail_url;
  assert.ok(thumb);
  // Update the same game (selected from the list) with no new banner.
  const second = await upload(admin, await v1Gv("1.1.0"), "up.gv",
    { gameId });
  assert.equal(second.status, 201, JSON.stringify(second.data));
  assert.equal(second.data.game.id, gameId);
  assert.equal(second.data.game.updatedExisting, true);
  assert.equal(second.data.game.bannerUrl, thumb);
  assert.equal(db.games.get(gameId).thumbnail_url, thumb);
  assert.equal(db.versions.get(first.data.version.id).status, "superseded");
  assert.equal(db.games.get(gameId).current_version_id,
    second.data.version.id);
  // Banner still served after the update.
  const served = await get(`/api/games/${gameId}/banner`);
  assert.equal(served.status, 200);
  assert.deepEqual(served.bytes, pngBanner);
  // A new banner on update replaces the thumbnail URL (new ?v= hash).
  const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 9, 9, 9]);
  const third = await upload(admin, await v1Gv("1.2.0"), "up.gv",
    { gameId }, { bytes: jpeg, name: "banner.jpg" });
  assert.equal(third.status, 201, JSON.stringify(third.data));
  assert.notEqual(db.games.get(gameId).thumbnail_url, thumb);
  const servedJpeg = await get(`/api/games/${gameId}/banner`);
  assert.deepEqual(servedJpeg.bytes, jpeg);
  assert.equal(servedJpeg.headers.get("content-type"), "image/jpeg");
});

test("admin .gv accepts runtime.character tuning, rejects out of range",
  async () => {
    const { db, upload, admin } = await setup();
    const eggScene = { ...scene, runtime: { version: 1,
      variables: { speedPoints: 0 },
      character: { walkSpeed: 4.2, sprintSpeed: 6.5, scale: 1,
        jumpHeight: 1.4, gravity: 22, maxHealth: 150, health: 150,
        autoJump: false, canSit: true, canProne: false,
        speedRule: { variable: "speedPoints", perPoint: 0.05,
          maxSpeed: 18 } } } };
    const res = await upload(admin, await v1Gv("1.0.0", eggScene),
      "egg.gv", { title: "Egg Game" });
    assert.equal(res.status, 201, JSON.stringify(res.data));
    assert.equal(res.data.published, true);
    const stored = JSON.parse(
      db.versions.get(res.data.version.id).scene_json);
    assert.deepEqual(stored.runtime.character,
      eggScene.runtime.character);
    // Out-of-range tuning is refused and publishes nothing new.
    const badScene = JSON.parse(JSON.stringify(eggScene));
    badScene.runtime.character.walkSpeed = 99;
    const bad = await upload(admin, await v1Gv("1.1.0", badScene),
      "egg.gv", { gameId: res.data.game.id });
    assert.equal(bad.status, 400);
    assert.match(bad.data.error, /runtime\.character\.walkSpeed/);
    assert.equal(db.versions.size, 1);
    assert.equal(db.games.get(res.data.game.id).current_version_id,
      res.data.version.id);
  });

test("only .gv file: embedded thumbnail.webp becomes the banner",
  async () => {
    const { db, r2, upload, admin, get } = await setup();
    // No separate banner field — banner must come from the file.
    const res = await upload(admin, await v2Gv("2.0.0", true),
      "native-game.gv", { title: "Native Game" });
    assert.equal(res.status, 201, JSON.stringify(res.data));
    const game = db.games.get(res.data.game.id);
    assert.match(game.thumbnail_url,
      new RegExp(`^https://api\\.test/api/games/${game.id}/banner\\?v=[0-9a-f]{12}$`));
    assert.equal(res.data.game.bannerUrl, game.thumbnail_url);
    assert.equal(r2.get(`games/${game.id}/banner`)?.contentType,
      "image/webp");
    const served = await get(`/api/games/${game.id}/banner`);
    assert.equal(served.status, 200);
    assert.deepEqual(served.bytes, webpThumb);
    assert.equal(served.headers.get("content-type"), "image/webp");
  });

test("missing banner object self-heals from embedded thumbnail", async () => {
  const { r2, upload, admin, get } = await setup();
  const res = await upload(admin, await v2Gv("2.0.0", true), "heal.gv");
  assert.equal(res.status, 201, JSON.stringify(res.data));
  const gameId = res.data.game.id;
  r2.delete(`games/${gameId}/banner`);
  const served = await get(`/api/games/${gameId}/banner`);
  assert.equal(served.status, 200);
  assert.deepEqual(served.bytes, webpThumb);
  assert.equal(served.headers.get("content-type"), "image/webp");
  assert.equal(served.headers.get("cross-origin-resource-policy"),
    "cross-origin");
  // Backfilled for the next request.
  assert.equal(r2.get(`games/${gameId}/banner`)?.contentType, "image/webp");
});
