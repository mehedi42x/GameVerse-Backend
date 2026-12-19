import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  RoomServer, buildWorldReplicationMessages,
  WORLD_REPLICATION_CHUNK_CHARS,
  type WorldReplicationMessage,
} from "../src/index.ts";

// World replication (Roblox-like connect): on room join the server
// sends begin/chunk/end JSON text messages carrying the published
// client scene in 32768-char slices, after welcome, to the joining
// socket only. Server scripts/declarations must never be replicated.

const sha256 = (text: string) =>
  createHash("sha256").update(text, "utf8").digest("hex");

function reassemble(messages: WorldReplicationMessage[]): string {
  return messages
    .filter((m) => m.type === "world_replication_chunk")
    .map((m) => (m as { data: string }).data)
    .join("");
}

test("small scene: begin/chunk/end shape, hash, reassembly", async () => {
  const sceneJson = JSON.stringify({
    format: "3d", spawn: { x: 0, y: 1, z: 0 }, platforms: [],
  });
  const messages = await buildWorldReplicationMessages(
    sceneJson, "game-1", "1.2.3");
  assert.equal(messages.length, 3);
  assert.deepEqual(messages[0], {
    type: "world_replication_begin", gameId: "game-1", version: "1.2.3",
    totalChars: sceneJson.length, chunkCount: 1, sha256: sha256(sceneJson),
  });
  assert.deepEqual(messages[1], {
    type: "world_replication_chunk", index: 0, data: sceneJson,
  });
  assert.deepEqual(messages[2], {
    type: "world_replication_end", sha256: sha256(sceneJson),
  });
  assert.equal(reassemble(messages), sceneJson);
});

test("server scripts/declarations are stripped, hash covers stripped scene",
  async () => {
    const SECRET = "secret_marker_987654";
    const sceneJson = JSON.stringify({
      format: "3d", spawn: { x: 0, y: 1, z: 0 },
      serverScripts: [{ name: "main", language: "c",
        source: `int ${SECRET} = 1;`, remotes: [] }],
      server: { rewardTable: [SECRET] },
      serverStorage: { key: SECRET },
      objects: [
        { id: "hidden", context: "server", code: SECRET },
        { id: "visible", label: "keep me" },
      ],
    });
    const messages = await buildWorldReplicationMessages(
      sceneJson, "game-1", "1.0.0");
    const wire = messages.map((m) => JSON.stringify(m)).join("\n");
    assert.ok(!wire.includes(SECRET), "server source leaked");
    assert.ok(!wire.includes('"serverScripts"'), "serverScripts leaked");
    assert.ok(!wire.includes("rewardTable"), "server declarations leaked");
    const clientScene = reassemble(messages);
    const parsed = JSON.parse(clientScene) as {
      objects: { id: string }[];
    };
    assert.deepEqual(parsed.objects.map((o) => o.id), ["visible"]);
    const begin = messages[0] as { totalChars: number; sha256: string };
    assert.equal(begin.totalChars, clientScene.length);
    assert.equal(begin.sha256, sha256(clientScene));
    assert.notEqual(begin.sha256, sha256(sceneJson));
  });

test("chunking: 32768-char slices, sequential indices, exact reassembly",
  async () => {
    const sceneJson = JSON.stringify({
      format: "3d", label: "x".repeat(WORLD_REPLICATION_CHUNK_CHARS * 3 + 123),
    });
    const messages = await buildWorldReplicationMessages(
      sceneJson, "game-2", "2.0.0");
    const begin = messages[0] as {
      totalChars: number; chunkCount: number; sha256: string;
    };
    const chunkCount = Math.ceil(
      sceneJson.length / WORLD_REPLICATION_CHUNK_CHARS);
    assert.equal(begin.totalChars, sceneJson.length);
    assert.equal(begin.chunkCount, chunkCount);
    assert.equal(begin.sha256, sha256(sceneJson));
    assert.equal(messages.length, chunkCount + 2);
    const chunks = messages.slice(1, -1) as
      { index: number; data: string }[];
    chunks.forEach((chunk, i) => {
      assert.equal(chunk.index, i);
      assert.equal(chunk.data.length,
        i < chunkCount - 1
          ? WORLD_REPLICATION_CHUNK_CHARS
          : sceneJson.length
            - WORLD_REPLICATION_CHUNK_CHARS * (chunkCount - 1));
    });
    assert.equal(reassemble(messages), sceneJson);
    assert.deepEqual(messages[messages.length - 1], {
      type: "world_replication_end", sha256: sha256(sceneJson),
    });
  });

test("exact chunk boundaries: no empty trailing chunk", async () => {
  for (const total of [WORLD_REPLICATION_CHUNK_CHARS,
    WORLD_REPLICATION_CHUNK_CHARS * 2]) {
    // {"label":"..."} padded to exactly `total` chars.
    const sceneJson = `{"label":"${"y".repeat(total - 12)}"}`;
    assert.equal(sceneJson.length, total);
    const messages = await buildWorldReplicationMessages(
      sceneJson, "game-3", "1.0.0");
    const begin = messages[0] as { chunkCount: number };
    assert.equal(begin.chunkCount, total / WORLD_REPLICATION_CHUNK_CHARS);
    assert.equal(reassemble(messages), sceneJson);
  }
});

test("unicode scene: hash is over UTF-8 bytes, wire round-trip exact",
  async () => {
    // Bengali text + an emoji whose surrogate pair straddles the
    // first chunk boundary (high surrogate is the last char of
    // chunk 0): JSON wire encoding must still reassemble exactly.
    const prefix = `{"label":"${"ক".repeat(100)}`;
    const pad = WORLD_REPLICATION_CHUNK_CHARS - prefix.length - 1;
    const sceneJson = `${prefix}${"z".repeat(pad)}🎮","tail":"শেষ"}`;
    const messages = await buildWorldReplicationMessages(
      sceneJson, "game-4", "1.0.0");
    const begin = messages[0] as { sha256: string; totalChars: number };
    assert.equal(begin.totalChars, sceneJson.length);
    assert.equal(begin.sha256, sha256(sceneJson));
    const wireRoundTrip = messages
      .map((m) => JSON.parse(JSON.stringify(m)) as WorldReplicationMessage);
    assert.equal(reassemble(wireRoundTrip), sceneJson);
    assert.equal(sha256(reassemble(wireRoundTrip)), begin.sha256);
  });

// --- RoomServer join integration (fakes for DO state / D1 / R2) ---

class FakeSocket {
  sent: (string | ArrayBuffer)[] = [];
  attachment: unknown = null;
  closed = false;
  onClose: (() => void) | null = null;
  send(data: string | ArrayBuffer) { this.sent.push(data); }
  serializeAttachment(value: unknown) { this.attachment = value; }
  deserializeAttachment() { return this.attachment; }
  close() { this.closed = true; this.onClose?.(); }
  jsonTypes(): string[] {
    return this.sent
      .filter((d): d is string => typeof d === "string")
      .map((d) => (JSON.parse(d) as { type: string }).type);
  }
  jsonMessages(): Record<string, unknown>[] {
    return this.sent
      .filter((d): d is string => typeof d === "string")
      .map((d) => JSON.parse(d) as Record<string, unknown>);
  }
}

interface FakeWorldRow {
  version: string; scene_json: string | null;
  package_r2_key: string | null;
}

function fakeRoom(opts: {
  row: FakeWorldRow | null;
  packages?: Map<string, Uint8Array>;
}) {
  const sockets: FakeSocket[] = [];
  const state = {
    getWebSockets: () => [...sockets],
    acceptWebSocket: (ws: FakeSocket) => {
      sockets.push(ws);
      ws.onClose = () => {
        const i = sockets.indexOf(ws);
        if (i >= 0) sockets.splice(i, 1);
      };
    },
  };
  let worldQueries = 0;
  const env = {
    DB: {
      prepare: (sql: string) => ({
        bind: (..._args: unknown[]) => ({
          first: async () => {
            if (sql.includes("game_versions")) worldQueries++;
            return opts.row;
          },
          // loadServerScripts: no declared scripts in these rooms.
          all: async () => ({ results: [] }),
          run: async () => ({}),
        }),
      }),
    },
    PACKAGES: opts.packages ? {
      get: async (key: string) => {
        const bytes = opts.packages!.get(key);
        return bytes
          ? { arrayBuffer: async () => bytes.buffer as ArrayBuffer }
          : null;
      },
    } : undefined,
  };
  const room = new RoomServer(
    state as never, env as never);
  return { room, sockets, worldQueries: () => worldQueries };
}

async function join(room: RoomServer, userId: string): Promise<void> {
  // Node has no WebSocketPair and rejects Response status 101; stub
  // both for the duration of the join (messages are sent before the
  // 101 response is constructed).
  const g = globalThis as Record<string, unknown>;
  const realResponse = g.Response;
  class FakeResponse {
    status: number;
    constructor(_body: unknown, init?: { status?: number }) {
      this.status = init?.status ?? 200;
    }
  }
  g.WebSocketPair = class {
    0 = new FakeSocket();
    1 = new FakeSocket();
  };
  g.Response = FakeResponse;
  try {
    const req = new Request("https://room.invalid/ws", {
      headers: {
        upgrade: "websocket",
        "x-gv-user-id": userId,
        "x-gv-username": userId,
        "x-gv-character": "boy",
        "x-gv-capacity": "5",
        "x-gv-slot": "0",
        "x-gv-game-id": "game-1",
        "x-gv-lobby-id": "lobby-1",
      },
    });
    const res = await room.fetch(req) as unknown as { status: number };
    assert.equal(res.status, 101);
  } finally {
    g.Response = realResponse;
    delete g.WebSocketPair;
  }
}

async function stopRoom(sockets: FakeSocket[]): Promise<void> {
  // Closing every socket lets the 20 Hz snapshot loop clear itself.
  for (const ws of [...sockets]) ws.close();
  await new Promise((r) => setTimeout(r, 120));
}

test("join: welcome then world replication, cached across joiners",
  async () => {
    const sceneJson = JSON.stringify({
      format: "3d", spawn: { x: 0, y: 1, z: 0 },
      label: "w".repeat(WORLD_REPLICATION_CHUNK_CHARS + 10),
      serverScripts: [{ name: "main", language: "c",
        source: "int hidden_marker = 1;", remotes: [] }],
    });
    const { room, sockets, worldQueries } = fakeRoom({
      row: { version: "3.1.4", scene_json: sceneJson,
        package_r2_key: null },
    });
    try {
      await join(room, "user-a");
      assert.equal(sockets.length, 1);
      const a = sockets[0];
      assert.deepEqual(a.jsonTypes(), [
        "welcome", "world_replication_begin",
        "world_replication_chunk", "world_replication_chunk",
        "world_replication_end",
      ]);
      const msgs = a.jsonMessages();
      const begin = msgs[1] as {
        gameId: string; version: string; chunkCount: number;
        sha256: string;
      };
      assert.equal(begin.gameId, "game-1");
      assert.equal(begin.version, "3.1.4");
      assert.equal(begin.chunkCount, 2);
      const reassembled = msgs
        .filter((m) => m.type === "world_replication_chunk")
        .map((m) => m.data as string).join("");
      assert.ok(!reassembled.includes("hidden_marker"));
      assert.equal(sha256(reassembled), begin.sha256);

      const aSentBefore = a.sent.length;
      await join(room, "user-b");
      assert.equal(sockets.length, 2);
      const b = sockets[1];
      assert.deepEqual(b.jsonTypes(), [
        "welcome", "world_replication_begin",
        "world_replication_chunk", "world_replication_chunk",
        "world_replication_end",
      ]);
      // Joining socket only: A got the join broadcast, no world again.
      const aNew = a.jsonMessages().slice(
        a.jsonMessages().length
          - (a.sent.length - aSentBefore));
      assert.deepEqual(aNew.map((m) => m.type), ["join"]);
      // Scene loaded once per room, reused for the second joiner.
      assert.equal(worldQueries(), 1);
    } finally {
      await stopRoom(sockets);
    }
  });

test("join: missing scene fails closed with error, room still joins",
  async () => {
    const { room, sockets } = fakeRoom({
      row: { version: "1.0.0", scene_json: null, package_r2_key: null },
    });
    try {
      await join(room, "user-a");
      assert.deepEqual(sockets[0].jsonTypes(),
        ["welcome", "world_replication_error"]);
      const error = sockets[0].jsonMessages()[1] as { message: string };
      assert.match(error.message, /no scene/i);
    } finally {
      await stopRoom(sockets);
    }
  });

test("join: scene extracted from R2 package when scene_json missing",
  async () => {
    // Bare-scene .gv (format 0) carrying server scripts: extraction
    // must still strip them before replication.
    const pkgScene = JSON.stringify({
      format: "3d", spawn: { x: 0, y: 1, z: 0 },
      platforms: [{ x: 0, y: 0, z: 0, w: 10, d: 10, h: 1 }],
      serverScripts: [{ name: "main", language: "c",
        source: "int r2_hidden_marker = 1;", remotes: [] }],
    });
    const { room, sockets } = fakeRoom({
      row: { version: "1.0.0", scene_json: null,
        package_r2_key: "games/game-1/versions/1.0.0/package.gv" },
      packages: new Map([[
        "games/game-1/versions/1.0.0/package.gv",
        new TextEncoder().encode(pkgScene),
      ]]),
    });
    try {
      await join(room, "user-a");
      assert.deepEqual(sockets[0].jsonTypes(), [
        "welcome", "world_replication_begin",
        "world_replication_chunk", "world_replication_end",
      ]);
      const reassembled = sockets[0].jsonMessages()
        .filter((m) => m.type === "world_replication_chunk")
        .map((m) => m.data as string).join("");
      assert.ok(!reassembled.includes("r2_hidden_marker"));
      assert.ok(reassembled.includes('"platforms"'));
    } finally {
      await stopRoom(sockets);
    }
  });
