import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AuthorityError, DataStoreService, MemoryDataStoreAdapter, ServerAuthority,
  partitionDeclarations, validateArgs,
} from "../src/server-authority.ts";

// Server-authoritative foundation: instance tree, remotes, replication,
// declaration separation, DataStore session locks. Pure logic, no D1.

test("declaration split: server scripts/rules never reach the client view", () => {
  const { server, client } = partitionDeclarations({
    shared: { maxPlayers: 5 },
    client: { hud: { color: "red" } },
    server: { script: "SECRET_RULE", rewardTable: [1, 2] },
    systems: [
      { id: "a", context: "server", code: "SECRET_A" },
      { id: "b", context: "client", label: "ok" },
      { id: "c", visibility: "serverOnly", code: "SECRET_C" },
    ],
    nested: { serverScripts: [{ code: "SECRET_N" }], visible: true },
  });
  const clientJson = JSON.stringify(client);
  for (const secret of ["SECRET_RULE", "SECRET_A", "SECRET_C", "SECRET_N", "rewardTable"]) {
    assert.ok(!clientJson.includes(secret), `client view leaked ${secret}`);
    assert.ok(JSON.stringify(server).includes(secret), `server view lost ${secret}`);
  }
  assert.equal(client.maxPlayers, 5);
  assert.deepEqual((client.hud as object), { color: "red" });
  assert.deepEqual(client.systems, [{ id: "b", context: "client", label: "ok" }]);
  assert.deepEqual(client.nested, { visible: true });
});

test("instance tree: services, create/reparent/destroy, cycle + cap guards", () => {
  const auth = new ServerAuthority({ gameId: "g1", roomId: "r1" });
  const snap = auth.snapshotFor("u1");
  const ids = snap.nodes.map((n) => n.id);
  assert.ok(ids.includes("workspace") && ids.includes("players"));
  assert.ok(!ids.includes("server-storage"), "serverOnly service replicated");
  assert.ok(!ids.includes("server-script-service"), "serverOnly service replicated");

  const part = auth.createInstance({
    className: "Part", name: "Block", props: { position: { x: 1, y: 2, z: 3 } },
  });
  const child = auth.createInstance({ className: "Part", name: "Child", parentId: part.id });
  assert.equal(auth.childrenOf(part.id)[0].id, child.id);
  assert.equal(auth.findChild("workspace", "Block")?.id, part.id);
  assert.equal(auth.descendantsOf(part.id).length, 1);
  assert.throws(() => auth.reparent(part.id, child.id),
    (e: unknown) => e instanceof AuthorityError && e.code === "cycle");
  assert.throws(() => auth.createInstance({ className: "Part", name: "X", parentId: "nope" }),
    (e: unknown) => e instanceof AuthorityError && e.code === "unknown_parent");
  assert.throws(() => auth.setProperty(part.id, "bad", () => 1),
    (e: unknown) => e instanceof AuthorityError);
  assert.equal(auth.destroy(part.id), true);
  assert.equal(auth.getNode(child.id), null, "destroy removes subtree");
  assert.equal(auth.destroy("root"), false);
});

test("replication: diff upserts/removes, serverOnly + owner audiences", () => {
  const auth = new ServerAuthority({ gameId: "g1", roomId: "r1" });
  const base = auth.snapshotFor("u1").revision;

  const pub = auth.createInstance({ className: "Part", name: "Pub" });
  const secret = auth.createInstance({
    className: "Part", name: "Secret", parentId: "server-storage",
    props: { code: "SECRET" },
  });
  const mine = auth.createInstance({
    className: "Part", name: "Mine", ownerUserId: "u1",
  });
  auth.setProperty(pub.id, "health", 10);

  const d1 = auth.diffSince(base, "u1");
  assert.equal(d1.resyncRequired, false);
  assert.deepEqual(d1.upserts.map((n) => n.id).sort(), [mine.id, pub.id].sort());
  assert.ok(!JSON.stringify(d1).includes("SECRET"));
  const d2 = auth.diffSince(base, "u2");
  assert.deepEqual(d2.upserts.map((n) => n.id), [pub.id], "owner node leaked to u2");
  assert.ok(!auth.snapshotFor("u2").nodes.some((n) => n.id === secret.id));

  // Hiding a previously visible node produces a remove, not silence.
  const rev = auth.revision;
  auth.reparent(pub.id, "server-storage");
  const d3 = auth.diffSince(rev, "u1");
  assert.deepEqual(d3.removes, [pub.id]);
  assert.equal(d3.upserts.length, 0);
  // And bringing it back produces an upsert.
  const rev2 = auth.revision;
  auth.reparent(pub.id, "workspace");
  assert.deepEqual(auth.diffSince(rev2, "u1").upserts.map((n) => n.id), [pub.id]);
  // Destroy of a never-visible node sends nothing.
  const rev3 = auth.revision;
  auth.destroy(secret.id);
  const d4 = auth.diffSince(rev3, "u1");
  assert.equal(d4.upserts.length + d4.removes.length, 0);
});

test("replication: server-marked prop keys stripped; flush + resync", () => {
  const auth = new ServerAuthority({ gameId: "g1", roomId: "r1", journalCap: 4 });
  const node = auth.createInstance({
    className: "Part", name: "P",
    props: { label: "hi", server: { rule: "SECRET" }, serverOnly: true },
  });
  const view = auth.snapshotFor("u1").nodes.find((n) => n.id === node.id)!;
  assert.deepEqual(view.props, { label: "hi" });

  const sent: string[] = [];
  auth.markSynced("u1", auth.revision);
  auth.setProperty(node.id, "label", "yo");
  assert.equal(auth.flushReplication([{ userId: "u1", send: (t) => sent.push(t) }]), 1);
  const env = JSON.parse(sent[0]);
  assert.equal(env.type, "replication");
  assert.equal(env.upserts[0].props.label, "yo");
  // No change -> no envelope.
  assert.equal(auth.flushReplication([{ userId: "u1", send: (t) => sent.push(t) }]), 0);

  // Journal overflow -> resync snapshot instead of a wrong diff.
  const stale = auth.revision;
  for (let i = 0; i < 10; i++) auth.setProperty(node.id, "label", `v${i}`);
  assert.equal(auth.diffSince(stale, "u1").resyncRequired, true);
  auth.markSynced("u1", stale);
  sent.length = 0;
  auth.flushReplication([{ userId: "u1", send: (t) => sent.push(t) }]);
  assert.equal(JSON.parse(sent[0]).type, "replication_snapshot");
});

test("validateArgs: schema types, bounds, undeclared fields rejected", () => {
  const schemas = [
    { type: "string", maxLength: 4 } as const,
    { type: "integer", min: 0, max: 10 } as const,
    { type: "vec3" } as const,
    { type: "object", fields: { a: "boolean" } } as const,
  ];
  assert.equal(validateArgs(schemas, ["ab", 3, { x: 0, y: 1, z: 2 }, { a: true }]).ok, true);
  assert.equal(validateArgs(schemas, ["toolong", 3, { x: 0, y: 1, z: 2 }, { a: true }]).ok, false);
  assert.equal(validateArgs(schemas, ["ab", 99, { x: 0, y: 1, z: 2 }, { a: true }]).ok, false);
  assert.equal(validateArgs(schemas, ["ab", 3.5, { x: 0, y: 1, z: 2 }, { a: true }]).ok, false);
  assert.equal(validateArgs(schemas, ["ab", 3, { x: 0, y: 1 }, { a: true }]).ok, false);
  assert.equal(validateArgs(schemas, ["ab", 3, { x: 0, y: 1, z: 2 }, { a: true, evil: 1 }]).ok, false);
  assert.equal(validateArgs(schemas, ["ab"]).ok, false);
  assert.equal(validateArgs(schemas, "nope").ok, false);
});

test("remotes: validated event/function, rate limit, error sanitising", async () => {
  const delivered: Array<[string, unknown]> = [];
  const auth = new ServerAuthority({
    gameId: "g1", roomId: "r1",
    sendToClient: (userId, envelope) => delivered.push([userId, envelope]),
  });
  let seenUser = "";
  auth.registerRemoteEvent("Ping2", {
    args: [{ type: "integer", min: 0, max: 100 }],
    maxCalls: 2, windowMs: 1000,
    handler: (ctx, n) => { seenUser = ctx.userId; return n; },
  });
  auth.registerRemoteFunction("Add", {
    args: ["number", "number"], result: "number",
    handler: (_ctx, a, b) => (a as number) + (b as number),
  });
  auth.registerRemoteFunction("Boom", {
    handler: () => { throw new Error("db password is hunter2"); },
  });

  assert.equal((await auth.fireFromClient("u1", "Ping2", [5], 1000)).ok, true);
  assert.equal(seenUser, "u1");
  const bad = await auth.fireFromClient("u1", "Ping2", ["x"], 1001);
  assert.deepEqual([bad.ok, !bad.ok && bad.code], [false, "invalid_args"]);
  const limited = await auth.fireFromClient("u1", "Ping2", [5], 1002);
  assert.deepEqual([limited.ok, !limited.ok && limited.code], [false, "rate_limited"]);
  // Window passes -> allowed again.
  assert.equal((await auth.fireFromClient("u1", "Ping2", [5], 2001)).ok, true);

  assert.deepEqual(await auth.invokeFromClient("u1", "Add", [2, 3], 1000),
    { ok: true, value: 5 });
  const unknown = await auth.invokeFromClient("u1", "Nope", [], 1000);
  assert.deepEqual([unknown.ok, !unknown.ok && unknown.code], [false, "unknown_remote"]);
  const wrongKind = await auth.fireFromClient("u1", "Add", [1, 2], 1000);
  assert.deepEqual([wrongKind.ok, !wrongKind.ok && wrongKind.code], [false, "wrong_kind"]);
  const boom = await auth.invokeFromClient("u1", "Boom", [], 1000);
  assert.equal(boom.ok, false);
  assert.ok(!JSON.stringify(boom).includes("hunter2"), "handler error leaked");

  // Server -> client, schema-checked both ways.
  assert.equal(auth.fireClient("u2", "Ping2", 7), 1);
  assert.deepEqual(delivered[0], ["u2", { type: "remote_event", name: "Ping2", args: [7] }]);
  assert.throws(() => auth.fireClient("u2", "Ping2", "bad"));
  assert.throws(() => auth.fireAllClients(["u1"], "Unregistered"));
  assert.equal(auth.fireAllExcept(["u1", "u2", "u3"], "u1", "Ping2", 1), 2);
});

test("authority declarations: client view clean, server view complete", () => {
  const auth = new ServerAuthority({
    gameId: "g1", roomId: "r1",
    declarations: { shared: { a: 1 }, server: { script: "SECRET" } },
  });
  assert.deepEqual(auth.clientDeclarations(), { a: 1 });
  assert.ok(JSON.stringify(auth.serverDeclarations()).includes("SECRET"));
  assert.ok(!JSON.stringify(auth.snapshotFor("u1")).includes("SECRET"));
});

test("datastore: get/set/update/increment/remove + CAS conflict retry", async () => {
  const svc = new DataStoreService(new MemoryDataStoreAdapter());
  const store = svc.store("PlayerData");
  assert.equal(await store.get("u1"), null);
  await store.set("u1", { coins: 5 });
  assert.deepEqual(await store.get("u1"), { coins: 5 });
  const updated = await store.update("u1", (cur) => ({
    coins: ((cur as { coins: number }).coins) + 3,
  }));
  assert.deepEqual(updated, { coins: 8 });
  assert.equal(await store.update("u1", () => undefined)
    .then((v) => (v as { coins: number }).coins), 8);
  assert.equal(await store.increment("counter", 2), 2);
  assert.equal(await store.increment("counter", 3), 5);
  await store.remove("u1");
  assert.equal(await store.get("u1"), null);
  await assert.rejects(store.set("bad key!", 1),
    (e: unknown) => e instanceof AuthorityError && e.code === "invalid_key");
  assert.throws(() => svc.store("bad name!"),
    (e: unknown) => e instanceof AuthorityError && e.code === "invalid_store");
});

test("datastore session lock: exclusive write, heartbeat, expiry takeover", async () => {
  let now = 1_000_000;
  const svc = new DataStoreService(new MemoryDataStoreAdapter(), { now: () => now });
  const store = svc.store("PlayerData");
  await store.set("u1", { coins: 1 });

  const lockA = await store.acquireSessionLock("u1", "session-a", 30_000);
  assert.equal(lockA.ok, true);
  const lockB = await store.acquireSessionLock("u1", "session-b", 30_000);
  assert.deepEqual([lockB.ok, lockB.owner], [false, "session-a"]);

  // Locked key: writes without/with wrong token are refused.
  await assert.rejects(store.set("u1", { coins: 2 }),
    (e: unknown) => e instanceof AuthorityError && e.code === "locked");
  await assert.rejects(store.set("u1", { coins: 2 }, { lockToken: "forged" }),
    (e: unknown) => e instanceof AuthorityError && e.code === "locked");
  await store.set("u1", { coins: 2 }, { lockToken: lockA.token });
  assert.deepEqual(await store.get("u1"), { coins: 2 });

  // Heartbeat extends; wrong token cannot release.
  now += 20_000;
  assert.equal(await store.heartbeatSessionLock("u1", lockA.token!, 30_000), true);
  now += 20_000; // past original expiry, inside heartbeat extension
  assert.equal((await store.acquireSessionLock("u1", "session-b")).ok, false);
  assert.equal(await store.releaseSessionLock("u1", "forged"), false);

  // Lease expiry = crash recovery: another session may take over, and the
  // old owner's token is then dead.
  now += 31_000;
  const lockB2 = await store.acquireSessionLock("u1", "session-b", 30_000);
  assert.equal(lockB2.ok, true);
  await assert.rejects(store.set("u1", { coins: 3 }, { lockToken: lockA.token }),
    (e: unknown) => e instanceof AuthorityError);
  assert.equal(await store.releaseSessionLock("u1", lockB2.token!), true);
  await store.set("u1", { coins: 4 }); // unlocked again
  assert.deepEqual(await store.get("u1"), { coins: 4 });
});

test("datastore D1 adapter: namespaced CAS insert/update via fake D1", async () => {
  const { D1DataStoreAdapter } = await import("../src/server-authority.ts");
  const rows = new Map<string, Record<string, unknown>>();
  const db = {
    prepare(sql: string) {
      return {
        bind(...v: unknown[]) {
          return {
            async first<T>() {
              const row = rows.get(`${v[0]}\n${v[1]}\n${v[2]}`);
              return (row ?? null) as T | null;
            },
            async run() {
              if (sql.startsWith("INSERT")) {
                const id = `${v[0]}\n${v[1]}\n${v[2]}`;
                if (rows.has(id)) return { meta: { changes: 0 } };
                rows.set(id, { value_json: v[3], version: v[4],
                  lock_owner: v[5], lock_token: v[6], lock_expires_at: v[7] });
                return { meta: { changes: 1 } };
              }
              const id = `${v[5]}\n${v[6]}\n${v[7]}`;
              const row = rows.get(id);
              if (!row || row.version !== v[8]) return { meta: { changes: 0 } };
              Object.assign(row, { value_json: v[0], version: v[1],
                lock_owner: v[2], lock_token: v[3], lock_expires_at: v[4] });
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  };
  const svcA = new DataStoreService(new D1DataStoreAdapter(db, "game-a"));
  const svcB = new DataStoreService(new D1DataStoreAdapter(db, "game-b"));
  await svcA.store("PlayerData").set("u1", { coins: 7 });
  await svcA.store("PlayerData").increment("counter", 1);
  assert.deepEqual(await svcA.store("PlayerData").get("u1"), { coins: 7 });
  assert.equal(await svcB.store("PlayerData").get("u1"), null,
    "another game read this game's store");
  const lock = await svcA.store("PlayerData").acquireSessionLock("u1", "s1");
  assert.equal(lock.ok, true);
  await assert.rejects(svcA.store("PlayerData").set("u1", { coins: 0 }));
});
