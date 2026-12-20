import { test } from "node:test";
import assert from "node:assert/strict";
import { validateScene, validateSceneSystems, normalizeSceneSystems,
  CARRY_QUEST_KEYS, MAX_COLLECTION_ENTRIES } from "../src/index.ts";

// carryQuest.collection: optional strict collectible catalog
// (active/pending limits, upgrade roll, display slots, 100+ entries).
// Legacy carryQuest without collection must keep passing unchanged.

const entry = (i: number) => ({
  id: `pet-${i}`, name: `Pet ${i}`, group: `species-${i % 28}`,
  tier: i % 4, income: 10 + i, sell: 100 + i * 5,
  color: "#7657ff", accent: "#35c8ff", glow: i % 4,
  scale: 0.5 + (i % 6) * 0.5,
  shape: { ears: i % 4, tail: (i + 1) % 4, wings: i % 2,
    horns: (i + 2) % 4, snout: i % 3, crest: (i + 3) % 4 },
});

const collection = (n = 112) => ({
  activeLimit: 6, pendingLimit: 10, upgradeChance: 0.25,
  displaySlots: Array.from({ length: 5 }, (_, slot) => ({
    slot,
    points: Array.from({ length: 6 },
      (_, j) => [slot * 20 + j, 1, slot * 10 - j]),
  })),
  entries: Array.from({ length: n }, (_, i) => entry(i)),
});

const carryQuest = (extra: Record<string, unknown> = {}) => ({
  enabled: true, currencyName: "Egg Coin", startingCoins: 100,
  safeZone: { x: 0, y: 1, z: 0, r: 20 },
  zones: [{ id: "z0", name: "Meadow", minZ: -50, maxZ: 50,
    unlockCost: 0, eggWeights: [100] }],
  sources: Array.from({ length: 50 }, (_, i) => ({
    id: `nest-${i}`, zone: "z0", x: i, y: 1, z: i })),
  agents: [],
  variants: [{ id: "v0", name: "Common", color: "#ffffff", weight: 100,
    speedPenalty: 0.1, hatchSec: 30, sellValue: 50, petIncome: 1 }],
  upgrades: [],
  ...extra,
});

const scene = (cq: unknown) => ({
  format: "3d", version: 4,
  spawn: { x: 0, y: 2, z: 0 },
  platforms: [{ x: 0, y: 0, z: 0, w: 60, d: 60, h: 1, color: "#2e9e4f" }],
  checkpoints: [{ x: 0, y: 2, z: 5 }],
  voidY: -20,
  rules: { winCondition: "reach_score", lives: 3, timerSec: 0,
    scoreTarget: 100 },
  systems: { carryQuest: cq },
});

test("collection is in the carryQuest allowlist", () => {
  assert.ok((CARRY_QUEST_KEYS as readonly string[]).includes("collection"));
  assert.equal(MAX_COLLECTION_ENTRIES, 256);
});

test("valid 112-entry collection passes scene + systems validation", () => {
  const cq = carryQuest({ collection: collection(112) });
  assert.equal(validateSceneSystems(scene(cq) as any), null);
  assert.equal(validateScene(scene(cq)), null);
  // Boundary: full 256-entry catalog also passes.
  assert.equal(validateScene(
    scene(carryQuest({ collection: collection(256) }))), null);
  // Collection survives normalization untouched (stored/served as sent).
  const normalized = normalizeSceneSystems(scene(cq)) as any;
  assert.equal(
    normalized.systems.carryQuest.collection.entries.length, 112);
  assert.equal(normalized.systems.carryQuest.collection.activeLimit, 6);
  assert.equal(normalized.systems.carryQuest.collection.pendingLimit, 10);
  assert.equal(
    normalized.systems.carryQuest.collection.displaySlots[4].points.length,
    6);
});

test("legacy carryQuest without collection still passes", () => {
  assert.equal(validateScene(scene(carryQuest())), null);
  assert.equal(validateSceneSystems(scene(carryQuest()) as any), null);
});

test("oversized collection is rejected", () => {
  const tooMany = carryQuest({ collection: collection(257) });
  assert.match(validateScene(scene(tooMany))!,
    /collection\.entries must be an array of 1-256/);
  const noEntries = carryQuest({
    collection: { ...collection(1), entries: [] } });
  assert.match(validateScene(scene(noEntries))!, /collection\.entries/);
  const manySlots = carryQuest({ collection: { ...collection(1),
    displaySlots: Array.from({ length: 65 },
      (_, slot) => ({ slot: slot % 64, points: [[0, 1, 0]] })) } });
  assert.match(validateScene(scene(manySlots))!,
    /collection\.displaySlots must be an array of at most 64/);
  const manyPoints = carryQuest({ collection: { ...collection(1),
    displaySlots: [{ slot: 0,
      points: Array.from({ length: 33 }, () => [0, 1, 0]) }] } });
  assert.match(validateScene(scene(manyPoints))!,
    /displaySlots\[0\]\.points must be an array of 1-32/);
});

test("invalid collection fields are rejected fail-closed", () => {
  const bad = (mutate: (c: any) => void) => {
    const c: any = collection(4);
    mutate(c);
    return validateScene(scene(carryQuest({ collection: c })));
  };
  // Limits / chance bounds.
  assert.match(bad((c) => { c.activeLimit = 0; })!, /activeLimit/);
  assert.match(bad((c) => { c.activeLimit = 33; })!, /activeLimit/);
  assert.match(bad((c) => { c.activeLimit = 6.5; })!, /activeLimit/);
  assert.match(bad((c) => { c.pendingLimit = 65; })!, /pendingLimit/);
  assert.match(bad((c) => { c.upgradeChance = 1.5; })!, /upgradeChance/);
  assert.match(bad((c) => { c.upgradeChance = -0.1; })!, /upgradeChance/);
  assert.match(bad((c) => { delete c.entries; })!, /entries/);
  // Strict keys: unknown fields anywhere inside collection reject.
  assert.match(bad((c) => { c.bagSize = 10; })!,
    /collection\.bagSize is not part of the collection schema/);
  assert.match(bad((c) => { c.entries[0].rarity = "epic"; })!,
    /entries\[0\]\.rarity is not part of the collection schema/);
  assert.match(bad((c) => { c.entries[0].shape.eyes = 1; })!,
    /shape\.eyes is not part of the collection schema/);
  assert.match(bad((c) => { c.displaySlots[0].label = "base"; })!,
    /displaySlots\[0\]\.label is not part of the collection schema/);
  // Entry field bounds.
  assert.match(bad((c) => { c.entries[1].id = c.entries[0].id; })!,
    /duplicated/);
  assert.match(bad((c) => { c.entries[0].name = "<b>x</b>"; })!, /\.name/);
  assert.match(bad((c) => { c.entries[0].group = ""; })!, /\.group/);
  assert.match(bad((c) => { c.entries[0].tier = 4; })!, /\.tier/);
  assert.match(bad((c) => { c.entries[0].glow = -1; })!, /\.glow/);
  assert.match(bad((c) => { c.entries[0].income = 1000001; })!, /\.income/);
  assert.match(bad((c) => { c.entries[0].sell = 1.5; })!, /\.sell/);
  assert.match(bad((c) => { c.entries[0].sell = -5; })!, /\.sell/);
  assert.match(bad((c) => { c.entries[0].color = "purple"; })!, /\.color/);
  assert.match(bad((c) => { c.entries[0].accent = "#xyz"; })!, /\.accent/);
  assert.match(bad((c) => { c.entries[0].scale = 0.4; })!, /\.scale/);
  assert.match(bad((c) => { c.entries[0].scale = 3.1; })!, /\.scale/);
  assert.match(bad((c) => { c.entries[0].shape.wings = 4; })!,
    /shape\.wings/);
  assert.match(bad((c) => { delete c.entries[0].shape.crest; })!,
    /shape\.crest/);
  // Display slot bounds.
  assert.match(bad((c) => { c.displaySlots[1].slot = 0; })!, /duplicated/);
  assert.match(bad((c) => { c.displaySlots[0].slot = 64; })!, /\.slot/);
  assert.match(bad((c) => { c.displaySlots[0].points[0] = [0, 1]; })!,
    /points\[0\]/);
  assert.match(bad((c) => {
    c.displaySlots[0].points[0] = [0, Number.NaN, 0]; })!, /points\[0\]/);
  assert.match(bad((c) => {
    c.displaySlots[0].points[0] = [2000000, 1, 0]; })!, /points\[0\]/);
  // Non-object collection.
  assert.match(validateScene(scene(carryQuest({ collection: [1] })))!,
    /collection must be an object/);
});

// sources[].guardian + agents[].design/chaseBoost (owner 2026-12-19:
// guardian only attacks the thief of its own source; realistic enemy
// designs). Bounded + fail-closed; legacy without them still passes.
const agent = (extra: Record<string, unknown> = {}) => ({
  id: "guard-0", zone: "z0", archetype: "wolf", x: 0, y: 1, z: 10,
  patrol: [[0, 10], [5, 15]], pace: 3.4, vision: 18, catchR: 1.3,
  ...extra });
const design = { color: "#334155", accent: "#f97316", scale: 1.8,
  ears: 2, tail: 3, wings: 0, horns: 1, snout: 2, crest: 0, glow: 1 };
const guarded = (srcExtra: Record<string, unknown> = {},
    agentExtra: Record<string, unknown> = {}) => carryQuest({
  sources: [{ id: "nest-0", zone: "z0", x: 0, y: 1, z: 10,
    guardian: "guard-0", ...srcExtra }],
  agents: [agent(agentExtra)] });

test("guardian + design + chaseBoost accepted and preserved", () => {
  const cq = guarded({}, { design, chaseBoost: 1.6 });
  assert.equal(validateScene(scene(cq)), null);
  assert.equal(validateSceneSystems(scene(cq) as any), null);
  const normalized = normalizeSceneSystems(scene(cq)) as any;
  assert.equal(
    normalized.systems.carryQuest.sources[0].guardian, "guard-0");
  assert.deepEqual(
    normalized.systems.carryQuest.agents[0].design, design);
  assert.equal(normalized.systems.carryQuest.agents[0].chaseBoost, 1.6);
  // Partial design and boundary values pass.
  assert.equal(validateScene(scene(guarded({}, {
    design: { scale: 0.1, glow: 3 }, chaseBoost: 3 }))), null);
  assert.equal(validateScene(scene(guarded({}, {
    design: { scale: 10, ears: 0 }, chaseBoost: 1 }))), null);
});

test("dangling / malformed guardian rejected", () => {
  assert.match(validateScene(scene(guarded({ guardian: "nope" })))!,
    /sources\[0\]\.guardian "nope" does not reference/);
  // No agents at all: still dangling, fail-closed.
  const noAgents = carryQuest({
    sources: [{ id: "n", zone: "z0", x: 0, y: 1, z: 0,
      guardian: "guard-0" }], agents: [] });
  assert.match(validateScene(scene(noAgents))!, /\.guardian/);
  for (const badGuardian of ["", "x".repeat(65), "<b>g</b>", 7, null]) {
    assert.match(
      validateScene(scene(guarded({ guardian: badGuardian })))!,
      /\.guardian/, String(badGuardian));
  }
});

test("out-of-range design / chaseBoost rejected, unknown keys too", () => {
  const bad = (agentExtra: Record<string, unknown>, re: RegExp) =>
    assert.match(validateScene(scene(guarded({}, agentExtra)))!, re);
  bad({ chaseBoost: 0.99 }, /chaseBoost/);
  bad({ chaseBoost: 3.01 }, /chaseBoost/);
  bad({ chaseBoost: "fast" }, /chaseBoost/);
  bad({ design: { ...design, scale: 0.09 } }, /design\.scale/);
  bad({ design: { ...design, scale: 10.1 } }, /design\.scale/);
  bad({ design: { ...design, ears: 4 } }, /design\.ears/);
  bad({ design: { ...design, glow: -1 } }, /design\.glow/);
  bad({ design: { ...design, tail: 1.5 } }, /design\.tail/);
  bad({ design: { ...design, color: "red" } }, /design\.color/);
  bad({ design: { ...design, accent: "#xyz" } }, /design\.accent/);
  bad({ design: { ...design, spikes: 2 } }, /design\.spikes/);
  bad({ design: "wolf" }, /design must be an object/);
});

test("declared progression rolls/ladder validate, bad shapes rejected", () => {
  const good = carryQuest({
    mutations: [{ id: "golden", name: "Golden", color: "#ffd700",
      incomeMultiplier: 2, chance: 0.02 }],
    petSizes: [{ id: "big", name: "Big", multiplier: 2, chance: 0.15,
      scale: 1.3 }],
    dailyRewards: [100, 250, 500],
    carryStyle: "twoHandFront",
  });
  assert.equal(validateScene(scene(good)), null);
  const bad = (extra: Record<string, unknown>, re: RegExp) =>
    assert.match(validateScene(scene(carryQuest(extra)))!, re);
  bad({ mutations: [{ id: "x", name: "X", chance: 2, multiplier: 2 }] },
    /mutations\[0\]/);
  bad({ mutations: [{ id: "x", name: "X", chance: 0.1, multiplier: 1001 }] },
    /multiplier/);
  bad({ petSizes: [{ id: "x", name: "X", chance: 0.1, multiplier: 2,
    scale: 9 }] }, /scale/);
  bad({ dailyRewards: [-5] }, /dailyRewards/);
  bad({ dailyRewards: [] }, /dailyRewards/);
  bad({ carryStyle: "overhead" }, /carryStyle/);
});
