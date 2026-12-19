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
