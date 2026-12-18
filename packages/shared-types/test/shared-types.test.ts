import { test } from "node:test";
import assert from "node:assert/strict";
import {
  validateUsername, validateEmail, validatePassword, validateManifest,
  proximityVolume, shouldSubscribeVoice, validateMovement,
  isValidCharacterTransition, validateChatMessage,
} from "../src/index.ts";

test("username/email/password validation", () => {
  assert.equal(validateUsername("Mehedi_42"), null);
  assert.ok(validateUsername("1bad"));
  assert.ok(validateUsername("ab"));
  assert.equal(validateEmail("a@b.com"), null);
  assert.ok(validateEmail("not-an-email"));
  assert.equal(validatePassword("Str0ngPassw0rd"), null);
  assert.ok(validatePassword("weak"));
  assert.ok(validatePassword("alllowercase1"));
});

test("manifest validation rejects protected character replacement", () => {
  const good = {
    formatVersion: 1, gameId: "g1", developerId: "u1", version: "1.0.0",
    engineCompatibility: ">=0.1.0", entryScene: "scenes/main.json",
    maxPlayers: 20, gameMode: "adventure", permissions: [], assets: ["scenes/main.json"],
  };
  assert.deepEqual(validateManifest(good), []);
  const evil = { ...good, assets: ["character/boy.glb"] };
  assert.ok(validateManifest(evil).some((p) => p.includes("Protected")));
  assert.ok(validateManifest({ ...good, maxPlayers: 51 }).length > 0);
  assert.ok(validateManifest({ ...good, assets: ["../secret"] }).length > 0);
});

test("proximity voice volume and hysteresis", () => {
  assert.equal(proximityVolume(3), 1);
  assert.equal(proximityVolume(8), 0.7);
  assert.equal(proximityVolume(12), 0.4);
  assert.equal(proximityVolume(19), 0.15);
  assert.equal(proximityVolume(21), 0);
  assert.equal(shouldSubscribeVoice(17, false), true);
  assert.equal(shouldSubscribeVoice(20, false), false);
  assert.equal(shouldSubscribeVoice(20, true), true); // hysteresis band
  assert.equal(shouldSubscribeVoice(23, true), false);
});

test("server movement validation catches teleport and speed hacks", () => {
  const a = { x: 0, y: 0, z: 0 };
  assert.equal(validateMovement(a, { x: 4, y: 0, z: 0 }, 1, "walk").ok, true);
  assert.equal(validateMovement(a, { x: 8, y: 0, z: 0 }, 1, "run").ok, true);
  assert.equal(validateMovement(a, { x: 30, y: 0, z: 0 }, 1, "run").reason, "teleport");
  assert.equal(validateMovement(a, { x: 8, y: 0, z: 0 }, 1, "walk").ok, false);
  assert.equal(validateMovement(a, { x: Number.NaN, y: 0, z: 0 }, 1, "walk").reason, "invalid");
});

test("character state machine transitions", () => {
  assert.equal(isValidCharacterTransition("idle", "walk"), true);
  assert.equal(isValidCharacterTransition("jump", "fall"), true);
  assert.equal(isValidCharacterTransition("death", "respawn"), true);
  assert.equal(isValidCharacterTransition("death", "run"), false);
  assert.equal(isValidCharacterTransition("idle", "respawn"), false);
});

test("chat validation", () => {
  assert.equal(validateChatMessage("hello room"), null);
  assert.ok(validateChatMessage("   "));
  assert.ok(validateChatMessage("x".repeat(301)));
});

test("character design/animations/actionButtons declarations", async () => {
  const { validateCharacterDesign, validateCharacterAnimations,
    validateActionButtons, PROTECTED_ACTION_BUTTON_IDS } =
    await import("../src/index.ts");
  assert.equal(validateCharacterDesign(undefined), null);
  assert.equal(validateCharacterDesign({ tint: "#FF8800", parts: [
    { shape: "cone", x: 0, y: 1.8, z: 0, sx: 0.4, sy: 0.6, sz: 0.4,
      color: "#112233", texture: "none", pitch: 15, seg: 12, shade: 0.9 },
  ] }), null);
  assert.match(validateCharacterDesign({ tint: "#f80" })!, /tint/);
  assert.match(validateCharacterDesign({ parts: Array.from(
    { length: 65 }, () => ({ shape: "box" })) })!, /at most 64/);
  assert.match(validateCharacterDesign({ model: "boy.glb" })!, /design\.model/);
  assert.equal(validateCharacterAnimations(
    { dance: { speed: 3, bob: 0.3, lean: -45, spin: 360, duration: 2 } }),
    null);
  assert.match(validateCharacterAnimations({ dance: { speed: 0.24 } })!,
    /speed/);
  assert.match(validateCharacterAnimations({ dance: { bob: 0.31 } })!, /bob/);
  assert.match(validateCharacterAnimations({ dance: { lean: 46 } })!, /lean/);
  assert.equal(validateActionButtons([{ id: "dance", label: "Dance",
    icon: "star", action: "dance", key: "KeyF", anchor: "bottom-right",
    animation: "dance" }]), null);
  for (const id of PROTECTED_ACTION_BUTTON_IDS) {
    assert.match(validateActionButtons([{ id }])!,
      /protected default button/, id);
  }
  assert.match(validateActionButtons([{ id: "Jump" }])!, /protected/);
});

test("runtime character declaration: bounded Roblox-style tuning", async () => {
  const { validateRuntimeCharacter, CHARACTER_RANGES } =
    await import("../src/index.ts");
  assert.equal(validateRuntimeCharacter(undefined), null);
  assert.equal(validateRuntimeCharacter({}), null);
  assert.equal(validateRuntimeCharacter({
    walkSpeed: 4.2, sprintSpeed: 6, scale: 1.1, jumpHeight: 1.4,
    jumpPower: 8, useJumpPower: true, gravity: 22,
    maxHealth: 150, health: 100, autoJump: true, canSit: false,
    canProne: true,
    speedRule: { variable: "speedPoints", perPoint: 0.05,
      maxSpeed: 18 },
    design: { tint: "#ffd166" },
    animations: { carry: { speed: 1.2 } },
  }), null);
  assert.deepEqual(CHARACTER_RANGES.walkSpeed, [0, 50]);
  assert.deepEqual(CHARACTER_RANGES.sprintSpeed, [0, 50]);
  assert.deepEqual(CHARACTER_RANGES.gravity, [0, 100]);
  assert.deepEqual(CHARACTER_RANGES.maxHealth, [1, 1000000]);
  // Harmonized boundaries + flat speed alias + regen all accepted,
  // and both speed forms may be declared together (speedRule wins).
  assert.equal(validateRuntimeCharacter({
    walkSpeed: 0, sprintSpeed: 50, jumpHeight: 10, jumpPower: 30,
    gravity: 0, maxHealth: 1000000, health: 1000000,
    healthRegenPerSec: -1000,
    speedVariable: "player.currencies.coins", speedPerPoint: -10,
    maxWalkSpeed: 50,
    speedRule: { variable: "speedPoints", perPoint: 5,
      baseSpeed: 0, maxSpeed: 50, appliesTo: "both" },
  }), null);
  assert.match(validateRuntimeCharacter({ walkSpeed: 50.01 })!,
    /walkSpeed/);
  assert.match(validateRuntimeCharacter({ healthRegenPerSec: 1001 })!,
    /healthRegenPerSec/);
  assert.match(validateRuntimeCharacter({ speedPerPoint: 10.01 })!,
    /speedPerPoint/);
  assert.match(validateRuntimeCharacter({ maxWalkSpeed: 51 })!,
    /maxWalkSpeed/);
  assert.match(validateRuntimeCharacter(
    { speedVariable: "characters/boy.glb" })!, /speedVariable/);
  assert.match(validateRuntimeCharacter(
    { speedVariable: "vars..points" })!, /speedVariable/);
  assert.match(validateRuntimeCharacter({ walkSpeed: 99 })!,
    /walkSpeed/);
  assert.match(validateRuntimeCharacter({ gravity: -22 })!, /gravity/);
  assert.match(validateRuntimeCharacter(
    { maxHealth: 100, health: 101 })!, /health/);
  assert.match(validateRuntimeCharacter({ autoJump: "yes" })!,
    /autoJump/);
  assert.match(validateRuntimeCharacter({ speedRule: {
    variable: "speedPoints", perPoint: 0.05 } })!, /maxSpeed/);
  assert.match(validateRuntimeCharacter(
    { model: "characters/boy.glb" })!, /character\.model/);
});
