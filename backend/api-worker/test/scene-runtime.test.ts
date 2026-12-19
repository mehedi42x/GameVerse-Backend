import { test } from "node:test";
import assert from "node:assert/strict";
import {
  validateScene, validateSceneRuntime, validateDeployManifest,
  declaredLobbyCapacity,
} from "../src/index.ts";

// scene.runtime: generic declarative game program (OS-like runtime).
// Entities/inputActions/HUD declarations are game data; the protected
// Boy/Girl player and engine controls can never be overridden.

const baseScene = {
  format: "3d", version: 4,
  spawn: { x: 0, y: 11, z: -2 },
  platforms: [{ x: 0, y: 9.4, z: 0, w: 30, d: 40, h: 1.2, color: "#16a34a" }],
  checkpoints: [], voidY: -20,
  rules: { winCondition: "collect_all", lives: 3, timerSec: 0 },
};

const goodRuntime = {
  version: 1, enabled: true,
  capabilities: ["entities", "quests", "vehicles", "projectiles"],
  variables: { score: 0, gateOpen: false, wave: 1 },
  formulas: { damage: "10 + wave * 2", lowHealth: "player.health < 25" },
  player: {
    health: { current: 100, max: 100, regen: 1 },
    stamina: 50,
    inventory: [{ id: "key", count: 1 }],
    currencies: { coins: 25 },
    tags: ["hero"],
  },
  entities: [
    { id: "guide", name: "Guide", tags: ["npc", "quest"],
      transform: { position: { x: 2, y: 10, z: 4 }, rotation: { x: 0, y: 90, z: 0 } },
      components: {
        render: { model: "assets/guide.glb", texture: "assets/guide.png" },
        animation: { clip: "wave", speed: 1.2, loop: true },
        ai: { mode: "patrol", speed: 2.5, vision: 18 },
        health: { current: 80, max: 80 },
        network: { replicate: ["position", "health"], authority: "server" },
        save: { enabled: true, fields: ["health"] },
      } },
    { id: "guard", name: "Guard", tags: ["enemy"],
      transform: { x: -4, y: 10, z: 8 },
      components: {
        render: { model: "assets/guard.glb" },
        physics: { solid: true, mass: 70, gravity: -18, gravityScale: 1 },
        ai: { mode: "chase", movement: "patrol", speed: 3.4, jumpPower: 6 },
        combat: { damage: 12, range: 2.2, cooldown: 1.1 },
        animation: { clip: "run", speed: 1.6 },
        inventory: { items: ["potion"] },
        economy: { lootCurrency: "coins", lootAmount: 5 },
        audio: { hit: "assets/hit.ogg" },
        vfx: { hit: "spark" },
      } },
    { id: "cart", name: "Cart", tags: ["vehicle"],
      transform: { position: [6, 10, 2], scale: { x: 1, y: 1, z: 1 } },
      components: {
        render: { model: "assets/cart.glb" },
        physics: { solid: true, mass: 240 },
        vehicle: { seats: 4, speed: 14, controller: "wheeled" },
        animation: { clip: "idle", speed: 0.5 },
      } },
  ],
  prefabs: {
    arrow: { name: "Arrow", tags: ["projectile"],
      components: {
        render: { model: "assets/arrow.glb" },
        physics: { trigger: true, gravity: -9.8, speed: 28 },
        combat: { damage: 8 },
        animation: { clip: "spin", speed: 720 },
      } },
  },
  zones: [
    { id: "village", name: "Village", tags: ["safe"],
      transform: { position: { x: 0, y: 10, z: 0 } }, radius: 24 },
  ],
  terrain: {
    heightfield: { width: 3, depth: 3, cellSize: 4,
      heights: [[0, 0.2, 0], [0.1, 0.4, 0.1], [0, 0.2, 0]] },
    streaming: { enabled: true, cellSize: 32, loadRadius: 262,
      unloadRadius: 326, maxCells: 512 },
  },
  inputActions: [
    { id: "interact", control: "context", trigger: "pressed",
      when: "nearEntity('guide')", label: "Talk", icon: "chat",
      do: [{ op: "dialogue", dialogue: "guide-talk" },
        { op: "questStart", quest: "first-steps" }] },
    { id: "jump-cheer", control: "jump", trigger: "pressed",
      do: [{ op: "emit", event: "jumped" }, { op: "score", amount: 1 }] },
    { id: "sit-rest", control: "sit", trigger: "held",
      do: [{ op: "heal", target: "player", amount: 1 }] },
    { id: "lie-rest", control: "lie", trigger: "pressed",
      do: [{ op: "message", text: "Resting" }] },
    { id: "run-dust", control: "run", trigger: "held",
      do: [{ op: "vfx", name: "dust" }] },
    { id: "steer", control: "joystick", trigger: "axis",
      do: [{ op: "emit", event: "steer" }] },
    { id: "look", control: "camera", trigger: "axis",
      do: [{ op: "hud", element: "compass" }] },
  ],
  hud: { elements: [
    { id: "health", kind: "bar", label: "Health",
      value: "player.health", max: 100, anchor: "top-left",
      visibleWhen: "player.health > 0" },
    { id: "coins", kind: "counter", label: "Coins",
      value: "currencies.coins", anchor: "top-right", icon: "coin" },
    { id: "quest", kind: "chip", label: "First Steps", anchor: "top-center" },
    { id: "hint", kind: "text", label: "Talk to the guide",
      anchor: "bottom-center" },
  ] },
  quests: [
    { id: "first-steps", title: "First Steps",
      description: "Talk to the guide, then reach the gate.",
      objectives: [{ id: "talk", label: "Talk to the guide", target: 1 }],
      rewards: [{ op: "give", item: "potion", count: 1 },
        { op: "score", amount: 50 }] },
  ],
  dialogues: [
    { id: "guide-talk", title: "Guide",
      nodes: [
        { id: "start", speaker: "Guide", text: "Welcome, traveller.",
          choices: [{ label: "Start quest", next: "accept",
            do: [{ op: "questAdvance", quest: "first-steps" }] }] },
        { id: "accept", speaker: "Guide", text: "Good luck out there." },
      ] },
  ],
  economy: {
    currencies: [{ id: "coins", name: "Coins", symbol: "C", starting: 25 }],
    items: [{ id: "potion", name: "Potion", price: 10 },
      { id: "key", name: "Key", price: 0 }],
    shops: [{ id: "village-shop", name: "Village Shop", currency: "coins",
      items: ["potion"] }],
  },
  events: {
    onStart: [{ op: "message", text: "Welcome!" },
      { op: "set", path: "variables.wave", value: 1 },
      { op: "save" }],
    onUpdate: [{ op: "if", condition: "player.health < 25",
      then: [{ op: "hud", element: "health" }],
      else: [{ op: "toggle", path: "variables.gateOpen" }] }],
    onEnterZone: [{ op: "spawn", prefab: "arrow",
        position: { x: 0, y: 12, z: 0 } },
      { op: "projectile", prefab: "arrow", speed: 28 },
      { op: "animation", target: "guard", clip: "alert" },
      { op: "setVelocity", target: "cart", velocity: { x: 2, y: 0, z: 0 } },
      { op: "applyForce", target: "cart", force: { x: 0, y: 10, z: 0 } },
      { op: "setComponent", target: "guard", component: "ai",
        value: { mode: "chase" } },
      { op: "vehicleEnter", vehicle: "cart" },
      { op: "vehicleExit" },
      { op: "buy", shop: "village-shop", item: "potion", price: 10 },
      { op: "sell", shop: "village-shop", item: "key", price: 2 },
      { op: "give", target: "player", item: "potion", count: 1 },
      { op: "take", target: "player", item: "key", count: 1 },
      { op: "damage", target: "guard", amount: "formulas.damage" },
      { op: "heal", target: "player", amount: 5 },
      { op: "teleport", target: "player", position: { x: 0, y: 11, z: 0 } },
      { op: "sound", name: "chime" },
      { op: "wait", seconds: 0.5 },
      { op: "despawn", target: "arrow-1" },
      { op: "add", path: "player.health", amount: 1 },
      { op: "multiply", path: "variables.score", value: 2 },
      { op: "clamp", path: "player.health", min: 0, max: 100 },
      { op: "questComplete", quest: "first-steps" },
      { op: "win" }, { op: "lose" }],
  },
  multiplayer: { enabled: true, maxPlayers: 12, authority: "server",
    replicate: ["entities", "player.health"], tickRate: 20,
    interestRadius: 120 },
  save: { enabled: true, version: 1,
    include: ["player", "variables", "quests", "entities"] },
};

const withRuntime = (runtime: unknown) => ({ ...baseScene, runtime });
const clone = (v: unknown) => JSON.parse(JSON.stringify(v)) as any;

test("runtime: full generic program validates (scene + exported helper)", () => {
  assert.equal(validateScene(withRuntime(goodRuntime)), null);
  assert.equal(validateSceneRuntime(goodRuntime), null);
  assert.equal(validateSceneRuntime(withRuntime(goodRuntime)), null);
  assert.equal(validateSceneRuntime(undefined), null);
  assert.equal(validateSceneRuntime(null), null);
  // Minimal runtime and disabled runtime are fine.
  assert.equal(validateScene(withRuntime({ version: 1 })), null);
  assert.equal(validateScene(withRuntime(
    { version: 1, enabled: false })), null);
});

test("runtime: player may declare state only, never protected overrides", () => {
  for (const key of ["speed", "walkSpeed", "movement", "jump",
    "jumpPower", "gravity", "model", "rig", "animation", "controller",
    "character", "boy", "girl", "avatar"]) {
    const rt = clone(goodRuntime);
    rt.player[key] = 99;
    assert.match(validateScene(withRuntime(rt))!, /protected/, key);
  }
  const rt = clone(goodRuntime);
  rt.player.level = 3;
  assert.match(validateScene(withRuntime(rt))!, /runtime\.player\.level/);
});

test("runtime: top-level controls/hud/input/buttons/joystick/camera rejected", () => {
  for (const key of ["controls", "hud", "input", "buttons", "joystick",
    "camera"]) {
    assert.match(validateScene({ ...baseScene, [key]: {} })!,
      /engine-controlled/, `scene.${key}`);
  }
  for (const key of ["controls", "input", "buttons", "joystick",
    "camera", "control"]) {
    const rt = clone(goodRuntime);
    rt[key] = {};
    assert.match(validateScene(withRuntime(rt))!,
      /engine-controlled|not part of the runtime schema/, `runtime.${key}`);
  }
  // HUD element / input action smuggling control overrides.
  const hudBad = clone(goodRuntime);
  hudBad.hud.elements[0].button = { visible: false };
  assert.match(validateScene(withRuntime(hudBad))!,
    /engine-controlled|HUD element schema/);
  const inputBad = clone(goodRuntime);
  inputBad.inputActions[0].jumpButton = { visible: false };
  assert.match(validateScene(withRuntime(inputBad))!,
    /engine-controlled|input action schema/);
  // Manifest gets no runtime exemption.
  assert.match(validateDeployManifest(
    { runtime: { hud: { elements: [] } } }, "Game")!, /engine-controlled/);
});

test("runtime: player-identified entity gets no overrides", () => {
  for (const ident of [{ id: "player" }, { id: "hero", tags: ["player"] },
    { id: "boy" }, { id: "hero", name: "Girl" }]) {
    const rt = clone(goodRuntime);
    rt.entities = [{ name: "Hero", tags: [], ...ident,
      components: { animation: { clip: "run", speed: 2 },
        render: { model: "assets/custom.glb" } } }];
    assert.match(validateScene(withRuntime(rt))!, /protected/,
      JSON.stringify(ident));
  }
  // Character-identity keys anywhere in runtime stay rejected.
  const rt = clone(goodRuntime);
  rt.entities[0].components.render.character = "robot";
  assert.match(validateScene(withRuntime(rt))!, /protected/);
  // Protected asset paths cannot be replaced by an entity render model.
  const rt2 = clone(goodRuntime);
  rt2.entities[0].components.render.model = "characters/boy.glb";
  assert.match(validateScene(withRuntime(rt2))!, /protected/);
});

test("runtime: instructions cannot drive the protected character", () => {
  const bad: unknown[][] = [
    [{ op: "set", path: "player.speed", value: 99 }],
    [{ op: "add", path: "player.jumpPower", amount: 5 }],
    [{ op: "set", target: "player", field: "movement", value: "fly" }],
    [{ op: "animation", target: "player", clip: "dance" }],
    [{ op: "setVelocity", target: "boy", velocity: { x: 9, y: 0, z: 0 } }],
    [{ op: "set", target: "player.speed", value: 99 }],
    [{ op: "setComponent", target: "player", component: "animation",
      value: { clip: "x" } }],
    [{ op: "set", variable: "playerSpeed", value: 99 }],
  ];
  for (const handler of bad) {
    const rt = clone(goodRuntime);
    rt.events = { onStart: handler };
    assert.match(validateScene(withRuntime(rt))!, /protected/,
      JSON.stringify(handler));
  }
  // Player state instructions stay allowed.
  const rt = clone(goodRuntime);
  rt.events = { onStart: [
    { op: "set", path: "player.health", value: 50 },
    { op: "damage", target: "player", amount: 5 },
    // Knockback impulse is a game mechanic, not a movement override.
    { op: "applyForce", target: "player", force: [0, 2.2, -4] },
    { op: "add", target: "player.currencies.coins", value: 5 },
    { op: "animation", target: "guard", clip: "alert" },
  ] };
  assert.equal(validateScene(withRuntime(rt)), null);
});

test("runtime: schema bounds (version, ids, enums, caps, strings)", () => {
  const bad = (mutate: (rt: any) => void, re: RegExp, label: string) => {
    const rt = clone(goodRuntime);
    mutate(rt);
    assert.match(validateScene(withRuntime(rt))!, re, label);
  };
  bad((rt) => { rt.version = 2; }, /runtime\.version must be 1/, "version");
  bad((rt) => { rt.enabled = "yes"; }, /runtime\.enabled/, "enabled");
  bad((rt) => { rt.genre = "rpg"; }, /runtime\.genre/, "unknown top key");
  bad((rt) => { rt.capabilities = ["ok", "ok"]; }, /duplicated/, "cap dup");
  bad((rt) => { rt.capabilities = ["<script>"]; }, /capabilities\[0\]/, "cap html");
  bad((rt) => { rt.formulas.bad = "<script>alert(1)</script>"; },
    /formulas\.bad/, "formula html");
  bad((rt) => { rt.variables.note = "hi <b>there</b>"; },
    /no HTML/, "variable html");
  bad((rt) => { rt.variables.big = Infinity; }, /finite/, "non-finite");
  bad((rt) => { rt.entities.push(clone(rt.entities[0])); },
    /duplicated/, "entity dup");
  bad((rt) => { delete rt.entities[0].id; }, /entities\[0\]\.id/, "entity id");
  bad((rt) => { rt.entities[0].speed = 5; }, /entity schema/, "entity extra");
  bad((rt) => { rt.entities[0].components.wings = {}; },
    /not a runtime component/, "component");
  bad((rt) => { rt.entities[0].components.animation.speed = 99999; },
    /entity speed/, "entity speed cap");
  bad((rt) => { rt.inputActions[0].control = "keyboard"; },
    /inputActions\[0\]\.control/, "control enum");
  bad((rt) => { rt.inputActions[0].trigger = "double"; },
    /inputActions\[0\]\.trigger/, "trigger enum");
  bad((rt) => { rt.inputActions.push(clone(rt.inputActions[0])); },
    /duplicated/, "input dup");
  bad((rt) => { rt.hud.elements[0].kind = "widget"; },
    /hud\.elements\[0\]\.kind/, "hud kind");
  bad((rt) => { rt.quests.push(clone(rt.quests[0])); },
    /duplicated/, "quest dup");
  bad((rt) => { rt.dialogues[0].nodes.push(clone(rt.dialogues[0].nodes[0])); },
    /duplicated/, "dialogue node dup");
  bad((rt) => { rt.events.onStart = [{ op: "explode" }]; },
    /events\.onStart\[0\]\.op/, "unknown op");
  bad((rt) => { rt.events.start = []; }, /events\.start/, "event name");
  bad((rt) => { rt.events.onStart = ["message"]; },
    /instruction object/, "event entry");
  bad((rt) => { rt.multiplayer.maxPlayers = 51; },
    /multiplayer\.maxPlayers/, "maxPlayers 51");
  bad((rt) => { rt.multiplayer.maxPlayers = 0; },
    /multiplayer\.maxPlayers/, "maxPlayers 0");
  bad((rt) => { rt.multiplayer.tickRate = 500; },
    /multiplayer\.tickRate/, "tickRate");
  bad((rt) => { rt.multiplayer.authority = "anyone"; },
    /multiplayer\.authority/, "authority");
  bad((rt) => { rt.terrain.heightfield.heights = [[0, NaN]]; },
    /heightfield/, "heightfield NaN");
  bad((rt) => {
    rt.terrain.heightfield.heights =
      Array.from({ length: 513 }, () => [0]);
  }, /heightfield/, "heightfield rows");
  bad((rt) => { rt.terrain.streaming.loadRadius = -5; },
    /streaming\.loadRadius/, "streaming radius");
  bad((rt) => { rt.economy.currencies.push({ id: "gv", name: "GV" }); },
    /GV Coin/, "gv mint");
  bad((rt) => { rt.save.version = 0; }, /save\.version/, "save version");
  bad((rt) => { rt.zones.push(clone(rt.zones[0])); },
    /duplicated/, "zone dup");
  // Deep nesting is capped.
  let deep: any = { leaf: 1 };
  for (let i = 0; i < 24; i++) deep = { nest: deep };
  bad((rt) => { rt.variables.deep = deep; }, /nested too deeply/, "depth");
  // Entity count cap.
  bad((rt) => {
    rt.entities = Array.from({ length: 2001 },
      (_, i) => ({ id: `e-${i}` }));
  }, /entities must be an array of at most 2000/, "entity cap");
});

test("runtime: handler-list events, save extras, declared win condition", () => {
  const rt = clone(goodRuntime);
  rt.events = [
    { id: "welcome", on: "start", once: true,
      do: [{ op: "message", text: "Hi" }] },
    { id: "lap", on: "custom", name: "lapDone",
      when: "vars.lap > 1 && player.health < player.healthMax",
      do: [{ op: "if", when: "vars.best == 0 || vars.last < vars.best",
        then: [{ op: "score", amount: 10 }] }] },
  ];
  rt.save = { enabled: true, slot: "cloud", version: 1,
    fields: ["vars.score", "player.health"], autosave: true,
    autosaveSec: 60, offlineProgress: { enabled: true, capSec: 3600 } };
  rt.multiplayer.proximityVoice = true;
  rt.prefabs.arrow.lifetimeSec = 2.5;
  assert.equal(validateScene({ ...baseScene,
    rules: { winCondition: "laps", fallRespawn: "spawn" },
    runtime: rt }), null);
  // Without a runtime program the legacy win-condition enum still holds.
  assert.match(validateScene({ ...baseScene,
    rules: { winCondition: "laps" } })!, /winCondition must be one of/);
  const dup = clone(rt);
  dup.events.push(clone(dup.events[0]));
  assert.match(validateScene(withRuntime(dup))!, /duplicated/);
});

test("runtime: declaredLobbyCapacity reads runtime before growGrid/manifest", () => {
  const scene = JSON.stringify({
    runtime: { version: 1, multiplayer: { enabled: true, maxPlayers: 12 } },
    systems: { growGrid: { multiplayer: { maxPlayers: 6 } } },
  });
  assert.equal(declaredLobbyCapacity(scene,
    JSON.stringify({ maxPlayers: 20 })), 12);
  // GrowGrid preserved when no runtime declaration.
  assert.equal(declaredLobbyCapacity(JSON.stringify({
    systems: { growGrid: { multiplayer: { maxPlayers: 6 } } },
  }), JSON.stringify({ maxPlayers: 20 })), 6);
  // Invalid runtime value falls through to growGrid, then manifest.
  assert.equal(declaredLobbyCapacity(JSON.stringify({
    runtime: { multiplayer: { maxPlayers: "12" } },
    systems: { growGrid: { multiplayer: { maxPlayers: 6 } } },
  }), null), 6);
  assert.equal(declaredLobbyCapacity(JSON.stringify({
    runtime: { multiplayer: { maxPlayers: 999 } },
  }), null), 50); // clamped to platform cap
  assert.equal(declaredLobbyCapacity(JSON.stringify({
    runtime: { multiplayer: { maxPlayers: 1 } },
  }), JSON.stringify({ maxPlayers: 20 })), 1); // solo lobby, developer choice
});

test("runtime: character design/animations + actionButtons validate, preserve, bounds", async () => {
  const { normalizeSceneSystems } = await import("../src/index.ts");
  const part = { shape: "box", x: 0, y: 1, z: 0, sx: 0.5, sy: 0.5,
    sz: 0.5, color: "#112233", texture: "none", pitch: 0, seg: 8,
    shade: 1 };
  const rt = clone(goodRuntime);
  rt.character = {
    walkSpeed: 5, sprintSpeed: 7, scale: 1.1,
    design: { tint: "#ff8800", parts: [part,
      { shape: "sphere", color: "$accent", texture: "metal" }] },
    animations: {
      dance: { speed: 1.5, bob: 0.1, lean: 10, spin: 90, duration: 2 },
      wave: { speed: 0.25, bob: 0, lean: -45 },
      cheer: { speed: 3, bob: 0.3, lean: 45 },
    },
  };
  rt.actionButtons = [
    { id: "context-btn", label: "STEAL", action: "contextual",
      key: "E", anchor: "bottom-right" },
  ];
  assert.equal(validateScene(withRuntime(rt)), null);
  assert.equal(validateSceneRuntime(rt), null);
  // Preserved exactly through storage normalization (deploy stores
  // normalizeSceneSystems(scene) JSON; manifest carries no copy).
  const stored = normalizeSceneSystems(withRuntime(clone(rt)));
  assert.deepEqual((stored as any).runtime.character, rt.character);
  assert.deepEqual((stored as any).runtime.actionButtons, rt.actionButtons);

  const bad = (mutate: (r: any) => void, re: RegExp, label: string) => {
    const r = clone(rt);
    mutate(r);
    assert.match(validateScene(withRuntime(r))!, re, label);
  };
  // Design bounds/schema.
  bad((r) => { r.character.design.tint = "orange"; }, /design\.tint/, "tint");
  bad((r) => { r.character.design.tint = "#ff88"; }, /design\.tint/, "tint short");
  bad((r) => { r.character.design.parts =
    Array.from({ length: 65 }, () => clone(part)); }, /at most 64 parts/, "parts cap");
  bad((r) => { r.character.design.parts[0].shape = "torus"; },
    /parts\[0\]\.shape/, "shape");
  bad((r) => { r.character.design.parts[0].x = 101; }, /parts\[0\]\.x/, "x bound");
  bad((r) => { r.character.design.parts[0].seg = 33; }, /parts\[0\]\.seg/, "seg");
  bad((r) => { r.character.design.parts[0].color = "red"; },
    /parts\[0\]\.color/, "color");
  bad((r) => { r.character.design.parts[0].texture = "characters/boy.glb"; },
    /protected|parts\[0\]\.texture/, "protected texture path");
  bad((r) => { r.character.design.model = "assets/robot.glb"; },
    /design\.model/, "design model smuggle");
  bad((r) => { r.character.model = "assets/robot.glb"; },
    /character\.model/, "character model smuggle");
  bad((r) => { r.character.movement = "fly"; }, /character\.movement/, "movement");
  bad((r) => { r.character.jumpPower = 99; }, /character\.jumpPower/, "jump");
  // Animation bounds (speed .25-3, bob 0-.3, lean -45..45).
  bad((r) => { r.character.animations.dance.speed = 3.1; },
    /animations\.dance\.speed/, "speed hi");
  bad((r) => { r.character.animations.dance.speed = 0.1; },
    /animations\.dance\.speed/, "speed lo");
  bad((r) => { r.character.animations.dance.bob = 0.31; },
    /animations\.dance\.bob/, "bob");
  bad((r) => { r.character.animations.dance.lean = 46; },
    /animations\.dance\.lean/, "lean");
  bad((r) => { r.character.animations.dance.spin = 99999; },
    /animations\.dance\.spin/, "spin");
  bad((r) => { r.character.animations.dance.duration = -1; },
    /animations\.dance\.duration/, "duration");
  bad((r) => { r.character.animations.dance.model = "x.glb"; },
    /animations\.dance\.model/, "anim extra key");
  bad((r) => { r.character.animations = Object.fromEntries(
    Array.from({ length: 65 }, (_, i) => [`a${i}`, {}])); },
    /at most 64 (animations|fields)/, "anim cap");
  // Action buttons: protected default ids + schema/bounds.
  for (const id of ["jump", "run", "sit", "lie", "context", "joystick",
    "camera", "chat", "mic", "speaker", "settings", "exit",
    "Jump", "SETTINGS"]) {
    bad((r) => { r.actionButtons = [{ id }]; },
      /protected default button/, `protected id ${id}`);
  }
  bad((r) => { r.actionButtons.push(clone(r.actionButtons[0])); },
    /at most 1 buttons/, "one contextual button only");
  bad((r) => { r.actionButtons[0].controls = {}; },
    /engine-controlled|action button schema/, "button controls smuggle");
  bad((r) => { r.actionButtons[0].icon = "characters/boy.glb"; },
    /protected|actionButtons\[0\]\.icon/, "protected icon path");
  bad((r) => { r.actionButtons[0].label = "<b>Dance</b>"; },
    /actionButtons\[0\]\.label|no HTML/, "label html");
  // No exemption outside scene.runtime: manifest + scene top level.
  assert.match(validateDeployManifest(
    { character: { design: { tint: "#ff8800" } } }, "Game")!, /protected/);
  assert.match(validateDeployManifest(
    { actionButtons: [{ id: "dance", animation: "dance" }] }, "Game")!,
    /protected/);
  assert.match(validateScene({ ...baseScene,
    character: { design: { tint: "#ff8800" } } })!, /protected/);
});

test("runtime: Egg-style character tuning + dynamic speed rule", async () => {
  const { normalizeSceneSystems } = await import("../src/index.ts");
  // Egg Heist style: speed training points raise walk speed, capped.
  const eggRuntime = {
    version: 1, enabled: true,
    variables: { speedPoints: 0, eggs: 0 },
    character: {
      walkSpeed: 4.2, sprintSpeed: 6.5, scale: 1,
      jumpHeight: 1.4, jumpPower: 8, useJumpPower: false,
      gravity: 22, maxHealth: 150, health: 150,
      autoJump: false, canSit: true, canProne: false,
      speedRule: { variable: "speedPoints", perPoint: 0.05,
        maxSpeed: 18, appliesTo: "walk" },
      design: { tint: "#ffd166" },
      animations: { carry: { speed: 1.2, bob: 0.05 } },
    },
  };
  assert.equal(validateScene(withRuntime(eggRuntime)), null);
  assert.equal(validateSceneRuntime(eggRuntime), null);
  const stored = normalizeSceneSystems(withRuntime(clone(eggRuntime)));
  assert.deepEqual((stored as any).runtime.character,
    eggRuntime.character);
  // Boundary values are accepted.
  for (const character of [
    { walkSpeed: 0 }, { walkSpeed: 50 }, { sprintSpeed: 0 },
    { sprintSpeed: 50 },
    { scale: 0.5 }, { scale: 2.5 }, { jumpHeight: 0 },
    { jumpHeight: 10 }, { jumpPower: 0 }, { jumpPower: 30 },
    { gravity: 0 }, { gravity: 100 }, { maxHealth: 1, health: 0 },
    { maxHealth: 1000000, health: 1000000 },
    { healthRegenPerSec: -1000 }, { healthRegenPerSec: 1000 },
    { speedVariable: "points", speedPerPoint: -10,
      maxWalkSpeed: 0 },
    { speedVariable: "vars.points", speedPerPoint: 10,
      maxWalkSpeed: 50 },
    { autoJump: true, canSit: false, canProne: true },
    { speedRule: { variable: "speedPoints", perPoint: 5,
      baseSpeed: 0.5, maxSpeed: 50, appliesTo: "both" } },
    { sprintSpeed: 9, speedRule: { variable: "speedPoints",
      perPoint: 0.1, maxSpeed: 9, appliesTo: "sprint" } },
  ]) {
    assert.equal(validateScene(withRuntime(
      { version: 1, variables: { speedPoints: 0 }, character })),
      null, JSON.stringify(character));
  }

  const bad = (mutate: (r: any) => void, re: RegExp, label: string) => {
    const r = clone(eggRuntime);
    mutate(r);
    assert.match(validateScene(withRuntime(r))!, re, label);
  };
  // Every numeric field is bounded on both sides + type-checked.
  const outOfRange: [string, unknown][] = [
    ["walkSpeed", -0.01], ["walkSpeed", 50.01], ["walkSpeed", "fast"],
    ["sprintSpeed", -0.01], ["sprintSpeed", 50.01],
    ["scale", 0.49], ["scale", 2.51],
    ["jumpHeight", -0.1], ["jumpHeight", 10.01],
    ["jumpPower", -1], ["jumpPower", 30.01], ["jumpPower", 99],
    ["gravity", -22], ["gravity", 100.01],
    ["maxHealth", 0], ["maxHealth", 1000001],
    ["health", -1], ["health", 1000001],
    ["healthRegenPerSec", -1001], ["healthRegenPerSec", 1001],
    ["speedPerPoint", -10.01], ["speedPerPoint", 10.01],
    ["maxWalkSpeed", -1], ["maxWalkSpeed", 50.01],
    ["speedVariable", "characters/boy.glb"],
    ["speedVariable", ""], ["speedVariable", 42],
  ];
  for (const [field, value] of outOfRange) {
    bad((r) => { r.character[field] = value; },
      new RegExp(`character\\.${field}`), `${field}=${String(value)}`);
  }
  bad((r) => { r.character.health = 151; }, /health must be <=/,
    "health above maxHealth");
  for (const field of ["useJumpPower", "autoJump", "canSit", "canProne"]) {
    bad((r) => { r.character[field] = "yes"; },
      new RegExp(`character\\.${field} must be a boolean`), field);
  }
  // Dynamic speed rule: bounded, capped, plain variable name only.
  bad((r) => { delete r.character.speedRule.maxSpeed; },
    /speedRule\.maxSpeed is required/, "uncapped speed rule");
  bad((r) => { r.character.speedRule.perPoint = 0; },
    /speedRule\.perPoint/, "perPoint zero");
  bad((r) => { r.character.speedRule.perPoint = 5.01; },
    /speedRule\.perPoint/, "perPoint hi");
  bad((r) => { r.character.speedRule.perPoint = -0.05; },
    /speedRule\.perPoint/, "perPoint negative");
  bad((r) => { r.character.speedRule.maxSpeed = 50.01; },
    /speedRule\.maxSpeed/, "maxSpeed hi");
  bad((r) => { r.character.speedRule.maxSpeed = 4; },
    /maxSpeed must be >=/, "maxSpeed below base");
  bad((r) => { r.character.speedRule.baseSpeed = 19;
    r.character.speedRule.maxSpeed = 18; },
    /maxSpeed must be >=/, "maxSpeed below declared base");
  bad((r) => { r.character.speedRule.variable = "characters/boy.glb"; },
    /speedRule\.variable/, "protected path as variable");
  bad((r) => { r.character.speedRule.variable = "variables.speedPoints"; },
    /speedRule\.variable/, "dotted variable path");
  bad((r) => { r.character.speedRule.appliesTo = "fly"; },
    /speedRule\.appliesTo/, "appliesTo enum");
  bad((r) => { r.character.speedRule.formula = "speedPoints * 99"; },
    /speedRule\.formula/, "speedRule extra key");
  // Audit protection remains: model/rig/movement/controls/paths and
  // unknown keys can never ride along inside character.
  for (const key of ["model", "rig", "movement", "controller",
    "avatar", "boy", "girl", "controls", "hud", "camera",
    "speed", "runSpeed", "jumpVelocity", "gravityScale"]) {
    bad((r) => { r.character[key] = "characters/boy.glb"; },
      new RegExp(`character\\.${key}|protected|engine-controlled`), key);
  }
  // No exemption outside scene.runtime.character.
  assert.match(validateScene({ ...baseScene,
    character: { walkSpeed: 5 } })!, /protected/);
  assert.match(validateDeployManifest(
    { runtime: { character: { walkSpeed: 5 } } }, "Game")!,
    /protected/);
  const playerBad = clone(eggRuntime) as any;
  playerBad.player = { jumpPower: 8 };
  assert.match(validateScene(withRuntime(playerBad))!, /protected/);
});

test("runtime ownerPlots/trainingStations: bounded generic declarations", () => {
  const plot = { id: "owner-plot-0", slot: 0,
    board: { x: -5.7, y: 2.6, z: -19.6 },
    center: { x: -19.5, y: 0, z: -24 }, radius: 15.5,
    spawn: { x: -19.5, y: 1, z: -24 },
    label: "{owner}'s Base", emptyLabel: "Empty Base" };
  const station = { id: "training-0", slot: 0,
    point: { x: -7.4, y: 0.6, z: -24 }, radius: 1.6,
    variable: "speedPoints", gainPerSec: 2, baseVisualSpeed: 4.2,
    visualSpeedPerPoint: 0.02, maxVisualSpeed: 18, facingYawDeg: 180,
    movingParts: [
      { id: "land0-belt-1", kind: "belt", x: -7.4, y: 0.7, z: -24,
        sx: 1.8, sy: 0.06, sz: 0.34, color: "#e5e7eb", axis: "z",
        range: 4.2, phase: 0 },
      { id: "land0-wheel-front", kind: "wheel", x: -7.4, y: 0.45,
        z: -26.1, radius: 0.35, color: "#ef4444", axis: "x", spokes: 6 },
    ] };
  const ok = { version: 1, variables: { speedPoints: 0 },
    ownerPlots: [plot], trainingStations: [station] };
  assert.equal(validateSceneRuntime(ok), null);
  assert.equal(validateScene({ ...baseScene, runtime: ok }), null);
  const bad = (mutate: (r: any) => void, re: RegExp, why: string) => {
    const r = JSON.parse(JSON.stringify(ok));
    mutate(r);
    assert.match(validateSceneRuntime(r)!, re, why);
  };
  bad((r) => { r.ownerPlots = Array.from({ length: 65 },
    (_, i) => ({ ...plot, id: `p-${i}` })); }, /ownerPlots.*64/, "plots cap");
  bad((r) => { r.trainingStations = Array.from({ length: 65 },
    (_, i) => ({ ...station, id: `s-${i}`, movingParts: [] })); },
    /trainingStations.*64/, "stations cap");
  bad((r) => { r.trainingStations[0].movingParts = Array.from(
    { length: 513 }, (_, i) => ({ id: `b-${i}`, kind: "belt" })); },
    /movingParts.*512/, "parts cap");
  bad((r) => { r.ownerPlots[0].slot = 50; }, /slot/, "slot range");
  bad((r) => { r.ownerPlots[0].label = "<b>{owner}</b>"; },
    /label/, "label html");
  bad((r) => { r.ownerPlots[0].board = { x: 0, y: 0 }; },
    /board\.z/, "board point");
  bad((r) => { r.ownerPlots[0].radius = -1; }, /radius/, "plot radius");
  bad((r) => { r.ownerPlots[0].owner = "Mehedi"; },
    /ownerPlots\[0\]\.owner/, "plot extra key");
  bad((r) => { r.trainingStations[0].gainPerSec = -2; },
    /gainPerSec/, "gain negative");
  bad((r) => { r.trainingStations[0].variable = "a/b"; },
    /variable/, "variable id");
  bad((r) => { r.trainingStations[0].facingYawDeg = 1e9; },
    /facingYawDeg/, "yaw bound");
  bad((r) => { r.trainingStations[0].movingParts[0].kind = "gear"; },
    /kind/, "part kind");
  bad((r) => { r.trainingStations[0].movingParts[0].color = "red"; },
    /color/, "part color");
  bad((r) => { r.trainingStations[0].movingParts[1].spokes = 65; },
    /spokes/, "spokes cap");
  bad((r) => { r.trainingStations[0].movingParts[1].id = "land0-belt-1"; },
    /duplicated/, "part id dup");
});

test("runtime ownerPlots board engraving fields bounded", () => {
  // board = centre of board front face; name engraved as 3D letters
  // oriented by boardYawDeg, fitted to boardWidth x boardHeight.
  const plot = { id: "owner-plot-0", slot: 0,
    board: { x: -5.7, y: 2.6, z: -19.6 }, boardYawDeg: 180,
    boardWidth: 6, boardHeight: 1.2,
    center: { x: -19.5, y: 0, z: -24 }, radius: 15.5,
    spawn: { x: -19.5, y: 1, z: -24 },
    label: "{owner}'s Base", emptyLabel: "Empty Base" };
  const ok = { version: 1, variables: {}, ownerPlots: [plot] };
  assert.equal(validateSceneRuntime(ok), null);
  assert.equal(validateScene({ ...baseScene, runtime: ok }), null);
  // Boundaries pass.
  for (const patch of [{ boardYawDeg: -36000 }, { boardYawDeg: 36000 },
      { boardWidth: 0 }, { boardWidth: 100 }, { boardHeight: 0 },
      { boardHeight: 100 }]) {
    assert.equal(validateSceneRuntime({ ...ok,
      ownerPlots: [{ ...plot, ...patch }] }), null, JSON.stringify(patch));
  }
  const bad = (patch: Record<string, unknown>, re: RegExp) =>
    assert.match(validateSceneRuntime({ ...ok,
      ownerPlots: [{ ...plot, ...patch }] })!, re);
  bad({ boardYawDeg: 36001 }, /boardYawDeg/);
  bad({ boardYawDeg: "180" }, /boardYawDeg/);
  bad({ boardWidth: -0.1 }, /boardWidth/);
  bad({ boardWidth: 100.1 }, /boardWidth/);
  bad({ boardHeight: -1 }, /boardHeight/);
  bad({ boardHeight: 101 }, /boardHeight/);
  bad({ boardDepth: 1 }, /ownerPlots\[0\]\.boardDepth/);
});
