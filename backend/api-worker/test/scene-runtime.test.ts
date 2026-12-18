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
