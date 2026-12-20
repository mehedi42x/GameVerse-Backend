/**
 * GameVerse shared types and pure validation logic.
 * Used by the website, API Worker, engine, SDK and Android runtime so the
 * platform rules exist in exactly one place.
 */

export type CharacterType = "boy" | "girl";
export const CHARACTER_TYPES: readonly CharacterType[] = ["boy", "girl"];

export type CharacterState =
  | "idle" | "walk" | "run" | "jump" | "fall" | "land"
  | "crouch" | "swim" | "climb" | "death" | "respawn";

export type GameStatus = "draft" | "in_review" | "published" | "rejected" | "taken_down";
export type VersionStatus = "draft" | "processing" | "in_review" | "published" | "rejected" | "superseded";

export interface UserProfile {
  id: string;
  username: string;
  email: string;
  avatarUrl: string | null;
  characterType: CharacterType | null;
  developerEnabled: boolean;
  isAdmin: boolean;
  createdAt: string;
}

export interface GameSummary {
  id: string;
  developerId: string;
  developerUsername: string;
  title: string;
  description: string;
  category: string;
  thumbnailUrl: string | null;
  status: GameStatus;
  maxPlayers: number;
  currentVersion: string | null;
  playCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface GameManifest {
  formatVersion: 1;
  gameId: string;
  developerId: string;
  version: string;
  engineCompatibility: string;
  entryScene: string;
  maxPlayers: number;
  gameMode: string;
  permissions: string[];
  assets: string[];
}

export interface Vec3 { x: number; y: number; z: number }

export const PLATFORM = {
  maxPlayersPerRoom: 50,
  voiceHearingDistance: 20,
  voiceSubscribeDistance: 18,
  voiceUnsubscribeDistance: 22,
  maxChatMessageLength: 300,
  maxRunSpeed: 9, // game units / second, enforced server-side
  maxWalkSpeed: 5,
} as const;

/** Paths a developer package may never contain: protected character system. */
export const PROTECTED_PACKAGE_PATHS: readonly string[] = [
  "character/", "characters/", "engine/", "protected/",
  "boy.glb", "girl.glb", "character-controller", "animation-library",
];

export function isCharacterType(v: unknown): v is CharacterType {
  return v === "boy" || v === "girl";
}

const USERNAME_RE = /^[A-Za-z][A-Za-z0-9_]{2,19}$/;
export function validateUsername(v: unknown): string | null {
  if (typeof v !== "string" || !USERNAME_RE.test(v)) {
    return "Username must be 3-20 characters, start with a letter, and use only letters, numbers or _";
  }
  return null;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
export function validateEmail(v: unknown): string | null {
  if (typeof v !== "string" || v.length > 254 || !EMAIL_RE.test(v)) return "Enter a valid email address";
  return null;
}

export function validatePassword(v: unknown): string | null {
  if (typeof v !== "string" || v.length < 10 || v.length > 128) {
    return "Password must be 10-128 characters";
  }
  if (!/[a-z]/.test(v) || !/[A-Z]/.test(v) || !/[0-9]/.test(v)) {
    return "Password must include lowercase, uppercase and a number";
  }
  return null;
}

export function validateGameTitle(v: unknown): string | null {
  if (typeof v !== "string" || v.trim().length < 3 || v.trim().length > 60) {
    return "Title must be 3-60 characters";
  }
  return null;
}

export function validateChatMessage(v: unknown): string | null {
  if (typeof v !== "string") return "Message must be text";
  const t = v.trim();
  if (t.length === 0) return "Message is empty";
  if (t.length > PLATFORM.maxChatMessageLength) return `Message is over ${PLATFORM.maxChatMessageLength} characters`;
  return null;
}

/** Validate a game package manifest. Returns a list of problems (empty = valid). */
export function validateManifest(m: unknown): string[] {
  const problems: string[] = [];
  if (typeof m !== "object" || m === null) return ["Manifest must be an object"];
  const o = m as Record<string, unknown>;
  if (o.formatVersion !== 1) problems.push("formatVersion must be 1");
  for (const key of ["gameId", "developerId", "version", "engineCompatibility", "entryScene", "gameMode"]) {
    if (typeof o[key] !== "string" || (o[key] as string).length === 0) problems.push(`${key} is required`);
  }
  if (typeof o.maxPlayers !== "number" || o.maxPlayers < 1 || o.maxPlayers > PLATFORM.maxPlayersPerRoom) {
    problems.push(`maxPlayers must be 1-${PLATFORM.maxPlayersPerRoom}`);
  }
  if (!Array.isArray(o.permissions) || o.permissions.some((p) => typeof p !== "string")) {
    problems.push("permissions must be a string array");
  }
  if (!Array.isArray(o.assets) || o.assets.some((a) => typeof a !== "string")) {
    problems.push("assets must be a string array");
  } else {
    for (const asset of o.assets as string[]) {
      if (asset.includes("..") || asset.startsWith("/") || asset.includes("\\")) {
        problems.push(`Unsafe asset path: ${asset}`);
      }
      const lower = asset.toLowerCase();
      if (PROTECTED_PACKAGE_PATHS.some((p) => lower.includes(p))) {
        problems.push(`Protected platform asset may not be replaced: ${asset}`);
      }
    }
  }
  return problems;
}

export function distance(a: Vec3, b: Vec3): number {
  return Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z);
}

/**
 * Proximity voice volume for a listener/speaker distance.
 * 0-5 loud, 5-10 normal, 10-15 quiet, 15-20 very quiet, beyond 20 silent.
 */
export function proximityVolume(d: number): number {
  if (!Number.isFinite(d) || d > PLATFORM.voiceHearingDistance) return 0;
  if (d <= 5) return 1;
  if (d <= 10) return 0.7;
  if (d <= 15) return 0.4;
  return 0.15;
}

/** Subscription hysteresis: subscribe inside 18, unsubscribe beyond 22. */
export function shouldSubscribeVoice(d: number, currentlySubscribed: boolean): boolean {
  return currentlySubscribed
    ? d <= PLATFORM.voiceUnsubscribeDistance
    : d <= PLATFORM.voiceSubscribeDistance;
}

export interface MovementCheck {
  ok: boolean;
  reason?: "teleport" | "too_fast" | "invalid";
  speed: number;
}

/**
 * Server-authoritative movement validation. The server never trusts a
 * client-reported position: it checks the distance travelled against the
 * elapsed time and the protected character's maximum speed.
 */
export function validateMovement(
  from: Vec3, to: Vec3, elapsedSeconds: number, state: CharacterState,
): MovementCheck {
  const vals = [from.x, from.y, from.z, to.x, to.y, to.z, elapsedSeconds];
  if (vals.some((v) => !Number.isFinite(v)) || elapsedSeconds <= 0 || elapsedSeconds > 5) {
    return { ok: false, reason: "invalid", speed: 0 };
  }
  const horizontal = Math.hypot(to.x - from.x, to.z - from.z);
  const speed = horizontal / elapsedSeconds;
  const maxSpeed = state === "run" ? PLATFORM.maxRunSpeed : PLATFORM.maxWalkSpeed;
  // Small tolerance for network jitter / slope.
  if (speed > maxSpeed * 1.35) {
    return { ok: false, reason: speed > maxSpeed * 3 ? "teleport" : "too_fast", speed };
  }
  return { ok: true, speed };
}

const ALLOWED_TRANSITIONS: Record<CharacterState, readonly CharacterState[]> = {
  idle: ["walk", "run", "jump", "crouch", "swim", "climb", "death"],
  walk: ["idle", "run", "jump", "crouch", "fall", "swim", "climb", "death"],
  run: ["idle", "walk", "jump", "fall", "crouch", "swim", "death"],
  jump: ["fall", "land", "death"],
  fall: ["land", "swim", "death"],
  land: ["idle", "walk", "run", "crouch", "death"],
  crouch: ["idle", "walk", "death"],
  swim: ["idle", "walk", "fall", "death"],
  climb: ["idle", "fall", "jump", "death"],
  death: ["respawn"],
  respawn: ["idle"],
};

export function isValidCharacterTransition(from: CharacterState, to: CharacterState): boolean {
  return from === to || ALLOWED_TRANSITIONS[from].includes(to);
}

/**
 * Developer package declarations for the protected Boy/Girl character
 * and extra action buttons (scene.runtime.character and
 * scene.runtime.actionButtons). Roblox-style bounded tuning only:
 * walk/sprint speed, scale, jump height/power, gravity, health,
 * auto-jump / sit / prone toggles, a dynamic speed rule driven by a
 * declared runtime variable, plus declarative presentation (tint +
 * primitive parts overlaid by the generic renderer, bounded
 * animation tuning) and EXTRA buttons. Absent fields keep platform
 * defaults. The Boy/Girl model/rig and every default button stay
 * platform-controlled — protected paths (PROTECTED_PACKAGE_PATHS)
 * and protected default button ids are always rejected, and every
 * numeric field is range-bounded (CHARACTER_RANGES) so a package
 * can never declare an unbounded speed/health/jump.
 */
export const PROTECTED_ACTION_BUTTON_IDS: readonly string[] = [
  "jump", "run", "sit", "lie", "context", "joystick", "camera",
  "chat", "mic", "speaker", "settings", "exit",
];
export const CHARACTER_DESIGN_SHAPES = [
  "box", "sphere", "cone", "cylinder", "segment",
] as const;
export const CHARACTER_DESIGN_TEXTURES = [
  "none", "grass", "brick", "wood", "stone", "metal", "water",
  "lava", "checker",
] as const;
export const MAX_CHARACTER_DESIGN_PARTS = 64;
export const MAX_CHARACTER_ANIMATIONS = 64;
export const MAX_ACTION_BUTTONS = 1; // one contextual button (owner 2026-12-19)
/** Inclusive [min, max] bounds for character animation tuning. */
export const CHARACTER_ANIMATION_RANGES = {
  speed: [0.25, 3], bob: [0, 0.3], lean: [-45, 45],
  spin: [-1440, 1440], duration: [0, 600],
} as const;

export interface CharacterDesignPart {
  shape: (typeof CHARACTER_DESIGN_SHAPES)[number];
  x?: number; y?: number; z?: number;
  sx?: number; sy?: number; sz?: number;
  color?: string;
  texture?: (typeof CHARACTER_DESIGN_TEXTURES)[number];
  pitch?: number; seg?: number; shade?: number;
}
export interface CharacterDesign {
  tint?: string; // "#RRGGBB"
  parts?: CharacterDesignPart[]; // at most MAX_CHARACTER_DESIGN_PARTS
}
export interface CharacterAnimationDecl {
  speed?: number; bob?: number; lean?: number;
  spin?: number; duration?: number;
}
/** Inclusive [min, max] bounds for scene.runtime.character numbers.
 *  Units: speeds m/s, jumpHeight m, jumpPower initial vertical
 *  velocity m/s, gravity positive magnitude m/s^2 (platform
 *  default 22; the engine applies it downward). */
export const CHARACTER_RANGES = {
  walkSpeed: [0, 50], sprintSpeed: [0, 50], scale: [0.5, 2.5],
  jumpHeight: [0, 10], jumpPower: [0, 30], gravity: [0, 100],
  maxHealth: [1, 1000000], health: [0, 1000000],
  healthRegenPerSec: [-1000, 1000],
  // Flat dynamic-speed alias (see CharacterDecl.speedVariable).
  speedPerPoint: [-10, 10], maxWalkSpeed: [0, 50],
} as const;
/** Bounds for the dynamic speed rule (see CharacterSpeedRule). */
export const CHARACTER_SPEED_RULE_RANGES = {
  perPoint: [0, 5], baseSpeed: [0, 50], maxSpeed: [0, 50],
} as const;
export const CHARACTER_SPEED_RULE_APPLIES_TO =
  ["walk", "sprint", "both"] as const;
/**
 * Dynamic speed rule (Egg-style speed training): the engine sets
 *   speed = clamp(base + perPoint * max(0, variables[variable]),
 *                 base, maxSpeed)
 * where base is baseSpeed, else walkSpeed (sprintSpeed when
 * appliesTo is "sprint"), else the platform default (walk 4.2 /
 * sprint 6). maxSpeed is REQUIRED so progression is always bounded.
 * `variable` is a plain scene.runtime.variables key name (no path),
 * e.g. "speedPoints". appliesTo defaults to "walk"; sprint is never
 * slower than the effective walk speed. This canonical form wins
 * over the flat speedVariable/speedPerPoint/maxWalkSpeed alias when
 * both are declared.
 */
export interface CharacterSpeedRule {
  variable: string;
  perPoint: number; // > 0 and <= 5
  baseSpeed?: number;
  maxSpeed: number; // required, >= effective base
  appliesTo?: (typeof CHARACTER_SPEED_RULE_APPLIES_TO)[number];
}
/** scene.runtime.character — every field optional. */
export interface CharacterDecl {
  walkSpeed?: number; sprintSpeed?: number; scale?: number;
  jumpHeight?: number; jumpPower?: number;
  /** Roblox-style: true = jumpPower drives the jump, false/absent
   *  = jumpHeight does. Both may be declared. */
  useJumpPower?: boolean;
  gravity?: number;
  maxHealth?: number; health?: number; // health <= maxHealth
  /** HP per second, -1000..1000 (negative = drain; never revives). */
  healthRegenPerSec?: number;
  autoJump?: boolean; canSit?: boolean;
  /** Prone = the platform Lie pose/button. */
  canProne?: boolean;
  speedRule?: CharacterSpeedRule;
  /** Flat alias of speedRule (native form): live variable/formula/
   *  path value ("points", "vars.points",
   *  "player.currencies.coins") scales BOTH walk and sprint by
   *  speedPerPoint m/s per point, capped at maxWalkSpeed (default
   *  50) and floored at 0. Ignored when speedRule is declared. */
  speedVariable?: string;
  speedPerPoint?: number; // -10..10
  maxWalkSpeed?: number; // 0..50
  design?: CharacterDesign;
  animations?: Record<string, CharacterAnimationDecl>;
}
export interface ActionButtonDecl {
  id: string; // never a PROTECTED_ACTION_BUTTON_IDS entry
  label?: string; icon?: string; action?: string; key?: string;
  anchor?: string | { x?: number; y?: number };
  animation?: string;
}

const DECL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DECL_HEX6_RE = /^#[0-9a-fA-F]{6}$/;
const declRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const declNum = (v: unknown, lo: number, hi: number): boolean =>
  typeof v === "number" && Number.isFinite(v) && v >= lo && v <= hi;
const declStr = (v: unknown, max: number): boolean =>
  typeof v === "string" && v.length >= 1 && v.length <= max
  && !/[<>\u0000-\u001f\u007f]/.test(v);

/** Validate scene.runtime.character.design. Returns error or null. */
export function validateCharacterDesign(v: unknown): string | null {
  const at = "scene.runtime.character.design";
  if (v === undefined) return null;
  if (!declRecord(v)) return `${at} must be an object {tint, parts}`;
  for (const key of Object.keys(v)) {
    if (key !== "tint" && key !== "parts") {
      return `${at}.${key} is not part of the character design schema `
        + "(tint, parts); the Boy/Girl model and rig are platform-controlled";
    }
  }
  if (v.tint !== undefined
    && (typeof v.tint !== "string" || !DECL_HEX6_RE.test(v.tint))) {
    return `${at}.tint must be a "#RRGGBB" hex colour`;
  }
  if (v.parts !== undefined) {
    if (!Array.isArray(v.parts) || v.parts.length > MAX_CHARACTER_DESIGN_PARTS) {
      return `${at}.parts must be an array of at most ${MAX_CHARACTER_DESIGN_PARTS} parts`;
    }
    for (const [i, raw] of v.parts.entries()) {
      const p = `${at}.parts[${i}]`;
      if (!declRecord(raw)) return `${p} must be an object`;
      for (const key of Object.keys(raw)) {
        if (!["shape", "x", "y", "z", "sx", "sy", "sz", "color",
          "texture", "pitch", "seg", "shade"].includes(key)) {
          return `${p}.${key} is not part of the character design part `
            + "schema (shape, x, y, z, sx, sy, sz, color, texture, "
            + "pitch, seg, shade)";
        }
      }
      if (typeof raw.shape !== "string"
        || !(CHARACTER_DESIGN_SHAPES as readonly string[]).includes(raw.shape)) {
        return `${p}.shape must be one of: ${CHARACTER_DESIGN_SHAPES.join(", ")}`;
      }
      for (const k of ["x", "y", "z", "sx", "sy", "sz", "pitch", "shade"] as const) {
        if (raw[k] !== undefined && !declNum(raw[k], -100, 100)) {
          return `${p}.${k} must be a finite number within ±100`;
        }
      }
      if (raw.seg !== undefined
        && !(typeof raw.seg === "number" && Number.isInteger(raw.seg)
          && raw.seg >= 0 && raw.seg <= 32)) {
        return `${p}.seg must be an integer 0-32`;
      }
      if (raw.color !== undefined
        && (typeof raw.color !== "string"
          || !/^(#[0-9a-fA-F]{6}|\$(color|paint|accent|color2|goods[0-7]))$/
            .test(raw.color))) {
        return `${p}.color must be #rrggbb or $color/$paint/$accent/$color2/$goodsN`;
      }
      if (raw.texture !== undefined
        && (typeof raw.texture !== "string"
          || !(CHARACTER_DESIGN_TEXTURES as readonly string[])
            .includes(raw.texture))) {
        return `${p}.texture must be one of: ${CHARACTER_DESIGN_TEXTURES.join(", ")}`;
      }
    }
  }
  return null;
}

/** Validate scene.runtime.character.animations. Returns error or null. */
export function validateCharacterAnimations(v: unknown): string | null {
  const at = "scene.runtime.character.animations";
  if (v === undefined) return null;
  if (!declRecord(v) || Object.keys(v).length > MAX_CHARACTER_ANIMATIONS) {
    return `${at} must be an object of at most ${MAX_CHARACTER_ANIMATIONS} animations`;
  }
  for (const [name, raw] of Object.entries(v)) {
    if (!DECL_ID_RE.test(name)) {
      return `${at}.${name} is not a valid animation name (1-64 word characters)`;
    }
    if (!declRecord(raw)) return `${at}.${name} must be an object`;
    for (const key of Object.keys(raw)) {
      if (!(key in CHARACTER_ANIMATION_RANGES) && key !== "pose") {
        return `${at}.${name}.${key} is not part of the character `
          + "animation schema (speed, bob, lean, spin, duration, pose)";
      }
    }
    // Platform pose-library overlay name; only "aim" exists (upper
    // body, generic -- no held-item concept in the app).
    if (raw.pose !== undefined && raw.pose !== "aim") {
      return `${at}.${name}.pose must be "aim" (the only platform `
        + "pose-library overlay)";
    }
    for (const [field, [lo, hi]] of Object.entries(CHARACTER_ANIMATION_RANGES)) {
      if (raw[field] !== undefined && !declNum(raw[field], lo, hi)) {
        return `${at}.${name}.${field} must be a finite number ${lo}-${hi}`;
      }
    }
  }
  return null;
}

/** Validate scene.runtime.character.speedRule. Returns error or null. */
export function validateCharacterSpeedRule(
  v: unknown, character: Record<string, unknown>,
): string | null {
  const at = "scene.runtime.character.speedRule";
  if (v === undefined) return null;
  if (!declRecord(v)) {
    return `${at} must be an object {variable, perPoint, maxSpeed}`;
  }
  for (const key of Object.keys(v)) {
    if (!["variable", "perPoint", "baseSpeed", "maxSpeed",
      "appliesTo"].includes(key)) {
      return `${at}.${key} is not part of the speed rule schema `
        + "(variable, perPoint, baseSpeed, maxSpeed, appliesTo)";
    }
  }
  // Plain runtime-variable name only: a path (e.g. a protected asset
  // path) can never ride in here.
  if (typeof v.variable !== "string" || !DECL_ID_RE.test(v.variable)
      || v.variable.includes(".") || v.variable.includes("/")) {
    return `${at}.variable must be a scene.runtime.variables key name `
      + "of 1-64 word characters (no path)";
  }
  const [perLo, perHi] = CHARACTER_SPEED_RULE_RANGES.perPoint;
  if (!declNum(v.perPoint, perLo, perHi) || v.perPoint === 0) {
    return `${at}.perPoint must be a finite number > 0 and <= ${perHi}`;
  }
  if (v.maxSpeed === undefined) {
    return `${at}.maxSpeed is required: dynamic speed must declare `
      + "a bounded maximum";
  }
  for (const field of ["baseSpeed", "maxSpeed"] as const) {
    const [lo, hi] = CHARACTER_SPEED_RULE_RANGES[field];
    if (v[field] !== undefined && !declNum(v[field], lo, hi)) {
      return `${at}.${field} must be a finite number ${lo}-${hi}`;
    }
  }
  if (v.appliesTo !== undefined
      && !(CHARACTER_SPEED_RULE_APPLIES_TO as readonly string[])
        .includes(v.appliesTo as string)) {
    return `${at}.appliesTo must be one of: `
      + CHARACTER_SPEED_RULE_APPLIES_TO.join(", ");
  }
  const base = typeof v.baseSpeed === "number" ? v.baseSpeed
    : v.appliesTo === "sprint"
      ? (typeof character.sprintSpeed === "number"
        ? character.sprintSpeed : 6)
      : (typeof character.walkSpeed === "number"
        ? character.walkSpeed : 4.2);
  if ((v.maxSpeed as number) < base) {
    return `${at}.maxSpeed must be >= the base speed (${base})`;
  }
  return null;
}

/**
 * Validate scene.runtime.character (the one bounded developer
 * character declaration). Strict schema: any key outside
 * CHARACTER_RANGES / the boolean toggles / speedRule / design /
 * animations — model, rig, movement, controls, asset paths — is
 * rejected, never stripped. Returns error or null.
 */
export function validateRuntimeCharacter(v: unknown): string | null {
  const at = "scene.runtime.character";
  if (v === undefined) return null;
  if (!declRecord(v)) return `${at} must be an object`;
  const allowed = [
    ...Object.keys(CHARACTER_RANGES),
    "useJumpPower", "autoJump", "canSit", "canProne",
    "speedRule", "speedVariable", "design", "animations",
  ];
  for (const key of Object.keys(v)) {
    if (!allowed.includes(key)) {
      return `${at}.${key} is not allowed (${allowed.join(", ")} only); `
        + "the Boy/Girl model, rig and default buttons are "
        + "platform-controlled";
    }
  }
  for (const [field, [lo, hi]] of Object.entries(CHARACTER_RANGES)) {
    if (v[field] !== undefined && !declNum(v[field], lo, hi)) {
      return `${at}.${field} must be a finite number ${lo}-${hi}`;
    }
  }
  if (typeof v.health === "number" && typeof v.maxHealth === "number"
      && v.health > v.maxHealth) {
    return `${at}.health must be <= ${at}.maxHealth`;
  }
  for (const field of ["useJumpPower", "autoJump", "canSit",
    "canProne"] as const) {
    if (v[field] !== undefined && typeof v[field] !== "boolean") {
      return `${at}.${field} must be a boolean`;
    }
  }
  // Flat speed alias variable: plain name or dotted identifier path
  // (vars.points, player.currencies.coins) — never a file/asset path.
  if (v.speedVariable !== undefined
      && (typeof v.speedVariable !== "string"
        || !/^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9][A-Za-z0-9_-]*)*$/
          .test(v.speedVariable)
        || v.speedVariable.length > 96)) {
    return `${at}.speedVariable must be a variable name or dotted `
      + "identifier path of at most 96 characters (no file path)";
  }
  return validateCharacterSpeedRule(v.speedRule, v)
    ?? validateCharacterDesign(v.design)
    ?? validateCharacterAnimations(v.animations);
}

/** Validate scene.runtime.actionButtons. Returns error or null. */
export function validateActionButtons(v: unknown): string | null {
  const at = "scene.runtime.actionButtons";
  if (v === undefined) return null;
  if (!Array.isArray(v) || v.length > MAX_ACTION_BUTTONS) {
    return `${at} must be an array of at most ${MAX_ACTION_BUTTONS} buttons`;
  }
  const seen = new Set<string>();
  for (const [i, raw] of v.entries()) {
    const b = `${at}[${i}]`;
    if (!declRecord(raw)) return `${b} must be an object`;
    for (const key of Object.keys(raw)) {
      if (!["id", "label", "icon", "action", "key", "anchor",
        "animation"].includes(key)) {
        return `${b}.${key} is not part of the action button schema `
          + "(id, label, icon, action, key, anchor, animation); "
          + "default buttons cannot be changed";
      }
    }
    if (typeof raw.id !== "string" || !DECL_ID_RE.test(raw.id)) {
      return `${b}.id must be an id of 1-64 characters`;
    }
    if (PROTECTED_ACTION_BUTTON_IDS.includes(
      raw.id.toLowerCase().replace(/[_-]/g, ""))) {
      return `${b}.id "${raw.id}" is a protected default button; `
        + "default buttons cannot be changed, only extra buttons added";
    }
    if (seen.has(raw.id)) {
      return `${b}.id "${raw.id}" is duplicated; action button ids must be unique`;
    }
    seen.add(raw.id);
    if (raw.label !== undefined && !declStr(raw.label, 64)) {
      return `${b}.label must be a string of 1-64 characters, no HTML`;
    }
    for (const f of ["icon", "action", "animation"] as const) {
      if (raw[f] !== undefined
        && (typeof raw[f] !== "string" || !DECL_ID_RE.test(raw[f] as string))) {
        return `${b}.${f} must be an id of 1-64 characters`;
      }
    }
    if (raw.key !== undefined && !declStr(raw.key, 32)) {
      return `${b}.key must be a string of 1-32 characters, no HTML`;
    }
    if (raw.anchor !== undefined && !declStr(raw.anchor, 32)) {
      const a = raw.anchor;
      const ok = declRecord(a)
        && ["x", "y"].every((axis) => a[axis] === undefined
          || declNum(a[axis], -10000, 10000))
        && Object.keys(a).every((k) => k === "x" || k === "y");
      if (!ok) return `${b}.anchor must be an anchor name or {x, y} object`;
    }
  }
  return null;
}
