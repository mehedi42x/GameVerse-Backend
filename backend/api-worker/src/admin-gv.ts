/**
 * Admin direct .gv upload (owner-only fast lane).
 *
 * An admin uploads a compiled .gv file and the game goes live
 * immediately: no source audit, no compile step, no publish review.
 * The route that calls this sits inside the /api/admin/* block, so the
 * caller is already a verified session with users.is_admin = 1 — the
 * email address alone is never trusted.
 *
 * "No audit" does not mean "no integrity": the container is still
 * parsed and hash-verified (v1 JSON container / v2 native), protected
 * platform paths are rejected by the package validators, and the
 * entry scene still passes validateScene in the route. What is
 * skipped is only the auditor + admin-approval publish gate, because
 * the uploader IS the admin.
 */
import {
  parsePackage, isPackageFilename, isValidVersion,
} from "../../../packages/game-package/src/index.ts";
import {
  isNativePackage, parseNativePackage,
  type NativePackageManifest,
} from "../../../packages/game-package/src/native.ts";

export const MAX_ADMIN_GV_BYTES = 32 * 1024 * 1024;

export interface AdminGvPackage {
  /** 2 = native binary .gv, 1 = v1 JSON container, 0 = bare scene JSON. */
  formatVersion: 0 | 1 | 2;
  manifestGameId: string | null;
  title: string | null;
  version: string | null;
  category: string | null;
  maxPlayers: number | null;
  entryScene: string;
  /** Entry scene JSON text (stored in D1; the live payload for v0/v1). */
  sceneText: string;
  assetCount: number;
  warnings: string[];
  /** Banner/thumbnail image embedded in the package itself
   * (thumbnail.webp/png/jpg or banner.*), magic-byte validated.
   * Owner rule: uploading only the .gv file must take name,
   * version AND banner from the file — a separate banner field
   * is only an override. Null when the package carries none. */
  embeddedBanner: { bytes: Uint8Array; contentType: string;
    path: string } | null;
  /** Native v2 only: parsed container parts (SERVER-ONLY). The upload
   * routes use these to rebuild a client package with server scripts
   * stripped when the scene declares any; never serialise to clients. */
  native?: {
    manifest: NativePackageManifest;
    declarations: Record<string, unknown>;
    files: Map<string, Uint8Array>;
    encrypted: boolean;
  };
}

export type AdminGvResult =
  | { ok: true; pkg: AdminGvPackage }
  | { ok: false; status: number; error: string };

const fail = (status: number, error: string): AdminGvResult =>
  ({ ok: false, status, error });

function sceneTextFrom(
  files: Map<string, Uint8Array>, entryScene: string,
): string | null {
  const bytes = files.get(entryScene)
    ?? files.get("scene.json")
    ?? files.get("scenes/main.json")
    ?? files.get("scenes/main.scene");
  if (!bytes) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

const asRecord = (v: unknown): Record<string, unknown> =>
  (typeof v === "object" && v !== null && !Array.isArray(v))
    ? v as Record<string, unknown> : {};
const asText = (v: unknown): string | null =>
  (typeof v === "string" && v.trim() !== "") ? v.trim() : null;
const asPlayers = (v: unknown): number | null =>
  (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 50)
    ? v : null;


const EMBEDDED_BANNER_NAMES = [
  "thumbnail.webp", "thumbnail.png", "thumbnail.jpg", "thumbnail.jpeg",
  "banner.webp", "banner.png", "banner.jpg", "banner.jpeg",
  "cover.webp", "cover.png", "cover.jpg", "cover.jpeg",
];

/**
 * Find the banner/thumbnail image embedded in the package files.
 * Root-level thumbnail.* / banner.* / cover.* wins; otherwise any
 * nested file with one of those basenames. Bytes are magic-byte
 * validated (extension never trusted); an invalid/oversized
 * candidate is ignored with a warning, never served.
 */
function embeddedBannerFrom(
  files: Map<string, Uint8Array>, warnings: string[],
): AdminGvPackage["embeddedBanner"] {
  const byLower = new Map<string, string>();
  for (const path of files.keys()) byLower.set(path.toLowerCase(), path);
  let found: string | undefined;
  for (const name of EMBEDDED_BANNER_NAMES) {
    found = byLower.get(name);
    if (found) break;
  }
  if (!found) {
    for (const [lower, path] of byLower) {
      const base = lower.split("/").pop() ?? "";
      if (EMBEDDED_BANNER_NAMES.includes(base)) { found = path; break; }
    }
  }
  if (!found) return null;
  const bytes = files.get(found)!;
  const check = validateBannerImage(bytes);
  if (!check.ok) {
    warnings.push(
      `Embedded banner "${found}" ignored: ${check.error}`);
    return null;
  }
  return { bytes, contentType: check.contentType, path: found };
}

/**
 * Parse + verify an uploaded .gv file. Never throws on bad input.
 * Filename must end .gv (legacy .gvpkg accepted); the container magic /
 * structure is sniffed from the bytes, never trusted from the name.
 */
export async function parseAdminGvPackage(
  bytes: Uint8Array, filename: string,
): Promise<AdminGvResult> {
  if (!isPackageFilename(filename)) {
    return fail(400, "File must be a .gv package");
  }
  if (bytes.length === 0) return fail(400, "Uploaded .gv file is empty");
  if (bytes.length > MAX_ADMIN_GV_BYTES) {
    return fail(413,
      `.gv file is over the ${MAX_ADMIN_GV_BYTES / (1024 * 1024)}MB admin upload limit`);
  }

  // Native v2 binary container.
  if (isNativePackage(bytes)) {
    const parsed = await parseNativePackage(bytes);
    if (!parsed.ok || !parsed.manifest) {
      const first = parsed.report.errors[0];
      return fail(400,
        `Invalid .gv package: ${first ? first.message : "verification failed"}`);
    }
    const m = parsed.manifest;
    const sceneText = sceneTextFrom(parsed.files, m.entryScene);
    if (!sceneText) {
      return fail(400, `Entry scene "${m.entryScene}" is missing or not UTF-8 JSON`);
    }
    const warnings = parsed.report.warnings.map((w) => w.message);
    return { ok: true, pkg: {
      formatVersion: 2,
      manifestGameId: asText(m.gameId),
      title: asText(m.title),
      version: isValidVersion(m.version) ? m.version : null,
      category: asText(m.category),
      maxPlayers: asPlayers(m.maxPlayers),
      entryScene: m.entryScene,
      sceneText,
      assetCount: parsed.assets.length,
      warnings,
      embeddedBanner: embeddedBannerFrom(parsed.files, warnings),
      native: {
        manifest: m,
        declarations: parsed.declarations ?? {},
        files: parsed.files,
        encrypted: parsed.encrypted,
      },
    } };
  }

  // v1 JSON container, or a bare scene JSON saved as .gv.
  let json: unknown = null;
  try {
    json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return fail(400, "File is not a valid .gv package (unrecognized format)");
  }
  const root = asRecord(json);
  if (root.format === "gameverse-package" || root.manifest !== undefined) {
    const parsed = await parsePackage(bytes);
    if (!parsed.ok || !parsed.manifest) {
      const first = parsed.report.errors[0];
      return fail(400,
        `Invalid .gv package: ${first ? first.message : "verification failed"}`);
    }
    const m = parsed.manifest as unknown as Record<string, unknown>;
    const entryScene = asText(m.entryScene) ?? "scene.json";
    const sceneText = sceneTextFrom(parsed.files, entryScene);
    if (!sceneText) {
      return fail(400, `Entry scene "${entryScene}" is missing or not UTF-8 JSON`);
    }
    const warnings = parsed.report.warnings.map((w) => w.message);
    return { ok: true, pkg: {
      formatVersion: 1,
      manifestGameId: asText(m.gameId),
      title: asText(m.title) ?? asText(m.name),
      version: isValidVersion(m.version) ? String(m.version) : null,
      category: asText(m.category),
      maxPlayers: asPlayers(m.maxPlayers),
      entryScene,
      sceneText,
      assetCount: parsed.fileMeta.length,
      warnings,
      embeddedBanner: embeddedBannerFrom(parsed.files, warnings),
    } };
  }

  // Bare scene JSON: the whole file is the scene (native v1 payload).
  if (Array.isArray(root.platforms) && root.spawn !== undefined) {
    return { ok: true, pkg: {
      formatVersion: 0,
      manifestGameId: null,
      title: asText(root.name) ?? asText(root.title),
      version: null,
      category: null,
      maxPlayers: null,
      entryScene: "scene.json",
      sceneText: new TextDecoder().decode(bytes),
      assetCount: 1,
      warnings: [],
      embeddedBanner: null,
    } };
  }
  return fail(400, "File is not a valid .gv package (no manifest or scene found)");
}

/** Next free patch version when the uploaded version already exists. */
export function bumpPatchVersion(version: string): string {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!m) return "1.0.1";
  return `${m[1]}.${m[2]}.${Number(m[3]) + 1}`;
}

/** Max banner image size accepted with an admin .gv upload. */
export const MAX_BANNER_BYTES = 5 * 1024 * 1024;

/** Deterministic R2 key for a game's banner image. */
export function gameBannerR2Key(gameId: string): string {
  return `games/${encodeURIComponent(gameId)}/banner`;
}

export type BannerValidation =
  | { ok: true; contentType: "image/png" | "image/jpeg" | "image/webp" }
  | { ok: false; status: number; error: string };

/**
 * Validate a banner image by magic bytes (the filename/extension and
 * the client-declared MIME type are never trusted). Only PNG, JPEG
 * and WebP are accepted, up to MAX_BANNER_BYTES.
 */
export function validateBannerImage(bytes: Uint8Array): BannerValidation {
  if (bytes.length === 0) {
    return { ok: false, status: 400, error: "Banner image is empty" };
  }
  if (bytes.length > MAX_BANNER_BYTES) {
    return { ok: false, status: 413,
      error: `Banner image is over the ${MAX_BANNER_BYTES / (1024 * 1024)}MB limit` };
  }
  const startsWith = (sig: number[], offset = 0) =>
    sig.every((b, i) => bytes[offset + i] === b);
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (bytes.length >= 8
      && startsWith([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { ok: true, contentType: "image/png" };
  }
  // JPEG: FF D8 FF
  if (bytes.length >= 3 && startsWith([0xff, 0xd8, 0xff])) {
    return { ok: true, contentType: "image/jpeg" };
  }
  // WebP: "RIFF" .... "WEBP"
  if (bytes.length >= 12
      && startsWith([0x52, 0x49, 0x46, 0x46])
      && startsWith([0x57, 0x45, 0x42, 0x50], 8)) {
    return { ok: true, contentType: "image/webp" };
  }
  return { ok: false, status: 400,
    error: "Banner must be a PNG, JPEG or WebP image" };
}
