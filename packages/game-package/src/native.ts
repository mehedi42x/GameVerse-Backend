/**
 * GameVerse native game package format (`.gv` formatVersion 2).
 *
 * This is the binary successor to the v1 JSON+base64 container in
 * `index.ts` (which stays untouched: backend, Studio/portal and the
 * shipping Capacitor app keep speaking v1 until the migration in
 * `docs/NATIVE_PACKAGE_MIGRATION.md` reaches their step). The same
 * `.gv` extension is used; readers sniff the magic below, v1 readers
 * keep rejecting v2 by `formatVersion`, so nothing breaks silently.
 *
 * Layout (all integers little-endian, no timestamps anywhere, payloads
 * sorted by path — identical inputs produce byte-identical output):
 *
 *   Header (64 bytes)
 *     0   8s  magic "GVPKG\0\0\0"
 *     8   u16 formatVersion = 2
 *     10  u16 headerSize = 64
 *     12  u32 flags (bit0: signature section present, bit1: declarations)
 *     16  u32 sectionCount
 *     20  u32 reserved = 0
 *     24  u64 totalSize (whole file, trailer included)
 *     32  u64 sectionTableOffset (= 64)
 *     40  u64 trailerOffset
 *     48  16B reserved = 0
 *   Section table (sectionCount * 56 bytes)
 *     u32 type, u32 reserved, u64 offset, u64 length, 32B SHA-256(payload)
 *   Section payloads, each 8-byte aligned, zero padded between sections
 *     1 manifest      JSON, stable-sorted keys (NativePackageManifest)
 *     2 declarations  JSON: runtime/systems/interactions/rules/character
 *                     declarations extracted from manifest + scene, so the
 *                     native runtime can negotiate capabilities without
 *                     parsing the whole scene first
 *     3 index         JSON: [{path,kind,mime,offset,size,sha256}] where
 *                     offset is relative to the assets section start
 *     4 assets        raw file bytes concatenated (scene JSON verbatim,
 *                     textures/models/audio with no base64 overhead)
 *     5 signature     optional key/signature section (v2.1): wrapped
 *                     content key for encrypted packages (flags bit2,
 *                     sections 2/3/4 ChaCha20-Poly1305 sealed) and/or
 *                     an Ed25519 signer over the stored section hashes.
 *                     See GameVerse-Tools docs/PACKAGE_ENCRYPTION.md.
 *   Trailer (40 bytes)
 *     32B SHA-256 of every preceding byte, then 8s "GVPKGEND"
 *
 * Integrity model: per-asset SHA-256 + per-section SHA-256 + trailer
 * SHA-256 detect corruption/tampering of any byte. Authenticity still
 * comes from the server-published contentHash/signature the client
 * checks before install (see docs/hybrid-runtime.md) — a self-hash
 * alone never proves who produced a package.
 */
import { PLATFORM } from "../../shared-types/src/index.ts";
import {
  sha256Hex, packagePathProblem, isValidVersion, DEFAULT_PACKAGE_LIMITS,
} from "./index.ts";
import type { PackageLimits, ValidationIssue, ValidationReport } from "./index.ts";

export const NATIVE_PACKAGE_FORMAT_VERSION = 2;
export const NATIVE_PACKAGE_MAGIC = new Uint8Array([0x47, 0x56, 0x50, 0x4b, 0x47, 0, 0, 0]); // "GVPKG\0\0\0"
const TRAILER_MAGIC = new TextEncoder().encode("GVPKGEND");
const HEADER_SIZE = 64;
const SECTION_ENTRY_SIZE = 56;
const TRAILER_SIZE = 40;
const MAX_SECTIONS = 16;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_CONTAINER_BYTES = 128 * 1024 * 1024;

export const NativeSection = {
  Manifest: 1, Declarations: 2, Index: 3, Assets: 4, Signature: 5,
} as const;

// Format v2.1 encryption/signing flags (see docs/PACKAGE_ENCRYPTION.md
// in GameVerse-Tools). Encrypted packages seal declarations/index/assets
// with ChaCha20-Poly1305 under a random per-package content key wrapped
// by the platform KEK (Worker secret); the manifest stays plaintext for
// store listing. Plaintext v2.0 packages parse exactly as before; old
// readers reject encrypted packages fail-closed (unknown flags).
export const NativeFlag = {
  KeySection: 0b001, Declarations: 0b010, Encrypted: 0b100,
} as const;
const ENCRYPTED_SECTION_TYPES = [2, 3, 4];
const KEY_SECTION_ALG = "chacha20poly1305";

export interface NativePackageManifest {
  format: "gameverse-package";
  formatVersion: 2;
  gameId: string;
  title: string;
  version: string;
  category: string;
  entryScene: string;
  /** Developer-chosen lobby size, 1..PLATFORM.maxPlayersPerRoom. */
  maxPlayers: number;
  sceneFormat: string;
  sceneVersion: number | null;
  engine: {
    compatibility: string;
    minNativeRuntime: string;
    renderers: string[];
  };
  permissions: string[];
  /** Asset paths, mirroring the v1 manifest `assets` list. */
  assets: string[];
  source: {
    kind: "scene-json";
    /** SHA-256 of the legacy manifest.json this was converted from. */
    legacyManifestSha256: string | null;
  };
  /** The original legacy manifest, verbatim, for lossless migration. */
  legacy: Record<string, unknown>;
}

export interface NativeAssetMeta {
  path: string;
  kind: "scene" | "texture" | "model" | "audio" | "script" | "data";
  mime: string;
  offset: number; // relative to assets section
  size: number;
  sha256: string;
}

export interface BuiltNativePackage {
  bytes: Uint8Array;
  /** SHA-256 of `bytes` — the value published as backend contentHash. */
  sha256: string;
  manifest: NativePackageManifest;
  declarations: Record<string, unknown>;
  assets: NativeAssetMeta[];
  report: ValidationReport;
}

export interface ParsedNativePackage {
  ok: boolean;
  report: ValidationReport;
  manifest: NativePackageManifest | null;
  declarations: Record<string, unknown> | null;
  assets: NativeAssetMeta[];
  files: Map<string, Uint8Array>;
  /** True when sections are sealed; files/declarations need the key. */
  encrypted: boolean;
  /** Key/signature section JSON (wrapped key, signer), when present. */
  keySection: Record<string, unknown> | null;
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// --- ChaCha20-Poly1305 (RFC 8439) + HKDF-SHA256, pure TS -------------
// Byte-identical to tools/gvpack.py and the C++ reader; verified against
// the RFC 8439 A.5 vector and a gvpack-produced fixture in tests.
// WebCrypto has no ChaCha20-Poly1305, hence the local implementation.
const rotl32 = (v: number, n: number) => ((v << n) | (v >>> (32 - n))) >>> 0;

function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const kw = new DataView(key.buffer, key.byteOffset, 32);
  const nw = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const state = new Uint32Array(16);
  state.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) state[4 + i] = kw.getUint32(i * 4, true);
  state[12] = counter;
  for (let i = 0; i < 3; i++) state[13 + i] = nw.getUint32(i * 4, true);
  const x = new Uint32Array(state);
  const qr = (a: number, b: number, c: number, d: number) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
  };
  for (let round = 0; round < 10; round++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) view.setUint32(i * 4, (x[i] + state[i]) >>> 0, true);
  return out;
}

function chacha20Xor(key: Uint8Array, nonce: Uint8Array, counter: number,
                     data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 64) {
    const block = chacha20Block(key, counter++, nonce);
    const end = Math.min(off + 64, data.length);
    for (let i = off; i < end; i++) out[i] = data[i] ^ block[i - off];
  }
  return out;
}

function poly1305Mac(key32: Uint8Array, data: Uint8Array): Uint8Array {
  const le = (bytes: Uint8Array) => {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  };
  const r = le(key32.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = le(key32.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < data.length; off += 16) {
    const chunk = data.subarray(off, Math.min(off + 16, data.length));
    acc = ((acc + le(chunk) + (1n << BigInt(8 * chunk.length))) * r) % p;
  }
  let tag = (acc + s) % (1n << 128n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) { out[i] = Number(tag & 0xffn); tag >>= 8n; }
  return out;
}

const pad16 = (n: number) => new Uint8Array((16 - (n % 16)) % 16);

export function aeadEncrypt(key: Uint8Array, nonce: Uint8Array,
                            plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  const polyKey = chacha20Block(key, 0, nonce).subarray(0, 32);
  const ciphertext = chacha20Xor(key, nonce, 1, plaintext);
  const lens = new Uint8Array(16);
  const lv = new DataView(lens.buffer);
  lv.setBigUint64(0, BigInt(aad.length), true);
  lv.setBigUint64(8, BigInt(ciphertext.length), true);
  const macData = concatBytes([aad, pad16(aad.length), ciphertext,
                               pad16(ciphertext.length), lens]);
  return concatBytes([ciphertext, poly1305Mac(polyKey, macData)]);
}

export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array,
                            sealed: Uint8Array, aad: Uint8Array): Uint8Array | null {
  if (sealed.length < 16) return null;
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const polyKey = chacha20Block(key, 0, nonce).subarray(0, 32);
  const lens = new Uint8Array(16);
  const lv = new DataView(lens.buffer);
  lv.setBigUint64(0, BigInt(aad.length), true);
  lv.setBigUint64(8, BigInt(ciphertext.length), true);
  const macData = concatBytes([aad, pad16(aad.length), ciphertext,
                               pad16(ciphertext.length), lens]);
  const expected = poly1305Mac(polyKey, macData);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag[i];
  if (diff !== 0) return null;
  return chacha20Xor(key, nonce, 1, ciphertext);
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data as BufferSource));
}

async function hkdfSha256(ikm: Uint8Array, salt: Uint8Array,
                          info: Uint8Array, length = 32): Promise<Uint8Array> {
  const prk = await hmacSha256(salt, ikm);
  const out: Uint8Array[] = [];
  let block = new Uint8Array();
  let total = 0;
  for (let counter = 1; total < length; counter++) {
    block = await hmacSha256(prk, concatBytes([block, info, new Uint8Array([counter])]));
    out.push(block);
    total += block.length;
  }
  return concatBytes(out).subarray(0, length);
}

const encText = (s: string) => new TextEncoder().encode(s);

async function sectionKeyNonce(cek: Uint8Array, salt: Uint8Array, type: number) {
  return {
    key: await hkdfSha256(cek, salt, concatBytes([encText("gv-section-key-"), new Uint8Array([type])])),
    nonce: await hkdfSha256(cek, salt, concatBytes([encText("gv-section-nonce-"), new Uint8Array([type])]), 12),
  };
}

export async function kekKeyId(kek: Uint8Array): Promise<string> {
  return (await sha256Hex(kek)).slice(0, 16);
}

const sectionAad = (type: number) => {
  const aad = new Uint8Array(17); // "GV2.1-section" (13) + u32 type
  aad.set(encText("GV2.1-section"));
  new DataView(aad.buffer).setUint32(13, type, true);
  return aad;
};

async function signatureDigest(
  stored: { type: number; payload: Uint8Array }[],
): Promise<Uint8Array> {
  const parts = [encText("GV-SIG-v1")];
  for (const s of [...stored].sort((a, b) => a.type - b.type)) {
    if (s.type === NativeSection.Signature) continue;
    const typeBytes = new Uint8Array(4);
    new DataView(typeBytes.buffer).setUint32(0, s.type, true);
    parts.push(typeBytes, hexToBytes(await sha256Hex(s.payload)));
  }
  return hexToBytes(await sha256Hex(concatBytes(parts)));
}

const KIND_BY_EXT: Record<string, { kind: NativeAssetMeta["kind"]; mime: string }> = {
  json: { kind: "scene", mime: "application/json" },
  png: { kind: "texture", mime: "image/png" },
  jpg: { kind: "texture", mime: "image/jpeg" },
  jpeg: { kind: "texture", mime: "image/jpeg" },
  webp: { kind: "texture", mime: "image/webp" },
  glb: { kind: "model", mime: "model/gltf-binary" },
  gltf: { kind: "model", mime: "model/gltf+json" },
  mp3: { kind: "audio", mime: "audio/mpeg" },
  ogg: { kind: "audio", mime: "audio/ogg" },
  wav: { kind: "audio", mime: "audio/wav" },
  js: { kind: "script", mime: "text/javascript" },
  txt: { kind: "data", mime: "text/plain" },
  md: { kind: "data", mime: "text/markdown" },
};

export function assetKind(path: string): { kind: NativeAssetMeta["kind"]; mime: string } {
  const ext = path.toLowerCase().split(".").pop() ?? "";
  return KIND_BY_EXT[ext] ?? { kind: "data", mime: "application/octet-stream" };
}

/** True when the bytes carry the v2 magic (v1 containers are JSON text). */
export function isNativePackage(input: Uint8Array): boolean {
  return input.length >= 8 && NATIVE_PACKAGE_MAGIC.every((b, i) => input[i] === b);
}

function validateNativeContents(
  manifest: NativePackageManifest,
  files: Map<string, Uint8Array>,
  limits: PackageLimits,
): ValidationReport {
  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];
  const err = (code: string, message: string, path?: string) =>
    errors.push(path ? { code, message, path } : { code, message });
  if (!manifest.gameId) err("manifest", "gameId is required");
  if (!isValidVersion(manifest.version)) err("version", `version "${manifest.version}" is not x.y.z`);
  if (!Number.isInteger(manifest.maxPlayers) || manifest.maxPlayers < 1 ||
      manifest.maxPlayers > PLATFORM.maxPlayersPerRoom) {
    err("max-players", `maxPlayers must be 1-${PLATFORM.maxPlayersPerRoom} (developer-chosen)`);
  }
  if (files.size === 0) err("empty", "Package contains no files");
  if (files.size > limits.maxFiles) err("too-many-files", `${files.size} files > limit ${limits.maxFiles}`);
  let total = 0;
  const seenLower = new Map<string, string>();
  for (const [path, bytes] of files) {
    const problem = packagePathProblem(path); // includes protected character/engine paths
    if (problem) err("unsafe-path", `${path}: ${problem}`, path);
    const lower = path.toLowerCase();
    const prev = seenLower.get(lower);
    if (prev !== undefined && prev !== path) err("duplicate-path", `"${prev}" and "${path}" collide`, path);
    seenLower.set(lower, path);
    total += bytes.length;
    if (bytes.length > limits.maxSingleFileBytes) err("file-too-large", `${path} exceeds single-file limit`, path);
    if (bytes.length === 0) warnings.push({ code: "empty-file", message: `${path} is empty`, path });
  }
  if (total > limits.maxTotalBytes) err("package-too-large", `files total ${total} > limit ${limits.maxTotalBytes}`);
  if (!files.has(manifest.entryScene)) {
    err("missing-entry-scene", `Entry scene "${manifest.entryScene}" is not in the package`, manifest.entryScene);
  }
  return { ok: errors.length === 0, errors, warnings };
}

/**
 * Build a deterministic v2 container. Throws on invalid contents — an
 * invalid package is never serialized (same contract as v1 buildPackage).
 */
export async function buildNativePackage(input: {
  manifest: NativePackageManifest;
  declarations: Record<string, unknown>;
  files: Map<string, Uint8Array>;
  limits?: Partial<PackageLimits>;
  /**
   * Seal declarations/index/assets under a fresh random content key
   * wrapped by this 32-byte platform KEK (Worker secret, never shipped
   * to developers/clients). Encrypted builds are non-deterministic.
   * cek/salt/wrapNonce overrides exist for cross-language test fixtures.
   */
  encrypt?: { kek: Uint8Array; cek?: Uint8Array; salt?: Uint8Array;
              wrapNonce?: Uint8Array };
}): Promise<BuiltNativePackage> {
  const limits = { ...DEFAULT_PACKAGE_LIMITS, ...(input.limits ?? {}) };
  const report = validateNativeContents(input.manifest, input.files, limits);
  if (!report.ok) {
    throw new Error("Native package validation failed: " +
      report.errors.map((e) => e.message).join("; "));
  }
  const paths = [...input.files.keys()].sort();
  const assets: NativeAssetMeta[] = [];
  let assetBytesTotal = 0;
  for (const path of paths) {
    const bytes = input.files.get(path)!;
    const { kind, mime } = assetKind(path);
    assets.push({
      path, kind: path === input.manifest.entryScene ? "scene" : kind, mime,
      offset: assetBytesTotal, size: bytes.length, sha256: await sha256Hex(bytes),
    });
    assetBytesTotal += bytes.length;
  }
  const enc = new TextEncoder();
  const manifestBytes = enc.encode(stableStringify(input.manifest));
  const declarationsBytes = enc.encode(stableStringify(input.declarations));
  const indexBytes = enc.encode(stableStringify({ assets }));
  const assetsBlob = new Uint8Array(assetBytesTotal);
  for (const a of assets) assetsBlob.set(input.files.get(a.path)!, a.offset);

  const sections: { type: number; payload: Uint8Array }[] = [
    { type: NativeSection.Manifest, payload: manifestBytes },
    { type: NativeSection.Declarations, payload: declarationsBytes },
    { type: NativeSection.Index, payload: indexBytes },
    { type: NativeSection.Assets, payload: assetsBlob },
  ];
  let flags = NativeFlag.Declarations;
  if (input.encrypt) {
    const { kek } = input.encrypt;
    if (kek.length !== 32) throw new Error("encryption KEK must be 32 bytes");
    const cek = input.encrypt.cek ?? crypto.getRandomValues(new Uint8Array(32));
    const salt = input.encrypt.salt ?? crypto.getRandomValues(new Uint8Array(16));
    const wrapNonce = input.encrypt.wrapNonce ??
      crypto.getRandomValues(new Uint8Array(12));
    for (const section of sections) {
      if (!ENCRYPTED_SECTION_TYPES.includes(section.type)) continue;
      const { key, nonce } = await sectionKeyNonce(cek, salt, section.type);
      section.payload = aeadEncrypt(key, nonce, section.payload,
                                    sectionAad(section.type));
    }
    const keyId = await kekKeyId(kek);
    const keySection = {
      alg: KEY_SECTION_ALG, kdf: "hkdf-sha256", keyId,
      salt: bytesToHex(salt), wrapNonce: bytesToHex(wrapNonce),
      wrappedKey: bytesToHex(aeadEncrypt(
        kek, wrapNonce, cek, concatBytes([encText("GV-KEK-WRAP-v1"),
                                          encText(keyId)]))),
    };
    sections.push({ type: NativeSection.Signature,
                    payload: enc.encode(stableStringify(keySection)) });
    flags |= NativeFlag.KeySection | NativeFlag.Encrypted;
  }
  const align8 = (n: number) => Math.ceil(n / 8) * 8;
  let cursor = HEADER_SIZE + sections.length * SECTION_ENTRY_SIZE;
  const placed = sections.map((s) => {
    cursor = align8(cursor);
    const at = { ...s, offset: cursor };
    cursor += s.payload.length;
    return at;
  });
  const trailerOffset = align8(cursor);
  const totalSize = trailerOffset + TRAILER_SIZE;

  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer);
  out.set(NATIVE_PACKAGE_MAGIC, 0);
  view.setUint16(8, NATIVE_PACKAGE_FORMAT_VERSION, true);
  view.setUint16(10, HEADER_SIZE, true);
  view.setUint32(12, flags, true);
  view.setUint32(16, sections.length, true);
  view.setBigUint64(24, BigInt(totalSize), true);
  view.setBigUint64(32, BigInt(HEADER_SIZE), true);
  view.setBigUint64(40, BigInt(trailerOffset), true);
  for (let i = 0; i < placed.length; i++) {
    const s = placed[i];
    const at = HEADER_SIZE + i * SECTION_ENTRY_SIZE;
    view.setUint32(at, s.type, true);
    view.setBigUint64(at + 8, BigInt(s.offset), true);
    view.setBigUint64(at + 16, BigInt(s.payload.length), true);
    out.set(hexToBytes(await sha256Hex(s.payload)), at + 24);
    out.set(s.payload, s.offset);
  }
  out.set(hexToBytes(await sha256Hex(out.subarray(0, trailerOffset))), trailerOffset);
  out.set(TRAILER_MAGIC, trailerOffset + 32);
  return {
    bytes: out, sha256: await sha256Hex(out), manifest: input.manifest,
    declarations: input.declarations, assets, report,
  };
}

/**
 * Parse and fully verify a v2 container. Never throws on bad input:
 * every problem lands in the report (same contract as v1 parsePackage).
 * All offsets/lengths are bounds- and overflow-checked before any read,
 * so a hostile container cannot drive out-of-range access or huge
 * allocations in the native reader that mirrors this logic.
 */
export async function parseNativePackage(
  input: Uint8Array,
  opts?: { limits?: Partial<PackageLimits>;
           /** Platform KEK: unwraps the content key (server/audit). */
           kek?: Uint8Array;
           /** Content key delivered to an authenticated app session. */
           cek?: Uint8Array },
): Promise<ParsedNativePackage> {
  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];
  const files = new Map<string, Uint8Array>();
  let encrypted = false;
  let keySection: Record<string, unknown> | null = null;
  const fail = (manifest: NativePackageManifest | null = null,
    declarations: Record<string, unknown> | null = null,
    assets: NativeAssetMeta[] = []): ParsedNativePackage => ({
    ok: false, report: { ok: false, errors, warnings }, manifest, declarations,
    assets, files, encrypted, keySection,
  });
  const err = (code: string, message: string, path?: string) =>
    errors.push(path ? { code, message, path } : { code, message });

  if (!isNativePackage(input)) { err("magic", "Not a native .gv (bad magic)"); return fail(); }
  if (input.length < HEADER_SIZE + TRAILER_SIZE) { err("truncated", "Container too small"); return fail(); }
  if (input.length > MAX_CONTAINER_BYTES) { err("package-too-large", "Container exceeds size limit"); return fail(); }
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const u64 = (at: number): number => {
    const v = view.getBigUint64(at, true);
    return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.POSITIVE_INFINITY : Number(v);
  };
  if (view.getUint16(8, true) !== NATIVE_PACKAGE_FORMAT_VERSION) {
    err("format-version", `Unsupported native formatVersion ${view.getUint16(8, true)}`); return fail();
  }
  if (view.getUint16(10, true) !== HEADER_SIZE) { err("header", "Bad header size"); return fail(); }
  const flags = view.getUint32(12, true);
  const knownFlags = NativeFlag.KeySection | NativeFlag.Declarations |
    NativeFlag.Encrypted;
  if ((flags & ~knownFlags) !== 0) {
    err("header", "Unsupported header flags");
    return fail();
  }
  encrypted = (flags & NativeFlag.Encrypted) !== 0;
  const sectionCount = view.getUint32(16, true);
  const totalSize = u64(24);
  const tableOffset = u64(32);
  const trailerOffset = u64(40);
  if (sectionCount < 1 || sectionCount > MAX_SECTIONS) { err("sections", "Bad section count"); return fail(); }
  if (totalSize !== input.length) err("size-mismatch", `Header totalSize ${totalSize} != actual ${input.length}`);
  if (tableOffset !== HEADER_SIZE || tableOffset + sectionCount * SECTION_ENTRY_SIZE > input.length) {
    err("sections", "Section table out of bounds"); return fail();
  }
  if (trailerOffset + TRAILER_SIZE !== input.length || trailerOffset < tableOffset) {
    err("trailer", "Trailer out of bounds"); return fail();
  }
  if (!TRAILER_MAGIC.every((b, i) => input[trailerOffset + 32 + i] === b)) {
    err("trailer", "Bad trailer magic");
  }
  const trailerHash = bytesToHex(input.subarray(trailerOffset, trailerOffset + 32));
  if (trailerHash !== await sha256Hex(input.subarray(0, trailerOffset))) {
    err("hash-mismatch", "Trailer SHA-256 mismatch (tampered or corrupted)");
  }

  const sections = new Map<number, Uint8Array>();
  for (let i = 0; i < sectionCount; i++) {
    const at = tableOffset + i * SECTION_ENTRY_SIZE;
    const type = view.getUint32(at, true);
    if (type !== NativeSection.Manifest && type !== NativeSection.Declarations &&
        type !== NativeSection.Index && type !== NativeSection.Assets &&
        type !== NativeSection.Signature) {
      err("sections", `Unsupported section type ${type}`);
      continue;
    }
    const offset = u64(at + 8);
    const length = u64(at + 16);
    if (sections.has(type)) { err("sections", `Duplicate section type ${type}`); continue; }
    if (!Number.isFinite(offset) || !Number.isFinite(length) ||
        offset < tableOffset + sectionCount * SECTION_ENTRY_SIZE ||
        offset + length > trailerOffset) {
      err("sections", `Section ${type} out of bounds`); continue;
    }
    const payload = input.subarray(offset, offset + length);
    if (bytesToHex(input.subarray(at + 24, at + 56)) !== await sha256Hex(payload)) {
      err("hash-mismatch", `Section ${type} SHA-256 mismatch`); continue;
    }
    sections.set(type, payload);
  }
  for (const required of [NativeSection.Manifest, NativeSection.Index, NativeSection.Assets]) {
    if (!sections.has(required)) err("sections", `Missing required section ${required}`);
  }
  if (errors.length > 0 && !sections.has(NativeSection.Manifest)) return fail();

  // Key/signature section (v2.1): unwrap + decrypt, verify signer.
  const rawStored = [...sections.entries()].map(([type, payload]) => ({ type, payload }));
  if (sections.has(NativeSection.Signature)) {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(
        sections.get(NativeSection.Signature)));
      if (parsed && typeof parsed === "object") keySection = parsed;
      else err("sections", "Key section is not a JSON object");
    } catch { err("unparseable", "Signature/key section is not valid JSON"); }
  }
  if (((flags & NativeFlag.KeySection) !== 0) !== sections.has(NativeSection.Signature)) {
    err("header", "Header signature/key-section flag does not match sections");
  }
  if (encrypted) {
    if (!keySection || keySection.alg !== KEY_SECTION_ALG) {
      err("encrypted", "Encrypted package has no usable key section");
      return fail();
    }
    let cek = opts?.cek ?? null;
    if (!cek && opts?.kek) {
      if (keySection.keyId !== await kekKeyId(opts.kek)) {
        err("encrypted", `Package was encrypted for a different key (keyId ${String(keySection.keyId)})`);
        return fail();
      }
      try {
        cek = aeadDecrypt(opts.kek, hexToBytes(String(keySection.wrapNonce)),
          hexToBytes(String(keySection.wrappedKey)),
          concatBytes([encText("GV-KEK-WRAP-v1"), encText(String(keySection.keyId))]));
      } catch { cek = null; }
      if (!cek || cek.length !== 32) {
        err("encrypted", "Content key unwrap failed (wrong KEK or tampered key section)");
        return fail();
      }
    }
    if (!cek) {
      err("encrypted", "Encrypted package: platform key required to decode");
      // Manifest is plaintext by design; expose only that.
      let manifestOnly: NativePackageManifest | null = null;
      try {
        manifestOnly = JSON.parse(new TextDecoder().decode(
          sections.get(NativeSection.Manifest)));
      } catch { /* reported below by caller via ok=false */ }
      return fail(manifestOnly);
    }
    let salt: Uint8Array;
    try { salt = hexToBytes(String(keySection.salt)); }
    catch { err("encrypted", "Key section salt missing/invalid"); return fail(); }
    for (const type of ENCRYPTED_SECTION_TYPES) {
      const sealed = sections.get(type);
      if (!sealed) continue;
      const { key, nonce } = await sectionKeyNonce(cek, salt, type);
      const plain = aeadDecrypt(key, nonce, sealed, sectionAad(type));
      if (!plain) {
        err("encrypted", `Section ${type} decryption failed (wrong key or tampered ciphertext)`);
        return fail();
      }
      sections.set(type, plain);
    }
  }
  const signer = (keySection?.signer ?? null) as
    { alg?: string; publicKey?: string; signature?: string } | null;
  if (signer !== null) {
    let okSig = false;
    try {
      if (signer.alg === "ed25519" && signer.publicKey && signer.signature) {
        const publicKey = await crypto.subtle.importKey(
          "raw", hexToBytes(signer.publicKey) as BufferSource,
          { name: "Ed25519" }, false, ["verify"]);
        okSig = await crypto.subtle.verify(
          { name: "Ed25519" }, publicKey,
          hexToBytes(signer.signature) as BufferSource,
          await signatureDigest(rawStored) as BufferSource);
      }
    } catch { okSig = false; }
    if (!okSig) {
      err("signature", "Package Ed25519 signature invalid");
      return fail();
    }
  }

  const parseJsonSection = (type: number): unknown => {
    const raw = sections.get(type);
    if (!raw) return null;
    if (raw.length > MAX_MANIFEST_BYTES && type !== NativeSection.Index) {
      err("sections", `Section ${type} too large`); return null;
    }
    try { return JSON.parse(new TextDecoder().decode(raw)); }
    catch { err("unparseable", `Section ${type} is not valid JSON`); return null; }
  };
  const manifest = parseJsonSection(NativeSection.Manifest) as NativePackageManifest | null;
  const declarations = parseJsonSection(NativeSection.Declarations) as Record<string, unknown> | null;
  const index = parseJsonSection(NativeSection.Index) as { assets?: NativeAssetMeta[] } | null;
  if (!manifest || manifest.formatVersion !== 2) {
    err("manifest", "Manifest missing or not formatVersion 2"); return fail(manifest, declarations);
  }
  const assetsBlob = sections.get(NativeSection.Assets) ?? new Uint8Array();
  const assets = Array.isArray(index?.assets) ? index.assets : [];
  if (assets.length === 0) err("index", "Asset index is empty");
  const seen = new Set<string>();
  for (const a of assets) {
    if (typeof a?.path !== "string" || seen.has(a.path)) {
      err("duplicate-path", `Duplicate/invalid asset entry ${String(a?.path)}`); continue;
    }
    seen.add(a.path);
    const problem = packagePathProblem(a.path);
    if (problem) { err("unsafe-path", `${a.path}: ${problem}`, a.path); continue; }
    if (!Number.isSafeInteger(a.offset) || !Number.isSafeInteger(a.size) ||
        a.offset < 0 || a.size < 0 || a.offset + a.size > assetsBlob.length) {
      err("index", `${a.path} range out of bounds`, a.path); continue;
    }
    const bytes = assetsBlob.subarray(a.offset, a.offset + a.size);
    if (await sha256Hex(bytes) !== a.sha256) {
      err("hash-mismatch", `${a.path} failed SHA-256 verification`, a.path); continue;
    }
    files.set(a.path, new Uint8Array(bytes));
  }
  const limits = { ...DEFAULT_PACKAGE_LIMITS, ...(opts?.limits ?? {}) };
  const content = validateNativeContents(manifest, files, limits);
  for (const e of content.errors) if (e.code !== "unsafe-path") errors.push(e);
  warnings.push(...content.warnings);
  return {
    ok: errors.length === 0,
    report: { ok: errors.length === 0, errors, warnings },
    manifest, declarations, assets, files, encrypted, keySection,
  };
}

// ---------------------------------------------------------------------------
// Converter: legacy scene.json package -> native v2
// ---------------------------------------------------------------------------

export interface ConvertScenePackageInput {
  /** Directory/game slug; used when the legacy manifest has no `id`. */
  gameIdHint: string;
  /** Parsed legacy manifest.json. */
  legacyManifest: Record<string, unknown>;
  /** Raw legacy manifest.json bytes (hashed into the v2 manifest). */
  legacyManifestBytes?: Uint8Array;
  /** Raw scene.json bytes — embedded verbatim, never re-serialized. */
  sceneBytes: Uint8Array;
  /** Extra package files (thumbnail, textures, models, audio...). */
  extraFiles?: Map<string, Uint8Array>;
}

export interface ConvertedScenePackage extends BuiltNativePackage {
  conversionWarnings: string[];
}

const asRecord = (v: unknown): Record<string, unknown> =>
  (typeof v === "object" && v !== null && !Array.isArray(v)) ? v as Record<string, unknown> : {};
const asString = (v: unknown, fallback = ""): string => typeof v === "string" && v ? v : fallback;

/**
 * Convert one existing scene.json package (FarmVerse / Parkour Adventure /
 * Egg Heist shape: manifest.json + scene.json [+ thumbnail]) to native v2.
 * Lossless: the scene bytes and the whole legacy manifest ride along
 * verbatim; declarations are *extracted views*, never replacements.
 * Developer logic sources (e.g. farmverse.cpp) are declared, not embedded:
 * native code never ships inside a downloadable package.
 */
export async function convertScenePackage(
  input: ConvertScenePackageInput,
): Promise<ConvertedScenePackage> {
  const warnings: string[] = [];
  const legacy = input.legacyManifest;
  let scene: Record<string, unknown>;
  try {
    scene = asRecord(JSON.parse(new TextDecoder().decode(input.sceneBytes)));
  } catch {
    throw new Error("scene.json is not valid JSON — refusing to convert");
  }
  if (Object.keys(scene).length === 0) throw new Error("scene.json is not a JSON object");

  const gameId = asString(legacy.id, input.gameIdHint);
  if (!legacy.id) warnings.push(`legacy manifest has no id; using hint "${input.gameIdHint}"`);
  const entryScene = asString(legacy.entryScene, "scene.json");
  const runtime = asRecord(scene.runtime);
  const runtimeMultiplayer = asRecord(runtime.multiplayer);
  const maxPlayers = typeof legacy.maxPlayers === "number" ? legacy.maxPlayers
    : typeof runtimeMultiplayer.maxPlayers === "number" ? runtimeMultiplayer.maxPlayers : 1;
  if (typeof legacy.maxPlayers !== "number" && typeof runtimeMultiplayer.maxPlayers !== "number") {
    warnings.push("no maxPlayers declared; defaulting to 1 (developer must declare lobby size)");
  }
  const logic = asRecord(legacy.logic);
  if (logic.source) {
    warnings.push(`logic source "${String(logic.source)}" declared only, not embedded in package`);
  }

  const files = new Map<string, Uint8Array>();
  files.set(entryScene, input.sceneBytes);
  for (const [path, bytes] of input.extraFiles ?? []) {
    if (path === entryScene) { warnings.push(`extra file "${path}" skipped (entry scene)`); continue; }
    files.set(path, bytes);
  }

  const characterSystem = asRecord(legacy.characterSystem);
  const declarations: Record<string, unknown> = {
    // Protected platform character system: declaration only, packages can
    // never carry character/movement/animation replacements (path rules).
    characterSystem: Object.keys(characterSystem).length ? characterSystem : {
      characters: ["boy", "girl"], movement: "platform-controlled",
      animation: "platform-controlled", protected: true,
    },
    rules: asRecord(legacy.rules),
    systems: Object.keys(asRecord(legacy.systems)).length ? legacy.systems : (scene.systems ?? {}),
    interactions: scene.interactions ?? null,
    runtime: Object.keys(runtime).length ? runtime : null,
    capabilities: Array.isArray(asRecord(legacy.runtime).capabilities)
      ? asRecord(legacy.runtime).capabilities
      : (Array.isArray(runtime.capabilities) ? runtime.capabilities : []),
    logic: Object.keys(logic).length ? logic : null,
    scene: {
      format: scene.format ?? null, version: scene.version ?? null,
      platforms: Array.isArray(scene.platforms) ? scene.platforms.length : 0,
      objects: Array.isArray(scene.objects) ? scene.objects.length : 0,
      checkpoints: Array.isArray(scene.checkpoints) ? scene.checkpoints.length : 0,
    },
  };

  const manifest: NativePackageManifest = {
    format: "gameverse-package",
    formatVersion: 2,
    gameId,
    title: asString(legacy.title, asString(scene.name, gameId)),
    version: asString(legacy.version, "1.0.0"),
    category: asString(legacy.category, "adventure"),
    entryScene,
    maxPlayers,
    sceneFormat: asString(legacy.sceneFormat, "3d"),
    sceneVersion: typeof legacy.sceneVersion === "number" ? legacy.sceneVersion
      : typeof scene.version === "number" ? scene.version : null,
    engine: {
      compatibility: asString(legacy.engineCompatibility, ">=0.1.0"),
      minNativeRuntime: "0.1.0",
      renderers: ["vulkan", "gles3"],
    },
    permissions: Array.isArray(legacy.permissions)
      ? legacy.permissions.filter((p): p is string => typeof p === "string") : [],
    assets: [...files.keys()].sort(),
    source: {
      kind: "scene-json",
      legacyManifestSha256: input.legacyManifestBytes
        ? await sha256Hex(input.legacyManifestBytes) : null,
    },
    legacy,
  };

  const built = await buildNativePackage({ manifest, declarations, files });
  return { ...built, conversionWarnings: warnings };
}
