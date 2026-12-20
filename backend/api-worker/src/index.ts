/**
 * GameVerse API Worker — the single GameVerse backend (`gameverse-api`).
 * Auth, profile, developer enablement, character selection, game
 * create/list/deploy/publish, packages, admin — and, since the
 * single-backend merge, every GV Economy route too, delegated to
 * `handleEconomyRequest` from backend/economy-service (kept as a library;
 * the standalone `gameverse-economy` Worker is deprecated). Same D1
 * binding, same session auth for all routes.
 * Identity always comes from the verified session — never from client-supplied ids.
 */
import {
  validateEmail, validatePassword, validateUsername, validateGameTitle,
  isCharacterType, PLATFORM, validateManifest, PROTECTED_PACKAGE_PATHS,
  proximityVolume, shouldSubscribeVoice,
  validateRuntimeCharacter,
  validateActionButtons, PROTECTED_ACTION_BUTTON_IDS,
} from "../../../packages/shared-types/src/index.ts";
import { hashPassword, verifyPassword, newSessionToken, hashToken, newId } from "./auth.ts";
import { handleEconomyRequest } from "../../economy-service/src/index.ts";
import { RoomCore, decodeMove, encodePing, MSG_PING, MSG_PONG,
  MOVE_LIMITS } from "./room.ts";
import { healthSummary, logEvent, validateCrashReport } from "./ops.ts";
import { monetizationStatus, publicMonetizationStatus } from "./monetization.ts";
export { RoomCore } from "./room.ts";
import { ServerAuthority } from "./server-authority.ts";
export {
  ServerAuthority, DataStoreService, MemoryDataStoreAdapter,
  D1DataStoreAdapter, partitionDeclarations, validateArgs,
} from "./server-authority.ts";
import { compileC, compileCpp, compileVisual, validateAsset, GV_HEADER } from "./clogic.ts";
import { csrfBlocked, isAllowedOrigin, queryTokenAllowed, pruneRateBuckets } from "./security.ts";
export { csrfBlocked, isAllowedOrigin, queryTokenAllowed } from "./security.ts";
import {
  validatePackagePath, validatePackageFileList, signPackageHash,
  sanitizeAuditDetail, normalizeSecurityEvent, scoreSecurityRisk,
  buildRetentionPlan, reconcileTotals, SECURITY_CATEGORIES, SECURITY_SEVERITIES,
  type SecurityEventInput,
} from "./security-hardening.ts";
export {
  validatePackagePath, validatePackageFileList, validatePackageFileBytes,
  sniffFileType, verifyContentHash, verifyPackageSignature, constantTimeEqual,
  scoreAntiCheatRisk, validateIdempotencyKey, idempotencyFingerprint,
  classifyIdempotency, reconcileLedger, reconcileTotals, canonicalStringify,
  sanitizeAuditDetail, buildRetentionPlan, retentionCutoff,
  RETENTION_POLICIES, RETENTION_PROTECTED_TABLES,
  normalizeSecurityEvent, scoreSecurityRisk,
  SECURITY_CATEGORIES, SECURITY_SEVERITIES,
} from "./security-hardening.ts";
export { compileC, compileCpp, compileVisual, scanC, validateAsset, runC, GV_HEADER } from "./clogic.ts";
import {
  generateTotpSecret, otpauthUri, verifyTotp,
  generateRecoveryCodes, hashRecoveryCodes, consumeRecoveryCode,
} from "./mfa.ts";
export {
  base32Encode, base32Decode, generateTotpSecret, otpauthUri,
  hotpCode, totpCode, verifyTotp,
  generateRecoveryCodes, hashRecoveryCode, hashRecoveryCodes,
  verifyRecoveryCode, consumeRecoveryCode,
} from "./mfa.ts";
import {
  extractFarmConfig, farmActionFingerprint, publicFarmState,
  validateFarmState, initialFarmState, applyFarmAction,
  claimDailyTask, buyDecoration, placeDecoration, removeDecoration,
  buyPlotGroup, ownedPlotIds, buildRemoteFarmSync, migrateFarmStatePlots,
  MAX_REMOTE_FARM_MEMBERS,
  publicDailyTasks, FARM_DECORATIONS,
  type FarmConfig, type FarmState,
} from "./farm-authority.ts";
export {
  validateFarmConfig, validateFarmState, initialFarmState,
  farmPlotStatus, applyFarmAction, extractFarmConfig,
  farmActionFingerprint, publicFarmState,
  generateDailyTasks, dailyTaskProgress, publicDailyTasks,
  claimDailyTask, buyDecoration, placeDecoration, removeDecoration,
  buyPlotGroup, farmPlotGroups, ownedPlotIds, publicPlotGroups,
  migrateFarmStatePlots,
  unlockedPlotGroups, publicRemoteFarmState, buildRemoteFarmSync,
  MAX_PLOT_GROUP, MAX_REMOTE_FARM_MEMBERS,
  FARM_DECORATIONS, DECOR_BOUNDS, MAX_DAILY_TASK_REWARD,
} from "./farm-authority.ts";
import {
  resolvePushConfig, pushStatus, validatePushSubscription,
  publicPushSubscription, MAX_PUSH_SUBSCRIPTIONS_PER_USER,
  type PushSubscriptionRow,
} from "./push.ts";
export {
  resolvePushConfig, pushStatus, validatePushSubscription,
  validatePushMessage, buildPushSendRequest, sendPush,
  publicPushSubscription, PUSH_PLATFORMS,
  MAX_PUSH_SUBSCRIPTIONS_PER_USER,
} from "./push.ts";
import {
  normalizeNotification, parsePagination, publicNotification,
  type NotificationInput, type NotificationRow,
} from "./notifications.ts";
export {
  NOTIFICATION_TYPES, normalizeNotification, parsePagination,
  publicNotification,
} from "./notifications.ts";
import {
  validateAssetUpload, decodeBase64Asset, assetSha256, assetR2Key,
  publicAsset, MAX_ASSET_BYTES, extractAssetRefs, resolveAssetRefs,
  validateAssetDownloadRow, assetDownloadHeaders,
  type GameAssetRow, type ResolvedAssetRef,
} from "./assets.ts";
export {
  validateAssetUpload, decodeBase64Asset, assetR2Key, publicAsset,
  MAX_ASSET_BYTES, extractAssetRefs, resolveAssetRefs,
  validateAssetDownloadRow, assetDownloadHeaders, MAX_ASSET_REFS,
} from "./assets.ts";
import {
  resolveEmailConfig, resolveCaptchaConfig, emailCaptchaStatus,
  sendEmail, verifyCaptcha, generateAuthToken, parseAuthToken,
  hashAuthToken, evaluateAuthToken, AUTH_TOKEN_TTL_MS,
} from "./email-captcha.ts";
export {
  resolveEmailConfig, resolveCaptchaConfig, emailCaptchaStatus,
  sendEmail, verifyCaptcha, buildTurnstileVerifyRequest,
  parseTurnstileVerifyResponse, buildEmailSendRequest,
  validateEmailMessage, generateAuthToken, parseAuthToken,
  hashAuthToken, evaluateAuthToken, consumeAuthToken,
  evaluateRateLimit, authRateLimitKey, hashedAuthRateLimitKey,
  AUTH_RATE_LIMITS, AUTH_TOKEN_TTL_MS, TURNSTILE_VERIFY_URL,
} from "./email-captcha.ts";
import {
  resolveAuditorConfig, auditorStatus, resolveAuditorCallbackUrl,
  validateAuditSourceUrl, dispatchAuditJob, verifyAuditorCallbackAuth,
  normalizeAuditCallback, sanitizeAuditText, publicAuditJob,
  publicAuditReport, decodeAuditArchive, auditArchiveSha256,
  auditSourceR2Key, createAuditSourceDownloadToken,
  verifyAuditSourceDownloadToken, auditSourceDownloadUrl,
  auditorCallbackFingerprint, sanitizeAuditorNonce,
  normalizeAuditorFindingRows, normalizeAuditorToolRows,
  normalizeAuditorArtifactRows, resolveAuditorPolicyVersion,
  AUDIT_JOB_STATUSES,
  MAX_AUDIT_SUBMIT_BODY_BYTES,
  AUDIT_ARCHIVE_CONTENT_TYPES, type AuditJobRow, type AuditJobReportRow,
  type AuditArchiveFormat,
} from "./auditor.ts";
export {
  AUDITOR_REPO, AUDITOR_WORKFLOW, AUDIT_SOURCE_HOSTS, AUDIT_JOB_STATUSES,
  AUDIT_CALLBACK_STATUSES, MAX_AUDIT_SOURCE_URL, MAX_AUDIT_SUMMARY,
  MAX_AUDIT_REPORT_MARKDOWN, MAX_AUDIT_FINDINGS, MAX_AUDIT_TOOLS,
  MAX_AUDIT_ARCHIVE_BYTES, MAX_AUDIT_SUBMIT_BODY_BYTES,
  AUDITOR_CALLBACK_WINDOW_MS, AUDIT_SOURCE_DOWNLOAD_TTL_SECONDS,
  AUDITOR_ENV_VARS, AUDITOR_DETAILED_STATUSES,
  AUDITOR_DISPATCH_ERROR_CATEGORIES, classifyAuditorDispatchError,
  createAuditorAppJwt, getAuditorInstallationToken,
  clearAuditorInstallationTokenCache, resolveAuditorPolicyVersion,
  buildSignedAuditSourceDownloadUrl,
  resolveAuditorConfig, auditorStatus, resolveAuditorCallbackUrl,
  validateAuditSourceUrl, buildAuditorDispatchRequest, dispatchAuditJob,
  verifyAuditorCallbackSecret, verifyAuditorCallbackAuth,
  signAuditorCallback, decodeAuditArchive, sniffAuditArchiveFormat,
  auditSourceR2Key, createAuditSourceDownloadToken,
  verifyAuditSourceDownloadToken, sanitizeAuditText, sanitizeAuditItems,
  normalizeAuditCallback, normalizeAuditorFindingRows,
  normalizeAuditorToolRows, normalizeAuditorArtifactRows,
  publicAuditJob, publicAuditReport,
} from "./auditor.ts";
import {
  signEd25519PackageHash, normalizeEd25519PublicKeyHex,
} from "./package-verify.ts";
import {
  parseAdminGvPackage, bumpPatchVersion, MAX_ADMIN_GV_BYTES,
  validateBannerImage, gameBannerR2Key, MAX_BANNER_BYTES,
} from "./admin-gv.ts";
export { parseAdminGvPackage, bumpPatchVersion } from "./admin-gv.ts";
import { buildDeveloperGvAuditZip } from "./developer-gv.ts";
import {
  extractServerScripts, installServerScripts, loadServerScripts,
  loadVersionServerScripts, serverScriptInsertStatements,
  stripServerDeclarations, validateServerScriptsShape,
  type CompiledServerScript,
} from "./server-scripts.ts";
export {
  extractServerScripts, installServerScripts, loadServerScripts,
  stripServerDeclarations, validateServerScriptsShape,
} from "./server-scripts.ts";
import { buildNativePackage }
  from "../../../packages/game-package/src/native.ts";
import type { AdminGvPackage } from "./admin-gv.ts";
export { buildStoredZip, buildDeveloperGvAuditZip, crc32 }
  from "./developer-gv.ts";
export {
  verifyPackageClient, signaturePolicyDecision,
  isWellFormedPackageSignature, verifyEd25519PackageSignature,
  ed25519PackageVerifier, signEd25519PackageHash,
  normalizeEd25519PublicKeyHex,
} from "./package-verify.ts";

export interface Env {
  DB: D1Database;
  ALLOWED_ORIGIN?: string;
  /** Economy payment-webhook secret (only used once a real payment
   *  provider is configured; payments stay disabled until then). */
  PAYMENT_WEBHOOK_SECRET?: string;
  /** Monetization gate (monetization.ts): real-money purchases/payouts
   *  stay DISABLED unless all three are set (flag + recorded owner
   *  approval + verified non-test provider). None are set by default. */
  MONETIZATION_ENABLED?: string;
  MONETIZATION_OWNER_APPROVED?: string;
  PAYMENT_PROVIDER?: string;
  /** R2 package storage (bucket gameverse-packages). Optional: when the
   *  binding/bucket is absent every package path falls back to the D1
   *  scene_json payload, so the Worker never breaks without R2. */
  PACKAGES?: R2Bucket;
  /** Multiplayer Networking 2.0: one Durable Object per room/lobby.
   *  Optional so the Worker still runs (HTTP heartbeat fallback)
   *  before the DO migration is deployed. */
  ROOMS?: DurableObjectNamespace;
  /** Optional HMAC secret for package signatures. */
  PACKAGE_SIGNING_SECRET?: string;
  /** Optional Ed25519 dual-signing key: base64 PKCS#8 DER private key.
   *  Worker SECRET (`wrangler secret put
   *  PACKAGE_ED25519_PRIVATE_KEY_PKCS8_B64`); never commit a value and
   *  never serve it. Unset/invalid => signatureEd25519 is null. */
  PACKAGE_ED25519_PRIVATE_KEY_PKCS8_B64?: string;
  /** Optional Ed25519 public key: 32 raw bytes hex. Safe to serve in
   *  manifests (signaturePublicKeyHex) so clients can pin/verify. */
  PACKAGE_ED25519_PUBLIC_KEY_HEX?: string;
  /** Email + captcha: DISABLED unless the flag is exactly "true" AND
   *  the provider secret/config below is present (see email-captcha.ts).
   *  Secrets via `wrangler secret put`; never commit values. Login and
   *  register never require captcha/verified email. */
  EMAIL_ENABLED?: string;
  EMAIL_PROVIDER?: string;
  EMAIL_API_KEY?: string;
  EMAIL_API_URL?: string;
  EMAIL_FROM?: string;
  CAPTCHA_ENABLED?: string;
  CAPTCHA_PROVIDER?: string;
  CAPTCHA_SECRET_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  CAPTCHA_EXPECTED_HOSTNAME?: string;
  /** Push notifications: DISABLED unless the flag is exactly "true"
   *  AND provider/key/url below are present (see push.ts). No provider
   *  is wired by default; subscription registration answers 503 and
   *  stores nothing until the owner configures one. PUSH_API_KEY is a
   *  Worker secret (`wrangler secret put PUSH_API_KEY`); never commit
   *  a value and never serve it. */
  PUSH_ENABLED?: string;
  PUSH_PROVIDER?: string;
  PUSH_API_KEY?: string;
  PUSH_API_URL?: string;
  /** Source auditor (migrations 0020+0021, see auditor.ts AUDITOR_ENV_VARS):
   *  DISABLED unless GitHub auth + AUDITOR_CALLBACK_SECRET are set.
   *  GitHub auth is either the GitHub App trio (APP_ID +
   *  INSTALLATION_ID vars, APP_PRIVATE_KEY secret; RS256 JWT ->
   *  cached installation token, preferred) or legacy
   *  GITHUB_AUDITOR_TOKEN secret. AUDITOR_CALLBACK_SECRET
   *  authenticates callbacks (HMAC or legacy header) and keys signed
   *  source-download tokens. Secrets via `wrangler secret put`; never
   *  commit values and never serve them. Optional vars:
   *  GITHUB_AUDITOR_REPO/WORKFLOW/REF, AUDITOR_CALLBACK_URL (default
   *  request origin + /api/audit/callback), AUDITOR_POLICY_VERSION.
   *  While disabled, submissions are stored as queued_disabled and
   *  nothing is dispatched. */
  GITHUB_AUDITOR_APP_ID?: string;
  GITHUB_AUDITOR_INSTALLATION_ID?: string;
  GITHUB_AUDITOR_APP_PRIVATE_KEY?: string;
  GITHUB_AUDITOR_TOKEN?: string;
  GITHUB_AUDITOR_REPO?: string;
  GITHUB_AUDITOR_WORKFLOW?: string;
  GITHUB_AUDITOR_REF?: string;
  AUDITOR_CALLBACK_SECRET?: string;
  AUDITOR_CALLBACK_URL?: string;
  AUDITOR_POLICY_VERSION?: string;
}

const SESSION_DAYS = 30;

function json(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...extra },
  });
}
const fail = (status: number, error: string) => json({ ok: false, error }, status);
export const SECURITY_HEADERS: Record<string,string> = {
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "x-content-type-options": "nosniff", "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "cross-origin-resource-policy": "same-site",
};
// In-isolate rate limiter (honest limit: per Worker isolate, not global;
// Cloudflare rate-limiting rules should also be enabled in dashboard).
const rateBuckets = new Map<string,{n:number;reset:number}>();
export function rateLimited(key:string, limit:number, windowMs:number, now=Date.now()):boolean{
  const b=rateBuckets.get(key);
  if(!b||now>b.reset){rateBuckets.set(key,{n:1,reset:now+windowMs});return false;}
  b.n++; return b.n>limit;
}
export async function packageSignature(env:Env, contentHash:string):Promise<string|null>{
  if(!env.PACKAGE_SIGNING_SECRET) return null;
  return signPackageHash(env.PACKAGE_SIGNING_SECRET, contentHash);
}

/**
 * Package manifest + dual signatures (additive): the existing HMAC
 * `signature`, plus `signatureEd25519` / `signaturePublicKeyHex` (both
 * null when the Ed25519 env is unset/invalid — unsigned is reported
 * honestly, never faked). The private key never leaves this function.
 */
export async function signedManifest<T extends { contentHash: string | null }>(
  env: Env, manifest: T,
) {
  const hash = manifest.contentHash;
  return {
    ...manifest,
    signature: hash ? await packageSignature(env, hash) : null,
    signatureEd25519: hash
      ? await signEd25519PackageHash(
          env.PACKAGE_ED25519_PRIVATE_KEY_PKCS8_B64, hash)
      : null,
    signaturePublicKeyHex:
      normalizeEd25519PublicKeyHex(env.PACKAGE_ED25519_PUBLIC_KEY_HEX),
  };
}

async function body(req: Request): Promise<Record<string, unknown>> {
  try {
    const v = await req.json();
    return typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

interface UserRow {
  id: string; email: string; username: string; password_hash: string;
  character_type: string | null; developer_enabled: number; is_admin: number;
  suspended_at: string | null; created_at: string; avatar_url: string | null;
  // users.display_name/bio arrive with migration 0008; user_profiles has
  // carried them since 0001, so both are optional here and coalesced.
  display_name?: string | null; bio?: string | null;
  profile_display_name?: string | null; profile_bio?: string | null;
}

function publicUser(u: UserRow) {
  return {
    id: u.id, username: u.username, email: u.email, avatarUrl: u.avatar_url,
    characterType: u.character_type, developerEnabled: u.developer_enabled === 1,
    isAdmin: u.is_admin === 1, createdAt: u.created_at,
    displayName: u.display_name ?? u.profile_display_name ?? null,
    bio: u.bio ?? u.profile_bio ?? null,
  };
}

/** Session token from the Bearer header or the gv_session cookie. */
function extractToken(req: Request): string | null {
  const auth = req.headers.get("authorization");
  const cookieToken = /(?:^|;\s*)gv_session=([^;]+)/
    .exec(req.headers.get("cookie") ?? "")?.[1];
  if (auth?.startsWith("Bearer ")) return auth.slice(7);
  if (cookieToken) return cookieToken;
  try { const u = new URL(req.url);
    return queryTokenAllowed(u.pathname) ? u.searchParams.get("token") : null;
  } catch { return null; }
}

async function currentUser(req: Request, env: Env): Promise<UserRow | null> {
  const token = extractToken(req);
  if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT u.*, p.avatar_url,
            p.display_name AS profile_display_name, p.bio AS profile_bio
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     LEFT JOIN user_profiles p ON p.user_id = u.id
     WHERE s.token_hash = ? AND s.expires_at > datetime('now')
       AND u.suspended_at IS NULL`,
  ).bind(await hashToken(token)).first<UserRow>();
  return row ?? null;
}

/** Append to audit_logs (0001). Used for every admin action. */
async function auditLog(
  env: Env, actorId: string, action: string,
  targetType: string, targetId: string, detail = "",
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO audit_logs (id, actor_id, action, target_type, target_id, detail)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).bind(newId(), actorId, action, targetType, targetId,
    sanitizeAuditDetail(detail)).run();
}

/** Phase 14: best-effort security-event record (migration 0015). Never
 *  fails the request it describes; pre-migration DBs simply skip it. */
export async function recordSecurityEvent(
  env: Env, input: SecurityEventInput,
): Promise<boolean> {
  const e = normalizeSecurityEvent(input);
  if (!e) return false;
  try {
    await env.DB.prepare(
      `INSERT INTO security_events
         (id, category, severity, action, actor_id, target_type, target_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(newId(), e.category, e.severity, e.action, e.actorId,
      e.targetType, e.targetId, e.detail).run();
    return true;
  } catch { return false; }
}

/** True when a query failed only because a migration has not run yet. */
function isMissingTable(e: unknown): boolean {
  return /no such table/i.test(String(e));
}

// ---------------------------------------------------------------------------
// Publishing gate (migration 0022): auditor PASS + admin approval.
// A developer publish request for a never-published version only queues
// a publish_reviews row, and only when a completed PASS audit is bound
// to that exact version id + content hash. An admin approve performs
// the publish. Already published/superseded versions (live before the
// gate, or approved through it) keep owner republish/rollback.
// ---------------------------------------------------------------------------
interface PublishVersionRow {
  id: string; game_id: string; version: string; status: string;
  scene_json: string | null; manifest_json: string | null;
  content_hash?: string | null;
}
interface PublishReviewRow {
  id: string; game_id: string; version_id: string; developer_id: string;
  audit_job_id: string | null; version_content_hash: string;
  status: string; decision_note: string | null; requested_at: string;
  decided_by: string | null; decided_at: string | null;
  game_title?: string; developer_username?: string;
  version?: string; version_status?: string;
  audit_status?: string | null; audit_verdict?: string | null;
  audit_summary?: string | null;
}
function publicPublishReview(r: PublishReviewRow) {
  return {
    id: r.id, gameId: r.game_id, gameTitle: r.game_title ?? null,
    versionId: r.version_id, version: r.version ?? null,
    versionStatus: r.version_status ?? null,
    developerId: r.developer_id,
    developerUsername: r.developer_username ?? null,
    auditJobId: r.audit_job_id, auditStatus: r.audit_status ?? null,
    auditVerdict: r.audit_verdict ?? null,
    auditSummary: r.audit_summary ?? null,
    versionContentHash: r.version_content_hash,
    status: r.status, decisionNote: r.decision_note,
    requestedAt: r.requested_at, decidedBy: r.decided_by,
    decidedAt: r.decided_at,
  };
}
/**
 * The package content hash a publish-gate audit binds to. Normally
 * the SHA-256 of the exact stored scene bytes. A native v2 .gv
 * version (payloadFormat 2, admin or developer upload) is served as
 * the original package bytes from R2, so its content hash is the
 * package SHA-256 recorded in the stored manifest (and in
 * game_versions.content_hash — validateVersionForPublish cross-checks
 * the two, and the manifest's sceneSha256 pins the extracted scene).
 */
async function versionContentHash(v: PublishVersionRow): Promise<string> {
  try {
    const manifest: unknown = v.manifest_json
      ? JSON.parse(v.manifest_json) : null;
    if (typeof manifest === "object" && manifest !== null) {
      const m = manifest as Record<string, unknown>;
      if (m.payloadFormat === 2 && typeof m.packageSha256 === "string"
          && /^[0-9a-f]{64}$/i.test(m.packageSha256)) {
        return m.packageSha256.toLowerCase();
      }
    }
  } catch { /* fall through to the scene hash */ }
  return sha256Hex(v.scene_json ?? "null");
}
/**
 * SHA-256 of the payload clients actually download (content_hash
 * column). Equals versionContentHash except for native .gv versions
 * with server scripts, where the served package is a rebuilt,
 * stripped container and the audit binds the original upload.
 */
async function versionServedHash(v: PublishVersionRow): Promise<string> {
  try {
    const manifest: unknown = v.manifest_json
      ? JSON.parse(v.manifest_json) : null;
    if (typeof manifest === "object" && manifest !== null) {
      const m = manifest as Record<string, unknown>;
      if (m.payloadFormat === 2
          && typeof m.servedPackageSha256 === "string"
          && /^[0-9a-f]{64}$/i.test(m.servedPackageSha256)) {
        return m.servedPackageSha256.toLowerCase();
      }
    }
  } catch { /* fall through */ }
  return versionContentHash(v);
}

/**
 * Client-safe scene JSON text. Stored scenes are stripped at upload;
 * this is defence in depth for legacy rows written before server
 * script extraction existed — server declarations never serve.
 */
function clientSceneJson(sceneJson: string): string {
  try {
    const scene: unknown = JSON.parse(sceneJson);
    if (typeof scene === "object" && scene !== null
        && !Array.isArray(scene)) {
      const stripped = stripServerDeclarations(
        scene as Record<string, unknown>);
      if (JSON.stringify(stripped) !== JSON.stringify(scene)) {
        return JSON.stringify(stripped);
      }
    }
  } catch { /* serve as stored; parse errors surface elsewhere */ }
  return sceneJson;
}

/** SHA-256 per server script source, keyed by script name. */
async function serverScriptHashes(
  scripts: readonly CompiledServerScript[],
): Promise<Map<string, string>> {
  const hashes = new Map<string, string>();
  for (const script of scripts) {
    hashes.set(script.name, await sha256Hex(script.source));
  }
  return hashes;
}

/** Combined hash of all script sources (manifest-visible, no source). */
async function serverScriptsCombinedHash(
  hashes: ReadonlyMap<string, string>,
): Promise<string> {
  const lines = [...hashes.entries()].sort()
    .map(([name, hash]) => `${name}:${hash}`).join("\n");
  return sha256Hex(lines);
}

/**
 * Rebuild a native v2 client package with server declarations
 * stripped: entry scene replaced by the stripped client scene,
 * declarations + legacy manifest stripped. The original uploaded
 * bytes (containing server source) are never stored/served when a
 * package declares server scripts. Throws when the container cannot
 * be rebuilt (encrypted, missing entry) — callers fail closed.
 */
async function rebuildClientNativePackage(
  pkg: AdminGvPackage, clientSceneJson: string,
): Promise<Uint8Array> {
  if (!pkg.native) throw new Error("not a native package");
  if (pkg.native.encrypted) {
    throw new Error("encrypted native package cannot be stripped");
  }
  const files = new Map(pkg.native.files);
  const entryKey = [pkg.entryScene, "scene.json", "scenes/main.json",
    "scenes/main.scene"].find((k) => files.has(k));
  if (!entryKey) throw new Error("entry scene file missing");
  files.set(entryKey, new TextEncoder().encode(clientSceneJson));
  const manifest = {
    ...pkg.native.manifest,
    legacy: stripServerDeclarations(pkg.native.manifest.legacy ?? {}),
  };
  const built = await buildNativePackage({
    manifest,
    declarations: stripServerDeclarations(pkg.native.declarations),
    files,
  });
  return built.bytes;
}

/**
 * Latest completed PASS audit bound to this version + hash, else null.
 * Throws on missing 0022 columns/tables so callers can fail closed.
 */
async function findPassingAudit(
  env: Env, gameId: string, versionId: string, contentHash: string,
): Promise<{ id: string } | null> {
  const row = await env.DB.prepare(
    `SELECT j.id FROM audit_jobs j
     JOIN audit_reports r ON r.job_id = j.id
     WHERE j.game_id = ? AND j.version_id = ?
       AND j.version_content_hash = ?
       AND j.status = 'completed' AND r.status = 'completed'
       AND r.verdict = 'PASS'
     ORDER BY j.created_at DESC, j.id DESC LIMIT 1`,
  ).bind(gameId, versionId, contentHash).first<{ id: string }>();
  return row ?? null;
}
/** Re-validate a version at request/approve time (tamper checks). */
async function validateVersionForPublish(
  env: Env, gameId: string, version: PublishVersionRow,
): Promise<{ ok: true; assetRefs: ResolvedAssetRef[]; contentHash: string }
  | { ok: false; status: number; reason: string }> {
  const contentHash = await versionContentHash(version);
  // content_hash column covers the SERVED payload. For a native .gv
  // with server scripts the served package is rebuilt stripped, so
  // its hash differs from the audit-bound original package hash.
  const servedHash = await versionServedHash(version);
  if (version.content_hash && version.content_hash !== servedHash) {
    return { ok: false, status: 409,
      reason: "Stored version content does not match its content hash; deploy a new version" };
  }
  let storedManifest: unknown = null;
  let storedScene: unknown = null;
  try {
    storedManifest = version.manifest_json
      ? JSON.parse(version.manifest_json) : null;
    storedScene = version.scene_json ? JSON.parse(version.scene_json) : null;
  } catch { return { ok: false, status: 400, reason: "Stored scene is corrupted" }; }
  // Native v2 .gv: the content hash covers the package bytes, so pin
  // the extracted scene separately — a tampered scene_json (served by
  // the scene endpoint) must not ride on a PASS audit of the package.
  const manifestRec = (typeof storedManifest === "object"
      && storedManifest !== null && !Array.isArray(storedManifest))
    ? storedManifest as Record<string, unknown> : null;
  if (manifestRec?.payloadFormat === 2) {
    if (typeof manifestRec.packageSha256 !== "string"
        || !/^[0-9a-f]{64}$/i.test(manifestRec.packageSha256)) {
      return { ok: false, status: 409,
        reason: "Stored native package manifest is missing its package hash; upload a new version" };
    }
    if (typeof manifestRec.sceneSha256 === "string"
        && /^[0-9a-f]{64}$/i.test(manifestRec.sceneSha256)
        && manifestRec.sceneSha256.toLowerCase()
          !== await sha256Hex(version.scene_json ?? "null")) {
      return { ok: false, status: 409,
        reason: "Stored scene does not match its scene hash; upload a new version" };
    }
  }
  const sc = storedScene as { clogic?: { source?: unknown; language?: unknown } } | null;
  if (sc?.clogic?.source) {
    const lang = sc.clogic.language;
    const re = lang === "cpp" ? compileCpp(String(sc.clogic.source))
      : lang === "visual"
        ? compileVisual(JSON.parse(String(sc.clogic.source)))
        : compileC(String(sc.clogic.source));
    if (!re.ok) {
      return { ok: false, status: 403,
        reason: "C logic failed security scan; publish blocked" };
    }
  }
  // Server scripts: the stored scene must already be stripped, and
  // every stored script must still compile/scan clean. A version
  // declaring scripts whose rows are missing (0024 not applied, or
  // tampered away) fails closed — never publish a game whose server
  // logic silently vanished or whose source rides the client scene.
  if (storedScene && typeof storedScene === "object"
      && !Array.isArray(storedScene)
      && (storedScene as Record<string, unknown>).serverScripts !== undefined) {
    return { ok: false, status: 409,
      reason: "Stored scene still carries server scripts; upload a new version" };
  }
  const declaredScripts = manifestRec?.serverScriptCount;
  if (typeof declaredScripts === "number" && declaredScripts > 0) {
    let stored: CompiledServerScript[];
    try {
      stored = await loadVersionServerScripts(env.DB, version.id);
    } catch (e) {
      return { ok: false, status: 503,
        reason: isMissingTable(e)
          ? "Server scripts are not available yet (migration 0024 pending); publish blocked"
          : "Stored server scripts failed validation; publish blocked" };
    }
    if (stored.length !== declaredScripts) {
      return { ok: false, status: 409,
        reason: "Stored server scripts do not match the version manifest; upload a new version" };
    }
  }
  const check = await checkAssetRefs(env, gameId, storedManifest, storedScene);
  if (!check.ok) return { ok: false, status: check.status, reason: check.reason };
  return { ok: true, assetRefs: check.resolved, contentHash };
}
/** The actual publish flip (admin approve, or grandfathered republish). */
async function publishVersionNow(
  env: Env, gameId: string, version: PublishVersionRow,
  extra: ReturnType<typeof env.DB.prepare>[] = [],
): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(
      "UPDATE game_versions SET status = 'superseded' WHERE game_id = ? AND status = 'published' AND id != ?",
    ).bind(gameId, version.id),
    env.DB.prepare(
      "UPDATE game_versions SET status = 'published', published_at = datetime('now') WHERE id = ?",
    ).bind(version.id),
    env.DB.prepare(
      `UPDATE games SET status = 'published', current_version_id = ?,
         max_players = COALESCE(?, max_players),
         updated_at = datetime('now') WHERE id = ?`,
    ).bind(version.id,
      declaredLobbyCapacity(version.scene_json, version.manifest_json),
      gameId),
    ...extra,
  ]);
  if (version.scene_json) {
    await putPackageToR2(env, gameId, version.version,
      clientSceneJson(version.scene_json));
  }
}

/**
 * Best-effort in-app notification (migration 0017). Never fails the
 * request it describes: pre-migration DBs and invalid inputs simply
 * skip it. In-app inbox only — no push provider is wired.
 */
export async function createNotification(
  env: Env, input: NotificationInput,
): Promise<boolean> {
  const n = normalizeNotification(input);
  if (!n) return false;
  try {
    await env.DB.prepare(
      `INSERT INTO notifications
         (id, user_id, actor_id, type, title, body, data_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(newId(), n.userId, n.actorId, n.type, n.title, n.body,
      n.dataJson).run();
    return true;
  } catch { return false; }
}

// ---------------------------------------------------------------------------
// MFA (TOTP, migration 0016). All access goes through getMfaRow, which
// returns `undefined` when the table does not exist yet (pre-migration
// degrade, same pattern as security_events): login then proceeds exactly
// as before and the /api/auth/mfa/* endpoints answer 503. A missing row
// or enabled = 0 (pending enrollment) never affects login either — MFA
// is only enforced for users who completed enrollment + verification.
// ---------------------------------------------------------------------------
interface MfaRow {
  user_id: string;
  secret_base32: string;
  enabled: number;
  recovery_code_hashes_json: string;
  last_used_counter: number | null;
}

async function getMfaRow(
  env: Env, userId: string,
): Promise<MfaRow | null | undefined> {
  try {
    const row = await env.DB.prepare(
      `SELECT user_id, secret_base32, enabled, recovery_code_hashes_json,
              last_used_counter
       FROM mfa_secrets WHERE user_id = ?`,
    ).bind(userId).first<MfaRow>();
    return row ?? null;
  } catch {
    return undefined; // migration 0016 not applied yet
  }
}

function mfaRecoveryHashes(row: MfaRow): string[] {
  try {
    const v = JSON.parse(row.recovery_code_hashes_json) as unknown;
    return Array.isArray(v)
      ? v.filter((h): h is string => typeof h === "string") : [];
  } catch {
    return [];
  }
}

/**
 * Check a TOTP code (with replay guard) or a single-use recovery code
 * against an enabled enrollment, persisting the consumed counter / code.
 * Returns true only on a fresh, valid proof.
 */
async function consumeMfaProof(
  env: Env, row: MfaRow, code: unknown, recoveryCode: unknown,
): Promise<boolean> {
  if (typeof code === "string" && code) {
    const result = await verifyTotp(row.secret_base32, code);
    if (result.ok
      && (row.last_used_counter === null
        || result.counter > row.last_used_counter)) {
      await env.DB.prepare(
        `UPDATE mfa_secrets SET last_used_counter = ?,
                updated_at = datetime('now') WHERE user_id = ?`,
      ).bind(result.counter, row.user_id).run();
      return true;
    }
    return false;
  }
  if (typeof recoveryCode === "string" && recoveryCode) {
    const consumed = await consumeRecoveryCode(
      recoveryCode, mfaRecoveryHashes(row));
    if (!consumed.ok) return false;
    await env.DB.prepare(
      `UPDATE mfa_secrets SET recovery_code_hashes_json = ?,
              updated_at = datetime('now') WHERE user_id = ?`,
    ).bind(JSON.stringify(consumed.remainingHashes), row.user_id).run();
    return true;
  }
  return false;
}

async function startSession(env: Env, userId: string): Promise<string> {
  const token = newSessionToken();
  const expires = new Date(Date.now() + SESSION_DAYS * 86400_000).toISOString();
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await hashToken(token), userId, expires).run();
  return token;
}

function sessionCookie(token: string, req: Request): string {
  const secure = new URL(req.url).protocol === "https:" ? "; Secure" : "";
  return `gv_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}`;
}

// ---------------------------------------------------------------------------
// Developer game deployment.
// Owner rule: NO game is built into the Android app. Every playable game is
// deployed from a developer account as a version (manifest + scene JSON),
// then published; the app only fetches published scenes from the API.
// ---------------------------------------------------------------------------
const MAX_SCENE_BYTES = 2 * 1024 * 1024; // long courses (e.g. 1400-platform parkour)
const VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const bounded = (v: number, max: number) => Math.abs(v) <= max;
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

// ---------------------------------------------------------------------------
// Scene format v4 (backward compatible with v3). A v4 scene is
// { format: "3d", version: 4, spawn, platforms, checkpoints, finish?,
//   voidY, bounds?, sky?, objects?, triggers?, rules?, systems? }
// Game concepts are declared through generic scene.systems
// (growGrid/carryQuest), never as bespoke platform fields; the legacy
// scene.farming/eggsteal spellings are accepted as aliases and
// normalized to scene.systems on deploy — see validateSceneSystems.
// v3 (format "3d", version 3 or absent) and legacy 2D scenes keep working
// unchanged. The v4 fields (objects/triggers/sky/rules/systems) are validated
// whenever present, whatever the declared version, so a malformed or
// protected payload can never slip through by omitting `version`.
// ---------------------------------------------------------------------------
export const MAX_SCENE_OBJECTS = 2000;
export const MAX_SCENE_TRIGGERS = 200;
export const SCENE_OBJECT_TYPES = [
  "box", "sphere", "cylinder", "cone", "tree", "house", "rock",
  "coin", "star", "npc", "enemy", "door", "sign",
  // Generic declarative-system building blocks: growGrid cell, station
  // (buy/sell/... by declared role), building. Legacy plot/shop/market/
  // barn stay accepted on deploy and normalize to cell/station/building.
  "cell", "station", "building",
  "plot", "shop", "market", "barn",
  // Parkour / platformer building blocks (generic, game-declared):
  // floating island, spike hazard, swinging hammer, crystal, cloud,
  // climbable ladder, spring pad, arch gate, balloon.
  "island", "spike", "hammer", "crystal", "cloud", "ladder", "spring",
  "gate", "balloon", "composite",
] as const;
export const SCENE_OBJECT_TEXTURES = [
  "none", "grass", "brick", "wood", "stone", "metal", "water", "lava", "checker",
] as const;
export const SCENE_ANIMATION_KINDS = ["none", "spin", "bob", "move", "bounce", "swing"] as const;
export const SCENE_ANIMATION_AXES = ["x", "y", "z"] as const;
export const SCENE_LOGIC_ACTIONS = [
  "none", "collect", "damage", "heal", "win", "lose", "teleport", "message",
  // kill: hazard death -> respawn at last checkpoint.
  // spring: launch pad, amount = launch velocity.
  // knockback: trap throw, amount = throw power.
  "kill", "spring", "knockback",
] as const;
export const SCENE_WIN_CONDITIONS = ["finish", "collect_all", "reach_score"] as const;

/**
 * Protected Boy/Girl system: model, rig, movement, animation, speed and
 * jump are platform-controlled. Developers must not override them from a
 * scene or a manifest — any attempt is rejected (never silently stripped),
 * so the developer sees exactly what to remove. Keys are matched
 * case-insensitively ignoring `_`/`-` (jumpPower, jump_power, Jump-Power).
 * The one legitimate `speed` is an object's own animation speed
 * (scene.objects[].animation.speed); the legitimate character
 * declarations are a benign characterSystem block that only restates
 * "platform-controlled" (as the auto-built manifest does) and the
 * bounded scene.runtime.character tuning schema (see
 * validateRuntimeCharacter in shared-types).
 */
const PROTECTED_KEYS = new Set([
  "character", "characters", "playercharacter", "playermodel", "boy", "girl",
  "model", "rig", "movement", "controller", "charactercontroller", "avatar",
  "speed", "walkspeed", "runspeed", "sprintspeed", "movespeed",
  "movementspeed", "playerspeed", "characterspeed",
  "jump", "jumppower", "jumpheight", "jumpvelocity",
  "gravity", "gravityscale",
  "animation", "animations", "animationlibrary",
]);
const normalizeKey = (k: string) => k.toLowerCase().replace(/[_-]/g, "");

/**
 * Game controls are completely engine-controlled: the joystick, jump,
 * camera, chat and settings buttons and every other HUD control are owned
 * by the platform. A scene/package/logic payload may not change, remove or
 * replace them, so control/HUD/input override keys are rejected wherever
 * they appear (top level, rules, object logic, manifest, ...).
 */
const CONTROL_KEYS = new Set([
  "controls", "control", "hud", "joystick", "buttons", "button", "input",
  "camera",
  "hudcontrols", "hudlayout", "controlbuttons", "controlscheme",
  "touchcontrols", "mobilecontrols", "uicontrols", "buttonlayout",
  "joystickbutton", "jumpbutton", "camerabutton", "cameracontrols",
  "chatbutton", "settingsbutton",
  "inputmapping", "inputbindings", "keybindings",
]);

/** True only for a characterSystem block that changes nothing. */
function isBenignCharacterSystem(v: unknown): boolean {
  if (!isRecord(v)) return false;
  const allowed = new Set(["protected", "characters", "movement",
    "animation", "model", "rig", "controller"]);
  if (Object.keys(v).some((k) => !allowed.has(k))) return false;
  if (v.protected !== undefined && v.protected !== true) return false;
  if (v.characters !== undefined
    && (!Array.isArray(v.characters)
      || v.characters.some((c) => c !== "boy" && c !== "girl"))) return false;
  return ["movement", "animation", "model", "rig", "controller"]
    .every((k) => v[k] === undefined || v[k] === "platform-controlled");
}

/**
 * scene.runtime is a generic declarative game program (OS-like): the app
 * knows no genre/rules, it only runs the declarations. Runtime entities
 * (NPCs, enemies, vehicles, props) may therefore declare their own
 * animation/speed/model/rig/movement/controller/jump/gravity inside
 * components, inputActions may bind game logic to engine control events
 * (context/jump/sit/lie/run/joystick/camera), and runtime.hud may declare
 * game HUD elements. None of that may touch the protected Boy/Girl
 * player: runtime.player may declare health/stamina/inventory/
 * currencies/tags only, an entity identified as the player/protected
 * character gets no overrides either, character-identity keys stay
 * rejected everywhere in runtime, and top-level (scene or runtime)
 * controls/hud/input/buttons/joystick/camera remain engine-controlled.
 */
const RUNTIME_CHARACTER_IDENTITY_KEYS = new Set([
  "character", "characters", "playercharacter", "playermodel", "boy",
  "girl", "avatar", "charactercontroller",
]);
const RUNTIME_PROTECTED_TARGET_IDS = new Set([
  "player", "boy", "girl", "character", "avatar", "playercharacter",
  "protectedcharacter", "protected",
]);
/** True when a runtime entity/prefab record identifies itself as the
 *  protected player character (id/name/key or a player/boy/girl tag). */
function isProtectedRuntimeEntity(
  rec: Record<string, unknown>, keyHint?: string,
): boolean {
  const ids = [rec.id, rec.name, keyHint];
  if (ids.some((v) => typeof v === "string"
    && RUNTIME_PROTECTED_TARGET_IDS.has(normalizeKey(v)))) return true;
  return Array.isArray(rec.tags) && rec.tags.some((t) => typeof t === "string"
    && RUNTIME_PROTECTED_TARGET_IDS.has(normalizeKey(t)));
}

function findProtectedField(
  root: unknown, rootName: string, allowObjectAnimation: boolean,
): string | null {
  const walk = (value: unknown, path: string,
      segments: (string | number)[],
      protectedEntity = false): string | null => {
    if (Array.isArray(value)) {
      for (const [i, item] of value.entries()) {
        const err = walk(item, `${path}[${i}]`, [...segments, i],
          protectedEntity);
        if (err) return err;
      }
      return null;
    }
    if (!isRecord(value)) return null;
    // Entering a runtime entity/prefab that claims to be the player:
    // everything under it is treated as protected-character territory.
    let childProtectedEntity = protectedEntity;
    if (allowObjectAnimation && segments[0] === "runtime"
      && ((segments[1] === "entities" && segments.length === 3
          && typeof segments[2] === "number")
        || (segments[1] === "prefabs" && segments.length === 3
          && typeof segments[2] === "string"))) {
      childProtectedEntity = protectedEntity
        || isProtectedRuntimeEntity(value,
          typeof segments[2] === "string" ? segments[2] : undefined);
    }
    for (const [key, v] of Object.entries(value)) {
      const norm = normalizeKey(key);
      const childPath = `${path}.${key}`;
      const childSegments = [...segments, key];
      const isSystemDeclMap = (norm === "labels" || norm === "legacystatekeys")
        && ((segments[0] === "systems"
            && (segments[1] === "growGrid" || segments[1] === "carryQuest")
            && segments.length === 2)
          || ((segments[0] === "farming" || segments[0] === "eggsteal")
            && segments.length === 1));
      if (isSystemDeclMap) continue; // validated as declarative data below
      // scene.serverScripts is server code, validated strictly by
      // server-scripts.ts (shape + sandboxed compile) and stripped
      // before storage; its remote arg field names may use protected
      // vocabulary as plain data names. Manifests get no exemption.
      if (allowObjectAnimation && segments.length === 0
          && norm === "serverscripts") continue;
      const inRuntime = allowObjectAnimation && segments[0] === "runtime";
      const runtimeSection = inRuntime ? segments[1] : undefined;
      const inRuntimePlayer = inRuntime && runtimeSection === "player";
      // scene.runtime.character is the one bounded character
      // declaration: optional Roblox-style tuning (walk/sprint
      // speed, scale, jumpHeight/jumpPower, gravity, health,
      // healthRegenPerSec, autoJump/canSit/canProne, dynamic
      // speedRule or its flat speedVariable alias), design
      // {tint, parts} and animations {name: {speed, bob, lean,
      // spin, duration}}. Its subtree may use protected vocabulary
      // (walkSpeed, jumpPower, gravity, animation names/fields)
      // because validateRuntimeCharacter strictly rejects every
      // key outside that schema and bounds every number
      // (model/rig/movement/controls/asset paths can never ride
      // along). Likewise actionButtons[i].animation names a
      // declared animation; the button schema is strict too.
      // Manifests (allowObjectAnimation=false) get no exemption,
      // and neither do scene top level or runtime.player.
      const inRuntimeCharacter = inRuntime
        && runtimeSection === "character";
      const isRuntimeCharacterDecl = inRuntime && segments.length === 1
        && norm === "character";
      const isRuntimeActionButtonAnimation = inRuntime
        && runtimeSection === "actionButtons" && norm === "animation";
      if (CONTROL_KEYS.has(norm) && !inRuntimeCharacter) {
        // Declarative runtime bindings are not control overrides:
        // runtime.hud declares game HUD elements, and
        // runtime.inputActions[i].control names the engine control whose
        // event runs game instructions. A hud/camera field inside a
        // runtime instruction is likewise just an instruction operand.
        const isRuntimeHudDecl = inRuntime && segments.length === 1
          && norm === "hud";
        const isRuntimeInputControl = inRuntime
          && runtimeSection === "inputActions" && segments.length === 3
          && typeof segments[2] === "number" && norm === "control";
        const isRuntimeInstructionOperand = inRuntime
          && !inRuntimePlayer && !childProtectedEntity
          && (norm === "hud" || norm === "camera")
          && (runtimeSection === "events"
            || runtimeSection === "inputActions"
            || runtimeSection === "quests"
            || runtimeSection === "dialogues"
            || ((runtimeSection === "entities"
                || runtimeSection === "prefabs")
              && segments.includes("components")));
        if (!isRuntimeHudDecl && !isRuntimeInputControl
          && !isRuntimeInstructionOperand) {
          return `${childPath} is protected: game controls are completely `
            + "engine-controlled; developers cannot change, remove or replace "
            + "the joystick, jump, camera, chat or settings buttons or any "
            + "other HUD control. Remove this field.";
        }
      }
      if (norm === "charactersystem") {
        if (isBenignCharacterSystem(v)) continue; // restates platform control
        return `${childPath}: the Boy/Girl character system is protected and `
          + "platform-controlled; developers cannot change its model, rig, "
          + "movement or animation";
      }
      // scene.objects[i].animation (and its .speed) animates that object,
      // not the protected character, so it is the one allowed exception.
      const isObjectAnimation = allowObjectAnimation
        && segments.length === 2 && segments[0] === "objects"
        && typeof segments[1] === "number" && norm === "animation";
      const isObjectAnimationSpeed = allowObjectAnimation
        && segments.length === 3 && segments[0] === "objects"
        && typeof segments[1] === "number" && segments[2] === "animation"
        && norm === "speed";
      // Runtime declarations for non-player entities/prefabs, game
      // variables/formulas and instruction operands may use protected
      // vocabulary (entity animation/speed/model/...). Direct runtime.*
      // overrides, runtime.player.*, player-identified entities and
      // character-identity keys are never allowed.
      const isRuntimeDecl = inRuntime && !inRuntimePlayer
        && !childProtectedEntity && segments.length >= 2
        && !RUNTIME_CHARACTER_IDENTITY_KEYS.has(norm)
        && (runtimeSection === "variables"
          || runtimeSection === "formulas"
          || runtimeSection === "entities"
          || runtimeSection === "prefabs"
          || runtimeSection === "events"
          || runtimeSection === "inputActions"
          || runtimeSection === "quests"
          || runtimeSection === "dialogues");
      if (PROTECTED_KEYS.has(norm) && !isObjectAnimation
        && !isObjectAnimationSpeed && !isRuntimeDecl
        && !isRuntimeCharacterDecl && !inRuntimeCharacter
        && !isRuntimeActionButtonAnimation) {
        return `${childPath} is protected: Boy/Girl model, rig, movement, `
          + "animation, speed, jump and gravity are platform-controlled and "
          + "cannot be changed by a game. Remove this field.";
      }
      const err = walk(v, childPath, childSegments, childProtectedEntity);
      if (err) return err;
    }
    return null;
  };
  return walk(root, rootName, []);
}

/** Validate scene.objects (v4): decorative/interactive placed objects. */
function validateSceneObjects(objects: unknown): string | null {
  if (objects === undefined) return null;
  if (!Array.isArray(objects) || objects.length > MAX_SCENE_OBJECTS) {
    return `scene.objects must be an array of at most ${MAX_SCENE_OBJECTS} objects`;
  }
  const seenIds = new Set<string>();
  for (const [i, raw] of objects.entries()) {
    const at = `scene.objects[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    const o = raw;
    if (o.id !== undefined) {
      const idOk = (typeof o.id === "string" && o.id.length >= 1 && o.id.length <= 64)
        || (typeof o.id === "number" && Number.isInteger(o.id));
      if (!idOk) return `${at}.id must be a string of 1-64 characters`;
      const idKey = String(o.id);
      if (seenIds.has(idKey)) return `${at}.id "${idKey}" is duplicated; object ids must be unique`;
      seenIds.add(idKey);
    }
    if (typeof o.type !== "string"
      || !(SCENE_OBJECT_TYPES as readonly string[]).includes(o.type)) {
      return `${at}.type must be one of: ${SCENE_OBJECT_TYPES.join(", ")}`;
    }
    for (const axis of ["x", "y", "z"] as const) {
      if (!isNum(o[axis]) || !bounded(o[axis], 1e6)) {
        return `${at}.${axis} must be a finite number within ±1000000`;
      }
    }
    for (const size of ["sx", "sy", "sz"] as const) {
      if (o[size] !== undefined
        && (!isNum(o[size]) || o[size] <= 0 || o[size] > 10000)) {
        return `${at}.${size} must be a finite number with 0 < ${size} <= 10000`;
      }
    }
    if (o.rotY !== undefined && (!isNum(o.rotY) || !bounded(o.rotY, 36000))) {
      return `${at}.rotY must be a finite number within ±36000 (degrees)`;
    }
    if (o.color !== undefined
      && (typeof o.color !== "string" || o.color.length < 1 || o.color.length > 32)) {
      return `${at}.color must be a string of at most 32 characters (use hex, e.g. "#22c55e")`;
    }
    if (o.texture !== undefined
      && (typeof o.texture !== "string"
        || !(SCENE_OBJECT_TEXTURES as readonly string[]).includes(o.texture))) {
      return `${at}.texture must be one of: ${SCENE_OBJECT_TEXTURES.join(", ")}`;
    }
    if (o.solid !== undefined && typeof o.solid !== "boolean") {
      return `${at}.solid must be a boolean`;
    }
    if (o.color2 !== undefined
      && (typeof o.color2 !== "string" || o.color2.length < 1 || o.color2.length > 32)) {
      return `${at}.color2 must be a string of at most 32 characters (use hex, e.g. "#7c4a21")`;
    }
    // Timed/disappearing platform or gate: solid+visible for `on`
    // seconds of every `period`, with a warning blink before it goes.
    if (o.cycle !== undefined) {
      if (!isRecord(o.cycle)) return `${at}.cycle must be an object {period, on, phase?}`;
      const cy = o.cycle;
      if (!isNum(cy.period) || cy.period < 0.5 || cy.period > 120) {
        return `${at}.cycle.period must be a finite number within 0.5-120`;
      }
      if (!isNum(cy.on) || cy.on < 0.2 || cy.on >= cy.period) {
        return `${at}.cycle.on must be a finite number within 0.2 and below cycle.period`;
      }
      if (cy.phase !== undefined && (!isNum(cy.phase) || !bounded(cy.phase, 10000))) {
        return `${at}.cycle.phase must be a finite number within ±10000`;
      }
    }
    if (o.crumble !== undefined && typeof o.crumble !== "boolean") {
      return `${at}.crumble must be a boolean`;
    }
    if (o.climb !== undefined && typeof o.climb !== "boolean") {
      return `${at}.climb must be a boolean`;
    }
    // Game-declared presentation/role fields (generic cell/station/
    // building objects): sign text, paint/accent colours, goods list,
    // role (buy/sell/...) and visual variant. Declarative only, capped,
    // no HTML — the game declares them, the platform just carries them.
    for (const field of ["sign", "paint", "accent", "role", "visual"] as const) {
      const v = o[field];
      if (v !== undefined && (typeof v !== "string" || v.length < 1
        || v.length > 96 || /[<>\u0000-\u001f\u007f]/.test(v))) {
        return `${at}.${field} must be a string of 1-96 characters, no HTML`;
      }
    }
    if (o.goods !== undefined && (!Array.isArray(o.goods)
      || o.goods.length > 64
      || o.goods.some((g) => typeof g !== "string" || g.length < 1
        || g.length > 64 || /[<>\u0000-\u001f\u007f]/.test(g)))) {
      return `${at}.goods must be an array of at most 64 item ids, no HTML`;
    }
    if (o.animation !== undefined) {
      if (!isRecord(o.animation)) return `${at}.animation must be an object`;
      const a = o.animation;
      if (a.kind !== undefined
        && (typeof a.kind !== "string"
          || !(SCENE_ANIMATION_KINDS as readonly string[]).includes(a.kind))) {
        return `${at}.animation.kind must be one of: ${SCENE_ANIMATION_KINDS.join(", ")}`;
      }
      if (a.axis !== undefined
        && (typeof a.axis !== "string"
          || !(SCENE_ANIMATION_AXES as readonly string[]).includes(a.axis))) {
        return `${at}.animation.axis must be one of: ${SCENE_ANIMATION_AXES.join(", ")}`;
      }
      if (a.distance !== undefined && (!isNum(a.distance) || !bounded(a.distance, 100000))) {
        return `${at}.animation.distance must be a finite number within ±100000`;
      }
      if (a.speed !== undefined && (!isNum(a.speed) || !bounded(a.speed, 10000))) {
        return `${at}.animation.speed must be a finite number within ±10000`;
      }
      if (a.phase !== undefined && (!isNum(a.phase) || !bounded(a.phase, 10000))) {
        return `${at}.animation.phase must be a finite number within ±10000`;
      }
      if (a.amplitude !== undefined
        && (!isNum(a.amplitude) || a.amplitude < 0 || a.amplitude > 3.2)) {
        return `${at}.animation.amplitude must be a finite number within 0-3.2 (radians, swing)`;
      }
    }
    if (o.logic !== undefined) {
      if (!isRecord(o.logic)) return `${at}.logic must be an object`;
      const l = o.logic;
      if (l.onTouch !== undefined
        && (typeof l.onTouch !== "string"
          || !(SCENE_LOGIC_ACTIONS as readonly string[]).includes(l.onTouch))) {
        return `${at}.logic.onTouch must be one of: ${SCENE_LOGIC_ACTIONS.join(", ")}`;
      }
      if (l.amount !== undefined && (!isNum(l.amount) || !bounded(l.amount, 1e6))) {
        return `${at}.logic.amount must be a finite number within ±1000000`;
      }
      if (l.message !== undefined
        && (typeof l.message !== "string" || l.message.length > 500)) {
        return `${at}.logic.message must be a string of at most 500 characters`;
      }
      if (l.target !== undefined
        && (typeof l.target !== "string" || l.target.length > 128)) {
        return `${at}.logic.target must be a string of at most 128 characters`;
      }
    }
  }
  return null;
}


/** Validate declarative composite designs: scene.composites[id].parts
 *  and object.parts/composite. The app renderer is generic (primitive
 *  shapes only); any developer design is declared in the package. */
export const COMPOSITE_SHAPES = ["box","sphere","cone","cylinder","segment"] as const;
function validateParts(parts: unknown, at: string): string | null {
  if (!Array.isArray(parts) || parts.length < 1 || parts.length > 256)
    return `${at} must be an array of 1-256 parts`;
  for (const [i, raw] of parts.entries()) {
    if (!isRecord(raw)) return `${at}[${i}] must be an object`;
    if (typeof raw.shape !== "string"
      || !(COMPOSITE_SHAPES as readonly string[]).includes(raw.shape))
      return `${at}[${i}].shape must be one of: ${COMPOSITE_SHAPES.join(", ")}`;
    for (const k of ["x","y","z","sx","sy","sz","x2","y2","z2","r","pitch","shade"] as const)
      if (raw[k] !== undefined && (!isNum(raw[k]) || !bounded(raw[k], 100)))
        return `${at}[${i}].${k} must be a finite number within ±100`;
    if (raw.seg !== undefined && (!isNum(raw.seg) || !Number.isInteger(raw.seg) || raw.seg < 0 || raw.seg > 32))
      return `${at}[${i}].seg must be an integer 0-32`;
    if (raw.color !== undefined && (typeof raw.color !== "string"
      || !/^(#[0-9a-fA-F]{6}|\$(color|paint|accent|color2|goods[0-7]))$/.test(raw.color)))
      return `${at}[${i}].color must be #rrggbb or $color/$paint/$accent/$color2/$goodsN`;
    if (raw.texture !== undefined && (typeof raw.texture !== "string"
      || !(SCENE_OBJECT_TEXTURES as readonly string[]).includes(raw.texture)))
      return `${at}[${i}].texture must be one of: ${SCENE_OBJECT_TEXTURES.join(", ")}`;
  }
  return null;
}
function validateSceneComposites(scene: Record<string, unknown>): string | null {
  const composites = scene.composites;
  if (composites !== undefined) {
    if (!isRecord(composites) || Object.keys(composites).length > 128)
      return "scene.composites must be an object of at most 128 composites";
    for (const [id, raw] of Object.entries(composites)) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(id))
        return `scene.composites key "${id}" must be 1-64 word characters`;
      if (!isRecord(raw)) return `scene.composites.${id} must be an object {parts}`;
      const err = validateParts(raw.parts, `scene.composites.${id}.parts`);
      if (err) return err;
    }
  }
  if (Array.isArray(scene.objects)) {
    for (const [i, raw] of scene.objects.entries()) {
      if (!isRecord(raw)) continue;
      if (raw.composite !== undefined) {
        if (typeof raw.composite !== "string"
          || !/^[A-Za-z0-9_-]{1,64}$/.test(raw.composite))
          return `scene.objects[${i}].composite must be a composite id`;
        if (!isRecord(composites) || !(raw.composite in composites))
          return `scene.objects[${i}].composite "${raw.composite}" is not declared in scene.composites`;
      }
      if (raw.parts !== undefined) {
        const err = validateParts(raw.parts, `scene.objects[${i}].parts`);
        if (err) return err;
      }
    }
  }
  return null;
}

/** Validate scene.triggers (v4): invisible radius zones. */
function validateSceneTriggers(triggers: unknown): string | null {
  if (triggers === undefined) return null;
  if (!Array.isArray(triggers) || triggers.length > MAX_SCENE_TRIGGERS) {
    return `scene.triggers must be an array of at most ${MAX_SCENE_TRIGGERS} triggers`;
  }
  for (const [i, raw] of triggers.entries()) {
    const at = `scene.triggers[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    for (const axis of ["x", "y", "z"] as const) {
      if (!isNum(raw[axis]) || !bounded(raw[axis], 1e6)) {
        return `${at}.${axis} must be a finite number within ±1000000`;
      }
    }
    if (!isNum(raw.r) || raw.r <= 0 || raw.r > 10000) {
      return `${at}.r must be a finite number with 0 < r <= 10000`;
    }
    if (raw.action !== undefined
      && (typeof raw.action !== "string" || raw.action.length < 1 || raw.action.length > 64)) {
      return `${at}.action must be a string of 1-64 characters`;
    }
    if (raw.message !== undefined
      && (typeof raw.message !== "string" || raw.message.length > 500)) {
      return `${at}.message must be a string of at most 500 characters`;
    }
  }
  return null;
}

/** Validate scene.sky (v4): background colour + fog. */
function validateSceneSky(sky: unknown): string | null {
  if (sky === undefined) return null;
  if (!isRecord(sky)) return "scene.sky must be an object";
  if (sky.color !== undefined
    && (typeof sky.color !== "string" || !HEX_COLOR_RE.test(sky.color))) {
    return 'scene.sky.color must be a hex colour such as "#87ceeb"';
  }
  if (sky.fogColor !== undefined
    && (typeof sky.fogColor !== "string" || !HEX_COLOR_RE.test(sky.fogColor))) {
    return 'scene.sky.fogColor must be a hex colour such as "#87ceeb"';
  }
  if (sky.fog !== undefined && (!isNum(sky.fog) || sky.fog < 0 || sky.fog > 100000)) {
    return "scene.sky.fog must be a finite number between 0 and 100000";
  }
  return null;
}

/** Validate scene.rules (v4): win condition, lives, timer, score target. */
function validateSceneRules(rules: unknown, hasRuntime = false): string | null {
  if (rules === undefined) return null;
  if (!isRecord(rules)) return "scene.rules must be an object";
  // With a scene.runtime program the game declares its own win
  // condition (rounds, waves, laps, open-ended, ...) and win/lose
  // instructions decide the outcome; without one the legacy enum holds.
  if (rules.winCondition !== undefined
    && (typeof rules.winCondition !== "string"
      || (hasRuntime
        ? !/^[a-z][a-z0-9_-]{0,31}$/.test(rules.winCondition)
        : !(SCENE_WIN_CONDITIONS as readonly string[])
            .includes(rules.winCondition)))) {
    return hasRuntime
      ? "scene.rules.winCondition must be a declared condition id of 1-32 characters"
      : `scene.rules.winCondition must be one of: ${SCENE_WIN_CONDITIONS.join(", ")}`;
  }
  if (rules.fallRespawn !== undefined
    && (typeof rules.fallRespawn !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(rules.fallRespawn))) {
    return "scene.rules.fallRespawn must be a respawn id of 1-64 characters";
  }
  if (rules.lives !== undefined
    && (typeof rules.lives !== "number" || !Number.isInteger(rules.lives)
      || rules.lives < 1 || rules.lives > 99)) {
    return "scene.rules.lives must be an integer between 1 and 99";
  }
  if (rules.timerSec !== undefined
    && (!isNum(rules.timerSec) || rules.timerSec < 0 || rules.timerSec > 86400)) {
    return "scene.rules.timerSec must be a finite number between 0 and 86400 (0 = no timer)";
  }
  if (rules.scoreTarget !== undefined
    && (!isNum(rules.scoreTarget) || rules.scoreTarget <= 0 || rules.scoreTarget > 1e9)) {
    return "scene.rules.scoreTarget must be a finite number with 0 < scoreTarget <= 1000000000";
  }
  return null;
}

/**
 * Generic declarative game systems (scene.systems) — architecture rule:
 * game concepts (a farm, an egg-steal game, ...) must NOT live in the
 * platform app/backend as bespoke scene fields. A game declares its
 * concept through one of the generic systems below and the platform
 * only validates/runs the generic mechanics:
 *
 *   scene.systems.growGrid  { enabled, legacySaveKey?, labels?,
 *     currencyName, startingCoins, multiplayer?, parcels?, cells,
 *     stations, itemKinds }
 *     cells     = growable grid cells [{id,x,y,z,locked?,price?,
 *                 land?/parcel?,localId?,group?,groupPrice?}]
 *     stations  = {buy:{x,y,z},sell:{x,y,z},...} map OR
 *                 [{id,role?,x,y,z,sign?,paint?,accent?,goods?,visual?}]
 *     itemKinds = [{id,name,seedPrice|inputPrice,sellPrice|outputPrice,
 *                 growthSec|durationSec,yield|outputYield,color,
 *                 unlockLevel,shape?,premium?,tier?}]
 *     parcels   = [{slot,x,z,boardId}] and/or unlock groups
 *                 [{group,price,cellIds|plotIds}]
 *     labels    = game-declared display strings (e.g. {owner:"Mehedi"})
 *   scene.systems.carryQuest { enabled, legacySaveKey?, labels?,
 *     currencyName, startingCoins, safeZone, zones, sources, agents,
 *     variants, upgrades, reset?, collection? }
 *     safeZone  = {x,y,z,r|radius}; sources = carryable spawn points
 *     [{id,zone|zoneId,x,y,z,guardian?}] (guardian = agents[] id that
 *     guards this source; it only chases whoever carries from here);
 *     agents = patrolling chasers [{id,zone|zoneId,archetype?,x,y,z,
 *     patrol,pace,vision,catchR,design?,chaseBoost?}] (design =
 *     {color,accent hex,scale 0.1-10,ears/tail/wings/horns/snout/
 *     crest/glow ints 0-3}, strict keys; chaseBoost 1-3 = pace
 *     multiplier while chasing its source's carrier);
 *     variants  = [{id,name,color,weight,speedPenalty,
 *                 hatchSec|durationSec,sellValue|outputValue,
 *                 petIncome|income}]; reset = {baseCost,growth}
 *     collection = optional collectible catalog {activeLimit,
 *       pendingLimit, upgradeChance, displaySlots?, entries} — e.g.
 *       6 active + 10 pending (bag) slots, 25% tier-upgrade roll, and
 *       a 100+ entry catalog. Unlike the flexible nested declarations
 *       above, collection is STRICT: unknown keys at collection /
 *       displaySlot / entry / shape level are rejected (fail-closed),
 *       so a typo'd catalog field can never silently deploy.
 *
 * Nested declarations are flexible (extra game-declared fields such as
 * shape/premium/archetype/sign/paint/accent/goods/role/visual survive)
 * but strictly capped: bounded depth/keys/array sizes, bounded finite
 * numbers, no HTML/control characters in strings. Protected Boy/Girl
 * and engine-control keys are rejected anywhere in the scene before
 * this runs (findProtectedField), including inside systems.
 *
 * Legacy alias: scene.farming -> systems.growGrid and
 * scene.eggsteal -> systems.carryQuest are still ACCEPTED on deploy
 * (already-published games keep working) and normalized to the generic
 * form by normalizeSceneSystems before storage; error messages name
 * the path the developer actually sent. The server-authoritative
 * growGrid handler keeps its internal legacy storage/config shape
 * (farm-authority.ts) behind /farm/... and the generic alias route
 * /systems/growGrid/... — see growGridLegacySceneJson.
 */
export const SCENE_SYSTEM_KEYS = ["growGrid", "carryQuest"] as const;
export const GROW_GRID_KEYS = [
  "enabled", "legacySaveKey", "legacyStateKeys", "ownerName", "labels",
  "currencyName", "startingCoins",
  "multiplayer", "parcels", "cells", "stations", "itemKinds",
] as const;
export const CARRY_QUEST_KEYS = [
  "enabled", "legacySaveKey", "legacyStateKeys", "labels", "currencyName",
  "startingCoins",
  "safeZone", "zones", "sources", "agents", "variants", "upgrades", "reset",
  "collection", "mutations", "petSizes", "dailyRewards", "carryStyle",
] as const;
/** carryQuest.collection caps (catalog may hold 100+ entries). */
export const MAX_COLLECTION_ENTRIES = 256;
export const MAX_COLLECTION_DISPLAY_SLOTS = 64;
export const MAX_COLLECTION_DISPLAY_POINTS = 32;
/** Back-compat caps (legacy names kept for existing importers/tests). */
export const MAX_FARMING_PLOTS = 1000;
export const MAX_FARMING_CROPS = 50;
export const MAX_GROW_GRID_CELLS = MAX_FARMING_PLOTS;
export const MAX_GROW_GRID_ITEM_KINDS = MAX_FARMING_CROPS;

const SYS_HTML_RE = /[<>\u0000-\u001f\u007f]/;
const sysStr = (v: unknown, max: number): v is string =>
  typeof v === "string" && v.length >= 1 && v.length <= max
  && !SYS_HTML_RE.test(v);
const sysId = (v: unknown): boolean =>
  sysStr(v, 64) || (typeof v === "number" && Number.isInteger(v));
const sysCoord = (v: Record<string, unknown>, at: string): string | null => {
  for (const axis of ["x", "y", "z"] as const) {
    if (!isNum(v[axis]) || !bounded(v[axis], 1e6)) {
      return `${at}.${axis} must be a finite number within ±1000000`;
    }
  }
  return null;
};
const sysInt = (v: unknown, min: number, max: number): boolean =>
  typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;

/** Strict cap check for flexible nested game declarations. */
function validateDeclarative(v: unknown, at: string, depth: number,
    budget: { nodes: number }): string | null {
  if (--budget.nodes < 0) return `${at} is too large (declaration cap)`;
  if (v === null || typeof v === "boolean") return null;
  if (typeof v === "number") {
    return Number.isFinite(v) && Math.abs(v) <= 1e9
      ? null : `${at} must be a finite number within ±1000000000`;
  }
  if (typeof v === "string") {
    return v.length <= 256 && !SYS_HTML_RE.test(v)
      ? null : `${at} must be a string of at most 256 characters, no HTML`;
  }
  if (depth <= 0) return `${at} is nested too deeply (max 6 levels)`;
  if (Array.isArray(v)) {
    if (v.length > 1000) return `${at} must be an array of at most 1000`;
    for (const [i, item] of v.entries()) {
      const err = validateDeclarative(item, `${at}[${i}]`, depth - 1, budget);
      if (err) return err;
    }
    return null;
  }
  if (isRecord(v)) {
    const keys = Object.keys(v);
    if (keys.length > 32) return `${at} must have at most 32 fields`;
    for (const key of keys) {
      if (!/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(key)) {
        return `${at}.${key} is not a valid declaration field name`;
      }
      const err = validateDeclarative(v[key], `${at}.${key}`, depth - 1, budget);
      if (err) return err;
    }
    return null;
  }
  return `${at} must be declarative JSON data`;
}
/** Flexible-extra check: validateDeclarative over fields not already
 *  strictly checked (known fields are validated by the caller). */
function validateExtras(rec: Record<string, unknown>, known: readonly string[],
    at: string): string | null {
  const budget = { nodes: 20000 };
  for (const [key, v] of Object.entries(rec)) {
    if (known.includes(key)) continue;
    const err = validateDeclarative(v, `${at}.${key}`, 6, budget);
    if (err) return err;
  }
  return null;
}
function validateSystemLabels(v: unknown, at: string): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return `${at} must be an object of display declarations`;
  const entries = Object.entries(v);
  if (entries.length > 64) return `${at} must have at most 64 labels`;
  // Values are game-declared display data: strings, or nested
  // declarative structures (station labels, daily-task lists, tutorial
  // steps, ...), strictly capped and HTML-free. Label NAMES may reuse
  // concept words (input, hud, ...) — they name game concepts, they do
  // not configure the engine, so the protected scan exempts this map.
  const budget = { nodes: 20000 };
  for (const [key, val] of entries) {
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(key)) {
      return `${at}.${key} is not a valid label name`;
    }
    const err = validateDeclarative(val, `${at}.${key}`, 6, budget);
    if (err) return err;
  }
  return null;
}
function validateLegacyStateKeys(v: unknown, at: string): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return `${at} must be an object mapping state keys`;
  const entries = Object.entries(v);
  if (entries.length > 32) return `${at} must have at most 32 mappings`;
  for (const [key, val] of entries) {
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(key) || !sysStr(val, 64)) {
      return `${at}.${key} must map to a legacy state key of 1-64 characters`;
    }
  }
  return null;
}
function validateSystemHead(g: Record<string, unknown>, at: string,
    allowed: readonly string[]): string | null {
  for (const key of Object.keys(g)) {
    if (!allowed.includes(key)) {
      return `${at}.${key} is not part of the generic system schema `
        + `(allowed: ${allowed.join(", ")})`;
    }
  }
  if (typeof g.enabled !== "boolean") return `${at}.enabled must be a boolean`;
  if (g.legacySaveKey !== undefined
    && !(typeof g.legacySaveKey === "string"
      && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(g.legacySaveKey))) {
    return `${at}.legacySaveKey must be a simple save key of 1-64 characters`;
  }
  const labelErr = validateSystemLabels(g.labels, `${at}.labels`);
  if (labelErr) return labelErr;
  const stateKeyErr = validateLegacyStateKeys(
    g.legacyStateKeys, `${at}.legacyStateKeys`);
  if (stateKeyErr) return stateKeyErr;
  if (g.ownerName !== undefined && !sysStr(g.ownerName, 64)) {
    return `${at}.ownerName must be a string of 1-64 characters, no HTML`;
  }
  if (!sysStr(g.currencyName, 32)) {
    return `${at}.currencyName must be a string of 1-32 characters, no HTML`;
  }
  if (!sysInt(g.startingCoins, 0, 100000)) {
    return `${at}.startingCoins must be an integer between 0 and 100000`;
  }
  return null;
}

interface GrowPaths {
  root: string; cells: string; itemKinds: string; parcels: string;
  multiplayer: string; station: (key: string) => string;
}
const GROW_PATHS: GrowPaths = {
  root: "scene.systems.growGrid", cells: "scene.systems.growGrid.cells",
  itemKinds: "scene.systems.growGrid.itemKinds",
  parcels: "scene.systems.growGrid.parcels",
  multiplayer: "scene.systems.growGrid.multiplayer",
  station: (k) => `scene.systems.growGrid.stations.${k}`,
};
const LEGACY_GROW_PATHS: GrowPaths = {
  root: "scene.farming", cells: "scene.farming.plots",
  itemKinds: "scene.farming.crops", parcels: "scene.farming.lands",
  multiplayer: "scene.farming.multiplayer",
  station: (k) => `scene.farming.${k}`,
};

function validateGrowGrid(g: Record<string, unknown>, p: GrowPaths): string | null {
  const head = validateSystemHead(g, p.root, GROW_GRID_KEYS);
  if (head) return head;
  // cells (legacy: plots)
  if (!Array.isArray(g.cells) || g.cells.length < 1
    || g.cells.length > MAX_GROW_GRID_CELLS) {
    return `${p.cells} must be an array of 1-${MAX_GROW_GRID_CELLS} `
      + (p === LEGACY_GROW_PATHS ? "plots" : "cells");
  }
  const cellIds = new Set<string>();
  for (const [i, raw] of g.cells.entries()) {
    const at = `${p.cells}[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    if (!sysId(raw.id)) return `${at}.id must be a string of 1-64 characters`;
    const idKey = String(raw.id);
    if (cellIds.has(idKey)) {
      return `${at}.id "${idKey}" is duplicated; cell ids must be unique`;
    }
    cellIds.add(idKey);
    const err = sysCoord(raw, at);
    if (err) return err;
    if (raw.locked !== undefined && typeof raw.locked !== "boolean") {
      return `${at}.locked must be a boolean`;
    }
    if (raw.price !== undefined && !sysInt(raw.price, 0, 1000000000)) {
      return `${at}.price must be an integer between 0 and 1000000000`;
    }
    const parcel = raw.land ?? raw.parcel;
    if (parcel !== undefined && !sysInt(parcel, 0, PLATFORM.maxPlayersPerRoom - 1)) {
      return `${at}.land must be an integer between 0 and ${PLATFORM.maxPlayersPerRoom - 1}`;
    }
    if (raw.group !== undefined && !sysInt(raw.group, 0, 99)) {
      return `${at}.group must be an integer between 0 and 99`;
    }
    if (raw.groupPrice !== undefined && !sysInt(raw.groupPrice, 0, 1000000000)) {
      return `${at}.groupPrice must be an integer between 0 and 1000000000`;
    }
    if (raw.localId !== undefined && !sysId(raw.localId)) {
      return `${at}.localId must be a string of 1-64 characters`;
    }
    const extra = validateExtras(raw,
      ["id", "x", "y", "z", "locked", "price", "land", "parcel", "group",
       "groupPrice", "localId"], at);
    if (extra) return extra;
  }
  // multiplayer (developer-chosen lobby size, never hardcoded)
  if (g.multiplayer !== undefined) {
    if (!isRecord(g.multiplayer)) return `${p.multiplayer} must be an object`;
    const mp = g.multiplayer;
    if (typeof mp.enabled !== "boolean") {
      return `${p.multiplayer}.enabled must be a boolean`;
    }
    const mpNums: [unknown, string, number][] = [
      [mp.maxPlayers, "maxPlayers", PLATFORM.maxPlayersPerRoom],
      [mp.lands ?? mp.parcels, "lands", PLATFORM.maxPlayersPerRoom],
      [mp.plotsPerLand ?? mp.cellsPerParcel, "plotsPerLand", 128],
    ];
    for (const [v, key, max] of mpNums) {
      if (v !== undefined && !sysInt(v, 1, max)) {
        return `${p.multiplayer}.${key} must be an integer between 1 and ${max}`;
      }
    }
    const extra = validateExtras(mp,
      ["enabled", "maxPlayers", "lands", "parcels", "plotsPerLand",
       "cellsPerParcel"], p.multiplayer);
    if (extra) return extra;
  }
  // parcels (legacy: lands) and/or unlock-group catalog entries
  if (g.parcels !== undefined) {
    if (!Array.isArray(g.parcels) || g.parcels.length > 128) {
      return `${p.parcels} must be an array of at most 128 parcels`;
    }
    for (const [i, raw] of g.parcels.entries()) {
      const at = `${p.parcels}[${i}]`;
      if (!isRecord(raw)) return `${at} must be an object`;
      if (raw.slot !== undefined && !sysInt(raw.slot, 0, PLATFORM.maxPlayersPerRoom - 1)) {
        return `${at}.slot must be an integer between 0 and ${PLATFORM.maxPlayersPerRoom - 1}`;
      }
      for (const axis of ["x", "z"] as const) {
        if (raw[axis] !== undefined
          && (!isNum(raw[axis]) || !bounded(raw[axis], 1e6))) {
          return `${at}.${axis} must be a finite number within ±1000000`;
        }
      }
      if (raw.boardId !== undefined && !sysStr(raw.boardId, 64)) {
        return `${at}.boardId must be a string of 1-64 characters, no HTML`;
      }
      if (raw.group !== undefined && !sysInt(raw.group, 0, 99)) {
        return `${at}.group must be an integer between 0 and 99`;
      }
      if (raw.price !== undefined && !sysInt(raw.price, 0, 1000000000)) {
        return `${at}.price must be an integer between 0 and 1000000000`;
      }
      const ids = raw.cellIds ?? raw.plotIds;
      if (ids !== undefined && (!Array.isArray(ids) || ids.length > MAX_GROW_GRID_CELLS
        || ids.some((id) => !sysId(id)))) {
        return `${at}.cellIds must be an array of at most ${MAX_GROW_GRID_CELLS} cell ids`;
      }
      const extra = validateExtras(raw,
        ["slot", "x", "y", "z", "boardId", "group", "price", "cellIds",
         "plotIds"], at);
      if (extra) return extra;
    }
  }
  // stations: map {shop:{x,y,z},market:{x,y,z},...} (legacy shape) or
  // array [{id,role?,x,y,z,...}]. At least one station is required;
  // the legacy alias always carries shop+market.
  const stationEntries: [string, unknown][] = Array.isArray(g.stations)
    ? g.stations.map((s, i) => [`[${i}]`, s] as [string, unknown])
    : isRecord(g.stations) ? Object.entries(g.stations) : [];
  if (!stationEntries.length || stationEntries.length > 16) {
    return p === LEGACY_GROW_PATHS
      ? `${p.station("shop")} must be an object {x, y, z}`
      : `${p.root}.stations must declare 1-16 stations `
        + "(map {buy:{x,y,z},sell:{x,y,z}} or array [{id,role,x,y,z}])";
  }
  if (p === LEGACY_GROW_PATHS) {
    const legacyStations = { primary: "shop", sell: "market" } as const;
    for (const key of ["primary", "sell"] as const) {
      if (!isRecord((g.stations as Record<string, unknown>)[key])) {
        return `${p.station(legacyStations[key])} must be an object {x, y, z}`;
      }
    }
  }
  for (const [key, raw] of stationEntries) {
    const legacyKey = key === "primary" ? "shop"
      : key === "sell" ? "market" : key === "decor" ? "decorStore" : key;
    const at = Array.isArray(g.stations)
      ? `${p.root}.stations${key}`
      : p.station(p === LEGACY_GROW_PATHS ? legacyKey : key);
    if (!Array.isArray(g.stations)
      && !/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(key)) {
      return `${at} is not a valid station name`;
    }
    if (!isRecord(raw)) return `${at} must be an object {x, y, z}`;
    const err = sysCoord(raw, at);
    if (err) return err;
    if (raw.id !== undefined && !sysStr(raw.id, 64)) {
      return `${at}.id must be a string of 1-64 characters, no HTML`;
    }
    for (const field of ["role", "sign", "paint", "accent", "visual"] as const) {
      if (raw[field] !== undefined && !sysStr(raw[field], 96)) {
        return `${at}.${field} must be a string of 1-96 characters, no HTML`;
      }
    }
    const extra = validateExtras(raw,
      ["id", "x", "y", "z", "role", "sign", "paint", "accent", "visual"], at);
    if (extra) return extra;
  }
  // itemKinds (legacy: crops)
  if (!Array.isArray(g.itemKinds) || g.itemKinds.length < 1
    || g.itemKinds.length > MAX_GROW_GRID_ITEM_KINDS) {
    return `${p.itemKinds} must be an array of 1-${MAX_GROW_GRID_ITEM_KINDS} `
      + (p === LEGACY_GROW_PATHS ? "crops" : "item kinds");
  }
  const kindIds = new Set<string>();
  for (const [i, raw] of g.itemKinds.entries()) {
    const at = `${p.itemKinds}[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    if (!sysId(raw.id)) return `${at}.id must be a string of 1-64 characters`;
    const idKey = String(raw.id);
    if (kindIds.has(idKey)) {
      return `${at}.id "${idKey}" is duplicated; item kind ids must be unique`;
    }
    kindIds.add(idKey);
    if (!sysStr(raw.name, 64)) {
      return `${at}.name must be a string of 1-64 characters, no HTML`;
    }
    const prices: [unknown, string][] = [
      [raw.seedPrice ?? raw.inputPrice, "seedPrice"],
      [raw.sellPrice ?? raw.outputPrice, "sellPrice"],
    ];
    for (const [v, key] of prices) {
      if (!sysInt(v, 0, 1000000000)) {
        return `${at}.${key} must be an integer between 0 and 1000000000`;
      }
    }
    const growth = raw.growthSec ?? raw.durationSec;
    if (!isNum(growth) || growth < 1 || growth > 604800) {
      return `${at}.growthSec must be a finite number between 1 and 604800`;
    }
    if (!sysInt(raw.yield ?? raw.outputYield, 1, 100)) {
      return `${at}.yield must be an integer between 1 and 100`;
    }
    if (!sysInt(raw.unlockLevel, 1, 99)) {
      return `${at}.unlockLevel must be an integer between 1 and 99`;
    }
    if (typeof raw.color !== "string" || !HEX_COLOR_RE.test(raw.color)) {
      return `${at}.color must be a hex colour such as "#f97316"`;
    }
    if (raw.shape !== undefined
      && !["round", "long", "bunch", "spiky", "leafy", "tall"]
        .includes(raw.shape as string)) {
      return `${at}.shape must be round, long, bunch, spiky, leafy or tall`;
    }
    if (raw.premium !== undefined && typeof raw.premium !== "boolean") {
      return `${at}.premium must be a boolean`;
    }
    if (raw.tier !== undefined
      && !["common", "rare", "epic", "legendary", "mythic"]
        .includes(raw.tier as string)) {
      return `${at}.tier must be common, rare, epic, legendary or mythic`;
    }
    const extra = validateExtras(raw,
      ["id", "name", "seedPrice", "inputPrice", "sellPrice", "outputPrice",
       "growthSec", "durationSec", "yield", "outputYield", "unlockLevel",
       "color", "shape", "premium", "tier"], at);
    if (extra) return extra;
  }
  return null;
}

interface CarryPaths {
  root: string; safeZone: string; zones: string; sources: string;
  agents: string; variants: string; upgrades: string; reset: string;
  collection: string;
}
const CARRY_PATHS: CarryPaths = {
  root: "scene.systems.carryQuest",
  safeZone: "scene.systems.carryQuest.safeZone",
  zones: "scene.systems.carryQuest.zones",
  sources: "scene.systems.carryQuest.sources",
  agents: "scene.systems.carryQuest.agents",
  variants: "scene.systems.carryQuest.variants",
  upgrades: "scene.systems.carryQuest.upgrades",
  reset: "scene.systems.carryQuest.reset",
  collection: "scene.systems.carryQuest.collection",
};
const LEGACY_CARRY_PATHS: CarryPaths = {
  root: "scene.eggsteal", safeZone: "scene.eggsteal.hub",
  zones: "scene.eggsteal.zones", sources: "scene.eggsteal.nests",
  agents: "scene.eggsteal.guards", variants: "scene.eggsteal.rarities",
  upgrades: "scene.eggsteal.upgrades", reset: "scene.eggsteal.rebirth",
  collection: "scene.eggsteal.collection",
};

const COLLECTION_KEYS = ["activeLimit", "pendingLimit", "upgradeChance",
  "displaySlots", "entries"] as const;
const COLLECTION_ENTRY_KEYS = ["id", "name", "group", "tier", "income",
  "sell", "color", "accent", "glow", "scale", "shape"] as const;
const COLLECTION_SHAPE_KEYS = ["ears", "tail", "wings", "horns", "snout",
  "crest"] as const;
const strictKeys = (rec: Record<string, unknown>,
    allowed: readonly string[], at: string): string | null => {
  for (const key of Object.keys(rec)) {
    if (!allowed.includes(key)) {
      return `${at}.${key} is not part of the collection schema `
        + `(allowed: ${allowed.join(", ")})`;
    }
  }
  return null;
};

/**
 * carryQuest.collection — optional collectible catalog declaration:
 * {activeLimit 1-32, pendingLimit 1-64, upgradeChance 0-1,
 *  displaySlots? [{slot, points:[[x,y,z],...]}] (<=64 slots,
 *  <=32 points each), entries 1-256 [{id,name,group,tier 0-3,
 *  income 0-1e6, sell int 0-1e9, color/accent hex, glow 0-3,
 *  scale 0.5-3, shape {ears,tail,wings,horns,snout,crest} ints 0-3}]}.
 * STRICT (unlike flexible declarative extras elsewhere): unknown keys
 * anywhere inside collection are rejected, entry ids and display
 * slots must be unique, strings are HTML/control-free. Absent
 * collection (legacy packages) passes unchanged.
 */
function validateCollection(v: unknown, at: string): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return `${at} must be an object`;
  const keyErr = strictKeys(v, COLLECTION_KEYS, at);
  if (keyErr) return keyErr;
  if (!sysInt(v.activeLimit, 1, 32)) {
    return `${at}.activeLimit must be an integer between 1 and 32`;
  }
  if (!sysInt(v.pendingLimit, 1, 64)) {
    return `${at}.pendingLimit must be an integer between 1 and 64`;
  }
  if (!isNum(v.upgradeChance) || v.upgradeChance < 0 || v.upgradeChance > 1) {
    return `${at}.upgradeChance must be a finite number between 0 and 1`;
  }
  if (v.displaySlots !== undefined) {
    if (!Array.isArray(v.displaySlots)
      || v.displaySlots.length > MAX_COLLECTION_DISPLAY_SLOTS) {
      return `${at}.displaySlots must be an array of at most `
        + `${MAX_COLLECTION_DISPLAY_SLOTS}`;
    }
    const slots = new Set<number>();
    for (const [i, raw] of v.displaySlots.entries()) {
      const slotAt = `${at}.displaySlots[${i}]`;
      if (!isRecord(raw)) return `${slotAt} must be an object`;
      const slotKeyErr = strictKeys(raw, ["slot", "points"], slotAt);
      if (slotKeyErr) return slotKeyErr;
      if (!sysInt(raw.slot, 0, MAX_COLLECTION_DISPLAY_SLOTS - 1)) {
        return `${slotAt}.slot must be an integer between 0 and `
          + `${MAX_COLLECTION_DISPLAY_SLOTS - 1}`;
      }
      const slot = raw.slot as number;
      if (slots.has(slot)) {
        return `${slotAt}.slot ${slot} is duplicated; `
          + "display slots must be unique";
      }
      slots.add(slot);
      if (!Array.isArray(raw.points) || raw.points.length < 1
        || raw.points.length > MAX_COLLECTION_DISPLAY_POINTS) {
        return `${slotAt}.points must be an array of `
          + `1-${MAX_COLLECTION_DISPLAY_POINTS} [x, y, z] points`;
      }
      for (const [j, point] of raw.points.entries()) {
        if (!Array.isArray(point) || point.length !== 3
          || point.some((c) => !isNum(c) || !bounded(c, 1e6))) {
          return `${slotAt}.points[${j}] must be [x, y, z] finite `
            + "numbers within \u00b11000000";
        }
      }
    }
  }
  if (!Array.isArray(v.entries) || v.entries.length < 1
    || v.entries.length > MAX_COLLECTION_ENTRIES) {
    return `${at}.entries must be an array of 1-${MAX_COLLECTION_ENTRIES}`;
  }
  const entryIds = new Set<string>();
  for (const [i, raw] of v.entries.entries()) {
    const entryAt = `${at}.entries[${i}]`;
    if (!isRecord(raw)) return `${entryAt} must be an object`;
    const entryKeyErr = strictKeys(raw, COLLECTION_ENTRY_KEYS, entryAt);
    if (entryKeyErr) return entryKeyErr;
    if (!sysStr(raw.id, 64)) {
      return `${entryAt}.id must be a string of 1-64 characters, no HTML`;
    }
    if (entryIds.has(raw.id)) {
      return `${entryAt}.id "${raw.id}" is duplicated; `
        + "collection entry ids must be unique";
    }
    entryIds.add(raw.id);
    if (!sysStr(raw.name, 64)) {
      return `${entryAt}.name must be a string of 1-64 characters, no HTML`;
    }
    if (!sysStr(raw.group, 64)) {
      return `${entryAt}.group must be a string of 1-64 characters, no HTML`;
    }
    if (!sysInt(raw.tier, 0, 3)) {
      return `${entryAt}.tier must be an integer between 0 and 3`;
    }
    if (!isNum(raw.income) || raw.income < 0 || raw.income > 1000000) {
      return `${entryAt}.income must be a finite number between 0 and 1000000`;
    }
    if (!sysInt(raw.sell, 0, 1000000000)) {
      return `${entryAt}.sell must be an integer between 0 and 1000000000`;
    }
    if (typeof raw.color !== "string" || !HEX_COLOR_RE.test(raw.color)) {
      return `${entryAt}.color must be a hex colour such as "#f97316"`;
    }
    if (typeof raw.accent !== "string" || !HEX_COLOR_RE.test(raw.accent)) {
      return `${entryAt}.accent must be a hex colour such as "#f97316"`;
    }
    if (!sysInt(raw.glow, 0, 3)) {
      return `${entryAt}.glow must be an integer between 0 and 3`;
    }
    if (!isNum(raw.scale) || raw.scale < 0.5 || raw.scale > 3) {
      return `${entryAt}.scale must be a finite number between 0.5 and 3`;
    }
    if (!isRecord(raw.shape)) return `${entryAt}.shape must be an object`;
    const shapeKeyErr = strictKeys(
      raw.shape, COLLECTION_SHAPE_KEYS, `${entryAt}.shape`);
    if (shapeKeyErr) return shapeKeyErr;
    for (const part of COLLECTION_SHAPE_KEYS) {
      if (!sysInt(raw.shape[part], 0, 3)) {
        return `${entryAt}.shape.${part} must be an integer between 0 and 3`;
      }
    }
  }
  return null;
}

const AGENT_DESIGN_KEYS = ["color", "accent", "scale", "ears", "tail",
  "wings", "horns", "snout", "crest", "glow"] as const;
const AGENT_DESIGN_PARTS = ["ears", "tail", "wings", "horns", "snout",
  "crest", "glow"] as const;
/** agents[].design — optional realistic-enemy look declaration.
 *  STRICT like collection: unknown keys rejected (fail-closed);
 *  every field optional, each bounded when present. */
function validateAgentDesign(v: unknown, at: string): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return `${at} must be an object`;
  for (const key of Object.keys(v)) {
    if (!(AGENT_DESIGN_KEYS as readonly string[]).includes(key)) {
      return `${at}.${key} is not part of the agent design schema `
        + `(allowed: ${AGENT_DESIGN_KEYS.join(", ")})`;
    }
  }
  for (const f of ["color", "accent"] as const) {
    if (v[f] !== undefined
      && (typeof v[f] !== "string" || !HEX_COLOR_RE.test(v[f]))) {
      return `${at}.${f} must be a hex colour such as "#f97316"`;
    }
  }
  if (v.scale !== undefined
    && (!isNum(v.scale) || v.scale < 0.1 || v.scale > 10)) {
    return `${at}.scale must be a finite number between 0.1 and 10`;
  }
  for (const part of AGENT_DESIGN_PARTS) {
    if (v[part] !== undefined && !sysInt(v[part], 0, 3)) {
      return `${at}.${part} must be an integer between 0 and 3`;
    }
  }
  return null;
}

function validateCarryQuest(g: Record<string, unknown>, p: CarryPaths): string | null {
  const head = validateSystemHead(g, p.root, CARRY_QUEST_KEYS);
  if (head) return head;
  if (!isRecord(g.safeZone)) return `${p.safeZone} must be an object`;
  const safeErr = sysCoord(g.safeZone, p.safeZone);
  if (safeErr) return safeErr;
  const radius = g.safeZone.r ?? g.safeZone.radius;
  if (!isNum(radius) || radius < 2 || radius > 200) {
    return `${p.safeZone}.r must be 2-200`;
  }
  const lists: [string, unknown, number, number][] = [
    [p.zones, g.zones, 1, 16], [p.sources, g.sources, 1, 96],
    [p.agents, g.agents, 0, 48], [p.variants, g.variants, 1, 12],
    [p.upgrades, g.upgrades, 0, 12],
  ];
  for (const [at, v, min, max] of lists) {
    if (!Array.isArray(v) || v.length < min || v.length > max) {
      return `${at} must be an array of ${min}-${max}`;
    }
  }
  for (const [i, raw] of (g.zones as unknown[]).entries()) {
    const at = `${p.zones}[${i}]`;
    if (!isRecord(raw) || !sysStr(raw.id, 64) || !sysStr(raw.name, 64)
      || !isNum(raw.minZ) || !bounded(raw.minZ, 1e6)
      || !isNum(raw.maxZ) || !bounded(raw.maxZ, 1e6) || raw.maxZ <= raw.minZ
      || !sysInt(raw.unlockCost, 0, 1000000000)) {
      return `${at} invalid`;
    }
    const weights = raw.eggWeights ?? raw.variantWeights;
    if (weights !== undefined && (!Array.isArray(weights)
      || weights.length > 12
      || weights.some((w) => !isNum(w) || w < 0 || w > 10000))) {
      return `${at}.eggWeights invalid`;
    }
    const agentSpeed = raw.guardSpeed ?? raw.agentSpeed;
    if (agentSpeed !== undefined
      && (!isNum(agentSpeed) || agentSpeed < 0 || agentSpeed > 20)) {
      return `${at}.guardSpeed must be 0-20`;
    }
    const agentCount = raw.guardCount ?? raw.agentCount;
    if (agentCount !== undefined && !sysInt(agentCount, 0, 32)) {
      return `${at}.guardCount must be an integer 0-32`;
    }
    const extra = validateExtras(raw,
      ["id", "name", "minZ", "maxZ", "unlockCost", "eggWeights",
       "variantWeights", "guardSpeed", "guardCount", "agentSpeed",
       "agentCount"], at);
    if (extra) return extra;
  }
  // Guardian references resolve against the declared agent ids;
  // a dangling reference (incl. no agents at all) fails closed.
  const agentIds = new Set<string>();
  for (const raw of g.agents as unknown[]) {
    if (isRecord(raw) && typeof raw.id === "string") agentIds.add(raw.id);
  }
  for (const [i, raw] of (g.sources as unknown[]).entries()) {
    const at = `${p.sources}[${i}]`;
    if (!isRecord(raw) || !sysStr(raw.id, 64)
      || !sysStr(raw.zone ?? raw.zoneId, 64)) {
      return `${at} invalid`;
    }
    if (raw.guardian !== undefined) {
      if (!sysStr(raw.guardian, 64)) {
        return `${at}.guardian must be an agent id string of 1-64 `
          + "characters, no HTML";
      }
      if (!agentIds.has(raw.guardian)) {
        return `${at}.guardian "${raw.guardian}" does not reference `
          + `an existing ${p.agents} id`;
      }
    }
    const err = sysCoord(raw, at);
    if (err) return err;
    const extra = validateExtras(raw,
      ["id", "zone", "zoneId", "x", "y", "z", "guardian"], at);
    if (extra) return extra;
  }
  for (const [i, raw] of (g.agents as unknown[]).entries()) {
    const at = `${p.agents}[${i}]`;
    const catchR = isRecord(raw) ? raw.catchR ?? raw.catchRadius : undefined;
    if (!isRecord(raw) || !sysStr(raw.id, 64)
      || !sysStr(raw.zone ?? raw.zoneId, 64)
      || !isNum(raw.pace) || raw.pace < 0.5 || raw.pace > 9
      || !isNum(raw.vision) || raw.vision < 4 || raw.vision > 60
      || !isNum(catchR) || catchR < 0.6 || catchR > 3) {
      return `${at} invalid`;
    }
    if (raw.archetype !== undefined && !sysStr(raw.archetype, 64)) {
      return `${at}.archetype must be a string of 1-64 characters, no HTML`;
    }
    const designErr = validateAgentDesign(raw.design, `${at}.design`);
    if (designErr) return designErr;
    if (raw.chaseBoost !== undefined
      && (!isNum(raw.chaseBoost) || raw.chaseBoost < 1
        || raw.chaseBoost > 3)) {
      return `${at}.chaseBoost must be a finite number between 1 and 3`;
    }
    const err = sysCoord(raw, at);
    if (err) return err;
    if (!Array.isArray(raw.patrol) || raw.patrol.length < 1
      || raw.patrol.length > 8
      || raw.patrol.some((w) => !Array.isArray(w) || w.length !== 2
        || !isNum(w[0]) || !bounded(w[0], 1e6)
        || !isNum(w[1]) || !bounded(w[1], 1e6))) {
      return `${at}.patrol invalid`;
    }
    const extra = validateExtras(raw,
      ["id", "zone", "zoneId", "archetype", "x", "y", "z", "patrol",
       "pace", "vision", "catchR", "catchRadius", "design",
       "chaseBoost"], at);
    if (extra) return extra;
  }
  for (const [i, raw] of (g.variants as unknown[]).entries()) {
    const at = `${p.variants}[${i}]`;
    const hatch = isRecord(raw)
      ? raw.hatchSec ?? raw.durationSec ?? raw.transformSec : undefined;
    const sell = isRecord(raw) ? raw.sellValue ?? raw.outputValue : undefined;
    const income = isRecord(raw)
      ? raw.petIncome ?? raw.income ?? raw.yieldRate : undefined;
    if (!isRecord(raw) || !sysStr(raw.id, 64) || !sysStr(raw.name, 64)
      || typeof raw.color !== "string" || !HEX_COLOR_RE.test(raw.color)
      || !isNum(raw.weight) || raw.weight < 0 || raw.weight > 10000
      || !isNum(raw.speedPenalty) || raw.speedPenalty < 0
      || raw.speedPenalty > 0.6
      || !isNum(hatch) || hatch < 1 || hatch > 604800
      || !sysInt(sell, 0, 1000000000)
      || !isNum(income) || income < 0 || income > 100000) {
      return `${at} invalid`;
    }
    const extra = validateExtras(raw,
      ["id", "name", "color", "weight", "speedPenalty", "hatchSec",
       "durationSec", "transformSec", "sellValue", "outputValue",
       "petIncome", "income", "yieldRate"], at);
    if (extra) return extra;
  }
  for (const [i, raw] of (g.upgrades as unknown[]).entries()) {
    const at = `${p.upgrades}[${i}]`;
    if (!isRecord(raw) || !sysStr(raw.id, 64) || !sysStr(raw.name, 64)
      || !sysInt(raw.baseCost, 1, 1000000000)
      || !isNum(raw.growth) || raw.growth < 1 || raw.growth > 10
      || !sysInt(raw.max, 1, 50)) {
      return `${at} invalid`;
    }
    const extra = validateExtras(raw,
      ["id", "name", "baseCost", "growth", "max"], at);
    if (extra) return extra;
  }
  if (g.reset !== undefined && (!isRecord(g.reset)
    || !sysInt(g.reset.baseCost, 1, 1000000000)
    || !isNum(g.reset.growth) || g.reset.growth < 1 || g.reset.growth > 20)) {
    return `${p.reset} invalid`;
  }
  if (isRecord(g.reset)) {
    const extra = validateExtras(g.reset, ["baseCost", "growth"], p.reset);
    if (extra) return extra;
  }
  const safeExtra = validateExtras(g.safeZone, ["x", "y", "z", "r", "radius"],
    p.safeZone);
  if (safeExtra) return safeExtra;
  // Declared progression rolls/ladder (kernel-executed): bounded,
  // fail-closed like collection.
  for (const key of ["mutations", "petSizes"] as const) {
    const list = g[key];
    if (list === undefined) continue;
    if (!Array.isArray(list) || list.length > 32) {
      return `${p.root}.${key} must be an array of at most 32`;
    }
    for (const [i, raw] of list.entries()) {
      const at = `${p.root}.${key}[${i}]`;
      if (!isRecord(raw) || !sysStr(raw.id, 64) || !sysStr(raw.name, 64)
        || !isNum(raw.chance) || raw.chance < 0 || raw.chance > 1) {
        return `${at} invalid`;
      }
      const mult = raw.incomeMultiplier ?? raw.multiplier;
      if (!isNum(mult) || mult < 0 || mult > 1000) {
        return `${at}.multiplier must be 0-1000`;
      }
      if (raw.scale !== undefined
        && (!isNum(raw.scale) || raw.scale < 0.3 || raw.scale > 5)) {
        return `${at}.scale must be 0.3-5`;
      }
      const extra = validateExtras(raw,
        ["id", "name", "color", "chance", "multiplier",
         "incomeMultiplier", "scale"], at);
      if (extra) return extra;
    }
  }
  if (g.dailyRewards !== undefined
    && (!Array.isArray(g.dailyRewards) || g.dailyRewards.length < 1
      || g.dailyRewards.length > 31
      || g.dailyRewards.some((d) => !isNum(d) || d < 0 || d > 1e12))) {
    return `${p.root}.dailyRewards must be 1-31 non-negative numbers`;
  }
  if (g.carryStyle !== undefined && g.carryStyle !== "twoHandFront") {
    return `${p.root}.carryStyle must be "twoHandFront"`;
  }
  return validateCollection(g.collection, p.collection);
}

/** Legacy scene.farming -> generic growGrid (declarations preserved). */
export function legacyFarmingToGrowGrid(f: Record<string, unknown>):
    Record<string, unknown> {
  const stations: Record<string, unknown> = {};
  const stationKeys = { shop: "primary", market: "sell",
    decorStore: "decor" } as const;
  for (const key of ["shop", "market", "decorStore"] as const) {
    if (f[key] !== undefined) stations[stationKeys[key]] = f[key];
  }
  const labels: Record<string, unknown> = {
    ...(isRecord(f.labels) ? f.labels : {}),
    ...(typeof f.ownerName === "string" ? { owner: f.ownerName } : {}),
  };
  const parcels = [
    ...(Array.isArray(f.lands) ? f.lands : []),
    ...(Array.isArray(f.plotGroups) ? f.plotGroups
      : Array.isArray(f.groups) ? f.groups : []),
  ];
  return {
    enabled: f.enabled,
    ...(f.legacySaveKey !== undefined
      ? { legacySaveKey: f.legacySaveKey } : {}),
    ...(f.legacyStateKeys !== undefined
      ? { legacyStateKeys: f.legacyStateKeys } : {}),
    ...(f.ownerName !== undefined ? { ownerName: f.ownerName } : {}),
    ...(Object.keys(labels).length ? { labels } : {}),
    currencyName: f.currencyName, startingCoins: f.startingCoins,
    ...(f.multiplayer !== undefined ? { multiplayer: f.multiplayer } : {}),
    ...(parcels.length || f.lands !== undefined ? { parcels } : {}),
    cells: f.plots, stations, itemKinds: f.crops,
  };
}
/** Legacy scene.eggsteal -> generic carryQuest (declarations preserved). */
export function legacyEggstealToCarryQuest(e: Record<string, unknown>):
    Record<string, unknown> {
  return {
    enabled: e.enabled,
    ...(e.legacySaveKey !== undefined
      ? { legacySaveKey: e.legacySaveKey } : {}),
    ...(e.legacyStateKeys !== undefined
      ? { legacyStateKeys: e.legacyStateKeys } : {}),
    ...(e.labels !== undefined ? { labels: e.labels } : {}),
    currencyName: e.currencyName, startingCoins: e.startingCoins,
    safeZone: e.hub, zones: e.zones, sources: e.nests, agents: e.guards,
    variants: e.rarities, upgrades: e.upgrades,
    ...(e.rebirth !== undefined ? { reset: e.rebirth } : {}),
  };
}
const LEGACY_FARMING_KEYS = [
  "enabled", "ownerName", "legacySaveKey", "legacyStateKeys", "labels",
  "currencyName",
  "startingCoins", "multiplayer", "lands", "plots", "shop", "market",
  "decorStore", "crops", "plotGroups", "groups",
] as const;
const LEGACY_EGGSTEAL_KEYS = [
  "enabled", "legacySaveKey", "legacyStateKeys", "labels", "currencyName",
  "startingCoins",
  "hub", "zones", "nests", "guards", "rarities", "upgrades", "rebirth",
] as const;

/**
 * Validate scene.systems plus the legacy aliases scene.farming /
 * scene.eggsteal (each present block is validated under the path the
 * developer sent; generic systems win at normalization time).
 */
export function validateSceneSystems(scene: Record<string, unknown>): string | null {
  const systems = scene.systems;
  if (systems !== undefined) {
    if (!isRecord(systems)) return "scene.systems must be an object";
    for (const key of Object.keys(systems)) {
      if (!(SCENE_SYSTEM_KEYS as readonly string[]).includes(key)) {
        return `scene.systems.${key} is not a generic system `
          + `(allowed: ${SCENE_SYSTEM_KEYS.join(", ")})`;
      }
    }
    if (systems.growGrid !== undefined) {
      if (!isRecord(systems.growGrid)) {
        return "scene.systems.growGrid must be an object";
      }
      const err = validateGrowGrid(systems.growGrid, GROW_PATHS);
      if (err) return err;
    }
    if (systems.carryQuest !== undefined) {
      if (!isRecord(systems.carryQuest)) {
        return "scene.systems.carryQuest must be an object";
      }
      const err = validateCarryQuest(systems.carryQuest, CARRY_PATHS);
      if (err) return err;
    }
  }
  if (scene.farming !== undefined) {
    if (!isRecord(scene.farming)) return "scene.farming must be an object";
    for (const key of Object.keys(scene.farming)) {
      if (!(LEGACY_FARMING_KEYS as readonly string[]).includes(key)) {
        return `scene.farming.${key} is not part of the legacy farming `
          + "schema; declare it under scene.systems.growGrid "
          + `(${GROW_GRID_KEYS.join(", ")})`;
      }
    }
    if (scene.farming.ownerName !== undefined
      && !sysStr(scene.farming.ownerName, 64)) {
      return "scene.farming.ownerName must be a string of 1-64 characters";
    }
    const err = validateGrowGrid(
      legacyFarmingToGrowGrid(scene.farming), LEGACY_GROW_PATHS);
    if (err) return err;
  }
  if (scene.eggsteal !== undefined) {
    if (!isRecord(scene.eggsteal)) return "scene.eggsteal must be an object";
    for (const key of Object.keys(scene.eggsteal)) {
      if (!(LEGACY_EGGSTEAL_KEYS as readonly string[]).includes(key)) {
        return `scene.eggsteal.${key} is not part of the legacy eggsteal `
          + "schema; declare it under scene.systems.carryQuest "
          + `(${CARRY_QUEST_KEYS.join(", ")})`;
      }
    }
    const err = validateCarryQuest(
      legacyEggstealToCarryQuest(scene.eggsteal), LEGACY_CARRY_PATHS);
    if (err) return err;
  }
  return null;
}
/** Back-compat export: legacy eggsteal block validation via carryQuest. */
export function validateSceneEggsteal(v: unknown): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return "scene.eggsteal must be an object";
  return validateCarryQuest(legacyEggstealToCarryQuest(v), LEGACY_CARRY_PATHS);
}

/**
 * scene.runtime — generic declarative game program (OS-like runtime).
 * The platform app knows no genre and no game rules: a game declares
 * capabilities, variables, formulas, player state (health/stamina/
 * inventory/currencies/tags only), the one bounded character
 * declaration (runtime.character: speed/scale/jump/gravity/health/
 * toggles/speedRule-or-flat-alias/design/animations — Boy/Girl model/rig and
 * default buttons stay platform-controlled), entities with
 * components, prefabs, zones, terrain, input actions bound to engine
 * control events, HUD elements, quests, dialogues, economy, event
 * instruction lists, multiplayer and save declarations, and the engine
 * interprets them. Instructions are {op, ...} objects from a broad
 * generic vocabulary. Everything is strictly capped (depth, node
 * budget, array/object sizes, string lengths, finite bounded numbers,
 * no HTML/control characters; expression strings may use < > but never
 * markup) so a runtime program can never smuggle code or protected
 * overrides past deploy validation.
 */
export const RUNTIME_OPS = [
  "set", "add", "multiply", "clamp", "toggle", "if", "emit", "message",
  "sound", "vfx", "spawn", "despawn", "teleport", "damage", "heal",
  "give", "take", "buy", "sell", "questStart", "questAdvance",
  "questComplete", "dialogue", "vehicleEnter", "vehicleExit",
  "projectile", "applyForce", "setVelocity", "setComponent",
  "animation", "hud", "save", "win", "lose", "score", "wait",
] as const;
export const RUNTIME_COMPONENTS = [
  "render", "physics", "health", "ai", "combat", "inventory", "economy",
  "vehicle", "animation", "audio", "vfx", "network", "save",
] as const;
export const RUNTIME_INPUT_CONTROLS = [
  "context", "jump", "sit", "lie", "run", "joystick", "camera", "hud-button",
] as const;
export const RUNTIME_INPUT_TRIGGERS = [
  "pressed", "released", "held", "axis",
] as const;
export const RUNTIME_HUD_KINDS = ["text", "bar", "chip", "counter", "button"] as const;
/** Default engine buttons: protected, a game may only ADD extra buttons. */
export const PROTECTED_HUD_BUTTON_IDS: readonly string[] =
  PROTECTED_ACTION_BUTTON_IDS;
export const MAX_RUNTIME_ENTITIES = 2000;
const RUNTIME_TOP_KEYS = [
  "version", "enabled", "capabilities", "variables", "formulas",
  "player", "entities", "prefabs", "zones", "terrain", "inputActions",
  "hud", "quests", "dialogues", "economy", "events", "multiplayer", "character",
  "actionButtons", "save", "ownerPlots", "trainingStations",
] as const;
const RUNTIME_PLAYER_KEYS = [
  "health", "stamina", "inventory", "currencies", "tags",
] as const;
const RUNTIME_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RUNTIME_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RUNTIME_EXPR_KEYS = new Set([
  "when", "visiblewhen", "condition", "formula", "expr", "expression",
]);
const RUNTIME_ASSET_KEYS = new Set([
  "model", "asset", "texture", "mesh", "material", "sound", "audio",
  "icon", "image", "url", "path", "src", "file",
]);
const rtId = (v: unknown): v is string =>
  typeof v === "string" && RUNTIME_ID_RE.test(v);
const rtStr = (v: unknown, max: number): v is string =>
  typeof v === "string" && v.length >= 1 && v.length <= max
  && !SYS_HTML_RE.test(v);
const rtExpr = (v: unknown, max = 512): v is string =>
  typeof v === "string" && v.length >= 1 && v.length <= max
  && !/[\u0000-\u001f\u007f]/.test(v)
  && !/<\s*\/?\s*(script|style|iframe|img|svg|html|body|head|link|meta|object|embed|form|input|button|div|span)\b/i.test(v); // comparisons ok, markup never
/** Number, or an expression string evaluated by the runtime. */
const rtNumOrExpr = (v: unknown, min: number, max: number): boolean =>
  (isNum(v) && v >= min && v <= max) || rtExpr(v);
const rtTags = (v: unknown, at: string, max = 32): string | null => {
  if (v === undefined) return null;
  if (!Array.isArray(v) || v.length > max
    || v.some((t) => !rtStr(t, 64))) {
    return `${at} must be an array of at most ${max} tag strings`;
  }
  return null;
};

/** Instruction operand guard: game logic may damage/heal/feed/teleport
 *  the player and set player health/inventory/currency state, but may
 *  never drive the protected character (animation, velocity, force,
 *  movement/speed/jump/gravity/model/rig/controller component or path). */
function validateRuntimeInstructionTarget(
  ins: Record<string, unknown>, at: string, section: string,
): string | null {
  const op = ins.op as string;
  const targetRaw = ins.target ?? ins.entity ?? ins.entityId
    ?? ins.subject ?? ins.recipient;
  const target = typeof targetRaw === "string"
    ? normalizeKey(targetRaw) : "";
  const selfIsPlayer = section !== "entities" && section !== "prefabs";
  const protectedTarget = RUNTIME_PROTECTED_TARGET_IDS.has(target)
    || (target === "self" && selfIsPlayer);
  // Knockback (applyForce) is a game mechanic the engine applies to
  // the player, like a trap throw; directly driving Boy/Girl
  // animation or velocity is a protected movement override.
  if (protectedTarget && (op === "animation" || op === "setVelocity")) {
    return `${at} is protected: a game cannot drive Boy/Girl animation `
      + "or velocity; movement is platform-controlled";
  }
  if (op === "setComponent" && protectedTarget) {
    const comp = typeof ins.component === "string"
      ? normalizeKey(ins.component) : "";
    if (["animation", "movement", "controller", "model", "rig",
      "character", "physics"].includes(comp)) {
      return `${at} is protected: a game cannot set a Boy/Girl `
        + `${ins.component as string} component; the character system is `
        + "platform-controlled";
    }
  }
  // Path-like operands (path/field/variable/key/name/component) must not
  // address protected player state, e.g. set path "player.speed".
  const protectedPath = (v: unknown): boolean => {
    if (typeof v !== "string") return false;
    const parts = v.split(/[._/-]+/).map(normalizeKey).filter(Boolean);
    const joined = parts.join("");
    if (/^(player|boy|girl|character|avatar)(speed|movement|jump|gravity|model|rig|animation|controller)/.test(joined)) {
      return true;
    }
    const head = parts[0] ?? "";
    if (RUNTIME_PROTECTED_TARGET_IDS.has(head)
      && parts.slice(1).some((p) => PROTECTED_KEYS.has(p)
        || RUNTIME_CHARACTER_IDENTITY_KEYS.has(p))) return true;
    return protectedTarget && parts.some((p) => PROTECTED_KEYS.has(p));
  };
  for (const field of ["path", "field", "variable", "key", "name",
    "component", "target"] as const) {
    if (protectedPath(ins[field])) {
      return `${at}.${field} is protected: Boy/Girl model, rig, movement, `
        + "animation, speed, jump and gravity are platform-controlled "
        + "and cannot be changed by a game";
    }
  }
  return null;
}

function validateRuntimeInstruction(
  raw: unknown, at: string, section: string,
): string | null {
  if (!isRecord(raw)) return `${at} must be an instruction object {op, ...}`;
  if (typeof raw.op !== "string"
    || !(RUNTIME_OPS as readonly string[]).includes(raw.op)) {
    return `${at}.op must be one of: ${RUNTIME_OPS.join(", ")}`;
  }
  const targetErr = validateRuntimeInstructionTarget(raw, at, section);
  if (targetErr) return targetErr;
  if (raw.op === "if") {
    const cond = raw.condition ?? raw.when;
    if (cond !== undefined && !rtExpr(cond)) {
      return `${at}.condition must be an expression string of at most 512 characters, no HTML`;
    }
  }
  if (raw.op === "wait") {
    const secs = raw.seconds ?? raw.duration ?? raw.ms;
    if (secs !== undefined && !rtNumOrExpr(secs, 0, 86400000)) {
      return `${at}.seconds must be a finite number between 0 and 86400`;
    }
  }
  // amount/count/price are numeric operands; `value` may be any
  // declarative data (set/setComponent payload), deep-capped below.
  for (const field of ["amount", "count", "price"] as const) {
    if (raw[field] !== undefined
      && !rtNumOrExpr(raw[field], -1e9, 1e9)) {
      return `${at}.${field} must be a finite number or expression`;
    }
  }
  for (const field of ["then", "else", "do"] as const) {
    if (raw[field] !== undefined && !Array.isArray(raw[field])) {
      return `${at}.${field} must be an array of instructions`;
    }
  }
  return null;
}
function validateRuntimeInstructions(
  v: unknown, at: string, section: string, max = 512,
): string | null {
  if (!Array.isArray(v) || v.length > max) {
    return `${at} must be an array of at most ${max} instructions`;
  }
  for (const [i, ins] of v.entries()) {
    const err = validateRuntimeInstruction(ins, `${at}[${i}]`, section);
    if (err) return err;
  }
  return null;
}

/** Deep cap check over the whole runtime program: depth, node budget,
 *  key/array/string sizes, finite bounded numbers, no HTML/control
 *  characters, no prototype-polluting keys, no protected asset paths,
 *  and every {op, ...} object anywhere is a valid instruction.
 *  Terrain heightfield sample grids get their own larger numeric cap. */
function validateRuntimeData(
  v: unknown, at: string, segments: (string | number)[],
  depth: number, budget: { nodes: number },
): string | null {
  if (--budget.nodes < 0) return "scene.runtime is too large (declaration cap)";
  const section = typeof segments[1] === "string" ? segments[1] : "";
  if (v === null || typeof v === "boolean") return null;
  if (typeof v === "number") {
    if (!Number.isFinite(v) || Math.abs(v) > 1e9) {
      return `${at} must be a finite number within ±1000000000`;
    }
    const key = normalizeKey(String(segments[segments.length - 1] ?? ""));
    if (key.includes("speed") && Math.abs(v) > 10000
      && (section === "entities" || section === "prefabs")) {
      return `${at} must be within ±10000 (entity speed)`;
    }
    if (key.startsWith("gravity") && Math.abs(v) > 1000) {
      return `${at} must be within ±1000 (gravity)`;
    }
    return null;
  }
  if (typeof v === "string") {
    const key = normalizeKey(String(segments[segments.length - 1] ?? ""));
    if (section === "formulas" || RUNTIME_EXPR_KEYS.has(key)) {
      return rtExpr(v)
        ? null
        : `${at} must be an expression string of at most 512 characters, no HTML`;
    }
    if (v.length > 1024 || SYS_HTML_RE.test(v)) {
      return `${at} must be a string of at most 1024 characters, no HTML`;
    }
    if (RUNTIME_ASSET_KEYS.has(key)
      && PROTECTED_PACKAGE_PATHS.some((p) => v.toLowerCase().includes(p))) {
      return `${at} is protected: platform character/engine assets may `
        + "not be replaced by a game";
    }
    return null;
  }
  if (depth <= 0) return `${at} is nested too deeply (max 16 levels)`;
  if (Array.isArray(v)) {
    const isHeightSamples = section === "terrain"
      && segments.includes("heightfield")
      && ["heights", "data", "samples"].includes(
        String(segments[segments.length - 1] ?? ""));
    if (isHeightSamples) {
      // Flat or row-major sample grid: bounded count + finite heights,
      // counted cheaply against the node budget.
      let total = 0;
      const rows: unknown[] = v.length && Array.isArray(v[0]) ? v : [v];
      if (rows.length > 512) {
        return `${at} must have at most 512 rows`;
      }
      for (const row of rows) {
        if (!Array.isArray(row) || row.length > 512) {
          return `${at} rows must be arrays of at most 512 samples`;
        }
        total += row.length;
        if (total > 65536) return `${at} must have at most 65536 samples`;
        for (const sample of row) {
          if (!isNum(sample) || Math.abs(sample) > 100000) {
            return `${at} samples must be finite numbers within ±100000`;
          }
        }
      }
      budget.nodes -= Math.ceil(total / 64);
      return budget.nodes < 0
        ? "scene.runtime is too large (declaration cap)" : null;
    }
    if (v.length > 4096) return `${at} must be an array of at most 4096`;
    for (const [i, item] of v.entries()) {
      const err = validateRuntimeData(item, `${at}[${i}]`,
        [...segments, i], depth - 1, budget);
      if (err) return err;
    }
    return null;
  }
  if (isRecord(v)) {
    const keys = Object.keys(v);
    if (keys.length > 64) return `${at} must have at most 64 fields`;
    if (v.op !== undefined) {
      const err = validateRuntimeInstruction(v, at, section);
      if (err) return err;
    }
    for (const key of keys) {
      if (!RUNTIME_KEY_RE.test(key)
        || ["__proto__", "constructor", "prototype"].includes(key)) {
        return `${at}.${key} is not a valid declaration field name`;
      }
      const err = validateRuntimeData(v[key], `${at}.${key}`,
        [...segments, key], depth - 1, budget);
      if (err) return err;
    }
    return null;
  }
  return `${at} must be declarative JSON data`;
}

function validateRuntimeTransform(v: unknown, at: string): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return `${at} must be an object`;
  for (const field of ["position", "rotation", "scale"] as const) {
    const p = v[field];
    if (p === undefined) continue;
    const okRecord = isRecord(p) && ["x", "y", "z"].every((axis) =>
      p[axis] === undefined
      || (isNum(p[axis]) && bounded(p[axis] as number, 1e6)));
    const okArray = Array.isArray(p) && p.length === 3
      && p.every((n) => isNum(n) && bounded(n, 1e6));
    if (!okRecord && !okArray) {
      return `${at}.${field} must be {x, y, z} finite numbers within ±1000000`;
    }
  }
  for (const axis of ["x", "y", "z", "rotX", "rotY", "rotZ"] as const) {
    if (v[axis] !== undefined
      && (!isNum(v[axis]) || !bounded(v[axis], 1e6))) {
      return `${at}.${axis} must be a finite number within ±1000000`;
    }
  }
  if (v.parent !== undefined && !rtId(v.parent)) {
    return `${at}.parent must be an entity id`;
  }
  return null;
}

function validateRuntimeEntity(
  raw: unknown, at: string, idRequired: boolean,
): string | null {
  if (!isRecord(raw)) return `${at} must be an object`;
  for (const key of Object.keys(raw)) {
    if (!["id", "name", "tags", "transform", "components", "extends",
      "base", "lifetimeSec", "enabled"].includes(key)) {
      return `${at}.${key} is not part of the runtime entity schema `
        + "(id, name, tags, transform, components)";
    }
  }
  if ((idRequired || raw.id !== undefined) && !rtId(raw.id)) {
    return `${at}.id must be an id of 1-64 characters`;
  }
  if (raw.name !== undefined && !rtStr(raw.name, 128)) {
    return `${at}.name must be a string of 1-128 characters, no HTML`;
  }
  const tagErr = rtTags(raw.tags, `${at}.tags`);
  if (tagErr) return tagErr;
  const transformErr = validateRuntimeTransform(raw.transform,
    `${at}.transform`);
  if (transformErr) return transformErr;
  if (raw.extends !== undefined && !rtId(raw.extends)) {
    return `${at}.extends must be a prefab id`;
  }
  if (raw.base !== undefined && !rtId(raw.base)) {
    return `${at}.base must be a prefab id`;
  }
  if (raw.lifetimeSec !== undefined
    && !rtNumOrExpr(raw.lifetimeSec, 0, 86400)) {
    return `${at}.lifetimeSec must be a finite number between 0 and 86400 or expression`;
  }
  if (raw.enabled !== undefined && typeof raw.enabled !== "boolean") {
    return `${at}.enabled must be a boolean`;
  }
  if (raw.components !== undefined) {
    if (!isRecord(raw.components)) return `${at}.components must be an object`;
    for (const [name, comp] of Object.entries(raw.components)) {
      const cat = `${at}.components.${name}`;
      if (!(RUNTIME_COMPONENTS as readonly string[]).includes(name)) {
        return `${cat} is not a runtime component `
          + `(allowed: ${RUNTIME_COMPONENTS.join(", ")})`;
      }
      if (typeof comp !== "boolean" && !isRecord(comp)) {
        return `${cat} must be an object or boolean`;
      }
      if (!isRecord(comp)) continue;
      if (name === "health") {
        for (const f of ["current", "max", "hp", "maxHp", "regen"] as const) {
          if (comp[f] !== undefined && !rtNumOrExpr(comp[f], 0, 1e9)) {
            return `${cat}.${f} must be a finite number >= 0 or expression`;
          }
        }
      }
      if (name === "vehicle" && comp.seats !== undefined
        && !sysInt(comp.seats, 0, 50)) {
        return `${cat}.seats must be an integer between 0 and 50`;
      }
      if (name === "network") {
        if (comp.replicate !== undefined
          && typeof comp.replicate !== "boolean"
          && !isRecord(comp.replicate)
          && !(Array.isArray(comp.replicate)
            && comp.replicate.length <= 64
            && comp.replicate.every((r) => rtStr(r, 64)))) {
          return `${cat}.replicate must be a boolean, field list or object`;
        }
        if (comp.authority !== undefined
          && !["server", "client", "host", "owner", "peer", "none"]
            .includes(comp.authority as string)) {
          return `${cat}.authority must be server, client, host, owner, peer or none`;
        }
      }
      if (name === "animation") {
        for (const f of ["clip", "state", "default"] as const) {
          if (comp[f] !== undefined && !rtStr(comp[f], 128)) {
            return `${cat}.${f} must be a string of 1-128 characters, no HTML`;
          }
        }
        if (comp.loop !== undefined && typeof comp.loop !== "boolean") {
          return `${cat}.loop must be a boolean`;
        }
      }
      if (name === "render" && comp.visible !== undefined
        && typeof comp.visible !== "boolean") {
        return `${cat}.visible must be a boolean`;
      }
      if (name === "physics") {
        for (const f of ["solid", "trigger", "static", "kinematic"] as const) {
          if (comp[f] !== undefined && typeof comp[f] !== "boolean") {
            return `${cat}.${f} must be a boolean`;
          }
        }
        if (comp.mass !== undefined && !rtNumOrExpr(comp.mass, 0, 1e9)) {
          return `${cat}.mass must be a finite number >= 0 or expression`;
        }
      }
    }
  }
  return null;
}

/** Validate scene.runtime. Accepts the runtime block itself or a whole
 *  scene record carrying it; undefined/null means no runtime program. */
export function validateSceneRuntime(runtime: unknown): string | null {
  if (runtime === undefined || runtime === null) return null;
  const rt = isRecord(runtime) && isRecord(runtime.runtime)
    && runtime.version !== 1
    ? runtime.runtime : runtime;
  if (!isRecord(rt)) return "scene.runtime must be an object";
  for (const key of Object.keys(rt)) {
    if (!(RUNTIME_TOP_KEYS as readonly string[]).includes(key)) {
      return `scene.runtime.${key} is not part of the runtime schema `
        + `(allowed: ${RUNTIME_TOP_KEYS.join(", ")})`;
    }
  }
  if (rt.version !== 1) return "scene.runtime.version must be 1";
  if (rt.enabled !== undefined && typeof rt.enabled !== "boolean") {
    return "scene.runtime.enabled must be a boolean";
  }
  const deepErr = validateRuntimeData(rt, "scene.runtime", ["runtime"],
    16, { nodes: 100000 });
  if (deepErr) return deepErr;

  if (rt.capabilities !== undefined) {
    if (!Array.isArray(rt.capabilities) || rt.capabilities.length > 64) {
      return "scene.runtime.capabilities must be an array of at most 64 strings";
    }
    const seen = new Set<string>();
    for (const [i, cap] of rt.capabilities.entries()) {
      if (!rtId(cap)) {
        return `scene.runtime.capabilities[${i}] must be an id of 1-64 characters`;
      }
      if (seen.has(cap)) {
        return `scene.runtime.capabilities[${i}] "${cap}" is duplicated`;
      }
      seen.add(cap);
    }
  }
  if (rt.variables !== undefined) {
    if (!isRecord(rt.variables)
      || Object.keys(rt.variables).length > 256) {
      return "scene.runtime.variables must be an object of at most 256 variables";
    }
  }
  if (rt.formulas !== undefined) {
    if (!isRecord(rt.formulas) || Object.keys(rt.formulas).length > 256) {
      return "scene.runtime.formulas must be an object of at most 256 formulas";
    }
    for (const [name, expr] of Object.entries(rt.formulas)) {
      if (!rtExpr(expr)) {
        return `scene.runtime.formulas.${name} must be an expression string of at most 512 characters, no HTML`;
      }
    }
  }
  if (rt.player !== undefined) {
    if (!isRecord(rt.player)) return "scene.runtime.player must be an object";
    for (const key of Object.keys(rt.player)) {
      if (!(RUNTIME_PLAYER_KEYS as readonly string[]).includes(key)) {
        return `scene.runtime.player.${key} is protected: runtime player `
          + "may declare health, stamina, inventory, currencies and tags "
          + "only; Boy/Girl model, rig, movement, animation, speed, jump "
          + "and gravity are platform-controlled";
      }
    }
    for (const field of ["health", "stamina"] as const) {
      const v = rt.player[field];
      if (v === undefined) continue;
      if (isNum(v)) {
        if (v < 0 || v > 1e9) {
          return `scene.runtime.player.${field} must be between 0 and 1000000000`;
        }
      } else if (isRecord(v)) {
        for (const f of ["current", "max", "regen", "value"] as const) {
          if (v[f] !== undefined && !rtNumOrExpr(v[f], 0, 1e9)) {
            return `scene.runtime.player.${field}.${f} must be a finite number >= 0 or expression`;
          }
        }
      } else if (!rtExpr(v)) {
        return `scene.runtime.player.${field} must be a number, expression or {current, max} object`;
      }
    }
    const inv = rt.player.inventory;
    if (inv !== undefined && !isRecord(inv)
      && !(Array.isArray(inv) && inv.length <= 256
        && inv.every((item) => rtId(item) || isRecord(item)))) {
      return "scene.runtime.player.inventory must be an array of at most 256 item ids/objects or an item map";
    }
    const cur = rt.player.currencies;
    if (cur !== undefined && !isRecord(cur)
      && !(Array.isArray(cur) && cur.length <= 64)) {
      return "scene.runtime.player.currencies must be a currency map or array of at most 64";
    }
    if (isRecord(cur)) {
      for (const [id, amount] of Object.entries(cur)) {
        if (!rtNumOrExpr(amount, 0, 1e9)) {
          return `scene.runtime.player.currencies.${id} must be a finite number >= 0 or expression`;
        }
      }
    }
    const tagErr = rtTags(rt.player.tags, "scene.runtime.player.tags", 64);
    if (tagErr) return tagErr;
  }
  if (rt.entities !== undefined) {
    if (!Array.isArray(rt.entities)
      || rt.entities.length > MAX_RUNTIME_ENTITIES) {
      return `scene.runtime.entities must be an array of at most ${MAX_RUNTIME_ENTITIES} entities`;
    }
    const seen = new Set<string>();
    for (const [i, entity] of rt.entities.entries()) {
      const at = `scene.runtime.entities[${i}]`;
      const err = validateRuntimeEntity(entity, at, true);
      if (err) return err;
      const id = (entity as Record<string, unknown>).id as string;
      if (seen.has(id)) return `${at}.id "${id}" is duplicated; entity ids must be unique`;
      seen.add(id);
    }
  }
  if (rt.prefabs !== undefined) {
    if (!isRecord(rt.prefabs) || Object.keys(rt.prefabs).length > 256) {
      return "scene.runtime.prefabs must be an object of at most 256 prefabs";
    }
    for (const [name, prefab] of Object.entries(rt.prefabs)) {
      if (!rtId(name)) {
        return `scene.runtime.prefabs.${name} is not a valid prefab id`;
      }
      const err = validateRuntimeEntity(prefab,
        `scene.runtime.prefabs.${name}`, false);
      if (err) return err;
    }
  }
  if (rt.zones !== undefined) {
    if (!Array.isArray(rt.zones) || rt.zones.length > 256) {
      return "scene.runtime.zones must be an array of at most 256 zones";
    }
    const seen = new Set<string>();
    for (const [i, zone] of rt.zones.entries()) {
      const at = `scene.runtime.zones[${i}]`;
      if (!isRecord(zone)) return `${at} must be an object`;
      if (!rtId(zone.id)) return `${at}.id must be an id of 1-64 characters`;
      if (seen.has(zone.id)) return `${at}.id "${zone.id}" is duplicated; zone ids must be unique`;
      seen.add(zone.id);
      if (zone.name !== undefined && !rtStr(zone.name, 128)) {
        return `${at}.name must be a string of 1-128 characters, no HTML`;
      }
      const tagErr = rtTags(zone.tags, `${at}.tags`);
      if (tagErr) return tagErr;
      for (const f of ["radius", "r"] as const) {
        if (zone[f] !== undefined && !rtNumOrExpr(zone[f], 0, 100000)) {
          return `${at}.${f} must be a finite number between 0 and 100000 or expression`;
        }
      }
      const transformErr = validateRuntimeTransform(zone.transform,
        `${at}.transform`);
      if (transformErr) return transformErr;
    }
  }
  if (rt.terrain !== undefined) {
    if (!isRecord(rt.terrain)) return "scene.runtime.terrain must be an object";
    for (const key of Object.keys(rt.terrain)) {
      if (!["enabled", "heightfield", "streaming", "material", "texture",
        "seed", "size", "origin", "waterLevel"].includes(key)) {
        return `scene.runtime.terrain.${key} is not part of the terrain schema (heightfield, streaming)`;
      }
    }
    const hf = rt.terrain.heightfield;
    if (hf !== undefined && !Array.isArray(hf) && !isRecord(hf)) {
      return "scene.runtime.terrain.heightfield must be an object or sample grid";
    }
    if (Array.isArray(hf)) {
      const err = validateRuntimeData({ heights: hf },
        "scene.runtime.terrain.heightfield",
        ["runtime", "terrain", "heightfield"], 4, { nodes: 1000 });
      if (err) return err;
    }
    if (isRecord(hf)) {
      for (const f of ["width", "depth", "rows", "cols",
        "resolution"] as const) {
        if (hf[f] !== undefined && !sysInt(hf[f], 1, 513)) {
          return `scene.runtime.terrain.heightfield.${f} must be an integer between 1 and 513`;
        }
      }
      for (const f of ["cellSize", "spacing", "scale"] as const) {
        if (hf[f] !== undefined && !rtNumOrExpr(hf[f], 0, 100000)) {
          return `scene.runtime.terrain.heightfield.${f} must be a finite number >= 0 or expression`;
        }
      }
    }
    const streaming = rt.terrain.streaming;
    if (streaming !== undefined) {
      if (!isRecord(streaming)) {
        return "scene.runtime.terrain.streaming must be an object";
      }
      if (streaming.enabled !== undefined
        && typeof streaming.enabled !== "boolean") {
        return "scene.runtime.terrain.streaming.enabled must be a boolean";
      }
      for (const f of ["cellSize", "chunkSize", "loadRadius",
        "unloadRadius", "viewDistance", "radius"] as const) {
        if (streaming[f] !== undefined
          && !rtNumOrExpr(streaming[f], 0, 100000)) {
          return `scene.runtime.terrain.streaming.${f} must be a finite number between 0 and 100000 or expression`;
        }
      }
      if (streaming.maxCells !== undefined
        && !sysInt(streaming.maxCells, 1, 100000)) {
        return "scene.runtime.terrain.streaming.maxCells must be an integer between 1 and 100000";
      }
    }
  }
  if (rt.inputActions !== undefined) {
    if (!Array.isArray(rt.inputActions) || rt.inputActions.length > 128) {
      return "scene.runtime.inputActions must be an array of at most 128 actions";
    }
    const seen = new Set<string>();
    for (const [i, action] of rt.inputActions.entries()) {
      const at = `scene.runtime.inputActions[${i}]`;
      if (!isRecord(action)) return `${at} must be an object`;
      for (const key of Object.keys(action)) {
        if (!["id", "control", "trigger", "when", "do", "label",
          "icon"].includes(key)) {
          return `${at}.${key} is not part of the input action schema `
            + "(id, control, trigger, when, do, label, icon); engine "
            + "controls themselves cannot be changed";
        }
      }
      if (!rtId(action.id)) return `${at}.id must be an id of 1-64 characters`;
      if (seen.has(action.id)) return `${at}.id "${action.id}" is duplicated; input action ids must be unique`;
      seen.add(action.id);
      if (typeof action.control !== "string"
        || !(RUNTIME_INPUT_CONTROLS as readonly string[])
          .includes(action.control)) {
        return `${at}.control must be one of: ${RUNTIME_INPUT_CONTROLS.join(", ")}`;
      }
      if (action.trigger !== undefined
        && (typeof action.trigger !== "string"
          || !(RUNTIME_INPUT_TRIGGERS as readonly string[])
            .includes(action.trigger))) {
        return `${at}.trigger must be one of: ${RUNTIME_INPUT_TRIGGERS.join(", ")}`;
      }
      if (action.when !== undefined && !rtExpr(action.when)) {
        return `${at}.when must be an expression string of at most 512 characters, no HTML`;
      }
      if (action.label !== undefined && !rtStr(action.label, 96)) {
        return `${at}.label must be a string of 1-96 characters, no HTML`;
      }
      if (action.icon !== undefined && !rtId(action.icon)) {
        return `${at}.icon must be an icon id of 1-64 characters`;
      }
      if (action.do !== undefined) {
        const err = validateRuntimeInstructions(action.do, `${at}.do`,
          "inputActions", 256);
        if (err) return err;
      }
    }
  }
  if (rt.character !== undefined) {
    // Optional Roblox-style developer tuning + declarative
    // design/animations; absent fields keep platform defaults
    // (walk 4.2, sprint 6, scale 1, protected Boy/Girl
    // look/animation). Shared strict validator: walkSpeed,
    // sprintSpeed, scale, jumpHeight, jumpPower/useJumpPower,
    // gravity, maxHealth/health/healthRegenPerSec, autoJump,
    // canSit, canProne, a bounded dynamic speedRule (or flat
    // speedVariable/speedPerPoint/maxWalkSpeed alias), design
    // (tint + bounded primitive
    // parts) and animations (bounded speed/bob/lean/spin/duration)
    // only — model/rig/movement/controls/asset paths are rejected.
    // This is the single gate for Studio deploy, the public
    // developer .gv upload and the admin .gv lane (all funnel
    // through validateScene), so no lane can accept more.
    const characterErr = validateRuntimeCharacter(rt.character);
    if (characterErr) return characterErr;
  }
  if (rt.actionButtons !== undefined) {
    // Extra developer buttons only; protected default ids
    // (jump/run/sit/lie/context/joystick/camera/chat/mic/speaker/
    // settings/exit) are rejected by the shared validator.
    const btnErr = validateActionButtons(rt.actionButtons);
    if (btnErr) return btnErr;
  }
  if (rt.hud !== undefined) {
    if (!isRecord(rt.hud)) return "scene.runtime.hud must be an object";
    for (const key of Object.keys(rt.hud)) {
      if (!["enabled", "elements", "theme"].includes(key)) {
        return `scene.runtime.hud.${key} is not part of the HUD schema `
          + "(elements); engine HUD controls cannot be changed";
      }
    }
    if (rt.hud.enabled !== undefined && typeof rt.hud.enabled !== "boolean") {
      return "scene.runtime.hud.enabled must be a boolean";
    }
    const elements = rt.hud.elements;
    if (elements !== undefined) {
      if (!Array.isArray(elements) || elements.length > 128) {
        return "scene.runtime.hud.elements must be an array of at most 128 elements";
      }
      const seen = new Set<string>();
      for (const [i, el] of elements.entries()) {
        const at = `scene.runtime.hud.elements[${i}]`;
        if (!isRecord(el)) return `${at} must be an object`;
        for (const key of Object.keys(el)) {
          if (!["id", "kind", "label", "value", "max", "visibleWhen",
            "anchor", "icon", "color", "format", "action"].includes(key)) {
            return `${at}.${key} is not part of the HUD element schema `
              + "(id, kind, label, value, max, visibleWhen, anchor)";
          }
        }
        if (!rtId(el.id)) return `${at}.id must be an id of 1-64 characters`;
        if (PROTECTED_HUD_BUTTON_IDS.includes(normalizeKey(el.id))) {
          return `${at}.id "${el.id}" is a protected default button; `
            + "default buttons cannot be changed, only extra buttons added";
        }
        if (el.action !== undefined && !rtId(el.action)) {
          return `${at}.action must be an input-action id of 1-64 characters`;
        }
        if (seen.has(el.id)) return `${at}.id "${el.id}" is duplicated; HUD element ids must be unique`;
        seen.add(el.id);
        if (typeof el.kind !== "string"
          || !(RUNTIME_HUD_KINDS as readonly string[]).includes(el.kind)) {
          return `${at}.kind must be one of: ${RUNTIME_HUD_KINDS.join(", ")}`;
        }
        if (el.label !== undefined && !rtStr(el.label, 128)) {
          return `${at}.label must be a string of 1-128 characters, no HTML`;
        }
        if (el.value !== undefined && typeof el.value !== "boolean"
          && !rtNumOrExpr(el.value, -1e9, 1e9)
          && !rtStr(el.value, 256)) {
          return `${at}.value must be a finite number, expression or short string`;
        }
        if (el.max !== undefined && !rtNumOrExpr(el.max, 0, 1e9)) {
          return `${at}.max must be a finite number >= 0 or expression`;
        }
        if (el.visibleWhen !== undefined && !rtExpr(el.visibleWhen)) {
          return `${at}.visibleWhen must be an expression string of at most 512 characters, no HTML`;
        }
        if (el.anchor !== undefined && !rtStr(el.anchor, 32)
          && !isRecord(el.anchor)) {
          return `${at}.anchor must be an anchor name or {x, y} object`;
        }
        if (el.icon !== undefined && !rtId(el.icon)) {
          return `${at}.icon must be an icon id of 1-64 characters`;
        }
      }
    }
  }
  const idList = (v: unknown, at: string, max: number,
      label: string): string | null => {
    if (v === undefined) return null;
    if (!Array.isArray(v) || v.length > max) {
      return `${at} must be an array of at most ${max} ${label}`;
    }
    const seen = new Set<string>();
    for (const [i, item] of v.entries()) {
      if (!isRecord(item)) return `${at}[${i}] must be an object`;
      if (!rtId(item.id)) return `${at}[${i}].id must be an id of 1-64 characters`;
      if (seen.has(item.id)) return `${at}[${i}].id "${item.id}" is duplicated; ${label} ids must be unique`;
      seen.add(item.id);
      for (const f of ["title", "name"] as const) {
        if (item[f] !== undefined && !rtStr(item[f], 128)) {
          return `${at}[${i}].${f} must be a string of 1-128 characters, no HTML`;
        }
      }
      if (item.description !== undefined
        && !rtStr(item.description, 1024)) {
        return `${at}[${i}].description must be a string of at most 1024 characters, no HTML`;
      }
    }
    return null;
  };
  const questErr = idList(rt.quests, "scene.runtime.quests", 256, "quests");
  if (questErr) return questErr;
  if (Array.isArray(rt.quests)) {
    for (const [i, quest] of rt.quests.entries()) {
      const q = quest as Record<string, unknown>;
      if (q.objectives !== undefined
        && (!Array.isArray(q.objectives) || q.objectives.length > 64)) {
        return `scene.runtime.quests[${i}].objectives must be an array of at most 64 objectives`;
      }
      if (q.prerequisites !== undefined
        && (!Array.isArray(q.prerequisites)
          || q.prerequisites.length > 64
          || q.prerequisites.some((p) => !rtId(p)))) {
        return `scene.runtime.quests[${i}].prerequisites must be an array of at most 64 quest ids`;
      }
    }
  }
  const dialogueErr = idList(rt.dialogues, "scene.runtime.dialogues", 256,
    "dialogues");
  if (dialogueErr) return dialogueErr;
  if (Array.isArray(rt.dialogues)) {
    for (const [i, dialogue] of rt.dialogues.entries()) {
      const d = dialogue as Record<string, unknown>;
      for (const f of ["nodes", "lines"] as const) {
        if (d[f] !== undefined
          && (!Array.isArray(d[f]) || (d[f] as unknown[]).length > 512)) {
          return `scene.runtime.dialogues[${i}].${f} must be an array of at most 512 entries`;
        }
      }
      if (Array.isArray(d.nodes)) {
        const nodeIds = new Set<string>();
        for (const [j, node] of d.nodes.entries()) {
          const at = `scene.runtime.dialogues[${i}].nodes[${j}]`;
          if (!isRecord(node)) return `${at} must be an object`;
          if (node.id !== undefined) {
            if (!rtId(node.id)) return `${at}.id must be an id of 1-64 characters`;
            if (nodeIds.has(node.id)) return `${at}.id "${node.id}" is duplicated; dialogue node ids must be unique`;
            nodeIds.add(node.id);
          }
          if (node.text !== undefined && !rtStr(node.text, 1024)) {
            return `${at}.text must be a string of at most 1024 characters, no HTML`;
          }
          if (node.speaker !== undefined && !rtStr(node.speaker, 64)) {
            return `${at}.speaker must be a string of 1-64 characters, no HTML`;
          }
          if (node.choices !== undefined
            && (!Array.isArray(node.choices) || node.choices.length > 16)) {
            return `${at}.choices must be an array of at most 16 choices`;
          }
        }
      }
    }
  }
  if (rt.economy !== undefined) {
    if (!isRecord(rt.economy)) return "scene.runtime.economy must be an object";
    for (const key of Object.keys(rt.economy)) {
      if (!["currencies", "items", "shops"].includes(key)) {
        return `scene.runtime.economy.${key} is not part of the economy schema (currencies, items, shops)`;
      }
    }
    const econList = (v: unknown, at: string, max: number,
        label: string): string | null => {
      if (v === undefined) return null;
      const entries: [string, unknown][] = Array.isArray(v)
        ? v.map((item, i) => [`[${i}]`, item] as [string, unknown])
        : isRecord(v) ? Object.entries(v) : [];
      if (!Array.isArray(v) && !isRecord(v)) {
        return `${at} must be an array or map of ${label}`;
      }
      if (entries.length > max) {
        return `${at} must declare at most ${max} ${label}`;
      }
      const seen = new Set<string>();
      for (const [key, item] of entries) {
        const itemAt = Array.isArray(v) ? `${at}${key}` : `${at}.${key}`;
        if (!isRecord(item)) return `${itemAt} must be an object`;
        const id = item.id ?? (Array.isArray(v) ? undefined : key);
        if (!rtId(id)) return `${itemAt}.id must be an id of 1-64 characters`;
        if (seen.has(id)) return `${itemAt}.id "${id}" is duplicated; ${label} ids must be unique`;
        seen.add(id);
        if (item.name !== undefined && !rtStr(item.name, 128)) {
          return `${itemAt}.name must be a string of 1-128 characters, no HTML`;
        }
        for (const f of ["price", "cost", "rate", "exchangeRate",
          "starting", "max"] as const) {
          if (item[f] !== undefined && !rtNumOrExpr(item[f], 0, 1e9)) {
            return `${itemAt}.${f} must be a finite number >= 0 or expression`;
          }
        }
      }
      return null;
    };
    const curErr = econList(rt.economy.currencies,
      "scene.runtime.economy.currencies", 64, "currencies");
    if (curErr) return curErr;
    // Developers declare per-game currencies only; the global GV Coin
    // can never be minted or redeclared by a game program.
    const currencyIds = Array.isArray(rt.economy.currencies)
      ? rt.economy.currencies.map((c) => isRecord(c) ? c.id : undefined)
      : isRecord(rt.economy.currencies)
        ? Object.keys(rt.economy.currencies) : [];
    if (currencyIds.some((id) => typeof id === "string"
      && ["gv", "gvcoin", "gameversecoin", "globalcoin"]
        .includes(normalizeKey(id)))) {
      return "scene.runtime.economy.currencies is protected: the global "
        + "GV Coin cannot be minted or redeclared by a game";
    }
    const itemErr = econList(rt.economy.items,
      "scene.runtime.economy.items", 512, "items");
    if (itemErr) return itemErr;
    const shopErr = econList(rt.economy.shops,
      "scene.runtime.economy.shops", 128, "shops");
    if (shopErr) return shopErr;
    const shops = Array.isArray(rt.economy.shops) ? rt.economy.shops
      : isRecord(rt.economy.shops) ? Object.values(rt.economy.shops) : [];
    for (const [i, shop] of shops.entries()) {
      if (!isRecord(shop)) continue;
      for (const f of ["items", "inventory", "stock"] as const) {
        if (shop[f] !== undefined
          && (!Array.isArray(shop[f])
            || (shop[f] as unknown[]).length > 512)) {
          return `scene.runtime.economy.shops[${i}].${f} must be an array of at most 512 entries`;
        }
      }
      if (shop.currency !== undefined && !rtId(shop.currency)) {
        return `scene.runtime.economy.shops[${i}].currency must be a currency id`;
      }
    }
  }
  if (rt.events !== undefined) {
    // Two equivalent spellings: map {onStart: [...], onUpdate: [...]}
    // or handler list [{id, on, name?, once?, when?, zone?, do: [...]}].
    if (Array.isArray(rt.events)) {
      if (rt.events.length > 256) {
        return "scene.runtime.events must declare at most 256 event handlers";
      }
      const seen = new Set<string>();
      for (const [i, handler] of rt.events.entries()) {
        const at = `scene.runtime.events[${i}]`;
        if (!isRecord(handler)) return `${at} must be an object {id, on, do}`;
        for (const key of Object.keys(handler)) {
          if (!["id", "on", "name", "once", "when", "zone", "do"]
            .includes(key)) {
            return `${at}.${key} is not part of the event handler schema (id, on, do)`;
          }
        }
        if (!rtId(handler.id)) return `${at}.id must be an id of 1-64 characters`;
        if (seen.has(handler.id)) return `${at}.id "${handler.id}" is duplicated; event handler ids must be unique`;
        seen.add(handler.id);
        if (!rtId(handler.on)) {
          return `${at}.on must be an event name like start, update, tick or custom`;
        }
        if (handler.name !== undefined && !rtId(handler.name)) {
          return `${at}.name must be an event id of 1-64 characters`;
        }
        if (handler.once !== undefined
          && typeof handler.once !== "boolean") {
          return `${at}.once must be a boolean`;
        }
        if (handler.when !== undefined && !rtExpr(handler.when)) {
          return `${at}.when must be an expression string of at most 512 characters, no HTML`;
        }
        if (handler.zone !== undefined && !rtId(handler.zone)) {
          return `${at}.zone must be a zone id`;
        }
        const err = validateRuntimeInstructions(handler.do, `${at}.do`,
          "events");
        if (err) return err;
      }
    } else if (isRecord(rt.events)) {
      if (Object.keys(rt.events).length > 64) {
        return "scene.runtime.events must declare at most 64 event handlers";
      }
      for (const [name, handler] of Object.entries(rt.events)) {
        if (!/^on[A-Z][A-Za-z0-9]{0,47}$/.test(name)) {
          return `scene.runtime.events.${name} must be an event name like onStart or onUpdate`;
        }
        const err = validateRuntimeInstructions(handler,
          `scene.runtime.events.${name}`, "events");
        if (err) return err;
      }
    } else {
      return "scene.runtime.events must be an object of instruction arrays or a handler list";
    }
  }
  if (rt.multiplayer !== undefined) {
    if (!isRecord(rt.multiplayer)) {
      return "scene.runtime.multiplayer must be an object";
    }
    const mp = rt.multiplayer;
    for (const key of Object.keys(mp)) {
      if (!["enabled", "maxPlayers", "authority", "replicate",
        "tickRate", "interestRadius", "proximityVoice"].includes(key)) {
        return `scene.runtime.multiplayer.${key} is not part of the multiplayer schema (enabled, maxPlayers, authority, replicate, tickRate, interestRadius)`;
      }
    }
    if (mp.enabled !== undefined && typeof mp.enabled !== "boolean") {
      return "scene.runtime.multiplayer.enabled must be a boolean";
    }
    if (mp.maxPlayers !== undefined
      && !sysInt(mp.maxPlayers, 1, PLATFORM.maxPlayersPerRoom)) {
      return `scene.runtime.multiplayer.maxPlayers must be an integer between 1 and ${PLATFORM.maxPlayersPerRoom} (developer-chosen lobby size)`;
    }
    if (mp.authority !== undefined
      && !["server", "client", "host", "owner", "peer", "none"]
        .includes(mp.authority as string)) {
      return "scene.runtime.multiplayer.authority must be server, client, host, owner, peer or none";
    }
    if (mp.replicate !== undefined
      && typeof mp.replicate !== "boolean" && !isRecord(mp.replicate)
      && !(Array.isArray(mp.replicate) && mp.replicate.length <= 64
        && mp.replicate.every((r) => rtStr(r, 64)))) {
      return "scene.runtime.multiplayer.replicate must be a boolean, field list or object";
    }
    if (mp.tickRate !== undefined
      && (!isNum(mp.tickRate) || mp.tickRate < 1 || mp.tickRate > 120)) {
      return "scene.runtime.multiplayer.tickRate must be a finite number between 1 and 120";
    }
    if (mp.proximityVoice !== undefined
      && typeof mp.proximityVoice !== "boolean") {
      return "scene.runtime.multiplayer.proximityVoice must be a boolean";
    }
    if (mp.interestRadius !== undefined
      && !rtNumOrExpr(mp.interestRadius, 0, 100000)) {
      return "scene.runtime.multiplayer.interestRadius must be a finite number between 0 and 100000 or expression";
    }
  }
  if (rt.save !== undefined) {
    if (!isRecord(rt.save)) return "scene.runtime.save must be an object";
    for (const key of Object.keys(rt.save)) {
      if (!["enabled", "version", "include", "fields", "slot",
        "autosave", "autosaveSec", "offlineProgress"].includes(key)) {
        return `scene.runtime.save.${key} is not part of the save schema (enabled, version, include)`;
      }
    }
    if (rt.save.enabled !== undefined
      && typeof rt.save.enabled !== "boolean") {
      return "scene.runtime.save.enabled must be a boolean";
    }
    if (rt.save.version !== undefined
      && !sysInt(rt.save.version, 1, 1000)
      && !rtStr(rt.save.version, 32)) {
      return "scene.runtime.save.version must be an integer between 1 and 1000 or a short string";
    }
    for (const field of ["include", "fields"] as const) {
      const v = rt.save[field];
      if (v !== undefined && !isRecord(v)
        && !(Array.isArray(v) && v.length <= 128
          && v.every((p) => rtStr(p, 128)))) {
        return `scene.runtime.save.${field} must be an array of at most 128 state paths or a field map`;
      }
    }
    if (rt.save.slot !== undefined && !rtId(rt.save.slot)) {
      return "scene.runtime.save.slot must be a save slot id";
    }
    if (rt.save.autosave !== undefined
      && typeof rt.save.autosave !== "boolean"
      && !rtNumOrExpr(rt.save.autosave, 0, 86400)) {
      return "scene.runtime.save.autosave must be a boolean or seconds between 0 and 86400";
    }
    if (rt.save.autosaveSec !== undefined
      && !rtNumOrExpr(rt.save.autosaveSec, 0, 86400)) {
      return "scene.runtime.save.autosaveSec must be a finite number between 0 and 86400 or expression";
    }
    if (rt.save.offlineProgress !== undefined
      && typeof rt.save.offlineProgress !== "boolean"
      && !isRecord(rt.save.offlineProgress)) {
      return "scene.runtime.save.offlineProgress must be a boolean or object";
    }
  }
  // Generic owner plots + training stations: a game declares plots
  // bound to room-member slots (board label with {owner} placeholder
  // engraved as 3D letters on the declared board face,
  // centre/spawn) and stations that continuously add to a declared
  // variable while the player stands in radius, with dynamic moving
  // parts (belt stripes / spoked wheels). Bounded like every other
  // runtime declaration; no game concept lives in the platform.
  const rtPoint = (v: unknown, at: string): string | null => {
    if (!isRecord(v)) return `${at} must be an {x, y, z} object`;
    for (const key of Object.keys(v)) {
      if (!["x", "y", "z"].includes(key)) {
        return `${at}.${key} is not part of the point schema (x, y, z)`;
      }
    }
    for (const axis of ["x", "y", "z"] as const) {
      if (!isNum(v[axis]) || !bounded(v[axis], 1e6)) {
        return `${at}.${axis} must be a finite number within ±1000000`;
      }
    }
    return null;
  };
  const rtSlot = (v: unknown, at: string): string | null =>
    v === undefined || sysInt(v, 0, PLATFORM.maxPlayersPerRoom - 1)
      ? null
      : `${at} must be an integer slot between 0 and ${PLATFORM.maxPlayersPerRoom - 1}`;
  if (rt.ownerPlots !== undefined) {
    if (!Array.isArray(rt.ownerPlots) || rt.ownerPlots.length > 64) {
      return "scene.runtime.ownerPlots must be an array of at most 64 plots";
    }
    const seen = new Set<string>();
    for (const [i, plot] of rt.ownerPlots.entries()) {
      const at = `scene.runtime.ownerPlots[${i}]`;
      if (!isRecord(plot)) return `${at} must be an object`;
      for (const key of Object.keys(plot)) {
        if (!["id", "slot", "board", "center", "radius", "spawn",
          "label", "emptyLabel", "boardYawDeg", "boardWidth",
          "boardHeight"].includes(key)) {
          return `${at}.${key} is not part of the owner plot schema `
            + "(id, slot, board, center, radius, spawn, label, "
            + "emptyLabel, boardYawDeg, boardWidth, boardHeight)";
        }
      }
      if (!rtId(plot.id)) return `${at}.id must be an id of 1-64 characters`;
      if (seen.has(plot.id)) return `${at}.id "${plot.id}" is duplicated; owner plot ids must be unique`;
      seen.add(plot.id);
      const slotErr = rtSlot(plot.slot, `${at}.slot`);
      if (slotErr) return slotErr;
      for (const f of ["board", "center", "spawn"] as const) {
        if (plot[f] !== undefined) {
          const err = rtPoint(plot[f], `${at}.${f}`);
          if (err) return err;
        }
      }
      if (plot.radius !== undefined
        && (!isNum(plot.radius) || plot.radius <= 0 || plot.radius > 10000)) {
        return `${at}.radius must be a finite number between 0 and 10000`;
      }
      // Board engraving: board = centre of the board's front face;
      // the owner name renders as 3D letters on that face, oriented
      // by boardYawDeg and fitted to boardWidth x boardHeight.
      if (plot.boardYawDeg !== undefined
        && (!isNum(plot.boardYawDeg)
          || !bounded(plot.boardYawDeg, 36000))) {
        return `${at}.boardYawDeg must be a finite number within ±36000`;
      }
      for (const f of ["boardWidth", "boardHeight"] as const) {
        if (plot[f] !== undefined
          && (!isNum(plot[f]) || plot[f] < 0 || plot[f] > 100)) {
          return `${at}.${f} must be a finite number between 0 and 100`;
        }
      }
      for (const f of ["label", "emptyLabel"] as const) {
        if (plot[f] !== undefined && !rtStr(plot[f], 128)) {
          return `${at}.${f} must be a string of 1-128 characters, no HTML`;
        }
      }
    }
  }
  if (rt.trainingStations !== undefined) {
    if (!Array.isArray(rt.trainingStations)
      || rt.trainingStations.length > 64) {
      return "scene.runtime.trainingStations must be an array of at most 64 stations";
    }
    const seen = new Set<string>();
    let totalParts = 0;
    for (const [i, station] of rt.trainingStations.entries()) {
      const at = `scene.runtime.trainingStations[${i}]`;
      if (!isRecord(station)) return `${at} must be an object`;
      for (const key of Object.keys(station)) {
        if (!["id", "slot", "ownSlotOnly", "point", "radius", "variable",
          "gainPerSec", "baseVisualSpeed", "visualSpeedPerPoint",
          "maxVisualSpeed", "facingYawDeg", "movingParts"].includes(key)) {
          return `${at}.${key} is not part of the training station schema `
            + "(id, slot, point, radius, variable, gainPerSec, "
            + "baseVisualSpeed, visualSpeedPerPoint, maxVisualSpeed, "
            + "facingYawDeg, movingParts)";
        }
      }
      if (!rtId(station.id)) return `${at}.id must be an id of 1-64 characters`;
      if (seen.has(station.id)) return `${at}.id "${station.id}" is duplicated; training station ids must be unique`;
      seen.add(station.id);
      const slotErr = rtSlot(station.slot, `${at}.slot`);
      if (slotErr) return slotErr;
      if (station.ownSlotOnly !== undefined
        && typeof station.ownSlotOnly !== "boolean") {
        return `${at}.ownSlotOnly must be boolean`;
      }
      if (station.point !== undefined) {
        const err = rtPoint(station.point, `${at}.point`);
        if (err) return err;
      }
      if (station.radius !== undefined
        && (!isNum(station.radius) || station.radius <= 0
          || station.radius > 1000)) {
        return `${at}.radius must be a finite number between 0 and 1000`;
      }
      if (station.variable !== undefined && !rtId(station.variable)) {
        return `${at}.variable must be a variable id of 1-64 characters`;
      }
      for (const [f, max] of [["gainPerSec", 10000],
        ["baseVisualSpeed", 1000], ["visualSpeedPerPoint", 100],
        ["maxVisualSpeed", 1000]] as const) {
        if (station[f] !== undefined
          && (!isNum(station[f]) || station[f] < 0 || station[f] > max)) {
          return `${at}.${f} must be a finite number between 0 and ${max}`;
        }
      }
      if (station.facingYawDeg !== undefined
        && (!isNum(station.facingYawDeg)
          || !bounded(station.facingYawDeg, 36000))) {
        return `${at}.facingYawDeg must be a finite number within ±36000`;
      }
      if (station.movingParts !== undefined) {
        if (!Array.isArray(station.movingParts)
          || station.movingParts.length > 512) {
          return `${at}.movingParts must be an array of at most 512 parts`;
        }
        totalParts += station.movingParts.length;
        if (totalParts > 512) {
          return "scene.runtime.trainingStations movingParts must total at most 512 parts";
        }
        const partSeen = new Set<string>();
        for (const [j, part] of station.movingParts.entries()) {
          const pat = `${at}.movingParts[${j}]`;
          if (!isRecord(part)) return `${pat} must be an object`;
          for (const key of Object.keys(part)) {
            if (!["id", "kind", "x", "y", "z", "sx", "sy", "sz", "color",
              "axis", "range", "phase", "radius", "spokes"].includes(key)) {
              return `${pat}.${key} is not part of the moving part schema `
                + "(id, kind, x, y, z, sx, sy, sz, color, axis, range, "
                + "phase, radius, spokes)";
            }
          }
          if (!rtId(part.id)) return `${pat}.id must be an id of 1-64 characters`;
          if (partSeen.has(part.id)) return `${pat}.id "${part.id}" is duplicated; moving part ids must be unique per station`;
          partSeen.add(part.id);
          if (part.kind !== "belt" && part.kind !== "wheel") {
            return `${pat}.kind must be "belt" or "wheel"`;
          }
          for (const axis of ["x", "y", "z"] as const) {
            if (part[axis] !== undefined
              && (!isNum(part[axis]) || !bounded(part[axis], 1e6))) {
              return `${pat}.${axis} must be a finite number within ±1000000`;
            }
          }
          for (const size of ["sx", "sy", "sz"] as const) {
            if (part[size] !== undefined
              && (!isNum(part[size]) || part[size] <= 0
                || part[size] > 10000)) {
              return `${pat}.${size} must be a finite number between 0 and 10000`;
            }
          }
          if (part.color !== undefined
            && (typeof part.color !== "string"
              || !HEX_COLOR_RE.test(part.color))) {
            return `${pat}.color must be a #hex colour`;
          }
          if (part.axis !== undefined
            && !["x", "y", "z"].includes(part.axis as string)) {
            return `${pat}.axis must be "x", "y" or "z"`;
          }
          if (part.range !== undefined
            && (!isNum(part.range) || part.range < 0 || part.range > 10000)) {
            return `${pat}.range must be a finite number between 0 and 10000`;
          }
          if (part.phase !== undefined
            && (!isNum(part.phase) || !bounded(part.phase, 10000))) {
            return `${pat}.phase must be a finite number within ±10000`;
          }
          if (part.radius !== undefined
            && (!isNum(part.radius) || part.radius <= 0
              || part.radius > 10000)) {
            return `${pat}.radius must be a finite number between 0 and 10000`;
          }
          if (part.spokes !== undefined && !sysInt(part.spokes, 0, 64)) {
            return `${pat}.spokes must be an integer between 0 and 64`;
          }
        }
      }
    }
  }
  return null;
}

const LEGACY_OBJECT_TYPES: Record<string, { type: string; role?: string }> = {
  plot: { type: "cell" },
  shop: { type: "station", role: "primary" },
  market: { type: "station", role: "sell" },
  barn: { type: "building" },
};
const LEGACY_INTERACTION_SOURCES: Record<string, string> = {
  "farming.plots": "systems.growGrid.cells",
  "eggsteal.nests": "systems.carryQuest.sources",
  "eggsteal.guards": "systems.carryQuest.agents",
};
const LEGACY_INTERACTION_ACTIONS: Record<string, string> = {
  "farm.unlock": "system.grow.unlock",
  "farm.plant": "system.grow.plant",
  "farm.prepare": "system.grow.prepare",
  "farm.water": "system.grow.boost",
  "farm.harvest": "system.grow.harvest",
  "farm.growing": "system.grow.inspect",
  "farm.openShop": "system.grow.openStation",
  "farm.openMarket": "system.grow.openStation",
  "farm.openDecor": "system.grow.openStation",
};
const LEGACY_INTERACTION_KINDS: Record<string, string> = {
  plot: "cell", shop: "station", market: "station", barn: "building",
};

/**
 * Normalize a validated scene to the generic form for storage:
 * scene.farming/eggsteal become scene.systems.growGrid/carryQuest
 * (generic block wins when both are sent), legacy object types
 * plot/shop/market/barn become cell/station/building (role inferred
 * for buy/sell stations; sign/paint/accent/goods/role/visual and all
 * other declared fields preserved), and interaction sources/actions/
 * kinds are rewritten to systems.growGrid.cells / system.grow.* /
 * cell|station. Everything else is passed through untouched.
 */
export function normalizeSceneSystems<T>(scene: T): T {
  if (!isRecord(scene)) return scene;
  const out: Record<string, unknown> = { ...scene };
  const systems: Record<string, unknown> = isRecord(out.systems)
    ? { ...out.systems } : {};
  if (isRecord(out.farming) && systems.growGrid === undefined) {
    systems.growGrid = legacyFarmingToGrowGrid(out.farming);
  }
  if (isRecord(out.eggsteal) && systems.carryQuest === undefined) {
    systems.carryQuest = legacyEggstealToCarryQuest(out.eggsteal);
  }
  if (out.farming !== undefined && systems.growGrid !== undefined) {
    delete out.farming;
  }
  if (out.eggsteal !== undefined && systems.carryQuest !== undefined) {
    delete out.eggsteal;
  }
  if (Object.keys(systems).length) out.systems = systems;
  else delete out.systems;
  if (Array.isArray(out.objects)) {
    out.objects = out.objects.map((raw) => {
      if (!isRecord(raw) || typeof raw.type !== "string") return raw;
      const mapped = LEGACY_OBJECT_TYPES[raw.type];
      if (!mapped) return raw;
      return { ...raw, type: mapped.type,
        ...(mapped.role && raw.role === undefined
          ? { role: mapped.role } : {}) };
    });
  }
  if (isRecord(out.interactions)
    && Array.isArray(out.interactions.interactables)) {
    const rewriteAction = (v: unknown): unknown =>
      typeof v === "string" && LEGACY_INTERACTION_ACTIONS[v]
        ? LEGACY_INTERACTION_ACTIONS[v] : v;
    out.interactions = { ...out.interactions,
      interactables: out.interactions.interactables.map((raw) => {
        if (!isRecord(raw)) return raw;
        const next: Record<string, unknown> = { ...raw };
        if (typeof next.source === "string"
          && LEGACY_INTERACTION_SOURCES[next.source]) {
          next.source = LEGACY_INTERACTION_SOURCES[next.source];
        }
        if (typeof next.kind === "string"
          && LEGACY_INTERACTION_KINDS[next.kind]) {
          next.kind = LEGACY_INTERACTION_KINDS[next.kind];
        }
        if (next.action !== undefined) next.action = rewriteAction(next.action);
        if (Array.isArray(next.states)) {
          next.states = next.states.map((s) => isRecord(s)
            ? { ...s, action: rewriteAction(s.action) } : s);
        }
        return next;
      }) };
  }
  return out as T;
}

/** Station point lookup in either stations shape (map or array). */
function growStationPoint(stations: unknown, names: string[]):
    Record<string, unknown> | undefined {
  if (isRecord(stations)) {
    for (const name of names) {
      if (isRecord(stations[name])) return stations[name];
    }
    return undefined;
  }
  if (Array.isArray(stations)) {
    for (const raw of stations) {
      if (isRecord(raw) && (names.includes(String(raw.role ?? ""))
        || names.includes(String(raw.id ?? "")))) return raw;
    }
  }
  return undefined;
}

/**
 * Internal compatibility view for the server-authoritative growGrid
 * handler (farm-authority.ts reads the legacy farming shape): a stored
 * generic scene is translated back to that shape in memory only —
 * the stored/served scene stays generic. Already-legacy stored scenes
 * pass through unchanged.
 */
export function growGridLegacySceneJson(sceneJson: string): string {
  let scene: unknown;
  try { scene = JSON.parse(sceneJson); } catch { return sceneJson; }
  if (!isRecord(scene) || scene.farming !== undefined) return sceneJson;
  const g = isRecord(scene.systems) ? scene.systems.growGrid : undefined;
  if (!isRecord(g)) return sceneJson;
  const parcels = Array.isArray(g.parcels) ? g.parcels : [];
  const lands = parcels.filter((p) => isRecord(p) && p.slot !== undefined);
  const plotGroups = parcels
    .filter((p) => isRecord(p) && p.group !== undefined
      && (p.cellIds !== undefined || p.plotIds !== undefined))
    .map((p) => ({ ...(p as Record<string, unknown>),
      plotIds: (p as Record<string, unknown>).plotIds
        ?? (p as Record<string, unknown>).cellIds }));
  const mp = isRecord(g.multiplayer) ? g.multiplayer : undefined;
  const labels = isRecord(g.labels) ? g.labels : {};
  const farming: Record<string, unknown> = {
    enabled: g.enabled, currencyName: g.currencyName,
    startingCoins: g.startingCoins,
    ...(typeof g.ownerName === "string" ? { ownerName: g.ownerName }
      : typeof labels.owner === "string" ? { ownerName: labels.owner } : {}),
    ...(mp ? { multiplayer: { ...mp,
      ...(mp.lands === undefined && mp.parcels !== undefined
        ? { lands: mp.parcels } : {}),
      ...(mp.plotsPerLand === undefined && mp.cellsPerParcel !== undefined
        ? { plotsPerLand: mp.cellsPerParcel } : {}) } } : {}),
    ...(lands.length ? { lands } : {}),
    ...(plotGroups.length ? { plotGroups } : {}),
    plots: Array.isArray(g.cells) ? g.cells.map((raw) => isRecord(raw)
      ? { ...raw, land: raw.land ?? raw.parcel } : raw) : g.cells,
    shop: growStationPoint(g.stations, ["shop", "primary", "buy"]),
    market: growStationPoint(g.stations, ["market", "sell"]),
    ...(growStationPoint(g.stations, ["decorStore", "decor"])
      ? { decorStore: growStationPoint(g.stations, ["decorStore", "decor"]) }
      : {}),
    crops: Array.isArray(g.itemKinds) ? g.itemKinds.map((raw) => {
      if (!isRecord(raw)) return raw;
      return { ...raw,
        seedPrice: raw.seedPrice ?? raw.inputPrice,
        sellPrice: raw.sellPrice ?? raw.outputPrice,
        growthSec: raw.growthSec ?? raw.durationSec,
        yield: raw.yield ?? raw.outputYield };
    }) : g.itemKinds,
  };
  return JSON.stringify({ ...scene, farming });
}

/** Generic growGrid action/payload aliases -> legacy authority verbs.
 *  start=plant, collect=harvest, boost=water, sell_output=sell,
 *  unlock_cells=buy_plot_group, buy_placeable=buy_decoration,
 *  place_placeable=place_decoration, remove_placeable=
 *  remove_decoration, buy_input=plant (the authority charges the
 *  input price as part of start; buy_input without a cellId is left
 *  unmapped and rejected as an invalid action). Payload aliases:
 *  cellId->plotId, kindId->cropId, placeableId->decorationId,
 *  groupId->group. Normalizing before the idempotency fingerprint
 *  means generic and legacy spellings of one intent replay instead
 *  of conflicting. */
export const GROW_GRID_ACTION_ALIASES: Record<string, string> = {
  start: "plant", collect: "harvest", boost: "water",
  sell_output: "sell", unlock_cells: "buy_plot_group",
  buy_placeable: "buy_decoration", place_placeable: "place_decoration",
  remove_placeable: "remove_decoration",
};
export function normalizeGrowGridAction(
    action: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...action };
  if (out.plotId === undefined && out.cellId !== undefined) {
    out.plotId = out.cellId;
  }
  if (out.cropId === undefined && out.kindId !== undefined) {
    out.cropId = out.kindId;
  }
  if (out.decorationId === undefined && out.placeableId !== undefined) {
    out.decorationId = out.placeableId;
  }
  if (out.group === undefined && out.groupId !== undefined) {
    out.group = out.groupId;
  }
  if (typeof out.type === "string") {
    if (out.type === "buy_input" && out.plotId !== undefined) {
      out.type = "plant";
    } else if (GROW_GRID_ACTION_ALIASES[out.type]) {
      out.type = GROW_GRID_ACTION_ALIASES[out.type];
    }
  }
  return out;
}

/** scene.interactions: GAME-declared focus/action definitions. The app
 *  is a generic engine: it reads interactables (point or source array),
 *  radius/priority and state->action/icon/label rules from the game
 *  package. No selection concept lives in the app. */
export function validateSceneInteractions(v: unknown): string | null {
  if (v === undefined) return null;
  if (!isRecord(v)) return "scene.interactions must be an object";
  if (v.version !== 1) return "scene.interactions.version must be 1";
  const focus = isRecord(v.focus) ? v.focus : {};
  if (focus.mode !== undefined && focus.mode !== "nearest")
    return "scene.interactions.focus.mode must be nearest";
  if (focus.maxVertical !== undefined
    && (!isNum(focus.maxVertical) || focus.maxVertical < 0 || focus.maxVertical > 100))
    return "scene.interactions.focus.maxVertical must be 0-100";
  if (!Array.isArray(v.interactables) || v.interactables.length < 1
    || v.interactables.length > 64)
    return "scene.interactions.interactables must be an array of 1-64";
  const ids = new Set<string>();
  const str = (x: unknown, max: number) =>
    typeof x === "string" && x.length >= 1 && x.length <= max
    && !/[<>\u0000-\u001f]/.test(x);
  const act = (o: Record<string, unknown>, at: string): string | null => {
    if (!str(o.action, 64) || !/^[a-z][a-zA-Z0-9._-]*$/.test(o.action as string))
      return `${at}.action must be a dotted action id`;
    if (o.icon !== undefined && (!str(o.icon, 32)
      || !/^[a-z0-9-]+$/.test(o.icon as string)))
      return `${at}.icon must be a simple icon name`;
    if (o.glyph !== undefined && !str(o.glyph, 4))
      return `${at}.glyph must be 1-4 characters`;
    if (!str(o.label, 96)) return `${at}.label must be 1-96 characters`;
    if (o.badge !== undefined && !str(o.badge, 24))
      return `${at}.badge must be 1-24 characters`;
    return null;
  };
  for (const [i, raw] of v.interactables.entries()) {
    const at = `scene.interactions.interactables[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object`;
    if (!str(raw.id, 64) || ids.has(raw.id as string))
      return `${at}.id must be unique 1-64 characters`;
    ids.add(raw.id as string);
    if (!str(raw.kind, 32)) return `${at}.kind must be 1-32 characters`;
    if (!isNum(raw.radius) || raw.radius <= 0 || raw.radius > 50)
      return `${at}.radius must be >0 and <=50`;
    if (raw.priority !== undefined
      && (!isNum(raw.priority) || Math.abs(raw.priority) > 1000))
      return `${at}.priority must be within ±1000`;
    const hasPoint = isRecord(raw.point), hasSource = typeof raw.source === "string";
    if (hasPoint === hasSource)
      return `${at} needs exactly one of point/source`;
    if (hasPoint) for (const ax of ["x", "y", "z"] as const)
      if (!isNum((raw.point as Record<string, unknown>)[ax]))
        return `${at}.point.${ax} must be finite`;
    if (hasSource && !/^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*)*$/.test(raw.source as string))
      return `${at}.source must be a dotted scene path`;
    if (raw.ownLandOnly !== undefined && typeof raw.ownLandOnly !== "boolean")
      return `${at}.ownLandOnly must be boolean`;
    if (raw.idField !== undefined
      && (typeof raw.idField !== "string"
        || !/^[a-z][a-zA-Z0-9]*$/.test(raw.idField)))
      return `${at}.idField must be a simple field name`;
    if (raw.states !== undefined) {
      if (!Array.isArray(raw.states) || raw.states.length < 1 || raw.states.length > 32)
        return `${at}.states must be an array of 1-32`;
      for (const [j, s] of raw.states.entries()) {
        if (!isRecord(s) || !str(s.when, 64))
          return `${at}.states[${j}].when required`;
        const e = act(s, `${at}.states[${j}]`); if (e) return e;
      }
    } else { const e = act(raw, at); if (e) return e; }
  }
  return null;
}

/**
 * scene.bounds {minX, maxX, minZ, maxZ}: invisible walls clamping the
 * player inside the map (3D scenes). Optional; when present all four
 * must be finite, ordered, and span a sane area.
 */
function validateSceneBounds(bounds: unknown): string | null {
  if (bounds === undefined) return null;
  if (!isRecord(bounds)) return "scene.bounds must be an object {minX, maxX, minZ, maxZ}";
  for (const k of ["minX", "maxX", "minZ", "maxZ"] as const) {
    if (!isNum(bounds[k]) || !bounded(bounds[k], 1e6)) {
      return `scene.bounds.${k} must be a finite number within \u00b11000000`;
    }
  }
  const b = bounds as Record<string, number>;
  if (!(b.maxX > b.minX) || !(b.maxZ > b.minZ)) {
    return "scene.bounds must satisfy maxX > minX and maxZ > minZ";
  }
  if (b.maxX - b.minX > 100000 || b.maxZ - b.minZ > 100000) {
    return "scene.bounds span must be at most 100000 per axis";
  }
  return null;
}

/** Validate scene.stages: ordered stage metadata for HUD/checkpoints. */
function validateSceneStages(stages: unknown): string | null {
  if (stages === undefined) return null;
  if (!Array.isArray(stages) || stages.length > 64) {
    return "scene.stages must be an array of at most 64 stages";
  }
  for (const [i, raw] of stages.entries()) {
    const at = `scene.stages[${i}]`;
    if (!isRecord(raw)) return `${at} must be an object {name, fromCheckpoint?}`;
    if (typeof raw.name !== "string" || raw.name.length < 1 || raw.name.length > 80) {
      return `${at}.name must be a string of 1-80 characters`;
    }
    if (raw.fromCheckpoint !== undefined
      && (!Number.isInteger(raw.fromCheckpoint)
        || (raw.fromCheckpoint as number) < -1
        || (raw.fromCheckpoint as number) > 200)) {
      return `${at}.fromCheckpoint must be an integer within -1..200`;
    }
  }
  return null;
}

export function validateScene(scene: unknown): string | null {
  if (typeof scene !== "object" || scene === null || Array.isArray(scene)) {
    return "scene must be an object";
  }
  const o = scene as Record<string, unknown>;
  // format "3d" = third-person 3D scene (v3, or v4 with version: 4);
  // absent/"2d" = legacy 2D scene. `version` may be omitted for v3/legacy.
  const is3d = o.format === "3d";
  if (o.format !== undefined && o.format !== "3d" && o.format !== "2d") {
    return 'scene.format must be "3d" or "2d"';
  }
  if (o.version !== undefined && o.version !== 3 && o.version !== 4) {
    return "scene.version must be 3 or 4";
  }
  if ((o.version === 3 || o.version === 4) && !is3d) {
    return 'scene.version 3 and 4 require scene.format "3d"';
  }
  const isV4 = o.version === 4;
  // Protected Boy/Girl overrides are rejected wherever they appear
  // (scene.rules.speed, scene.gravity, scene.character, ...), before any
  // other check, so the error names the real problem.
  const protectedErr = findProtectedField(o, "scene", true);
  if (protectedErr) return protectedErr;
  const point = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v)
    && isNum((v as Record<string, unknown>).x)
    && isNum((v as Record<string, unknown>).y)
    && bounded((v as Record<string, unknown>).x as number, 1e6)
    && bounded((v as Record<string, unknown>).y as number, 1e6)
    && (!is3d || (isNum((v as Record<string, unknown>).z)
      && bounded((v as Record<string, unknown>).z as number, 1e6)));
  const pointShape = is3d ? "{x, y, z}" : "{x, y}";
  if (!point(o.spawn)) return `scene.spawn must be ${pointShape} finite numbers`;
  if (!Array.isArray(o.platforms) || o.platforms.length < 1 || o.platforms.length > 5000) {
    return "scene.platforms must be an array of 1-5000 platforms";
  }
  for (const [i, raw] of o.platforms.entries()) {
    const p = raw as Record<string, unknown>;
    const bad = !p || !isNum(p.x) || !isNum(p.y) || !isNum(p.w) || !isNum(p.h)
      || !bounded(p.x, 1e6) || !bounded(p.y, 1e6)
      || p.w <= 0 || p.h <= 0 || p.w > 100000 || p.h > 100000
      || (is3d && (!isNum(p.z) || !isNum(p.d) || !bounded(p.z, 1e6)
        || p.d <= 0 || p.d > 100000))
      || (p.color !== undefined && (typeof p.color !== "string" || p.color.length > 32));
    if (bad) {
      return is3d
        ? `scene.platforms[${i}] must be {x, y, z, w, d, h} with 0 < w,d,h <= 100000`
        : `scene.platforms[${i}] must be {x, y, w, h} with 0 < w,h <= 100000`;
    }
  }
  const checkpoints = o.checkpoints ?? [];
  if (!Array.isArray(checkpoints) || checkpoints.length > 200) {
    return "scene.checkpoints must be an array of at most 200 checkpoints";
  }
  for (const [i, raw] of checkpoints.entries()) {
    if (!point(raw)) return `scene.checkpoints[${i}] must be ${pointShape} finite numbers`;
  }
  // finish is required in v3/legacy (existing behaviour) and optional in
  // v4, where collect_all / reach_score games may have no finish gate.
  if (o.finish !== undefined || !isV4) {
    const f = o.finish as Record<string, unknown> | undefined;
    if (!f || !isNum(f.x) || !isNum(f.y) || !isNum(f.w) || !isNum(f.h)
      || !bounded(f.x, 1e6) || !bounded(f.y, 1e6)
      || f.w <= 0 || f.h <= 0 || f.w > 100000 || f.h > 100000
      || (is3d && (!isNum(f.z) || !isNum(f.d) || !bounded(f.z, 1e6)
        || f.d <= 0 || f.d > 100000))
      || (f.color !== undefined && (typeof f.color !== "string" || f.color.length > 32))) {
      return is3d
        ? "scene.finish must be {x, y, z, w, d, h} with 0 < w,d,h <= 100000"
        : "scene.finish must be {x, y, w, h} with 0 < w,h <= 100000";
    }
  }
  if (o.voidY !== undefined && (!isNum(o.voidY) || !bounded(o.voidY, 1e6))) {
    return "scene.voidY must be a finite number";
  }
  // v4 additions (validated whenever present — see note above).
  return validateSceneStages(o.stages)
    ?? validateSceneInteractions(o.interactions)
    ?? validateSceneBounds(o.bounds)
    ?? validateSceneSky(o.sky)
    ?? validateSceneObjects(o.objects)
    ?? validateSceneComposites(o)
    ?? validateSceneTriggers(o.triggers)
    ?? validateSceneRules(o.rules, o.runtime !== undefined)
    ?? validateSceneSystems(o)
    ?? validateSceneRuntime(o.runtime)
    ?? validateServerScriptsShape(o.serverScripts);
}

export function validateDeployManifest(manifest: unknown, gameTitle: string): string | null {
  if (manifest === undefined || manifest === null) return null; // auto-built by client
  if (typeof manifest !== "object" || Array.isArray(manifest)) return "manifest must be an object";
  const m = manifest as Record<string, unknown>;
  if (m.offlineSupported !== undefined && typeof m.offlineSupported !== "boolean") {
    return "manifest.offlineSupported must be a boolean";
  }
  if (m.title !== undefined && m.title !== gameTitle) {
    return "manifest.title must match the game title";
  }
  if (m.maxPlayers !== undefined
    && (typeof m.maxPlayers !== "number" || m.maxPlayers < 1 || m.maxPlayers > PLATFORM.maxPlayersPerRoom)) {
    return `manifest.maxPlayers must be 1-${PLATFORM.maxPlayersPerRoom}`;
  }
  // Phase 8: declared package files must be safe relative paths of allowed
  // types (no traversal, absolute paths, code/executables, duplicates).
  for (const field of ["assets", "scripts"] as const) {
    if (m[field] !== undefined) {
      if (!Array.isArray(m[field])) return `manifest.${field} must be an array`;
      const r = validatePackageFileList(m[field]);
      if (!r.ok) return `manifest.${field}: ${r.problems.join("; ")}`;
    }
  }
  if (m.entryScene !== undefined) {
    const r = validatePackagePath(m.entryScene);
    if (!r.ok) return `manifest.entryScene: ${r.reason}`;
    if (r.kind !== "scene" && r.kind !== "data") {
      return "manifest.entryScene must be a .scene or .json file";
    }
  }
  // Protected Boy/Girl system can never be replaced by a developer deploy.
  const cs = m.characterSystem as Record<string, unknown> | undefined;
  if (cs !== undefined) {
    if (typeof cs !== "object" || cs === null) return "manifest.characterSystem must be an object";
    if (cs.protected !== undefined && cs.protected !== true) {
      return "The Boy/Girl character system is protected and cannot be unprotected";
    }
    if (cs.characters !== undefined
      && (!Array.isArray(cs.characters)
        || cs.characters.some((c) => c !== "boy" && c !== "girl"))) {
      return "manifest.characterSystem.characters may only contain 'boy' and 'girl'";
    }
    for (const key of ["movement", "animation", "model", "rig", "controller"]) {
      const v = cs[key];
      if (v !== undefined && v !== "platform-controlled") {
        return `manifest.characterSystem.${key} is platform-controlled and cannot be replaced`;
      }
    }
  }
  // Any string anywhere in the manifest pointing at protected paths is rejected.
  const stack: unknown[] = [m];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === "string") {
      const lower = v.toLowerCase();
      if (PROTECTED_PACKAGE_PATHS.some((p) => lower.includes(p))) {
        return `Protected platform asset may not be replaced: ${v}`;
      }
    } else if (Array.isArray(v)) stack.push(...v);
    else if (typeof v === "object" && v !== null) stack.push(...Object.values(v));
  }
  // Protected override keys anywhere else in the manifest (speed,
  // jumpPower, gravity, character, model, rig, movement, animation, ...)
  // are rejected too; only the benign characterSystem block above may
  // mention them, and only as "platform-controlled".
  const protectedErr = findProtectedField(m, "manifest", false);
  if (protectedErr) return protectedErr;
  // Full package manifests (formatVersion 1) get the shared validator too.
  if (m.formatVersion !== undefined) {
    const problems = validateManifest(m);
    if (problems.length) return problems.join("; ");
  }
  return null;
}

interface GameRow {
  id: string; developer_id: string; title: string; status: string;
  current_version_id: string | null; max_players: number;
  thumbnail_url?: string | null;
  category?: string; description?: string | null;
}

// ---------------------------------------------------------------------------
// Hybrid local game runtime: downloadable packages.
// The app downloads the published version's scene payload, verifies its
// SHA-256 against the manifest, caches it locally and can play offline;
// multiplayer/economy remain server-authoritative when online. Only a
// published game whose current version is published is ever downloadable —
// draft/in_review/rejected/superseded payloads are never served as "latest".
// ---------------------------------------------------------------------------
export const ENGINE_VERSION = "1.0.0";
export const RUNTIME_VERSION = "1.0.0";

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256BytesHex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface PackageVersionRow {
  id: string; game_id: string; version: string; status: string;
  scene_json: string | null; manifest_json?: string | null;
  package_r2_key?: string | null;
  content_hash: string | null;
  package_size: number | null; engine_version: string | null;
  min_runtime_version: string | null; offline_supported: number | null;
  published_at: string | null;
}

/**
 * Backfill content_hash/package_size for versions deployed before migration
 * 0006 (or otherwise missing them). The hash is over the exact scene_json
 * string bytes — the same bytes GET .../package/download serves — so the
 * app can verify the downloaded payload byte for byte.
 */
async function ensurePackageMeta(env: Env, v: PackageVersionRow): Promise<PackageVersionRow> {
  if (v.scene_json && (!v.content_hash || v.package_size === null || v.package_size === undefined)) {
    v.content_hash = await sha256Hex(v.scene_json);
    v.package_size = new TextEncoder().encode(v.scene_json).length;
    await env.DB.prepare(
      "UPDATE game_versions SET content_hash = ?, package_size = ? WHERE id = ?",
    ).bind(v.content_hash, v.package_size, v.id).run();
  }
  return v;
}

/**
 * Validate manifest/scene assetRefs against game_assets (deploy +
 * publish). No refs = ok with no DB query, so existing deploys are
 * untouched. Foreign/unknown/mismatched refs are rejected; a missing
 * game_assets table (pre-0017) with refs present answers 503.
 */
export async function checkAssetRefs(
  env: Env, gameId: string, manifest: unknown, scene: unknown,
): Promise<{ ok: true; resolved: ResolvedAssetRef[] }
  | { ok: false; status: 400 | 503; reason: string }> {
  const extracted = extractAssetRefs(manifest, scene);
  if (!extracted.ok) return { ok: false, status: 400, reason: extracted.reason };
  if (extracted.refs.length === 0) return { ok: true, resolved: [] };
  const ids = extracted.refs.map((r) => r.assetId).filter(Boolean) as string[];
  const shas = extracted.refs.map((r) => r.sha256).filter(Boolean) as string[];
  const clauses: string[] = [];
  const binds: string[] = [];
  if (ids.length) {
    clauses.push(`id IN (${ids.map(() => "?").join(",")})`);
    binds.push(...ids);
  }
  if (shas.length) {
    clauses.push(`sha256 IN (${shas.map(() => "?").join(",")})`);
    binds.push(...shas);
  }
  let rows: GameAssetRow[];
  try {
    const { results } = await env.DB.prepare(
      `SELECT * FROM game_assets WHERE ${clauses.join(" OR ")}`,
    ).bind(...binds).all<GameAssetRow>();
    rows = results ?? [];
  } catch (e) {
    if (isMissingTable(e)) {
      return { ok: false, status: 503,
        reason: "Assets are not available yet (migration 0017 pending)" };
    }
    throw e;
  }
  const resolved = resolveAssetRefs(extracted.refs, rows, gameId);
  if (!resolved.ok) return { ok: false, status: 400, reason: resolved.reason };
  return { ok: true, resolved: resolved.resolved };
}

export function buildPackageManifest(
  game: GameRow, v: PackageVersionRow,
  assetRefs: ResolvedAssetRef[] = [],
) {
  // Declared manifest fields (admin direct .gv uploads carry the real
  // entry scene + payload format; Studio deploys may omit them).
  let declared: Record<string, unknown> = {};
  try {
    const parsed: unknown = v.manifest_json ? JSON.parse(v.manifest_json) : null;
    if (typeof parsed === "object" && parsed !== null) {
      declared = parsed as Record<string, unknown>;
    }
  } catch { declared = {}; }
  const payloadFormat = declared.payloadFormat === 2 ? 2 : 1;
  return {
    gameId: game.id,
    name: game.title,
    developerId: game.developer_id,
    packageVersion: v.version,
    engineVersion: v.engine_version ?? ENGINE_VERSION,
    minimumRuntimeVersion: v.min_runtime_version ?? RUNTIME_VERSION,
    // 1 = scene JSON payload, 2 = native .gv binary payload.
    formatVersion: payloadFormat,
    fileName: payloadFormat === 2 ? "package.gv" : "package.json",
    entryScene: typeof declared.entryScene === "string" && declared.entryScene
      ? declared.entryScene : "scenes/main.scene",
    assets: [] as string[],
    // Uploaded binary assets referenced by the published manifest/scene
    // (validated at deploy/publish). Runtime downloads each downloadUrl
    // and verifies bytes against sha256. Empty for games without refs.
    assetRefs,
    scripts: [] as string[],
    permissions: [] as string[],
    packageSize: v.package_size
      ?? (v.scene_json ? new TextEncoder().encode(v.scene_json).length : 0),
    contentHash: v.content_hash,
    publishedAt: v.published_at ?? null,
    offlineSupported: v.offline_supported !== 0,
    downloadUrl: `/api/games/${game.id}/package/download`,
  };
}

interface PublishedPackage {
  game: GameRow;
  version: PackageVersionRow & { scene_json: string };
  manifest: ReturnType<typeof buildPackageManifest>;
}

/** Published game + published current version with a payload, else null. */
async function publishedPackage(env: Env, gameId: string): Promise<PublishedPackage | null> {
  const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
    .bind(gameId).first<GameRow>();
  if (!game || game.status !== "published" || !game.current_version_id) return null;
  const version = await env.DB.prepare("SELECT * FROM game_versions WHERE id = ?")
    .bind(game.current_version_id).first<PackageVersionRow>();
  if (!version || version.game_id !== game.id || version.status !== "published"
      || !version.scene_json) {
    return null;
  }
  await ensurePackageMeta(env, version);
  // Resolve declared assetRefs for the runtime manifest. Best-effort:
  // refs were validated at deploy/publish, and a lookup failure here
  // must never break the package download itself.
  let assetRefs: ResolvedAssetRef[] = [];
  try {
    const declaredManifest = version.manifest_json
      ? JSON.parse(version.manifest_json) : null;
    const declaredScene = JSON.parse(version.scene_json);
    const check = await checkAssetRefs(
      env, game.id, declaredManifest, declaredScene);
    if (check.ok) assetRefs = check.resolved;
  } catch { /* manifest simply carries no assetRefs */ }
  return {
    game,
    version: version as PackageVersionRow & { scene_json: string },
    manifest: buildPackageManifest(game, version, assetRefs),
  };
}


// ---- R2 package storage (optional, D1 fallback) ---------------------------
export function packageR2Key(gameId: string, version: string): string {
  // encodeURIComponent leaves normal ids/versions (uuid, 1.2.3) unchanged
  // while neutralising "/" / ".." in any hostile segment.
  return `games/${encodeURIComponent(gameId)}/${encodeURIComponent(version)}/package.json`;
}

/** Best-effort R2 write; missing binding or R2 errors never fail a request. */
export async function putPackageToR2(
  env: Env, gameId: string, version: string, payload: string,
): Promise<boolean> {
  if (!env.PACKAGES) return false;
  try {
    await env.PACKAGES.put(packageR2Key(gameId, version), payload, {
      httpMetadata: { contentType: "application/json" },
    });
    return true;
  } catch (e) {
    console.error("R2 package put failed", e);
    return false;
  }
}

/** Parse a single HTTP Range (bytes=start-end | start- | -suffix). */
export function parseRange(
  header: string | null, total: number,
): { start: number; end: number } | "invalid" | null {
  if (!header) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!m || (m[1] === "" && m[2] === "") || total <= 0) return "invalid";
  let start: number; let end: number;
  if (m[1] === "") { // suffix: last N bytes
    const n = Number(m[2]);
    if (n <= 0) return "invalid";
    start = Math.max(0, total - n); end = total - 1;
  } else {
    start = Number(m[1]);
    end = m[2] === "" ? total - 1 : Math.min(Number(m[2]), total - 1);
  }
  if (start > end || start >= total) return "invalid";
  return { start, end };
}

export const MAX_SAVE_BYTES = 64 * 1024;

// Website enums (mirrored by CHECK constraints in migration 0008).
export const REPORT_REASONS = ["spam", "inappropriate", "cheating", "copyright",
  "broken", "harassment", "scam", "other"] as const;
export const TICKET_CATEGORIES = ["account", "game", "developer", "economy",
  "technical", "other"] as const;

interface ReleaseRow {
  id: string; version: string; version_code: number | null;
  file_url: string; file_size: number | null; release_notes: string | null;
  min_android: string | null; release_status: string; created_at: string;
}

/** Snake_case row (website contract) plus camelCase aliases. */
function publicRelease(r: ReleaseRow) {
  return {
    id: r.id, version: r.version, version_code: r.version_code,
    versionCode: r.version_code, file_url: r.file_url, fileUrl: r.file_url,
    file_size: r.file_size, fileSize: r.file_size,
    release_notes: r.release_notes, releaseNotes: r.release_notes,
    min_android: r.min_android, minAndroid: r.min_android,
    release_status: r.release_status, created_at: r.created_at,
  };
}

// ---------------------------------------------------------------------------
// Single-backend economy delegation. Exactly the paths the economy handler
// (backend/economy-service) serves — nothing else is delegated, so this
// Worker's own routes are untouched: /api/games/:id/(scene|package/*|
// download-session|install-record|updates|report), the bare game detail,
// /api/developer/games/:id/(versions|publish|rollback|unpublish|republish),
// and /api/admin/(stats|users|games|reports|audit) never match here.
// Mounted early (right after /api/health, before any body is consumed and
// well before the /api/admin/* block below, which would otherwise swallow
// /api/admin/economy/*). The economy handler verifies the same D1 session
// itself; reply() adds this Worker's CORS headers to its response.
// ---------------------------------------------------------------------------
const ECONOMY_GAME_RE =
  /^\/api\/games\/[^/]+\/(economy|wallet|coin-packages|coin-purchase|shop|shop\/purchase|transactions)$/;
const ECONOMY_DEV_GAME_RE =
  /^\/api\/developer\/games\/[^/]+\/economy\/(settings|exchange-rate|packages|history|shop-items)$/;

export function isEconomyPath(path: string): boolean {
  return path === "/api/economy" || path.startsWith("/api/economy/")
    || path === "/api/admin/economy" || path.startsWith("/api/admin/economy/")
    || path === "/api/developer/earnings"
    || path === "/api/developer/payouts"
    || path === "/api/developer/payouts/request"
    || path === "/api/developer/payout-accounts"
    || ECONOMY_GAME_RE.test(path)
    || ECONOMY_DEV_GAME_RE.test(path);
}

// ---------------------------------------------------------------------------
// Proximity voice (audio-only). WebRTC mesh: media is peer-to-peer, this
// Worker only relays SDP/ICE signals (voice_signals mailbox, migration
// 0009) and tracks positions (voice_presence) so clients know who is
// within hearing range. Hearing 20u, subscribe <18u, unsubscribe >22u
// (hysteresis in shared-types). STUN only — no TURN/SFU yet, so some
// strict-NAT pairs will not connect; that is reported, not hidden.
// ---------------------------------------------------------------------------
export const VOICE_SIGNAL_TYPES = ["offer", "answer", "ice"] as const;
export const MAX_VOICE_PAYLOAD_BYTES = 16 * 1024;
export const VOICE_SIGNAL_RATE_PER_MIN = 240; // ICE trickle can burst
export const VOICE_PRESENCE_STALE_SEC = 15;
const VOICE_ROOM_RE = /^[A-Za-z0-9_-]{1,64}$/;

export function voiceVolumeBand(distance: number): string {
  if (!Number.isFinite(distance) || distance > PLATFORM.voiceHearingDistance) return "silent";
  if (distance <= 5) return "loud";
  if (distance <= 10) return "normal";
  if (distance <= 15) return "quiet";
  return "very_quiet";
}

function voiceRoomId(v: unknown): string | null {
  if (v === undefined || v === null || v === "") return "main";
  return typeof v === "string" && VOICE_ROOM_RE.test(v) ? v : null;
}
const isId = (v: unknown): v is string =>
  typeof v === "string" && v.length >= 1 && v.length <= 128;

async function publishedGame(env: Env, gameId: string): Promise<boolean> {
  const g = await env.DB.prepare("SELECT id, status FROM games WHERE id = ?")
    .bind(gameId).first<{ id: string; status: string }>();
  return !!g && g.status === "published";
}

async function inVoiceLobby(env: Env, gameId: string, roomId: string,
    userId: string): Promise<boolean> {
  const row = await env.DB.prepare(
    `SELECT user_id FROM voice_presence
     WHERE game_id = ? AND room_id = ? AND user_id = ?
       AND updated_at > datetime('now', '-${VOICE_PRESENCE_STALE_SEC} seconds')`,
  ).bind(gameId, roomId, userId).first();
  return !!row;
}


// ---------------------------------------------------------------------------
// Multiplayer lobbies (migration 0011): lobby size is DEVELOPER-
// controlled, never hardcoded. Capacity = clamp(developer setting,
// 1, PLATFORM.maxPlayersPerRoom=50), read from the published scene's
// runtime.multiplayer.maxPlayers (generic runtime program), else
// systems.growGrid.multiplayer.maxPlayers (legacy farming alias for
// already-published scenes), else the version manifest's
// maxPlayers, else games.max_players (dashboard/Studio setting).
// FarmVerse's developer setting is 6 (6 lands); another game may use
// 1 (solo lobbies), 12, 50, ... Each member owns slot 0..capacity-1.
// Join fills the fullest lobby with space first (capacity 6, 20
// online => 6/6/6/2); a new player goes straight into a lobby with
// space. Rebalance on join/leave/heartbeat: when a lobby has space
// and a SMALLER lobby exists, players move from the smallest lobby
// into the fuller one (with their land/save) — e.g. 4+2 -> 6 at
// capacity 6. The "smaller source" rule keeps it stable (a fuller
// lobby never pulls from an equal/larger one, so no ping-pong).
// Presence expires after 15s without heartbeat, freeing the slot.
// ---------------------------------------------------------------------------
export function clampLobbyCapacity(v: unknown): number {
  const n = typeof v === "number" && Number.isFinite(v) ? Math.floor(v) : NaN;
  return Number.isNaN(n) ? 1
    : Math.max(1, Math.min(PLATFORM.maxPlayersPerRoom, n));
}
const declaredMaxPlayers = (v: unknown): number | null =>
  typeof v === "number" && Number.isInteger(v) && v >= 1
    ? clampLobbyCapacity(v) : null;
/** Developer-declared lobby size from a version's scene/manifest JSON. */
export function declaredLobbyCapacity(
  sceneJson: string | null, manifestJson: string | null,
): number | null {
  try {
    const scene = sceneJson ? JSON.parse(sceneJson) : null;
    // Generic runtime program first, then the growGrid system (legacy
    // farming alias for already-published scenes); an invalid value in
    // one declaration falls through to the next, never to 0/NaN.
    for (const candidate of [
      scene?.runtime?.multiplayer?.maxPlayers,
      scene?.systems?.growGrid?.multiplayer?.maxPlayers,
      scene?.farming?.multiplayer?.maxPlayers,
    ]) {
      const fromScene = declaredMaxPlayers(candidate);
      if (fromScene !== null) return fromScene;
    }
  } catch { /* fall through to manifest */ }
  try {
    const manifest = manifestJson ? JSON.parse(manifestJson) : null;
    return declaredMaxPlayers(manifest?.maxPlayers);
  } catch { return null; }
}
export const LOBBY_STALE_MS = 15_000;
interface LobbyMemberRow {
  game_id: string; lobby_id: string; user_id: string; slot: number;
  username: string; character: string;
  x: number; y: number; z: number; rot: number; last_seen: number;
}
async function lobbyAllMembers(env: Env, gameId: string): Promise<LobbyMemberRow[]> {
  const { results } = await env.DB.prepare(
    "SELECT * FROM lobby_members WHERE game_id = ? ORDER BY lobby_id, slot",
  ).bind(gameId).all<LobbyMemberRow>();
  return results ?? [];
}
async function lobbyExpire(env: Env, gameId: string, now: number): Promise<void> {
  await env.DB.prepare(
    "DELETE FROM lobby_members WHERE game_id = ? AND last_seen < ?",
  ).bind(gameId, now - LOBBY_STALE_MS).run();
}
/** Deterministic merge; returns members with moves applied + persisted. */
export async function lobbyRebalance(
  env: Env, gameId: string, members: LobbyMemberRow[], capacity: number,
  privateIds: Set<string> = new Set(),
  partyIds: Set<string> = new Set(),
  reserved: Map<string, number> = new Map(),
): Promise<LobbyMemberRow[]> {
  capacity = clampLobbyCapacity(capacity);
  for (let guard = 0; guard < 64; guard++) {
    const groups = new Map<string, LobbyMemberRow[]>();
    for (const m of members) {
      if (privateIds.has(m.lobby_id)) continue; // private: never merged
      if (!groups.has(m.lobby_id)) groups.set(m.lobby_id, []);
      groups.get(m.lobby_id)!.push(m);
    }
    if (groups.size < 2) break;
    const sorted = [...groups.entries()]
      .map(([id, ms]) => ({ id, ms: ms.slice().sort((a, b) => a.slot - b.slot) }))
      .sort((a, b) => b.ms.length - a.ms.length || (a.id < b.id ? -1 : 1));
    // Party lobbies (Play with Friend) may RECEIVE random fill, but
    // their members are never pulled out — merge must not break a party.
    const target = sorted.find((g) =>
      g.ms.length + (reserved.get(g.id) ?? 0) < capacity);
    if (!target) break;
    const source = [...sorted].reverse()
      .find((g) => g.id !== target.id && !partyIds.has(g.id));
    // Only pull from a strictly smaller lobby: fills the fuller lobby
    // first and can never oscillate (4+2->6, 5+3->6+2, 4+6 stays).
    if (!source || source.ms.length >= target.ms.length) break;
    const space = capacity - target.ms.length
      - (reserved.get(target.id) ?? 0);
    const moving = source.ms.slice(0, Math.min(space, source.ms.length));
    const used = new Set(target.ms.map((m) => m.slot));
    for (const m of moving) {
      let slot = 0;
      while (used.has(slot)) slot++;
      used.add(slot);
      m.lobby_id = target.id;
      m.slot = slot;
      await env.DB.prepare(
        "UPDATE lobby_members SET lobby_id = ?, slot = ? WHERE game_id = ? AND user_id = ?",
      ).bind(target.id, slot, gameId, m.user_id).run();
    }
    if (!moving.length) break;
  }
  return members;
}
function lobbyState(members: LobbyMemberRow[], userId: string, capacity: number,
  metas?: Map<string, LobbyMeta>) {
  const me = members.find((m) => m.user_id === userId);
  if (!me) return null;
  const meta = metas?.get(me.lobby_id);
  const isPrivate = !!meta?.is_private;
  // Play-with-Friend party: public lobby with an owner + invite code.
  const isParty = !isPrivate && !!meta?.owner_id;
  return {
    lobbyId: me.lobby_id,
    isPrivate,
    isParty,
    mode: isPrivate ? "private" : isParty ? "party" : "public",
    ownerId: meta?.owner_id ?? null,
    inviteCode: (isPrivate || isParty) ? meta!.invite_code : null,
    slot: me.slot,
    capacity: clampLobbyCapacity(capacity),
    members: members
      .filter((m) => m.lobby_id === me.lobby_id)
      .sort((a, b) => a.slot - b.slot)
      .map((m) => ({
        userId: m.user_id, username: m.username, slot: m.slot,
        character: m.character, x: m.x, y: m.y, z: m.z, rot: m.rot,
      })),
  };
}
const lobbyCoord = (v: unknown): number =>
  typeof v === "number" && Number.isFinite(v) ? Math.max(-1e6, Math.min(1e6, v)) : 0;

// Friends + private rooms (migration 0012). Private lobbies are
// never filled by public matchmaking and never merged; joining one
// requires owner / accepted invite / invite code.
interface LobbyMeta { id: string; is_private: number;
  owner_id: string | null; invite_code: string | null }
async function lobbyMetas(env: Env, gameId: string): Promise<Map<string, LobbyMeta>> {
  const { results } = await env.DB.prepare(
    "SELECT id, is_private, owner_id, invite_code FROM game_lobbies WHERE game_id = ?",
  ).bind(gameId).all<LobbyMeta>();
  return new Map((results ?? []).map((r) => [r.id, r]));
}
const privateIdsOf = (metas: Map<string, LobbyMeta>) =>
  new Set([...metas.values()].filter((m) => m.is_private).map((m) => m.id));
const partyIdsOf = (metas: Map<string, LobbyMeta>) =>
  new Set([...metas.values()]
    .filter((m) => !m.is_private && m.owner_id).map((m) => m.id));
/** Seats held for pending (unexpired) invites, per lobby. Random
 *  matchmaking/rebalance must not take a seat an invited friend is
 *  about to claim; the friend joins through the reserved seat. */
async function lobbyReservedSeats(env: Env, gameId: string, now: number,
    members: LobbyMemberRow[]): Promise<Map<string, number>> {
  const { results } = await env.DB.prepare(
    `SELECT lobby_id, to_user FROM room_invites
      WHERE game_id = ? AND status = 'pending' AND expires_at > ?`,
  ).bind(gameId, now).all<{ lobby_id: string; to_user: string }>();
  const inLobby = new Set(members.map((m) => `${m.lobby_id}|${m.user_id}`));
  const out = new Map<string, number>();
  for (const r of results ?? []) {
    if (inLobby.has(`${r.lobby_id}|${r.to_user}`)) continue;
    out.set(r.lobby_id, (out.get(r.lobby_id) ?? 0) + 1);
  }
  return out;
}
async function friendStatus(env: Env, a: string, b: string) {
  const row = await env.DB.prepare(
    `SELECT requester_id, addressee_id, status FROM friend_links
      WHERE (requester_id = ? AND addressee_id = ?)
         OR (requester_id = ? AND addressee_id = ?)`,
  ).bind(a, b, b, a).first<{ requester_id: string;
    addressee_id: string; status: string }>();
  return row ?? null;
}
const areFriends = async (env: Env, a: string, b: string) =>
  (await friendStatus(env, a, b))?.status === "accepted";
function newInviteCode(): string {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const buf = new Uint8Array(6); crypto.getRandomValues(buf);
  return [...buf].map((n) => chars[n % chars.length]).join("");
}

async function voiceCleanup(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM voice_signals WHERE created_at < datetime('now', '-2 minutes')"),
    env.DB.prepare(
      "DELETE FROM voice_presence WHERE updated_at < datetime('now', '-60 seconds')"),
  ]);
}

// ---------------------------------------------------------------------------
// World replication (Roblox-like connect): on room join the server
// replicates the published version's client scene to the joining
// client over the room WebSocket — no package download to the device.
// JSON text messages, sent after `welcome`, to the joining socket
// only:
//   {type:"world_replication_begin", gameId, version, totalChars,
//    chunkCount, sha256}
//   {type:"world_replication_chunk", index, data}   (in index order)
//   {type:"world_replication_end", sha256}
// or, fail-closed, {type:"world_replication_error", message}.
// `data` slices are 32768 chars each (last may be shorter) of the
// client scene JSON string; concatenating them in index order yields
// exactly that string. sha256 is the hex SHA-256 of its UTF-8 bytes.
// The replicated scene is always the client scene: server scripts and
// every server-only declaration are stripped before chunking, so
// server source can never ride this channel.
// ---------------------------------------------------------------------------
export const WORLD_REPLICATION_CHUNK_CHARS = 32768;

export type WorldReplicationMessage =
  | { type: "world_replication_begin"; gameId: string; version: string;
      totalChars: number; chunkCount: number; sha256: string }
  | { type: "world_replication_chunk"; index: number; data: string }
  | { type: "world_replication_end"; sha256: string };

/**
 * Build the begin/chunk/end messages for one scene. `sceneJson` may be
 * the stored scene: it is stripped to the client scene first
 * (clientSceneJson), and totalChars/chunkCount/sha256 all describe
 * that stripped client scene JSON string — the exact string the
 * client reassembles from the chunks.
 */
export async function buildWorldReplicationMessages(
  sceneJson: string, gameId: string, version: string,
): Promise<WorldReplicationMessage[]> {
  const clientScene = clientSceneJson(sceneJson);
  const sha256 = await sha256Hex(clientScene);
  const chunkCount = Math.ceil(
    clientScene.length / WORLD_REPLICATION_CHUNK_CHARS);
  const messages: WorldReplicationMessage[] = [{
    type: "world_replication_begin", gameId, version,
    totalChars: clientScene.length, chunkCount, sha256,
  }];
  for (let index = 0; index < chunkCount; index++) {
    messages.push({
      type: "world_replication_chunk", index,
      data: clientScene.slice(
        index * WORLD_REPLICATION_CHUNK_CHARS,
        (index + 1) * WORLD_REPLICATION_CHUNK_CHARS),
    });
  }
  messages.push({ type: "world_replication_end", sha256 });
  return messages;
}

type WorldReplicationPayload =
  | { ok: true; texts: string[] }
  | { ok: false; message: string };

/**
 * Load the published version's client scene for a game and build its
 * replication messages. Every publish lane (Studio deploy, admin .gv,
 * developer .gv, native v2 included) stores the extracted, stripped
 * entry scene in game_versions.scene_json, so D1 is the source. Only
 * a legacy row with no scene_json falls back to extracting the entry
 * scene from the R2 package (package_r2_key) with the same parser the
 * upload lanes use. Never throws: any failure is an honest
 * world_replication_error for the joining client, room unaffected.
 */
async function loadWorldReplication(
  env: Env, gameId: string,
): Promise<WorldReplicationPayload> {
  const fail = (message: string): WorldReplicationPayload =>
    ({ ok: false, message });
  if (!gameId) return fail("World replication unavailable: room has no game");
  try {
    const row = await env.DB.prepare(
      `SELECT v.version, v.scene_json, v.package_r2_key
         FROM games g
         JOIN game_versions v ON v.id = g.current_version_id
        WHERE g.id = ? AND g.status = 'published'
          AND v.status = 'published'`,
    ).bind(gameId).first<{
      version: string; scene_json: string | null;
      package_r2_key: string | null;
    }>();
    if (!row) return fail("Game not found or not published");
    let sceneJson = row.scene_json;
    if (!sceneJson && row.package_r2_key) {
      if (!env.PACKAGES) {
        return fail("Published scene is in package storage, which is unavailable");
      }
      const obj = await env.PACKAGES.get(row.package_r2_key);
      if (!obj) return fail("Published package file missing from storage");
      const bytes = typeof obj.arrayBuffer === "function"
        ? new Uint8Array(await obj.arrayBuffer())
        : (obj.body as unknown as Uint8Array);
      const parsed = await parseAdminGvPackage(bytes, "game.gv");
      if (!parsed.ok) {
        return fail("Published package scene could not be extracted");
      }
      sceneJson = parsed.pkg.sceneText;
    }
    if (!sceneJson) return fail("Published version has no scene to replicate");
    let scene: unknown;
    try { scene = JSON.parse(sceneJson); } catch {
      return fail("Published scene is corrupted");
    }
    if (typeof scene !== "object" || scene === null || Array.isArray(scene)) {
      return fail("Published scene is corrupted");
    }
    const messages = await buildWorldReplicationMessages(
      sceneJson, gameId, row.version);
    return { ok: true, texts: messages.map((m) => JSON.stringify(m)) };
  } catch (e) {
    console.error("World replication load failed", e);
    return fail("World replication failed on the server");
  }
}

// ---------------------------------------------------------------------------
// Multiplayer Networking 2.0 — RoomServer Durable Object.
// One DO per room (game:lobby). WebSocket Hibernation API
// (acceptWebSocket + serializeAttachment) so idle rooms hibernate;
// authoritative state lives in RoomCore memory, never D1 per packet.
// Identity/capacity arrive via internal headers set by the Worker
// after session + lobby-membership verification — never client ids.
// ---------------------------------------------------------------------------
interface RoomAttachment {
  userId: string; username: string; character: string; slot: number;
  gameId: string; lobbyId: string; capacity: number;
  x: number; y: number; z: number;
}
export class RoomServer {
  private core: RoomCore | null = null;
  // Server-authoritative foundation: instance tree + remotes + replication
  // for this room. Movement still replicates via the binary snapshot;
  // everything else a game declares replicates as journal diffs.
  private authority: ServerAuthority | null = null;
  /** Package-declared server scripts load once per room (async D1
   * read + recompile); fetch/message await it before welcome/remote
   * dispatch so declared remotes exist when clients call them. */
  private serverScriptsReady: Promise<void> | null = null;
  /** World replication payload, loaded once per room and reused for
   * every joiner (pre-serialised begin/chunk/end texts). A failed
   * load is not cached — the next join retries. */
  private worldReplication: {
    gameId: string; ready: Promise<WorldReplicationPayload>;
  } | null = null;
  private lastFlushedRevision = 0;
  private timer: ReturnType<typeof setInterval> | null = null;
  private state: DurableObjectState;
  private env: Env;
  constructor(state: DurableObjectState, env: Env) {
    this.state = state; this.env = env;
    // Rebuild after hibernation wake from socket attachments.
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment() as RoomAttachment | null;
      if (!a) continue;
      if (!this.core) this.core = new RoomCore(a.capacity);
      const m = this.core.join(a.userId, a.username, a.character, a.x, a.y, a.z);
      if (m) m.slot = a.slot;
      const auth = this.ensureAuthority(a.gameId, a.lobbyId);
      auth.upsertPlayerNode(a.userId, {
        username: a.username, character: a.character, slot: a.slot,
        position: { x: a.x, y: a.y, z: a.z },
      });
      auth.markSynced(a.userId, auth.revision);
    }
    if (this.state.getWebSockets().length) this.startLoop();
  }
  private ensureCore(capacity: number): RoomCore {
    if (!this.core) this.core = new RoomCore(capacity);
    return this.core;
  }
  private ensureAuthority(gameId: string, lobbyId: string): ServerAuthority {
    if (!this.authority) {
      this.authority = new ServerAuthority({
        gameId: gameId || "unknown",
        roomId: lobbyId || "unknown",
        sendToClient: (userId, envelope) => {
          for (const ws of this.state.getWebSockets()) {
            const a = ws.deserializeAttachment() as RoomAttachment | null;
            if (a?.userId === userId) {
              try { ws.send(JSON.stringify(envelope)); } catch { /* closing */ }
            }
          }
        },
      });
    }
    return this.authority;
  }
  /**
   * Load the published version's server scripts from D1 and install
   * them into the authority (remotes + gv_on_start). Fail-closed: a
   * missing 0024 table or an invalid stored script installs nothing
   * (declared remotes are refused as unknown) and is logged; the room
   * itself keeps running for games without server logic.
   */
  private ensureServerScripts(gameId: string, lobbyId: string): Promise<void> {
    if (!this.serverScriptsReady) {
      const auth = this.ensureAuthority(gameId, lobbyId);
      this.serverScriptsReady = (async () => {
        try {
          const scripts = await loadServerScripts(this.env.DB, gameId);
          if (scripts.length) {
            const result = installServerScripts(auth, scripts);
            for (const error of result.errors) console.error(error);
          }
        } catch (e) {
          console.error("Server script load failed; installing none", e);
        }
      })();
    }
    return this.serverScriptsReady;
  }
  /**
   * The room's world replication payload (see loadWorldReplication).
   * Loaded once per room; concurrent joiners share the same load.
   */
  private ensureWorldReplication(
    gameId: string,
  ): Promise<WorldReplicationPayload> {
    if (!this.worldReplication
        || this.worldReplication.gameId !== gameId) {
      const ready = loadWorldReplication(this.env, gameId);
      this.worldReplication = { gameId, ready };
      void ready.then((payload) => {
        if (!payload.ok && this.worldReplication?.ready === ready) {
          this.worldReplication = null;
        }
      });
    }
    return this.worldReplication.ready;
  }
  /** Flush pending replication diffs to every connected member. */
  private flushReplication() {
    if (!this.authority || this.authority.revision === this.lastFlushedRevision) return;
    const recipients = this.state.getWebSockets().flatMap((ws) => {
      const a = ws.deserializeAttachment() as RoomAttachment | null;
      return a ? [{ userId: a.userId, send: (t: string) => ws.send(t) }] : [];
    });
    this.authority.flushReplication(recipients);
    this.lastFlushedRevision = this.authority.revision;
  }
  private startLoop() {
    if (this.timer) return;
    const ms = Math.round(1000 / MOVE_LIMITS.snapshotHz); // 20 Hz
    this.timer = setInterval(() => {
      if (!this.core || !this.state.getWebSockets().length) {
        if (this.timer) clearInterval(this.timer);
        this.timer = null; return;
      }
      this.core.advanceTick();
      this.flushReplication();
      for (const ws of this.state.getWebSockets()) {
        const a = ws.deserializeAttachment() as RoomAttachment | null;
        if (!a) continue;
        const buf = this.core.snapshotFor(a.userId);
        if (buf) { try { ws.send(buf); } catch { /* closing */ } }
      }
    }, ms);
  }
  private broadcastJson(data: unknown, exceptUserId?: string) {
    const text = JSON.stringify(data);
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment() as RoomAttachment | null;
      if (a && a.userId === exceptUserId) continue;
      try { ws.send(text); } catch { /* closing */ }
    }
  }
  async fetch(req: Request): Promise<Response> {
    if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }
    const h = (n: string) => req.headers.get(n) ?? "";
    const userId = h("x-gv-user-id"), username = h("x-gv-username");
    const character = h("x-gv-character") === "girl" ? "girl" : "boy";
    const capacity = clampLobbyCapacity(Number(h("x-gv-capacity")) || 1);
    const slotHint = Number(h("x-gv-slot"));
    if (!userId) return new Response("Unauthorized", { status: 401 });
    const core = this.ensureCore(capacity);
    // Duplicate connection: replace the old socket for this user.
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment() as RoomAttachment | null;
      if (a?.userId === userId) { try { ws.close(1000, "replaced"); } catch {} }
    }
    const member = core.join(userId, username, character,
      Number(h("x-gv-x")) || 0, Number(h("x-gv-y")) || 0, Number(h("x-gv-z")) || 0);
    if (!member) return new Response("Room full", { status: 409 });
    if (Number.isInteger(slotHint) && slotHint >= 0 && slotHint < capacity &&
        ![...core.members.values()].some((m) => m !== member && m.slot === slotHint)) {
      member.slot = slotHint;
    }
    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    const attachment: RoomAttachment = { userId, username, character,
      slot: member.slot, gameId: h("x-gv-game-id"), lobbyId: h("x-gv-lobby-id"),
      capacity, x: member.x, y: member.y, z: member.z };
    this.state.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    const auth = this.ensureAuthority(attachment.gameId, attachment.lobbyId);
    await this.ensureServerScripts(attachment.gameId, attachment.lobbyId);
    auth.upsertPlayerNode(userId, {
      username, character, slot: member.slot,
      position: { x: member.x, y: member.y, z: member.z },
    });
    const replication = auth.snapshotFor(userId);
    auth.markSynced(userId, replication.revision);
    server.send(JSON.stringify({ type: "welcome", protocol: 1,
      slot: member.slot, capacity, members: core.memberList(),
      replication, declarations: auth.clientDeclarations() }));
    // World replication: the published client scene, to this joining
    // socket only, right after welcome. Fail-closed with an error
    // message — the room, movement, chat and remotes keep working.
    const world = await this.ensureWorldReplication(attachment.gameId);
    try {
      if (world.ok) {
        for (const text of world.texts) server.send(text);
      } else {
        server.send(JSON.stringify({
          type: "world_replication_error", message: world.message }));
      }
    } catch { /* closing */ }
    this.broadcastJson({ type: "join", member: core.memberList()
      .find((m) => m.userId === userId) }, userId);
    this.startLoop();
    return new Response(null, { status: 101, webSocket: client });
  }
  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
    const a = ws.deserializeAttachment() as RoomAttachment | null;
    if (!a || !this.core) return;
    if (typeof message !== "string") {
      const buf = message instanceof ArrayBuffer ? message
        : (message as ArrayBufferView).buffer as ArrayBuffer;
      const dv = new DataView(buf);
      const type = buf.byteLength ? dv.getUint8(0) : 0;
      if (type === MSG_PING && buf.byteLength >= 16) {
        ws.send(encodePing(MSG_PONG, dv.getUint32(4, true), dv.getFloat64(8, true)));
        return;
      }
      const move = decodeMove(buf);
      if (!move) return; // malformed: drop, never crash the room
      const res = this.core.applyMove(a.userId, move);
      if (res.ok && this.authority?.getNode(`player:${a.userId}`)) {
        this.authority.setProperty(`player:${a.userId}`, "position",
          { x: move.x, y: move.y, z: move.z }, { replicate: false });
      }
      if (!res.ok && res.correction) {
        ws.send(JSON.stringify({ type: "correction", ...res.correction }));
      }
      // Phase 9: only sustained, critical-risk cheating disconnects the
      // socket (score >= 85); lag corrections alone never reach this.
      if (!res.ok && res.risk && res.risk.action === "kick") {
        try { ws.send(JSON.stringify({ type: "anti_cheat",
          action: "kick", score: res.risk.score })); } catch {}
        try { ws.close(4008, "anti-cheat"); } catch {}
      }
      return;
    }
    if (message.length > 16384) return; // chat is capped separately below
    let data: Record<string, unknown>;
    try { data = JSON.parse(message); } catch { return; }
    if (data.type === "remote_event" || data.type === "remote_function") {
      // Generic validated channels. Handlers come only from the
      // package's declared server scripts (installed server-side);
      // undeclared remotes are refused, never run. Identity is the
      // verified attachment userId, never a client field.
      const auth = this.ensureAuthority(a.gameId, a.lobbyId);
      await this.ensureServerScripts(a.gameId, a.lobbyId);
      const result = data.type === "remote_event"
        ? await auth.fireFromClient(a.userId, data.name, data.args)
        : await auth.invokeFromClient(a.userId, data.name, data.args);
      if (data.type === "remote_function") {
        const callId = typeof data.callId === "string" || typeof data.callId === "number"
          ? data.callId : null;
        try {
          ws.send(JSON.stringify(result.ok
            ? { type: "remote_result", callId, ok: true, value: result.value }
            : { type: "remote_result", callId, ok: false, code: result.code }));
        } catch { /* closing */ }
      } else if (!result.ok) {
        try {
          ws.send(JSON.stringify({ type: "remote_error",
            name: typeof data.name === "string" ? data.name : null, code: result.code }));
        } catch { /* closing */ }
      }
      this.flushReplication();
    } else if (data.type === "chat") {
      const v = this.core.validateChat(a.userId, data.text);
      if (v.ok) this.broadcastJson({ type: "chat", userId: a.userId,
        username: a.username, text: v.text, at: Date.now() });
    } else if (data.type === "leave") {
      try { ws.close(1000, "leave"); } catch {}
    }
  }
  async webSocketClose(ws: WebSocket) { this.onGone(ws); }
  async webSocketError(ws: WebSocket) { this.onGone(ws); }
  private onGone(ws: WebSocket) {
    const a = ws.deserializeAttachment() as RoomAttachment | null;
    if (!a || !this.core) return;
    // Only leave if no replacement socket for this user remains.
    const still = this.state.getWebSockets().some((s) => s !== ws &&
      (s.deserializeAttachment() as RoomAttachment | null)?.userId === a.userId);
    if (!still && this.core.leave(a.userId)) {
      this.broadcastJson({ type: "leave", userId: a.userId, slot: a.slot });
      if (this.authority) {
        this.authority.removePlayerNode(a.userId);
        this.authority.forgetClient(a.userId);
        this.flushReplication();
      }
    }
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    // Website origin plus the Capacitor Android app origins
    // (androidScheme "https" => https://localhost; iOS/legacy => capacitor://localhost).
    const allowedOrigins = new Set([
      env.ALLOWED_ORIGIN ?? "https://gameverse-website.pages.dev",
      "https://localhost",
      "capacitor://localhost",
      "http://localhost",
    ]);
    const requestOrigin = req.headers.get("origin") ?? "";
    const origin = allowedOrigins.has(requestOrigin)
      ? requestOrigin
      : (env.ALLOWED_ORIGIN ?? "https://gameverse-website.pages.dev");
    const cors: Record<string, string> = {
      "access-control-allow-origin": origin,
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "content-type, authorization, range",
      "access-control-expose-headers": "content-range, accept-ranges, content-length, x-content-sha256, x-package-version",
      "access-control-allow-methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      vary: "origin",
    };
    if (req.method === "OPTIONS") {
      if (requestOrigin && !isAllowedOrigin(requestOrigin, env.ALLOWED_ORIGIN))
        return new Response(null, { status: 403, headers: SECURITY_HEADERS });
      return new Response(null, { status: 204, headers: cors });
    }
    const reply = (r: Response) => {
      // A handler may deliberately mark a public, embeddable resource
      // (the game banner image) cross-origin; the website lives on
      // pages.dev and this API on workers.dev, i.e. different sites,
      // so the default CORP same-site would make browsers block the
      // <img>. Preserve such explicit overrides instead of clobbering.
      const corp = r.headers.get("cross-origin-resource-policy");
      const acao = r.headers.get("access-control-allow-origin");
      for (const [k, v] of Object.entries(cors)) r.headers.set(k, v);
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) r.headers.set(k, v);
      if (corp) r.headers.set("cross-origin-resource-policy", corp);
      if (acao) {
        r.headers.set("access-control-allow-origin", acao);
        // "*" must not be combined with credentialed CORS.
        if (acao === "*")
          r.headers.delete("access-control-allow-credentials");
      }
      return r;
    };
    if (csrfBlocked(req, env.ALLOWED_ORIGIN))
      return reply(fail(403, "Cross-site request blocked"));
    pruneRateBuckets(rateBuckets);
    // Request-size + rate guards (anti-abuse / anti-DoS first line).
    const clen = Number(req.headers.get("content-length") ?? 0);
    // audit/submit may carry a 10MiB archive as base64 (~13.4MB JSON);
    // every other route keeps the 3MB cap.
    const maxBodyBytes = path.endsWith("/audit/submit")
      ? MAX_AUDIT_SUBMIT_BODY_BYTES
      : path === "/api/admin/gv-upload"
          || path === "/api/developer/gv-upload"
        ? MAX_ADMIN_GV_BYTES + MAX_BANNER_BYTES + 1024 * 1024 : 3_000_000;
    if (clen > maxBodyBytes) return reply(fail(413, "Request body too large"));
    const clientIp = req.headers.get("cf-connecting-ip") ?? "unknown";
    const sensitive = path.startsWith("/api/auth/") || path.includes("/clogic/")
      || path.endsWith("/versions") || path.includes("/chat")
      || path === "/api/audit/callback" || path.endsWith("/audit/submit")
      || path === "/api/admin/gv-upload"
      || path === "/api/developer/gv-upload";
    if (sensitive && req.method === "POST"
        && rateLimited(`${clientIp}:${path}`, path.startsWith("/api/auth/") ? 30 : 60, 60_000))
      return reply(fail(429, "Too many requests. Slow down and try again."));

    try {
      if (path === "/api/health" && req.method === "GET") {
        let dbOk = false;
        try { await env.DB.prepare("SELECT 1 AS ok").first(); dbOk = true; }
        catch { dbOk = false; }
        return reply(json(healthSummary({
          dbOk, roomObjectsOk: env.ROOMS ? true : undefined,
          version: "0.1.0",
          monetizationEnabled: monetizationStatus(env).enabled,
        })));
      }
      // Monetization status: public, leaks no config; disabled unless
      // flag + owner approval + verified provider all present.
      if (path === "/api/ops/monetization" && req.method === "GET") {
        return reply(json({ ok: true, monetization: publicMonetizationStatus(env) }));
      }
      // Crash-report intake: validated + scrubbed, emitted as one
      // structured log line (Cloudflare Workers logs). No storage, no
      // alerting sink is configured yet — see docs/OPS_MONITORING_BACKUP.md.
      if (path === "/api/ops/crash-report" && req.method === "POST") {
        const result = validateCrashReport(await body(req));
        if (!result.ok) return reply(fail(400, "Invalid crash report: " + result.reason));
        console.log(JSON.stringify(logEvent("error", "client.crash_report", {
          platform: result.report.platform,
          appVersion: result.report.appVersion,
          buildStamp: result.report.buildStamp,
          message: result.report.message,
        })));
        return reply(json({ ok: true, accepted: true, stored: false }, 202));
      }

      // Economy routes (single backend): delegate with the request body
      // still unconsumed; reply() wraps the response with CORS headers.
      if (isEconomyPath(path)) {
        return reply(await handleEconomyRequest(req, env));
      }

      if (path === "/api/auth/register" && req.method === "POST") {
        const b = await body(req);
        const err = validateEmail(b.email) ?? validateUsername(b.username) ?? validatePassword(b.password);
        if (err) return reply(fail(400, err));
        const id = newId();
        try {
          await env.DB.batch([
            env.DB.prepare(
              "INSERT INTO users (id, email, username, password_hash) VALUES (?, ?, ?, ?)",
            ).bind(id, String(b.email).trim(), String(b.username), await hashPassword(String(b.password))),
            env.DB.prepare("INSERT INTO user_profiles (user_id) VALUES (?)").bind(id),
            env.DB.prepare("INSERT INTO user_roles (user_id, role) VALUES (?, 'player')").bind(id),
          ]);
        } catch (e) {
          if (String(e).includes("UNIQUE")) return reply(fail(409, "Email or username is already taken"));
          throw e;
        }
        const token = await startSession(env, id);
        const user = await currentUser(new Request(req.url, { headers: { authorization: `Bearer ${token}` } }), env);
        return reply(json({ ok: true, token, user: user ? publicUser(user) : null }, 201,
          { "set-cookie": sessionCookie(token, req) }));
      }

      if (path === "/api/auth/login" && req.method === "POST") {
        const b = await body(req);
        const email = typeof b.email === "string" ? b.email.trim() : "";
        const ip = req.headers.get("cf-connecting-ip") ?? "";
        const recent = await env.DB.prepare(
          `SELECT COUNT(*) AS n FROM login_attempts
           WHERE email = ? AND success = 0 AND created_at > datetime('now', '-15 minutes')`,
        ).bind(email).first<{ n: number }>();
        if ((recent?.n ?? 0) >= 10) return reply(fail(429, "Too many failed logins. Try again in 15 minutes."));
        const user = await env.DB.prepare(
          `SELECT u.*, p.avatar_url,
                  p.display_name AS profile_display_name, p.bio AS profile_bio
           FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id WHERE u.email = ?`,
        ).bind(email).first<UserRow>();
        const DUMMY_HASH = "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        const pwOk = typeof b.password === "string"
          && await verifyPassword(b.password, user?.password_hash ?? DUMMY_HASH);
        const ok = user !== null && pwOk;
        await env.DB.prepare("INSERT INTO login_attempts (id, email, ip, success) VALUES (?, ?, ?, ?)")
          .bind(newId(), email, ip, ok ? 1 : 0).run();
        if (!ok || !user) return reply(fail(401, "Invalid email or password"));
        if (user.suspended_at) return reply(fail(403, "This account is suspended"));
        // MFA second factor, checked only after the password verified
        // (so MFA enrollment is never revealed to a password guesser).
        // No row / pending enrollment / pre-migration DB: login proceeds
        // exactly as before. Enabled: a fresh TOTP code (mfaCode) or a
        // single-use recoveryCode is required before any session exists.
        const mfa = await getMfaRow(env, user.id);
        if (mfa && mfa.enabled === 1) {
          const code = b.mfaCode ?? b.totpCode ?? b.code;
          const hasProof = (typeof code === "string" && code !== "")
            || (typeof b.recoveryCode === "string" && b.recoveryCode !== "");
          if (!hasProof) {
            return reply(json({ ok: false, mfaRequired: true,
              error: "MFA code required" }, 401));
          }
          if (!await consumeMfaProof(env, mfa, code, b.recoveryCode)) {
            // Count toward the failed-login lockout: brute-forcing the
            // 6-digit code must trip the same 10-in-15-minutes limit.
            await env.DB.prepare("INSERT INTO login_attempts (id, email, ip, success) VALUES (?, ?, ?, ?)")
              .bind(newId(), email, ip, 0).run();
            await recordSecurityEvent(env, {
              category: "auth", severity: "medium",
              action: "mfa_login_failed", actorId: user.id,
            });
            return reply(json({ ok: false, mfaRequired: true,
              error: "Invalid MFA code" }, 401));
          }
        }
        const token = await startSession(env, user.id);
        return reply(json({ ok: true, token, user: publicUser(user) }, 200,
          { "set-cookie": sessionCookie(token, req) }));
      }

      if (path === "/api/auth/logout" && req.method === "POST") {
        const auth = req.headers.get("authorization");
        const cookieToken = /(?:^|;\s*)gv_session=([^;]+)/.exec(req.headers.get("cookie") ?? "")?.[1];
        const token = auth?.startsWith("Bearer ") ? auth.slice(7) : cookieToken;
        if (token) {
          await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
            .bind(await hashToken(token)).run();
        }
        return reply(json({ ok: true }, 200,
          { "set-cookie": "gv_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0" }));
      }

      // ---- MFA (TOTP) enrollment ---------------------------------------
      // Every endpoint needs a session AND a password re-check, so a
      // hijacked session alone cannot enroll an attacker's authenticator
      // or strip the owner's. Pre-migration (no mfa_secrets table) all
      // three answer 503 instead of failing the request.
      if (path === "/api/auth/mfa/enroll" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.password !== "string"
            || !await verifyPassword(b.password, user.password_hash)) {
          return reply(fail(401, "Current password is incorrect"));
        }
        const existing = await getMfaRow(env, user.id);
        if (existing === undefined) {
          return reply(fail(503, "MFA is not available yet (migration 0016 pending)"));
        }
        if (existing && existing.enabled === 1) {
          return reply(fail(409, "MFA is already enabled; disable it before re-enrolling"));
        }
        // (Re-)enrollment replaces any pending row. The secret and the
        // plaintext recovery codes are returned exactly once, here;
        // only recovery-code hashes are stored. MFA does not affect
        // login until /verify succeeds.
        const secret = generateTotpSecret();
        const recoveryCodes = generateRecoveryCodes();
        await env.DB.prepare(
          `INSERT INTO mfa_secrets
             (user_id, secret_base32, enabled, recovery_code_hashes_json,
              last_used_counter, verified_at, updated_at)
           VALUES (?, ?, 0, ?, NULL, NULL, datetime('now'))
           ON CONFLICT(user_id) DO UPDATE SET
             secret_base32 = excluded.secret_base32, enabled = 0,
             recovery_code_hashes_json = excluded.recovery_code_hashes_json,
             last_used_counter = NULL, verified_at = NULL,
             updated_at = datetime('now')`,
        ).bind(user.id, secret,
          JSON.stringify(await hashRecoveryCodes(recoveryCodes))).run();
        await recordSecurityEvent(env, {
          category: "auth", severity: "info",
          action: "mfa_enroll_started", actorId: user.id,
        });
        return reply(json({ ok: true, enabled: false, secret,
          otpauthUri: otpauthUri({ secret, account: user.username }),
          recoveryCodes,
          message: "Scan the otpauth URI, save the recovery codes, then "
            + "POST /api/auth/mfa/verify with a code to enable MFA." }));
      }

      if (path === "/api/auth/mfa/verify" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.password !== "string"
            || !await verifyPassword(b.password, user.password_hash)) {
          return reply(fail(401, "Current password is incorrect"));
        }
        const row = await getMfaRow(env, user.id);
        if (row === undefined) {
          return reply(fail(503, "MFA is not available yet (migration 0016 pending)"));
        }
        if (!row) return reply(fail(404, "No MFA enrollment in progress"));
        const result = await verifyTotp(row.secret_base32, b.code ?? b.mfaCode);
        if (!result.ok
            || (row.last_used_counter !== null
              && result.counter <= row.last_used_counter)) {
          return reply(fail(401, "Invalid MFA code"));
        }
        const alreadyEnabled = row.enabled === 1;
        // Recording the counter also burns this code for login replay.
        await env.DB.prepare(
          `UPDATE mfa_secrets SET enabled = 1,
                  verified_at = COALESCE(verified_at, datetime('now')),
                  last_used_counter = ?, updated_at = datetime('now')
           WHERE user_id = ?`,
        ).bind(result.counter, user.id).run();
        await recordSecurityEvent(env, {
          category: "auth", severity: "info",
          action: alreadyEnabled ? "mfa_verify_ok" : "mfa_enabled",
          actorId: user.id,
        });
        return reply(json({ ok: true, enabled: true, alreadyEnabled }));
      }

      if (path === "/api/auth/mfa/disable" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.password !== "string"
            || !await verifyPassword(b.password, user.password_hash)) {
          return reply(fail(401, "Current password is incorrect"));
        }
        const row = await getMfaRow(env, user.id);
        if (row === undefined) {
          return reply(fail(503, "MFA is not available yet (migration 0016 pending)"));
        }
        if (!row) return reply(json({ ok: true, enabled: false }));
        // A pending enrollment can be dropped with the password alone;
        // disabling an enabled one also needs a fresh TOTP/recovery
        // proof, so password + hijacked session is not enough.
        if (row.enabled === 1
            && !await consumeMfaProof(env, row, b.code ?? b.mfaCode, b.recoveryCode)) {
          return reply(fail(401, "A valid MFA code is required to disable MFA"));
        }
        await env.DB.prepare("DELETE FROM mfa_secrets WHERE user_id = ?")
          .bind(user.id).run();
        await recordSecurityEvent(env, {
          category: "auth", severity: "medium",
          action: "mfa_disabled", actorId: user.id,
        });
        return reply(json({ ok: true, enabled: false }));
      }


      // ---- Email verification / password reset / captcha ---------------
      // DISABLED BY DEFAULT (see email-captcha.ts): unless the owner set
      // EMAIL_ENABLED/CAPTCHA_ENABLED to exactly "true" AND configured
      // the provider secret/config, status reports enabled:false and
      // every action below answers 503 disabled — honestly, with no
      // email sent and no token issued. Login/register are unaffected
      // and never require captcha or a verified email. When enabled,
      // tokens are stored only as SHA-256 hashes in the existing
      // email_verifications (0001) / password_reset_tokens (0008, the
      // same table the legacy forgot/reset routes use),
      // are purpose-bound, expiring and single-use.
      if (path === "/api/auth/email-captcha/status" && req.method === "GET") {
        return reply(json({ ok: true, ...emailCaptchaStatus(env) }));
      }

      if (path === "/api/auth/captcha/verify" && req.method === "POST") {
        const config = resolveCaptchaConfig(env);
        if (!config.enabled) {
          return reply(json({ ok: false, disabled: true,
            error: "Captcha is not enabled" }, 503));
        }
        const b = await body(req);
        const result = await verifyCaptcha(env,
          b.token ?? b.captchaToken ?? b.response,
          { remoteIp: req.headers.get("cf-connecting-ip") ?? undefined });
        if (!result.ok) {
          return reply(json({ ok: false, disabled: result.disabled,
            error: result.reason, errorCodes: result.errorCodes }, 400));
        }
        return reply(json({ ok: true, verified: true }));
      }

      if (path === "/api/auth/email/verify-request" && req.method === "POST") {
        if (!resolveEmailConfig(env).enabled) {
          return reply(json({ ok: false, disabled: true,
            error: "Email verification is not enabled" }, 503));
        }
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (rateLimited(`email-verify-request:${user.id}`, 5, 60 * 60_000)) {
          return reply(fail(429, "Too many verification emails. Try again later."));
        }
        const { token, record } = await generateAuthToken("email_verify");
        try {
          await env.DB.batch([
            env.DB.prepare(
              "DELETE FROM email_verifications WHERE user_id = ?",
            ).bind(user.id),
            env.DB.prepare(
              `INSERT INTO email_verifications (token_hash, user_id, expires_at)
               VALUES (?, ?, ?)`,
            ).bind(record.tokenHash, user.id,
              new Date(record.expiresAtMs).toISOString()),
          ]);
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503, "Email verification is not available yet"));
          }
          throw e;
        }
        const origin = env.ALLOWED_ORIGIN ?? "https://gameverse-website.pages.dev";
        const sent = await sendEmail(env, {
          to: user.email,
          subject: "Verify your GameVerse email",
          text: `Confirm this email for your GameVerse account:\n`
            + `${origin}/verify-email?token=${token}\n`
            + `The link expires in ${AUTH_TOKEN_TTL_MS.email_verify / 3600000} hours `
            + `and can be used once. If you did not request it, ignore this email.`,
        });
        if (!sent.ok) {
          await env.DB.prepare(
            "DELETE FROM email_verifications WHERE token_hash = ?",
          ).bind(record.tokenHash).run().catch(() => {});
          return reply(fail(502, "Verification email could not be sent"));
        }
        return reply(json({ ok: true, sent: true }));
      }

      if (path === "/api/auth/email/verify" && req.method === "POST") {
        if (!resolveEmailConfig(env).enabled) {
          return reply(json({ ok: false, disabled: true,
            error: "Email verification is not enabled" }, 503));
        }
        const b = await body(req);
        const parsed = parseAuthToken(b.token);
        if (!parsed || parsed.purpose !== "email_verify") {
          return reply(fail(400, "Invalid or expired verification token"));
        }
        const tokenHash = await hashAuthToken(b.token as string);
        let row: { user_id: string; expires_at: string } | null;
        try {
          row = await env.DB.prepare(
            `SELECT user_id, expires_at FROM email_verifications
              WHERE token_hash = ?`,
          ).bind(tokenHash).first<{ user_id: string; expires_at: string }>();
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503, "Email verification is not available yet"));
          }
          throw e;
        }
        const check = row ? await evaluateAuthToken({
          purpose: "email_verify", tokenHash,
          createdAtMs: 0, expiresAtMs: Date.parse(row.expires_at),
          usedAtMs: null,
        }, b.token) : { ok: false as const };
        if (!row || !check.ok) {
          return reply(fail(400, "Invalid or expired verification token"));
        }
        // Single-use: deleting the row is the consumption, in the same
        // batch that marks the email verified.
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE users SET email_verified_at = datetime('now')
              WHERE id = ?`,
          ).bind(row.user_id),
          env.DB.prepare(
            "DELETE FROM email_verifications WHERE token_hash = ?",
          ).bind(tokenHash),
        ]);
        return reply(json({ ok: true, emailVerified: true }));
      }

      if (path === "/api/auth/password-reset/request" && req.method === "POST") {
        if (!resolveEmailConfig(env).enabled) {
          return reply(json({ ok: false, disabled: true,
            error: "Password reset by email is not enabled" }, 503));
        }
        const b = await body(req);
        const email = typeof b.email === "string" ? b.email.trim() : "";
        // Generic response either way: never reveal whether the email
        // has an account. Rate-limited per email + per IP.
        const generic = () => reply(json({ ok: true,
          message: "If that email has a GameVerse account, a reset "
            + "email is on its way." }));
        if (!email || validateEmail(email)) return generic();
        if (rateLimited(`password-reset:${email.toLowerCase()}`, 5, 60 * 60_000)
          || rateLimited(`password-reset-ip:${clientIp}`, 20, 60 * 60_000)) {
          return generic();
        }
        const user = await env.DB.prepare(
          "SELECT id, email, suspended_at FROM users WHERE email = ?",
        ).bind(email).first<{ id: string; email: string;
          suspended_at: string | null }>();
        if (!user || user.suspended_at) return generic();
        const { token, record } = await generateAuthToken("password_reset");
        try {
          await env.DB.batch([
            env.DB.prepare(
              `UPDATE password_reset_tokens SET used_at = datetime('now')
                WHERE user_id = ? AND used_at IS NULL`,
            ).bind(user.id),
            env.DB.prepare(
              `INSERT INTO password_reset_tokens
                 (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)`,
            ).bind(newId(), user.id, record.tokenHash,
              new Date(record.expiresAtMs).toISOString()),
          ]);
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503, "Password reset is not available yet"));
          }
          throw e;
        }
        const origin = env.ALLOWED_ORIGIN ?? "https://gameverse-website.pages.dev";
        const sent = await sendEmail(env, {
          to: user.email,
          subject: "Reset your GameVerse password",
          text: `Reset your GameVerse password:\n`
            + `${origin}/reset-password?token=${token}\n`
            + `The link expires in ${AUTH_TOKEN_TTL_MS.password_reset / 60000} minutes `
            + `and can be used once. If you did not request it, ignore this email.`,
        });
        if (!sent.ok) {
          console.error("password reset email failed", sent.reason);
          await env.DB.prepare(
            `UPDATE password_reset_tokens SET used_at = datetime('now')
              WHERE token_hash = ?`,
          ).bind(record.tokenHash).run().catch(() => {});
        }
        return generic();
      }

      if (path === "/api/auth/password-reset/confirm" && req.method === "POST") {
        if (!resolveEmailConfig(env).enabled) {
          return reply(json({ ok: false, disabled: true,
            error: "Password reset by email is not enabled" }, 503));
        }
        const b = await body(req);
        const passwordErr = validatePassword(b.newPassword ?? b.password);
        if (passwordErr) return reply(fail(400, passwordErr));
        const parsed = parseAuthToken(b.token);
        const legacyToken = typeof b.token === "string"
          && /^[0-9a-f]{64}$/.test(b.token);
        if ((!parsed || parsed.purpose !== "password_reset")
          && !legacyToken) {
          return reply(fail(400, "Invalid or expired reset token"));
        }
        const tokenHash = await hashAuthToken(b.token as string);
        let row: { user_id: string; expires_at: string;
          used_at: string | null } | null;
        try {
          row = await env.DB.prepare(
            `SELECT user_id, expires_at, used_at FROM password_reset_tokens
              WHERE token_hash = ?`,
          ).bind(tokenHash).first<{ user_id: string; expires_at: string;
            used_at: string | null }>();
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503, "Password reset is not available yet"));
          }
          throw e;
        }
        const check = !row ? { ok: false as const }
          : legacyToken
          ? { ok: !row.used_at
              && Date.parse(row.expires_at) > Date.now() }
          : await evaluateAuthToken({
              purpose: "password_reset", tokenHash, createdAtMs: 0,
              expiresAtMs: Date.parse(row.expires_at),
              usedAtMs: row.used_at ? Date.parse(row.used_at) : null,
            }, b.token);
        if (!row || !check.ok) {
          return reply(fail(400, "Invalid or expired reset token"));
        }
        // Consume the token, set the new password, and sign out every
        // existing session in one batch.
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE password_reset_tokens SET used_at = datetime('now')
              WHERE token_hash = ? AND used_at IS NULL`,
          ).bind(tokenHash),
          env.DB.prepare(
            "UPDATE users SET password_hash = ? WHERE id = ?",
          ).bind(await hashPassword(String(b.newPassword ?? b.password)),
            row.user_id),
          env.DB.prepare("DELETE FROM sessions WHERE user_id = ?")
            .bind(row.user_id),
          env.DB.prepare(
            `UPDATE password_reset_tokens SET used_at = datetime('now')
              WHERE user_id = ? AND used_at IS NULL`,
          ).bind(row.user_id),
        ]);
        return reply(json({ ok: true, passwordReset: true }));
      }

      if (path === "/api/me" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        return reply(json({ ok: true, user: publicUser(user) }));
      }

      if (path === "/api/me/developer" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET developer_enabled = 1 WHERE id = ?").bind(user.id),
          env.DB.prepare("INSERT OR IGNORE INTO user_roles (user_id, role) VALUES (?, 'developer')").bind(user.id),
        ]);
        return reply(json({ ok: true, developerEnabled: true }));
      }

      if (path === "/api/me/character" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (!isCharacterType(b.characterType)) return reply(fail(400, "characterType must be 'boy' or 'girl'"));
        await env.DB.prepare("UPDATE users SET character_type = ? WHERE id = ?")
          .bind(b.characterType, user.id).run();
        return reply(json({ ok: true, characterType: b.characterType }));
      }

      if (path === "/api/games" && req.method === "GET") {
        // Public discovery: published games only.
        const { results } = await env.DB.prepare(
          `SELECT g.id, g.developer_id, u.username AS developer_username, g.title,
                  g.description, g.category, g.thumbnail_url, g.status, g.max_players,
                  g.play_count, g.created_at, g.updated_at, v.version AS current_version,
                  v.offline_supported AS offline_supported,
                  (SELECT ROUND(AVG(stars), 1) FROM game_ratings r WHERE r.game_id = g.id) AS rating_avg,
                  (SELECT COUNT(*) FROM game_ratings r WHERE r.game_id = g.id) AS rating_count
           FROM games g JOIN users u ON u.id = g.developer_id
           LEFT JOIN game_versions v ON v.id = g.current_version_id
           WHERE g.status = 'published' ORDER BY g.play_count DESC LIMIT 100`,
        ).all();
        return reply(json({ ok: true, games: results }));
      }

      if (path === "/api/games" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const b = await body(req);
        const err = validateGameTitle(b.title);
        if (err) return reply(fail(400, err));
        const maxPlayers = typeof b.maxPlayers === "number" ? b.maxPlayers : 20;
        if (!Number.isInteger(maxPlayers) || maxPlayers < 1
            || maxPlayers > PLATFORM.maxPlayersPerRoom) {
          return reply(fail(400, `maxPlayers must be 1-${PLATFORM.maxPlayersPerRoom}`));
        }
        const id = newId();
        await env.DB.prepare(
          `INSERT INTO games (id, developer_id, title, description, category, max_players)
           VALUES (?, ?, ?, ?, ?, ?)`,
        ).bind(id, user.id, String(b.title).trim(),
          typeof b.description === "string" ? b.description.slice(0, 2000) : "",
          typeof b.category === "string" ? b.category : "adventure", maxPlayers).run();
        return reply(json({ ok: true, game: { id, status: "draft" } }, 201));
      }

      if (path === "/api/developer/games" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const { results } = await env.DB.prepare(
          `SELECT g.*, v.version AS current_version FROM games g
           LEFT JOIN game_versions v ON v.id = g.current_version_id
           WHERE g.developer_id = ? ORDER BY g.updated_at DESC`,
        ).bind(user.id).all();
        return reply(json({ ok: true, games: results }));
      }

      // ---- Published-game management (owner only) -------------------------
      const manageMatch = /^\/api\/developer\/games\/([^/]+)(?:\/(unpublish|republish))?$/.exec(path);
      if (manageMatch && ((req.method === "PATCH" || req.method === "DELETE") && !manageMatch[2]
          || req.method === "POST" && manageMatch[2])) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(manageMatch[1]).first<GameRow & Record<string, unknown>>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403, "You can only manage your own games"));
        }
        const fetchGame = () => env.DB.prepare(
          `SELECT g.*, v.version AS current_version FROM games g
           LEFT JOIN game_versions v ON v.id = g.current_version_id WHERE g.id = ?`,
        ).bind(game.id).first();

        if (req.method === "PATCH") {
          const b = await body(req);
          const sets: string[] = []; const vals: unknown[] = [];
          if (b.title !== undefined) {
            if (typeof b.title !== "string" || b.title.trim().length < 3 || b.title.trim().length > 80) {
              return reply(fail(400, "Title must be 3-80 characters"));
            }
            sets.push("title = ?"); vals.push(b.title.trim());
          }
          if (b.description !== undefined) {
            if (typeof b.description !== "string" || b.description.length > 2000) {
              return reply(fail(400, "Description must be at most 2000 characters"));
            }
            sets.push("description = ?"); vals.push(b.description);
          }
          if (b.category !== undefined) {
            const categories = ["adventure", "obby", "roleplay", "racing", "tycoon",
              "horror", "simulator", "puzzle", "sports", "other"];
            if (typeof b.category !== "string" || !categories.includes(b.category)) {
              return reply(fail(400, `Category must be one of: ${categories.join(", ")}`));
            }
            sets.push("category = ?"); vals.push(b.category);
          }
          if (b.maxPlayers !== undefined) {
            if (typeof b.maxPlayers !== "number" || !Number.isInteger(b.maxPlayers)
                || b.maxPlayers < 1 || b.maxPlayers > PLATFORM.maxPlayersPerRoom) {
              return reply(fail(400, `maxPlayers must be 1-${PLATFORM.maxPlayersPerRoom}`));
            }
            sets.push("max_players = ?"); vals.push(b.maxPlayers);
          }
          if (b.thumbnailUrl !== undefined) {
            if (b.thumbnailUrl === null || b.thumbnailUrl === "") {
              sets.push("thumbnail_url = ?"); vals.push(null);
            } else if (typeof b.thumbnailUrl === "string" && b.thumbnailUrl.length <= 2048
                && /^https:\/\/[^\s]+$/.test(b.thumbnailUrl)) {
              sets.push("thumbnail_url = ?"); vals.push(b.thumbnailUrl);
            } else {
              return reply(fail(400, "thumbnailUrl must be an https URL or empty"));
            }
          }
          if (!sets.length) return reply(fail(400, "Nothing to update"));
          await env.DB.prepare(
            `UPDATE games SET ${sets.join(", ")}, updated_at = datetime('now') WHERE id = ?`,
          ).bind(...vals, game.id).run();
          return reply(json({ ok: true, game: await fetchGame() }));
        }

        if (manageMatch[2] === "unpublish") {
          if (game.status === "taken_down") {
            return reply(fail(403, "This game was taken down by moderation"));
          }
          // Keep current_version_id so republish restores the same version.
          await env.DB.prepare(
            "UPDATE games SET status = 'draft', updated_at = datetime('now') WHERE id = ?",
          ).bind(game.id).run();
          return reply(json({ ok: true, game: await fetchGame() }));
        }

        if (manageMatch[2] === "republish") {
          if (game.status === "taken_down") {
            return reply(fail(403, "This game was taken down by moderation"));
          }
          if (game.status === "published") {
            return reply(json({ ok: true, game: await fetchGame() }));
          }
          if (!game.current_version_id) {
            return reply(fail(409,
              "No published version yet — deploy a version and publish it first"));
          }
          const version = await env.DB.prepare(
            "SELECT id, game_id, version, status FROM game_versions WHERE id = ?",
          ).bind(game.current_version_id)
            .first<{ id: string; game_id: string; version: string; status: string }>();
          if (!version || version.game_id !== game.id
              || (version.status !== "published" && version.status !== "superseded")) {
            return reply(fail(409,
              "No published version yet — deploy a version and publish it first"));
          }
          await env.DB.batch([
            env.DB.prepare(
              "UPDATE game_versions SET status = 'superseded' WHERE game_id = ? AND status = 'published' AND id != ?",
            ).bind(game.id, version.id),
            env.DB.prepare(
              "UPDATE game_versions SET status = 'published', published_at = datetime('now') WHERE id = ?",
            ).bind(version.id),
            env.DB.prepare(
              "UPDATE games SET status = 'published', updated_at = datetime('now') WHERE id = ?",
            ).bind(game.id),
          ]);
          return reply(json({ ok: true, game: await fetchGame() }));
        }

        // DELETE: economy ledger/history must never be deleted. Tables with
        // non-cascade game_id FKs (game_coin_ledger, game_purchase_orders,
        // developer_earnings_ledger, economy_fraud_flags, game_sessions) and
        // non-zero player coin wallets block deletion — unpublish instead.
        const blockers = await env.DB.prepare(
          `SELECT
             (SELECT COUNT(*) FROM game_coin_ledger WHERE game_id = ?) +
             (SELECT COUNT(*) FROM game_purchase_orders WHERE game_id = ?) +
             (SELECT COUNT(*) FROM developer_earnings_ledger WHERE game_id = ?) +
             (SELECT COUNT(*) FROM economy_fraud_flags WHERE game_id = ?) +
             (SELECT COUNT(*) FROM game_sessions WHERE game_id = ?) +
             (SELECT COUNT(*) FROM game_wallets WHERE game_id = ? AND balance != 0)
             AS n`,
        ).bind(game.id, game.id, game.id, game.id, game.id, game.id)
          .first<{ n: number }>();
        if ((blockers?.n ?? 0) > 0) {
          return reply(fail(409,
            "This game has economy/player history that must be kept, so it cannot be deleted. Unpublish it instead to hide it from players."));
        }
        // Remaining references cascade (versions, assets, settings, packages,
        // shop items, library); delete versions explicitly too for safety.
        await env.DB.batch([
          env.DB.prepare("DELETE FROM game_versions WHERE game_id = ?").bind(game.id),
          env.DB.prepare("DELETE FROM games WHERE id = ?").bind(game.id),
        ]);
        return reply(json({ ok: true, deleted: game.id }));
      }


      const clogicMatch = /^\/api\/developer\/games\/([^/]+)\/clogic\/(compile|assets\/validate)$/.exec(path);
      if (clogicMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(clogicMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) return reply(fail(403, "Only the game owner can compile its logic"));
        const b = await body(req);
        if (clogicMatch[2] === "assets/validate") {
          const assets = Array.isArray(b.assets) ? b.assets.slice(0, 100) : [];
          const results = assets.map((a: any) => ({ name: String(a?.name ?? ""),
            ...validateAsset(String(a?.name ?? ""), Number(a?.size ?? 0)) }));
          return reply(json({ ok: results.every((r: any) => r.ok), results }));
        }
        const src = typeof b.source === "string" ? b.source : "";
        const language = b.language === "cpp" ? "cpp" : b.language === "visual" ? "visual" : "c";
        const compiled = language === "cpp" ? compileCpp(src)
          : language === "visual" ? compileVisual(b.graph as never) : compileC(src);
        try { await env.DB.prepare(
          `INSERT INTO code_scans (id, game_id, developer_id, ok, flags_json, source_hash)
           VALUES (?, ?, ?, ?, ?, ?)`)
          .bind(newId(), game.id, user.id, compiled.ok ? 1 : 0,
            JSON.stringify(compiled.flags), await sha256Hex(src)).run();
        } catch { /* pre-0014 */ }
        if (!compiled.ok && compiled.flags.some(f => f.severity === "block")) {
          await auditLog(env, user.id, "clogic.blocked", "game", game.id,
            compiled.flags.map(f=>f.kind).join(",")).catch(()=>{});
          await recordSecurityEvent(env, { category: "code_scan",
            severity: "high", action: "clogic.blocked", actorId: user.id,
            targetType: "game", targetId: game.id,
            detail: compiled.flags.map(f=>f.kind).join(",") });
        }
        return reply(json({ ok: compiled.ok, language, errors: compiled.errors,
          flags: compiled.flags, stats: compiled.stats, header: GV_HEADER }));
      }

      const deployMatch = /^\/api\/developer\/games\/([^/]+)\/versions$/.exec(path);
      if (deployMatch && (req.method === "POST" || req.method === "GET")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(deployMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) return reply(fail(403, "You can only deploy versions of your own games"));
        if (req.method === "GET") {
          const { results } = await env.DB.prepare(
            `SELECT id, game_id, version, status, created_at, published_at,
                    content_hash, package_size, offline_supported, engine_version
             FROM game_versions WHERE game_id = ? ORDER BY created_at DESC`,
          ).bind(game.id).all();
          return reply(json({ ok: true, versions: results }));
        }
        const b = await body(req);
        if (typeof b.version !== "string" || !VERSION_RE.test(b.version)) {
          return reply(fail(400, "version must look like 1.0.0"));
        }
        // C logic: source written in Studio only; compile+scan server-side.
        // Malicious/blocked code can never deploy or publish.
        let sceneObj = b.scene as Record<string, unknown> | null;
        if (b.clogic !== undefined && b.clogic !== null) {
          const clogicIn = b.clogic as Record<string, unknown>;
          const language = clogicIn?.language === "cpp" ? "cpp"
            : clogicIn?.language === "visual" ? "visual" : "c";
          const src = language === "visual" ? JSON.stringify(clogicIn?.graph ?? null)
            : clogicIn?.source;
          if (typeof src !== "string" || src === "null")
            return reply(fail(400, "clogic.source (C/C++ code) or clogic.graph (visual) is required"));
          const compiled = language === "cpp" ? compileCpp(src)
            : language === "visual" ? compileVisual(clogicIn.graph as never) : compileC(src);
          try { await env.DB.prepare(
            `INSERT INTO code_scans (id, game_id, developer_id, ok, flags_json, source_hash)
             VALUES (?, ?, ?, ?, ?, ?)`)
            .bind(newId(), game.id, user.id, compiled.ok ? 1 : 0,
              JSON.stringify(compiled.flags), await sha256Hex(src)).run();
          } catch { /* migration 0014 not yet applied: scan still enforced */ }
          if (!compiled.ok) {
            await auditLog(env, user.id, "clogic.blocked", "game", game.id,
              compiled.flags.map(f=>f.kind).join(",") || compiled.errors[0]?.message || "").catch(()=>{});
            return reply(json({ ok:false, error:"C logic blocked by security scan/compile",
              errors: compiled.errors, flags: compiled.flags }, 400));
          }
          sceneObj = { ...(sceneObj ?? {}), clogic: { language, source: src,
            program: compiled.program, sourceHash: await sha256Hex(src) } };
        }
        const sceneErr = validateScene(b.scene);
        if (sceneErr) return reply(fail(400, sceneErr));
        // Server scripts: extract + compile/scan (fail-closed), strip
        // from the client scene, store server-side with the version.
        let serverScripts: CompiledServerScript[] = [];
        if (sceneObj) {
          const extracted = extractServerScripts(sceneObj);
          if (!extracted.ok) {
            return reply(json({ ok: false, error: extracted.error,
              errors: extracted.errors ?? [],
              flags: extracted.flags ?? [] }, 400));
          }
          serverScripts = extracted.scripts;
          sceneObj = extracted.clientScene;
        }
        // Store the generic form: legacy scene.farming/eggsteal and
        // plot/shop/market/barn objects normalize to scene.systems
        // (growGrid/carryQuest) + cell/station/building, declarations
        // preserved. Hash/size below cover the exact stored bytes.
        sceneObj = sceneObj ? normalizeSceneSystems(sceneObj) : sceneObj;
        const sceneJson = JSON.stringify(sceneObj ?? null);
        const sceneBytes = new TextEncoder().encode(sceneJson).length;
        if (sceneBytes > MAX_SCENE_BYTES) {
          return reply(fail(413, "scene JSON is over 2MB"));
        }
        const manifestErr = validateDeployManifest(b.manifest, game.title);
        if (manifestErr) return reply(fail(400, manifestErr));
        // Uploaded-asset references (manifest.assetRefs / scene.assetRefs)
        // must resolve to this game's own game_assets rows.
        const deployRefs = await checkAssetRefs(
          env, game.id, b.manifest, sceneObj);
        if (!deployRefs.ok) {
          return reply(fail(deployRefs.status, deployRefs.reason));
        }
        const scriptHashes = await serverScriptHashes(serverScripts);
        const { serverScriptCount: _spoofedCount,
          serverScriptsHash: _spoofedHash,
          ...declaredManifest } =
          (b.manifest as Record<string, unknown> | undefined) ?? {};
        const manifest: Record<string, unknown> = {
          ...(b.manifest !== undefined && b.manifest !== null
            ? declaredManifest : {
            title: game.title, version: b.version,
            maxPlayers: game.max_players,
            characterSystem: { protected: true,
              characters: ["boy", "girl"],
              movement: "platform-controlled",
              animation: "platform-controlled" },
            }),
          ...(serverScripts.length ? {
            serverScriptCount: serverScripts.length,
            serverScriptsHash:
              await serverScriptsCombinedHash(scriptHashes),
          } : {}),
        };
        const versionId = newId();
        // Package metadata for the hybrid local runtime. content_hash is
        // the SHA-256 of the exact scene_json bytes the app will download.
        // NOTE: the first five bind args keep their historical order
        // (id, game_id, version, manifest_json, scene_json); package
        // columns are appended after them.
        const contentHash = await sha256Hex(sceneJson);
        const offlineSupported = manifest.offlineSupported === false ? 0 : 1;
        const releaseNotes = typeof manifest.releaseNotes === "string"
          ? manifest.releaseNotes.slice(0, 2000) : null;
        try {
          await env.DB.batch([
            env.DB.prepare(
              `INSERT INTO game_versions
                 (id, game_id, version, manifest_json, scene_json, status,
                  content_hash, package_size, engine_version,
                  min_runtime_version, offline_supported, release_notes)
               VALUES (?, ?, ?, ?, ?, 'in_review', ?, ?, ?, ?, ?, ?)`,
            ).bind(versionId, game.id, b.version, JSON.stringify(manifest), sceneJson,
              contentHash, sceneBytes, ENGINE_VERSION, RUNTIME_VERSION,
              offlineSupported, releaseNotes),
            ...serverScriptInsertStatements(env.DB, versionId, game.id,
              serverScripts, scriptHashes),
          ]);
        } catch (e) {
          // Best-effort rollback of a partially landed batch.
          try {
            await env.DB.prepare(
              "DELETE FROM game_versions WHERE id = ?",
            ).bind(versionId).run();
          } catch { /* nothing landed */ }
          if (String(e).includes("UNIQUE")) {
            return reply(fail(409, `Version ${b.version} already exists for this game`));
          }
          if (serverScripts.length && isMissingTable(e)) {
            return reply(fail(503,
              "Server scripts are not available yet (migration 0024 pending); nothing was deployed"));
          }
          throw e;
        }
        await putPackageToR2(env, game.id, b.version, sceneJson);
        return reply(json({ ok: true, version: {
          id: versionId, version: b.version, status: "in_review",
          contentHash, packageSize: sceneBytes,
          offlineSupported: offlineSupported === 1,
          assetRefs: deployRefs.resolved,
          serverScriptCount: serverScripts.length,
        } }, 201));
      }

      // POST /api/developer/games/:id/publish {versionId}
      // Publishing gate (0022): a never-published version is NOT
      // self-published. This queues an admin publish review, and only
      // when a completed PASS audit is bound to this version + content
      // hash; an admin approve performs the publish. A version that
      // was already published/superseded (approved earlier or live
      // before the gate) republishes directly, hash re-checked.
      const publishMatch = /^\/api\/developer\/games\/([^/]+)\/publish$/.exec(path);
      if (publishMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(publishMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) return reply(fail(403, "You can only publish your own games"));
        if (game.status === "taken_down") return reply(fail(403, "This game was taken down by moderation"));
        const b = await body(req);
        if (typeof b.versionId !== "string" || !b.versionId) {
          return reply(fail(400, "versionId is required"));
        }
        const version = await env.DB.prepare(
          `SELECT id, game_id, version, status, scene_json, manifest_json,
                  content_hash FROM game_versions WHERE id = ?`,
        ).bind(b.versionId).first<PublishVersionRow>();
        if (!version || version.game_id !== game.id) {
          return reply(fail(404, "Version not found for this game"));
        }
        if (version.status === "rejected") return reply(fail(403, "This version was rejected by moderation"));
        const valid = await validateVersionForPublish(env, game.id, version);
        if (!valid.ok) return reply(fail(valid.status, valid.reason));
        if (version.status === "published" || version.status === "superseded") {
          await publishVersionNow(env, game.id, version);
          return reply(json({ ok: true, published: true,
            game: { id: game.id, status: "published" },
            version: { id: version.id, version: version.version, status: "published" },
            assetRefs: valid.assetRefs }));
        }
        // Gate: PASS audit bound to this exact version + hash, then an
        // admin decision. Missing 0022 = fail closed (503), never a
        // silent self-publish.
        let auditJob: { id: string } | null;
        try {
          auditJob = await findPassingAudit(
            env, game.id, version.id, valid.contentHash);
        } catch (e) {
          if (isMissingTable(e) || /no such column/i.test(String(e))) {
            return reply(fail(503,
              "Publishing gate is not available yet (migration 0022 pending); nothing was published"));
          }
          throw e;
        }
        if (!auditJob) {
          return reply(json({ ok: false, published: false,
            code: "audit_pass_required",
            error: "A completed PASS source audit bound to this version is required before admin review. Deploy, submit the source for audit with this version selected, then request publish again.",
            version: { id: version.id, version: version.version,
              status: version.status } }, 409));
        }
        let review: PublishReviewRow | null;
        try {
          review = await env.DB.prepare(
            `SELECT * FROM publish_reviews
              WHERE version_id = ? AND status = 'pending'
              ORDER BY requested_at DESC LIMIT 1`,
          ).bind(version.id).first<PublishReviewRow>();
          if (!review) {
            const reviewId = newId();
            await env.DB.prepare(
              `INSERT INTO publish_reviews
                 (id, game_id, version_id, developer_id, audit_job_id,
                  version_content_hash, status)
               VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
            ).bind(reviewId, game.id, version.id, user.id, auditJob.id,
              valid.contentHash).run();
            review = await env.DB.prepare(
              "SELECT * FROM publish_reviews WHERE id = ?",
            ).bind(reviewId).first<PublishReviewRow>();
          }
        } catch (e) {
          if (isMissingTable(e) || /no such column/i.test(String(e))) {
            return reply(fail(503,
              "Publishing gate is not available yet (migration 0022 pending); nothing was published"));
          }
          if (/UNIQUE/i.test(String(e))) {
            review = await env.DB.prepare(
              `SELECT * FROM publish_reviews
                WHERE version_id = ? AND status = 'pending' LIMIT 1`,
            ).bind(version.id).first<PublishReviewRow>();
          } else throw e;
        }
        await auditLog(env, user.id, "developer.publish.request", "game",
          game.id, `${game.title} v${version.version} audit ${auditJob.id}`)
          .catch(() => {});
        return reply(json({ ok: true, published: false,
          status: "pending_admin_approval",
          message: "Audit PASS recorded. An admin must approve this version before it is published.",
          review: review ? publicPublishReview(review) : null,
          version: { id: version.id, version: version.version,
            status: version.status },
          assetRefs: valid.assetRefs }, 202));
      }

      // GET /api/developer/games/:id/publish-reviews — owner reads own
      // review queue state incl. admin decision notes.
      const myReviewsMatch =
        /^\/api\/developer\/games\/([^/]+)\/publish-reviews$/.exec(path);
      if (myReviewsMatch && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(myReviewsMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403, "You can only view publish reviews for your own games"));
        }
        try {
          const { results } = await env.DB.prepare(
            `SELECT pr.*, g.title AS game_title, v.version AS version,
                    v.status AS version_status, j.status AS audit_status,
                    r.verdict AS audit_verdict, r.summary AS audit_summary
             FROM publish_reviews pr
             JOIN games g ON g.id = pr.game_id
             JOIN game_versions v ON v.id = pr.version_id
             LEFT JOIN audit_jobs j ON j.id = pr.audit_job_id
             LEFT JOIN audit_reports r ON r.job_id = j.id
             WHERE pr.game_id = ?
             ORDER BY pr.requested_at DESC, pr.id DESC LIMIT 50`,
          ).bind(game.id).all<PublishReviewRow>();
          return reply(json({ ok: true,
            reviews: (results ?? []).map(publicPublishReview) }));
        } catch (e) {
          if (isMissingTable(e) || /no such column/i.test(String(e))) {
            return reply(json({ ok: true, reviews: [], unavailable: true,
              error: "Publishing gate is not available yet (migration 0022 pending)" }));
          }
          throw e;
        }
      }

      // GET /api/games/:gameId/banner — public banner image uploaded
      // with an admin .gv upload (stored in R2, thumbnail_url points
      // here with a ?v=<hash> cache-buster). Extra path segment, so it
      // never clashes with the anchored game-detail route below.
      const bannerMatch = /^\/api\/games\/([^/]+)\/banner$/.exec(path);
      if (bannerMatch && req.method === "GET") {
        if (!env.PACKAGES) return reply(fail(404, "Game banner not found"));
        let obj: R2ObjectBody | null = null;
        try {
          obj = await env.PACKAGES.get(
            gameBannerR2Key(decodeURIComponent(bannerMatch[1])));
        } catch (e) { // malformed id encoding or R2 error: treat as absent
          console.error("R2 banner get failed", e);
        }
        if (!obj) {
          // Self-heal: thumbnail_url can outlive the banner object
          // (e.g. an upload rollback removed it). The published
          // package carries thumbnail.webp inside, so serve that
          // and backfill the banner object for next time.
          try {
            const gameId = decodeURIComponent(bannerMatch[1]);
            const row = await env.DB.prepare(
              `SELECT v.package_r2_key FROM games g
               JOIN game_versions v ON v.id = g.current_version_id
               WHERE g.id = ? AND g.status = 'published'
                 AND v.status = 'published'`,
            ).bind(gameId).first<{ package_r2_key: string | null }>();
            const pkgObj = row?.package_r2_key
              ? await env.PACKAGES.get(row.package_r2_key) : null;
            if (pkgObj) {
              const pkgBytes = typeof pkgObj.arrayBuffer === "function"
                ? new Uint8Array(await pkgObj.arrayBuffer())
                : (pkgObj.body as unknown as Uint8Array);
              const parsed = await parseAdminGvPackage(pkgBytes, "game.gv");
              if (parsed.ok && parsed.pkg.embeddedBanner) {
                const banner = parsed.pkg.embeddedBanner;
                try {
                  await env.PACKAGES.put(gameBannerR2Key(gameId),
                    banner.bytes, { httpMetadata: {
                      contentType: banner.contentType } });
                } catch { /* serve anyway; backfill is best-effort */ }
                return reply(new Response(banner.bytes as BodyInit, {
                  status: 200,
                  headers: {
                    "content-type": banner.contentType,
                    "cache-control": "public, max-age=86400, immutable",
                    "cross-origin-resource-policy": "cross-origin",
                    "access-control-allow-origin": "*",
                    "content-length": String(banner.bytes.length),
                  },
                }));
              }
            }
          } catch (e) {
            console.error("Banner fallback from package failed", e);
          }
          return reply(fail(404, "Game banner not found"));
        }
        const headers: Record<string, string> = {
          "content-type": obj.httpMetadata?.contentType
            ?? "application/octet-stream",
          // thumbnail_url carries ?v=<banner hash>, so a changed
          // banner gets a new URL; this response may cache hard.
          "cache-control": "public, max-age=86400, immutable",
          // Public catalogue artwork: embeddable as an <img> from the
          // website (different site: pages.dev vs workers.dev) and
          // the app. Without cross-origin CORP the browser blocks it.
          "cross-origin-resource-policy": "cross-origin",
          "access-control-allow-origin": "*",
        };
        if (typeof obj.size === "number") {
          headers["content-length"] = String(obj.size);
        }
        if (obj.httpEtag) headers.etag = obj.httpEtag;
        return reply(new Response(obj.body, { status: 200, headers }));
      }

      const sceneMatch = /^\/api\/games\/([^/]+)\/scene$/.exec(path);
      if (sceneMatch && req.method === "GET") {
        // The app plays only what a developer deployed AND published.
        const row = await env.DB.prepare(
          `SELECT g.id, g.title, v.version, v.manifest_json, v.scene_json
           FROM games g JOIN game_versions v ON v.id = g.current_version_id
           WHERE g.id = ? AND g.status = 'published' AND v.status = 'published'`,
        ).bind(sceneMatch[1]).first<{ id: string; title: string; version: string;
          manifest_json: string | null; scene_json: string | null }>();
        if (!row || !row.scene_json) return reply(fail(404, "Game not found or not published"));
        return reply(json({ ok: true,
          game: { id: row.id, title: row.title, version: row.version },
          manifest: row.manifest_json ? JSON.parse(row.manifest_json) : null,
          scene: JSON.parse(clientSceneJson(row.scene_json)) }));
      }

      // ---- Hybrid local runtime: packages, downloads, installs ----------
      const packageMatch =
        /^\/api\/games\/([^/]+)\/package\/(latest|manifest|download|versions)$/.exec(path);
      if (packageMatch && req.method === "GET") {
        const pkg = await publishedPackage(env, packageMatch[1]);
        if (!pkg) return reply(fail(404, "Game not found or not published"));
        if (packageMatch[2] === "download") {
          // Raw payload the app caches locally; hash is over these bytes.
          // Served from R2 when present, else the D1 scene_json (which is
          // then lazily backfilled into R2). Supports Range for the app's
          // pause/resume download manager.
          // Defence in depth: a legacy scene_json still carrying
          // server declarations serves stripped (and bypasses any
          // stale R2 copy); stored scenes are already stripped.
          const clientPayload = pkg.manifest.formatVersion === 2
            ? null : clientSceneJson(pkg.version.scene_json);
          const payloadStripped = clientPayload !== null
            && clientPayload !== pkg.version.scene_json;
          const total = payloadStripped
            ? new TextEncoder().encode(clientPayload).length
            : pkg.manifest.packageSize
              || new TextEncoder().encode(pkg.version.scene_json).length;
          const range = parseRange(req.headers.get("range"), total);
          const baseHeaders: Record<string, string> = {
            "content-type": pkg.manifest.formatVersion === 2
              ? "application/octet-stream" : "application/json",
            "accept-ranges": "bytes",
            "x-content-sha256": pkg.manifest.contentHash ?? "",
            "x-package-version": pkg.version.version,
            "x-package-format": String(pkg.manifest.formatVersion),
          };
          if (range === "invalid") {
            return reply(new Response(null, { status: 416, headers: {
              ...baseHeaders, "content-range": `bytes */${total}`,
            } }));
          }
          const start = range ? range.start : 0;
          const end = range ? range.end : total - 1;
          const length = end - start + 1;
          const headers: Record<string, string> = {
            ...baseHeaders, "content-length": String(length),
          };
          if (range) headers["content-range"] = `bytes ${start}-${end}/${total}`;
          const status = range ? 206 : 200;
          // Native .gv payload (admin direct upload): the exact uploaded
          // bytes live in R2 under package_r2_key and contentHash covers
          // them. No scene-JSON fallback here — it would fail the hash.
          if (pkg.manifest.formatVersion === 2 && pkg.version.package_r2_key) {
            if (!env.PACKAGES) {
              return reply(fail(502, "Package storage unavailable"));
            }
            try {
              const obj = await env.PACKAGES.get(
                pkg.version.package_r2_key,
                range ? { range: { offset: start, length } } : undefined);
              if (obj) return reply(new Response(obj.body, { status, headers }));
            } catch (e) {
              console.error("R2 .gv package get failed", e);
            }
            return reply(fail(502, "Package file missing from storage"));
          }
          if (env.PACKAGES && !payloadStripped) {
            try {
              const obj = await env.PACKAGES.get(
                packageR2Key(pkg.game.id, pkg.version.version),
                range ? { range: { offset: start, length } } : undefined);
              if (obj) return reply(new Response(obj.body, { status, headers }));
            } catch (e) {
              console.error("R2 package get failed, falling back to D1", e);
            }
            // Lazy backfill so the next download is served from R2.
            await putPackageToR2(env, pkg.game.id, pkg.version.version,
              pkg.version.scene_json);
          }
          const bytes = new TextEncoder().encode(
            clientPayload ?? pkg.version.scene_json);
          return reply(new Response(bytes.slice(start, end + 1), { status, headers }));
        }
        if (packageMatch[2] === "versions") {
          // Public history: published/superseded only — never in_review,
          // rejected or draft versions.
          const { results } = await env.DB.prepare(
            `SELECT id, game_id, version, status, scene_json, content_hash,
                    package_size, offline_supported, published_at
             FROM game_versions
             WHERE game_id = ? AND status IN ('published', 'superseded')
             ORDER BY published_at DESC, created_at DESC`,
          ).bind(pkg.game.id).all<PackageVersionRow>();
          const versions = [];
          for (const v of results) {
            await ensurePackageMeta(env, v);
            versions.push({
              id: v.id, version: v.version, status: v.status,
              publishedAt: v.published_at ?? null,
              contentHash: v.content_hash, packageSize: v.package_size,
              offlineSupported: v.offline_supported !== 0,
            });
          }
          return reply(json({ ok: true, versions }));
        }
        // latest | manifest (signatures are null when no signing key is
        // configured — unsigned is reported honestly, never faked)
        return reply(json({ ok: true,
          manifest: await signedManifest(env, pkg.manifest) }));
      }

      const downloadSessionMatch = /^\/api\/games\/([^/]+)\/download-session$/.exec(path);
      if (downloadSessionMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const pkg = await publishedPackage(env, downloadSessionMatch[1]);
        if (!pkg) return reply(fail(404, "Game not found or not published"));
        const downloadId = newId();
        const expiresAt = new Date(Date.now() + 3600_000).toISOString();
        await env.DB.prepare(
          `INSERT INTO game_download_sessions
             (id, user_id, game_id, version_id, status, expires_at)
           VALUES (?, ?, ?, ?, 'created', ?)`,
        ).bind(downloadId, user.id, pkg.game.id, pkg.version.id, expiresAt).run();
        return reply(json({ ok: true, downloadId, expiresAt,
          manifest: await signedManifest(env, pkg.manifest),
          downloadUrl: pkg.manifest.downloadUrl }, 201));
      }

      const installRecordMatch = /^\/api\/games\/([^/]+)\/install-record$/.exec(path);
      if (installRecordMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(installRecordMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        const b = await body(req);
        if (typeof b.version !== "string" || !b.version) {
          return reply(fail(400, "version is required"));
        }
        if (b.packageSize !== undefined
            && (typeof b.packageSize !== "number" || !Number.isInteger(b.packageSize)
              || b.packageSize < 0 || b.packageSize > 64 * 1024 * 1024)) {
          return reply(fail(400, "packageSize must be a non-negative integer"));
        }
        const version = await env.DB.prepare(
          "SELECT * FROM game_versions WHERE game_id = ? AND version = ?",
        ).bind(game.id, b.version).first<PackageVersionRow>();
        if (!version || (version.status !== "published" && version.status !== "superseded")) {
          return reply(fail(400, "version is not a published version of this game"));
        }
        await ensurePackageMeta(env, version);
        const packageSize = typeof b.packageSize === "number"
          ? b.packageSize : version.package_size;
        await env.DB.prepare(
          `INSERT INTO player_installed_games
             (user_id, game_id, version, package_size, installed_at, last_played_at)
           VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))
           ON CONFLICT(user_id, game_id) DO UPDATE SET
             version = excluded.version,
             package_size = excluded.package_size,
             last_played_at = excluded.last_played_at`,
        ).bind(user.id, game.id, version.version, packageSize).run();
        return reply(json({ ok: true, installed: {
          gameId: game.id, version: version.version, packageSize,
        } }));
      }

      if (path === "/api/player/installed-games" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const { results } = await env.DB.prepare(
          `SELECT p.game_id, p.version, p.package_size, p.installed_at,
                  p.last_played_at, g.title, g.status AS game_status,
                  v.version AS current_version
           FROM player_installed_games p
           JOIN games g ON g.id = p.game_id
           LEFT JOIN game_versions v ON v.id = g.current_version_id
           WHERE p.user_id = ?
           ORDER BY p.last_played_at DESC`,
        ).bind(user.id).all<{
          game_id: string; version: string; package_size: number | null;
          installed_at: string; last_played_at: string | null; title: string;
          game_status: string; current_version: string | null;
        }>();
        return reply(json({ ok: true, installedGames: results.map((r) => ({
          gameId: r.game_id, title: r.title, gameStatus: r.game_status,
          version: r.version, currentVersion: r.current_version,
          updateAvailable: r.current_version !== null && r.current_version !== r.version,
          packageSize: r.package_size, installedAt: r.installed_at,
          lastPlayedAt: r.last_played_at,
        })) }));
      }

      const installedDeleteMatch =
        /^\/api\/player\/installed-games\/([^/]+)$/.exec(path);
      if (installedDeleteMatch && req.method === "DELETE") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        await env.DB.prepare(
          "DELETE FROM player_installed_games WHERE user_id = ? AND game_id = ?",
        ).bind(user.id, installedDeleteMatch[1]).run();
        return reply(json({ ok: true, deleted: installedDeleteMatch[1] }));
      }

      const updatesMatch = /^\/api\/games\/([^/]+)\/updates$/.exec(path);
      if (updatesMatch && req.method === "GET") {
        const pkg = await publishedPackage(env, updatesMatch[1]);
        if (!pkg) return reply(fail(404, "Game not found or not published"));
        const installedVersion = url.searchParams.get("installedVersion");
        return reply(json({ ok: true,
          updateAvailable: installedVersion !== pkg.version.version,
          installedVersion, latestVersion: pkg.version.version,
          manifest: await signedManifest(env, pkg.manifest) }));
      }

      const rollbackMatch = /^\/api\/developer\/games\/([^/]+)\/rollback$/.exec(path);
      if (rollbackMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) return reply(fail(403, "Enable developer access first"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(rollbackMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403, "You can only roll back your own games"));
        }
        if (game.status === "taken_down") {
          return reply(fail(403, "This game was taken down by moderation"));
        }
        const b = await body(req);
        if (typeof b.versionId !== "string" || !b.versionId) {
          return reply(fail(400, "versionId is required"));
        }
        const version = await env.DB.prepare(
          "SELECT id, game_id, version, status, scene_json, manifest_json FROM game_versions WHERE id = ?",
        ).bind(b.versionId)
          .first<{ id: string; game_id: string; version: string; status: string;
            scene_json: string | null; manifest_json: string | null }>();
        if (!version || version.game_id !== game.id) {
          return reply(fail(404, "Version not found for this game"));
        }
        // Only a version that was once live can become live again.
        if (version.status !== "published" && version.status !== "superseded") {
          return reply(fail(409,
            "Only a previously published version can be rolled back to"));
        }
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE game_versions SET status = 'superseded' WHERE game_id = ? AND status = 'published' AND id != ?",
          ).bind(game.id, version.id),
          env.DB.prepare(
            "UPDATE game_versions SET status = 'published', published_at = datetime('now') WHERE id = ?",
          ).bind(version.id),
          env.DB.prepare(
            `UPDATE games SET status = 'published', current_version_id = ?,
               max_players = COALESCE(?, max_players),
               updated_at = datetime('now') WHERE id = ?`,
          ).bind(version.id,
            declaredLobbyCapacity(version.scene_json, version.manifest_json),
            game.id),
          env.DB.prepare(
            `INSERT INTO package_validation_logs (id, game_id, version_id, result, detail)
             VALUES (?, ?, ?, 'rollback', ?)`,
          ).bind(newId(), game.id, version.id, `Rolled back to ${version.version}`),
        ]);
        if (version.scene_json) {
          await putPackageToR2(env, game.id, version.version,
            clientSceneJson(version.scene_json));
        }
        return reply(json({ ok: true,
          game: { id: game.id, status: "published", currentVersionId: version.id },
          version: { id: version.id, version: version.version, status: "published" } }));
      }

      // ---- Cloud saves (checkpoint progress; economy never saved here) --
      const saveMatch = /^\/api\/player\/games\/([^/]+)\/save$/.exec(path);
      if (saveMatch && (req.method === "GET" || req.method === "PUT")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const game = await env.DB.prepare("SELECT id FROM games WHERE id = ?")
          .bind(saveMatch[1]).first<{ id: string }>();
        if (!game) return reply(fail(404, "Game not found"));
        const existing = await env.DB.prepare(
          "SELECT save_json, version, updated_at FROM player_game_saves WHERE user_id = ? AND game_id = ?",
        ).bind(user.id, game.id)
          .first<{ save_json: string; version: number; updated_at: string }>();
        if (req.method === "GET") {
          if (!existing) {
            return reply(json({ ok: true, save: null, version: 0, updatedAt: null }));
          }
          let save: unknown = null;
          try { save = JSON.parse(existing.save_json); } catch { save = null; }
          return reply(json({ ok: true, save, version: existing.version,
            updatedAt: existing.updated_at }));
        }
        const b = await body(req);
        if (b.save === undefined || typeof b.save !== "object" || b.save === null
            || Array.isArray(b.save)) {
          return reply(fail(400, "save must be a JSON object"));
        }
        const baseVersion = b.baseVersion === undefined ? 0 : b.baseVersion;
        if (typeof baseVersion !== "number" || !Number.isInteger(baseVersion)
            || baseVersion < 0) {
          return reply(fail(400, "baseVersion must be a non-negative integer"));
        }
        const saveJson = JSON.stringify(b.save);
        if (new TextEncoder().encode(saveJson).length > MAX_SAVE_BYTES) {
          return reply(fail(413, "Save is over the 64KB limit"));
        }
        const currentVersion = existing?.version ?? 0;
        if (baseVersion !== currentVersion) {
          return reply(json({ ok: false,
            error: "Save conflict: a newer save exists on the server",
            currentVersion, updatedAt: existing?.updated_at ?? null }, 409));
        }
        const nextVersion = currentVersion + 1;
        await env.DB.prepare(
          `INSERT INTO player_game_saves (user_id, game_id, save_json, version, updated_at)
           VALUES (?, ?, ?, ?, datetime('now'))
           ON CONFLICT(user_id, game_id) DO UPDATE SET
             save_json = excluded.save_json, version = excluded.version,
             updated_at = excluded.updated_at`,
        ).bind(user.id, game.id, saveJson, nextVersion).run();
        return reply(json({ ok: true, version: nextVersion }));
      }

      // ---- Server-authoritative growGrid (migrations 0016/0018/0019) -
      // Generic route (preferred) and legacy /farm alias, same handler:
      // GET  /api/player/games/:id/systems/growGrid/state
      // GET  /api/player/games/:id/systems/growGrid/daily-tasks
      // GET  /api/player/games/:id/systems/growGrid/decorations
      // GET  /api/player/games/:id/systems/growGrid/remote
      // POST /api/player/games/:id/systems/growGrid/action
      // (legacy spellings: /farm/state|daily-tasks|decorations|remote|action)
      //   body: the action itself {type, plotId?/cropId?, quantity?,
      //   idempotencyKey} (or {action: {...}}). Types: plant/water/
      //   harvest/sell plus claim_daily_task {taskId}, buy_decoration
      //   {decorationId}, place_decoration {decorationId, instanceId,
      //   x, y, rotation?}, remove_decoration {instanceId},
      //   buy_plot_group {group} (locked plot groups at scene
      //   groupPrice, in group order). Generic action/payload aliases
      //   (start/collect/boost/buy_input/sell_output/unlock_cells/
      //   buy_placeable, cellId/kindId) normalize to the legacy verbs
      //   before fingerprinting; responses carry generic aliases
      //   (cells/kindId/startedAt/boosted/inputs/outputsInv/
      //   unlockedCells/placeables/placeableInv) alongside legacy.
      //   Prices/growth/yields/rewards come ONLY from the published
      //   scene's systems.growGrid declaration (legacy farming alias
      //   for older published scenes) + server
      //   catalogs; growth/daily reset use server time (UTC). This is
      //   separate from player_game_saves, which is untouched.
      //   Pre-migration: 503 (0016 for state, 0018 for daily/decor
      //   ledger actions, 0019 for buy_plot_group).
      //   /remote is read-only lobby sync: fresh lobby members only,
      //   caller excluded, other members' public crops/decorations
      //   (never balance/inventory/daily/processed), capped members.
      const farmMatch =
        /^\/api\/player\/games\/([^/]+)\/(?:farm|systems\/growGrid)\/(state|action|daily-tasks|decorations|remote)$/.exec(path);
      if (farmMatch
        && ((farmMatch[2] !== "action" && req.method === "GET")
          || (farmMatch[2] === "action" && req.method === "POST"))) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const gameId = farmMatch[1];
        const row = await env.DB.prepare(
          `SELECT g.id, v.scene_json
             FROM games g JOIN game_versions v ON v.id = g.current_version_id
            WHERE g.id = ? AND g.status = 'published'
              AND v.status = 'published'`,
        ).bind(gameId).first<{ id: string; scene_json: string | null }>();
        if (!row || !row.scene_json) {
          return reply(fail(404, "Game not found or not published"));
        }
        // Stored scenes are generic (systems.growGrid); translate to
        // the authority's internal legacy shape in memory only.
        const extraction = extractFarmConfig(
          growGridLegacySceneJson(row.scene_json));
        if (!extraction.ok) {
          return reply(fail(
            extraction.code === "farming_disabled" ? 404 : 422,
            extraction.reason));
        }
        const { config, currencyName } = extraction.extracted;
        const serverNowMs = Date.now();
        if (farmMatch[2] === "remote") {
          // Read-only: never creates farm rows (own or others') and
          // never expires/rebalances the lobby; stale presence is
          // filtered, not deleted.
          let me: { lobby_id: string; slot: number } | null;
          let memberRows: { user_id: string; username: string;
            slot: number }[];
          try {
            me = await env.DB.prepare(
              `SELECT lobby_id, slot FROM lobby_members
                WHERE game_id = ? AND user_id = ? AND last_seen >= ?`,
            ).bind(gameId, user.id, serverNowMs - LOBBY_STALE_MS)
              .first<{ lobby_id: string; slot: number }>();
            if (!me) return reply(fail(403, "Join the lobby first"));
            const { results } = await env.DB.prepare(
              `SELECT user_id, username, slot FROM lobby_members
                WHERE game_id = ? AND lobby_id = ? AND user_id <> ?
                  AND last_seen >= ?
                ORDER BY slot, user_id LIMIT ?`,
            ).bind(gameId, me.lobby_id, user.id,
              serverNowMs - LOBBY_STALE_MS, MAX_REMOTE_FARM_MEMBERS)
              .all<{ user_id: string; username: string; slot: number }>();
            memberRows = results ?? [];
          } catch (e) {
            if (isMissingTable(e)) {
              return reply(fail(503,
                "Lobby is not available yet (migration 0011 pending)"));
            }
            throw e;
          }
          const farmByUser = new Map<string,
            { state: unknown; version: number }>();
          if (memberRows.length) {
            try {
              const placeholders = memberRows.map(() => "?").join(", ");
              const { results } = await env.DB.prepare(
                `SELECT user_id, state_json, version FROM farm_state
                  WHERE game_id = ? AND user_id IN (${placeholders})`,
              ).bind(gameId, ...memberRows.map((m) => m.user_id))
                .all<{ user_id: string; state_json: string;
                  version: number }>();
              for (const r of results ?? []) {
                let parsed: unknown = null;
                try { parsed = JSON.parse(r.state_json); } catch {
                  parsed = null; // corrupt row: member unavailable
                }
                farmByUser.set(r.user_id,
                  { state: parsed, version: r.version });
              }
            } catch (e) {
              if (isMissingTable(e)) {
                return reply(fail(503,
                  "Server farm is not available yet"
                  + " (migration 0016 pending)"));
              }
              throw e;
            }
          }
          const members = buildRemoteFarmSync(
            memberRows.map((m) => ({
              userId: m.user_id, username: m.username, slot: m.slot,
              state: farmByUser.get(m.user_id)?.state ?? null,
              version: farmByUser.get(m.user_id)?.version ?? null,
            })), config, serverNowMs, user.id)
            .map((m) => m.farm ? { ...m, farm: { ...m.farm,
              // Generic aliases alongside legacy (remote view carries
              // no balance/inventory, so no inputs/outputsInv here).
              cells: Object.fromEntries(Object.entries(m.farm.plots)
                .map(([id, cell]) => [id, { ...(cell as object),
                  kindId: (cell as { cropId?: unknown }).cropId ?? null,
                  boosted: (cell as { status?: unknown }).status !== "empty"
                    && !(cell as { needsWater?: unknown }).needsWater }])),
              unlockedCells: Object.keys(m.farm.plots),
              unlockedCellGroups: m.farm.unlockedGroups,
              placeables: m.farm.decorations.placed } } : m);
          return reply(json({ ok: true, gameId, lobbyId: me.lobby_id,
            serverNowMs, currencyName, system: "growGrid",
            memberCap: MAX_REMOTE_FARM_MEMBERS, members }));
        }
        const farmView = (state: FarmState, version: number) => {
          const pub = publicFarmState(state, config, serverNowMs);
          const cellGroups = (config.plotGroups ?? []).map((g) => ({
            ...g, cells: g.plotIds, cellIds: g.plotIds }));
          return {
          ok: true, gameId, version, serverNowMs, currencyName,
          system: "growGrid",
          config: {
            crops: config.crops, plotIds: config.plotIds,
            plotGroups: config.plotGroups ?? [],
            startingCoins: config.startingCoins,
            // Generic aliases alongside legacy config names.
            itemKinds: config.crops.map((c) => ({ ...c,
              inputPrice: c.seedPrice, outputPrice: c.sellPrice,
              durationSec: c.growthSec, outputYield: c.yield })),
            cellIds: config.plotIds, cellGroups,
            placeableCatalog: FARM_DECORATIONS,
          },
          state: { ...pub,
            // Generic aliases alongside legacy state names. inputs is
            // always {}: the authority has no stored input inventory
            // (buy_input charges the input price as part of start).
            cells: Object.fromEntries(Object.entries(pub.plots)
              .map(([id, cell]) => {
                const c = cell as Record<string, unknown>;
                return [id, { ...c,
                  kindId: c.cropId ?? null,
                  startedAt: c.plantedAtMs ?? null,
                  boosted: c.status !== "empty" && !c.needsWater }];
              })),
            inputs: {},
            outputsInv: { ...pub.inventory },
            unlockedCells: ownedPlotIds(state, config),
            unlockedCellGroups: pub.unlockedGroups,
            cellGroups: pub.plotGroups.map((g) => ({
              ...g, cells: g.plotIds, cellIds: g.plotIds })),
            placeables: pub.decorations.placed,
            placeableInv: { ...pub.decorations.owned },
          },
          dailyTasks: publicDailyTasks(state, user.id, config, serverNowMs),
          decorationCatalog: FARM_DECORATIONS,
          placeableCatalog: FARM_DECORATIONS,
          };
        };

        interface FarmRow {
          balance: number; level: number; state_json: string;
          version: number;
        }
        let farmRow: FarmRow | null;
        try {
          farmRow = await env.DB.prepare(
            `SELECT balance, level, state_json, version FROM farm_state
              WHERE user_id = ? AND game_id = ?`,
          ).bind(user.id, gameId).first<FarmRow>();
          if (!farmRow) {
            const initial = initialFarmState(config);
            await env.DB.prepare(
              `INSERT INTO farm_state
                 (user_id, game_id, balance, level, state_json, version)
               VALUES (?, ?, ?, ?, ?, 1)
               ON CONFLICT(user_id, game_id) DO NOTHING`,
            ).bind(user.id, gameId, initial.balance, initial.level,
              JSON.stringify(initial)).run();
            farmRow = await env.DB.prepare(
              `SELECT balance, level, state_json, version FROM farm_state
                WHERE user_id = ? AND game_id = ?`,
            ).bind(user.id, gameId).first<FarmRow>();
          }
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503,
              "Server farm is not available yet (migration 0016 pending)"));
          }
          throw e;
        }
        if (!farmRow) return reply(fail(503, "Server farm state unavailable"));
        let state: FarmState;
        try {
          state = JSON.parse(farmRow.state_json) as FarmState;
        } catch {
          return reply(fail(409,
            "Stored farm state is corrupt; it was left untouched"));
        }
        // Scene updates may add plots (missing = empty) but removing a
        // plot that exists in state is a config conflict, never a
        // silent crop deletion.
        if (state && typeof state === "object" && state.plots
          && typeof state.plots === "object") {
          // Layout migration (one-side unlock): crops stored on
          // plots the new scene locks move to empty starter plots
          // intact; empty unknown plots drop. Never a 409 that
          // strands the farm in save mode, never a lost crop.
          state = migrateFarmStatePlots(state, config);
          const ownedIds = ownedPlotIds(state, config);
          for (const plotId of ownedIds) {
            state.plots[plotId] ??= { status: "empty" };
          }
        }
        const stateProblems = validateFarmState(state, config);
        if (stateProblems.length) {
          return reply(fail(409,
            `Stored farm state is invalid: ${stateProblems[0]}`));
        }
        if (farmMatch[2] === "state") {
          return reply(json(farmView(state, farmRow.version)));
        }
        if (farmMatch[2] === "daily-tasks") {
          return reply(json({ ok: true, gameId, serverNowMs, currencyName,
            version: farmRow.version,
            dailyTasks: publicDailyTasks(
              state, user.id, config, serverNowMs) }));
        }
        if (farmMatch[2] === "decorations") {
          return reply(json({ ok: true, gameId, serverNowMs, currencyName,
            version: farmRow.version,
            decorationCatalog: FARM_DECORATIONS,
            placeableCatalog: FARM_DECORATIONS,
            decorations: publicFarmState(state, config, serverNowMs)
              .decorations,
            placeables: publicFarmState(state, config, serverNowMs)
              .decorations.placed,
            placeableInv: { ...publicFarmState(state, config, serverNowMs)
              .decorations.owned },
            balance: state.balance }));
        }

        const b = await body(req);
        const action = normalizeGrowGridAction(
          isRecord(b.action) ? b.action : b);
        // Ledger replay check first: covers keys pruned from in-state
        // memory. Same key + same fingerprint = replay; different
        // payload = conflict. (UNIQUE constraint is the backstop.)
        const fingerprint = farmActionFingerprint(action);
        const idemKey = typeof action.idempotencyKey === "string"
          ? action.idempotencyKey : null;
        if (idemKey && fingerprint) {
          let prior: { fingerprint: string | null } | null;
          try {
            prior = await env.DB.prepare(
              `SELECT fingerprint FROM farm_ledger
                WHERE user_id = ? AND game_id = ? AND idempotency_key = ?`,
            ).bind(user.id, gameId, idemKey)
              .first<{ fingerprint: string | null }>();
          } catch (e) {
            if (isMissingTable(e)) {
              return reply(fail(503,
                "Server farm is not available yet (migration 0016 pending)"));
            }
            throw e;
          }
          if (prior) {
            if (prior.fingerprint && prior.fingerprint !== fingerprint) {
              return reply(json({ ok: false,
                error: "Idempotency key already used with a different payload",
                code: "idempotency_conflict" }, 409));
            }
            return reply(json({ ...farmView(state, farmRow.version),
              replayed: true, delta: 0, balanceAfter: state.balance }));
          }
        }
        const result = action.type === "claim_daily_task"
          ? claimDailyTask(state, config, user.id, action, serverNowMs)
          : action.type === "buy_decoration"
          ? buyDecoration(state, config, action, serverNowMs)
          : action.type === "place_decoration"
          ? placeDecoration(state, config, action, serverNowMs)
          : action.type === "remove_decoration"
          ? removeDecoration(state, config, action, serverNowMs)
          : action.type === "buy_plot_group"
          ? buyPlotGroup(state, config, action, serverNowMs)
          : applyFarmAction(state, config, action, serverNowMs);
        if (!result.ok) {
          const status = result.code === "idempotency_conflict" ? 409
            : result.code === "invalid_config" ? 422
            : ["invalid_action", "unknown_plot", "unknown_crop",
               "unknown_decoration", "unknown_plot_group", "task_not_found",
               "placement_out_of_bounds", "instance_not_found"]
                .includes(result.code) ? 400
            : 409;
          return reply(json({ ok: false, error: result.reason,
            code: result.code,
            ...(result.readyAtMs !== undefined
              ? { readyAtMs: result.readyAtMs } : {}) }, status));
        }
        if (result.replayed) {
          return reply(json({ ...farmView(state, farmRow.version),
            replayed: true, delta: 0, balanceAfter: state.balance }));
        }
        const nextStateJson = JSON.stringify(result.state);
        const nextVersion = farmRow.version + 1;
        let batchResults: { meta?: { changes?: number } }[];
        try {
          // Atomic: optimistic-version state update + ledger append.
          // The ledger insert is conditional on THIS update having
          // landed (version + exact state_json), so a lost race writes
          // neither a state change nor a ledger row.
          batchResults = await env.DB.batch([
            env.DB.prepare(
              `UPDATE farm_state
                  SET balance = ?, level = ?, state_json = ?,
                      version = ?, updated_at = datetime('now')
                WHERE user_id = ? AND game_id = ? AND version = ?`,
            ).bind(result.state.balance, result.state.level, nextStateJson,
              nextVersion, user.id, gameId, farmRow.version),
            env.DB.prepare(
              `INSERT INTO farm_ledger
                 (id, user_id, game_id, idempotency_key, action, plot_id,
                  crop_id, quantity, delta, balance_after, fingerprint)
               SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                WHERE EXISTS (SELECT 1 FROM farm_state
                               WHERE user_id = ? AND game_id = ?
                                 AND version = ? AND state_json = ?)`,
            ).bind(newId(), user.id, gameId, result.event.idempotencyKey,
              result.event.action, result.event.plotId,
              result.event.cropId, result.event.quantity, result.delta,
              result.balanceAfter, fingerprint,
              user.id, gameId, nextVersion, nextStateJson),
          ]) as { meta?: { changes?: number } }[];
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503,
              "Server farm is not available yet (migration 0016 pending)"));
          }
          if (/CHECK constraint/i.test(String(e))) {
            // Pre-0018/0019 farm_ledger rejects the newer action
            // names; the D1 batch is transactional, so state was
            // not changed (no charge without a ledger row).
            return reply(fail(503, result.event.action === "buy_plot_group"
              ? "Farm plot-group purchase is not available yet "
                + "(migration 0019 pending)"
              : "Farm daily tasks/decorations are not available yet "
                + "(migration 0018 pending)"));
          }
          if (/UNIQUE/i.test(String(e))) {
            return reply(json({ ok: false,
              error: "Idempotency key already used",
              code: "idempotency_conflict" }, 409));
          }
          throw e;
        }
        if ((batchResults[0]?.meta?.changes ?? 0) !== 1
          || (batchResults[1]?.meta?.changes ?? 0) !== 1) {
          return reply(json({ ok: false,
            error: "Farm state changed concurrently; reload and retry",
            code: "version_conflict" }, 409));
        }
        return reply(json({ ...farmView(result.state, nextVersion),
          replayed: false, delta: result.delta,
          balanceAfter: result.balanceAfter,
          event: { ...result.event, cellId: result.event.plotId,
            kindId: result.event.cropId } }));
      }

      // ---- Notifications inbox (migration 0017, in-app only) ----------
      // GET  /api/notifications?limit&offset
      // GET  /api/notifications/unread-count
      // POST /api/notifications/:id/read
      // POST /api/notifications/read-all
      // Own rows only. Pre-migration: reads degrade to empty/0 with
      // unavailable: true; writes answer 503. No push provider exists.
      if (path === "/api/notifications" || path.startsWith("/api/notifications/")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const unavailable = { unavailable: true,
          error: "Notifications are not available yet (migration 0017 pending)" };
        if (path === "/api/notifications" && req.method === "GET") {
          const page = parsePagination(
            url.searchParams.get("limit"), url.searchParams.get("offset"));
          if (!page.ok) return reply(fail(400, page.reason));
          try {
            const { results } = await env.DB.prepare(
              `SELECT * FROM notifications WHERE user_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
            ).bind(user.id, page.limit, page.offset)
              .all<NotificationRow>();
            const counts = await env.DB.prepare(
              `SELECT COUNT(*) AS total,
                      COALESCE(SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END), 0)
                        AS unread
                 FROM notifications WHERE user_id = ?`,
            ).bind(user.id).first<{ total: number; unread: number }>();
            return reply(json({ ok: true,
              notifications: (results ?? []).map(publicNotification),
              limit: page.limit, offset: page.offset,
              total: counts?.total ?? 0,
              unreadCount: counts?.unread ?? 0 }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: true, notifications: [],
              limit: page.limit, offset: page.offset,
              total: 0, unreadCount: 0, ...unavailable }));
          }
        }
        if (path === "/api/notifications/unread-count" && req.method === "GET") {
          try {
            const row = await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM notifications
                WHERE user_id = ? AND is_read = 0`,
            ).bind(user.id).first<{ n: number }>();
            return reply(json({ ok: true, unreadCount: row?.n ?? 0 }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: true, unreadCount: 0, ...unavailable }));
          }
        }
        if (path === "/api/notifications/read-all" && req.method === "POST") {
          try {
            const r = await env.DB.prepare(
              `UPDATE notifications
                  SET is_read = 1, read_at = datetime('now')
                WHERE user_id = ? AND is_read = 0`,
            ).bind(user.id).run();
            return reply(json({ ok: true,
              markedRead: r.meta?.changes ?? 0, unreadCount: 0 }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: false, ...unavailable }, 503));
          }
        }
        const notifReadMatch =
          /^\/api\/notifications\/([^/]+)\/read$/.exec(path);
        if (notifReadMatch && req.method === "POST") {
          try {
            const r = await env.DB.prepare(
              `UPDATE notifications
                  SET is_read = 1,
                      read_at = COALESCE(read_at, datetime('now'))
                WHERE id = ? AND user_id = ?`,
            ).bind(notifReadMatch[1], user.id).run();
            if (!r.meta?.changes) {
              return reply(fail(404, "Notification not found"));
            }
            const row = await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM notifications
                WHERE user_id = ? AND is_read = 0`,
            ).bind(user.id).first<{ n: number }>();
            return reply(json({ ok: true, id: notifReadMatch[1],
              isRead: true, unreadCount: row?.n ?? 0 }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: false, ...unavailable }, 503));
          }
        }
        return reply(fail(404, "Not found"));
      }


      // ---- Push notifications (migration 0019, DISABLED default) -----
      // GET    /api/push/status          -> {enabled, provider}
      // POST   /api/push/subscriptions   -> register device (503
      //          while no provider is configured; stores nothing)
      // GET    /api/push/subscriptions   -> own metadata only
      // DELETE /api/push/subscriptions/:id -> own only
      // No HTTP send endpoint exists: server events will call sendPush
      // (push.ts) once a provider is configured, and a send is only
      // reported ok on a provider 2xx — delivery is never faked.
      // Tokens/keys/hashes are never returned. Listing/deleting own
      // subscriptions works even while disabled so tokens a user
      // registered earlier are never stranded.
      if (path === "/api/push/status" && req.method === "GET") {
        return reply(json({ ok: true, ...pushStatus(env) }));
      }
      if (path === "/api/push/subscriptions"
        || path.startsWith("/api/push/subscriptions/")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const unavailable = { unavailable: true,
          error: "Push subscriptions are not available yet"
            + " (migration 0019 pending)" };
        if (path === "/api/push/subscriptions" && req.method === "POST") {
          const config = resolvePushConfig(env);
          if (!config.enabled) {
            return reply(json({ ok: false, disabled: true,
              code: "push_disabled",
              error: "Push notifications are not enabled"
                + " (no provider configured)" }, 503));
          }
          const validated = validatePushSubscription(await body(req));
          if (!validated.ok) return reply(fail(400, validated.reason));
          const sub = validated.subscription;
          const tokenHash = await hashToken(sub.token);
          try {
            const existing = await env.DB.prepare(
              `SELECT id, user_id FROM push_subscriptions
                WHERE token_hash = ?`,
            ).bind(tokenHash).first<{ id: string; user_id: string }>();
            if (!existing) {
              const count = await env.DB.prepare(
                `SELECT COUNT(*) AS n FROM push_subscriptions
                  WHERE user_id = ?`,
              ).bind(user.id).first<{ n: number }>();
              if ((count?.n ?? 0) >= MAX_PUSH_SUBSCRIPTIONS_PER_USER) {
                return reply(json({ ok: false,
                  code: "subscription_limit",
                  error: `At most ${MAX_PUSH_SUBSCRIPTIONS_PER_USER}`
                    + " push subscriptions per account" }, 409));
              }
            }
            const id = existing?.id ?? newId();
            // Upsert by token_hash: re-registering the same device is
            // idempotent and moves it to the registering account.
            await env.DB.prepare(
              `INSERT INTO push_subscriptions
                 (id, user_id, platform, token, token_hash, keys_json,
                  device_label, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
               ON CONFLICT(token_hash) DO UPDATE SET
                 user_id = excluded.user_id,
                 platform = excluded.platform,
                 token = excluded.token,
                 keys_json = excluded.keys_json,
                 device_label = excluded.device_label,
                 updated_at = datetime('now'),
                 last_seen_at = datetime('now')`,
            ).bind(id, user.id, sub.platform, sub.token, tokenHash,
              sub.keysJson, sub.deviceLabel).run();
            const row = await env.DB.prepare(
              `SELECT id, user_id, platform, device_label, created_at,
                      updated_at, last_seen_at
                 FROM push_subscriptions WHERE token_hash = ?`,
            ).bind(tokenHash).first<PushSubscriptionRow>();
            return reply(json({ ok: true,
              subscription: row ? publicPushSubscription(row) : null,
              created: !existing }, existing ? 200 : 201));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: false, ...unavailable }, 503));
          }
        }
        if (path === "/api/push/subscriptions" && req.method === "GET") {
          try {
            const { results } = await env.DB.prepare(
              `SELECT id, user_id, platform, device_label, created_at,
                      updated_at, last_seen_at
                 FROM push_subscriptions WHERE user_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ?`,
            ).bind(user.id, MAX_PUSH_SUBSCRIPTIONS_PER_USER)
              .all<PushSubscriptionRow>();
            return reply(json({ ok: true, ...pushStatus(env),
              subscriptions: (results ?? []).map(publicPushSubscription) }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: true, ...pushStatus(env),
              subscriptions: [], ...unavailable }));
          }
        }
        const pushDeleteMatch =
          /^\/api\/push\/subscriptions\/([^/]+)$/.exec(path);
        if (pushDeleteMatch && req.method === "DELETE") {
          try {
            const r = await env.DB.prepare(
              `DELETE FROM push_subscriptions
                WHERE id = ? AND user_id = ?`,
            ).bind(pushDeleteMatch[1], user.id).run();
            if (!r.meta?.changes) {
              return reply(fail(404, "Push subscription not found"));
            }
            return reply(json({ ok: true, id: pushDeleteMatch[1] }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: false, ...unavailable }, 503));
          }
        }
        return reply(fail(404, "Not found"));
      }

      // ---- Asset download (runtime referencing) ------------------------
      // GET /api/games/:gameId/assets/:assetId/download
      // Published game: public-read (the app fetches referenced assets
      // and verifies bytes against sha256 / x-content-sha256).
      // Unpublished game: owner session only, everyone else gets 404
      // (existence is not leaked). Bytes are verified against the
      // stored size + SHA-256 before serving; a mismatch is a 502 and
      // the bytes are never served.
      const assetDownloadMatch =
        /^\/api\/games\/([^/]+)\/assets\/([^/]+)\/download$/.exec(path);
      if (assetDownloadMatch && req.method === "GET") {
        const [, gameId, assetId] = assetDownloadMatch;
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(gameId).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        const publicRead = game.status === "published";
        if (!publicRead) {
          const user = await currentUser(req, env);
          if (!user || user.id !== game.developer_id) {
            return reply(fail(404, "Asset not found"));
          }
        }
        let asset: GameAssetRow | null;
        try {
          asset = await env.DB.prepare(
            "SELECT * FROM game_assets WHERE id = ? AND game_id = ?",
          ).bind(assetId, gameId).first<GameAssetRow>();
        } catch (e) {
          if (isMissingTable(e)) {
            return reply(fail(503,
              "Assets are not available yet (migration 0017 pending)"));
          }
          throw e;
        }
        if (!asset) return reply(fail(404, "Asset not found"));
        const guard = validateAssetDownloadRow(asset, gameId);
        if (guard) return reply(fail(502, `Stored asset is invalid: ${guard}`));
        if (!env.PACKAGES) {
          return reply(fail(503,
            "Asset storage is not configured (R2 PACKAGES binding missing)"));
        }
        const headers = assetDownloadHeaders(asset, { publicRead });
        if (req.headers.get("if-none-match") === headers.etag) {
          return reply(new Response(null, { status: 304, headers }));
        }
        const object = await env.PACKAGES.get(asset.r2_key);
        if (!object) return reply(fail(404, "Asset bytes not found"));
        const bytes = new Uint8Array(await object.arrayBuffer());
        if (bytes.length !== asset.size_bytes
          || await assetSha256(bytes) !== asset.sha256.toLowerCase()) {
          console.error("asset integrity mismatch", asset.id);
          return reply(fail(502, "Stored asset failed integrity verification"));
        }
        return reply(new Response(bytes as BodyInit, { status: 200, headers }));
      }

      // ---- Developer binary assets (migration 0017 + R2 PACKAGES) -----
      // POST /api/developer/games/:id/assets
      //   JSON { name, contentType?, dataBase64 } — decoded cap 2MB,
      //   larger = 413 (no multipart/presigned flow yet).
      // GET  /api/developer/games/:id/assets?limit&offset -> {assets:[...]}
      // Owner only. Bytes -> R2 assets/<gameId>/<sha256>-<basename>;
      // metadata -> game_assets. No R2 binding / pre-migration: upload
      // 503; list degrades to empty pre-migration.
      const assetsMatch =
        /^\/api\/developer\/games\/([^/]+)\/assets$/.exec(path);
      if (assetsMatch && (req.method === "GET" || req.method === "POST")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) {
          return reply(fail(403, "Enable developer access first"));
        }
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(assetsMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403, "You can only manage assets for your own games"));
        }
        if (req.method === "GET") {
          const page = parsePagination(
            url.searchParams.get("limit"), url.searchParams.get("offset"),
            50, 200);
          if (!page.ok) return reply(fail(400, page.reason));
          try {
            const { results } = await env.DB.prepare(
              `SELECT * FROM game_assets WHERE game_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
            ).bind(game.id, page.limit, page.offset).all<GameAssetRow>();
            return reply(json({ ok: true,
              assets: (results ?? []).map(publicAsset),
              limit: page.limit, offset: page.offset }));
          } catch (e) {
            if (!isMissingTable(e)) throw e;
            return reply(json({ ok: true, assets: [],
              limit: page.limit, offset: page.offset, unavailable: true,
              error: "Assets are not available yet (migration 0017 pending)" }));
          }
        }
        // POST upload. Validate everything before touching R2/DB.
        const b = await body(req);
        const decoded = decodeBase64Asset(b.dataBase64, MAX_ASSET_BYTES);
        if (!decoded.ok) return reply(fail(decoded.status, decoded.reason));
        const valid = validateAssetUpload({
          name: b.name, contentType: b.contentType, bytes: decoded.bytes,
        });
        if (!valid.ok) return reply(fail(valid.status, valid.reason));
        if (!env.PACKAGES) {
          return reply(fail(503,
            "Asset storage is not configured (R2 PACKAGES binding missing)"));
        }
        const sha256 = await assetSha256(decoded.bytes);
        let existing: GameAssetRow | null;
        try {
          existing = await env.DB.prepare(
            `SELECT * FROM game_assets
              WHERE game_id = ? AND sha256 = ? AND name = ?`,
          ).bind(game.id, sha256, valid.name).first<GameAssetRow>();
        } catch (e) {
          if (!isMissingTable(e)) throw e;
          return reply(fail(503,
            "Assets are not available yet (migration 0017 pending)"));
        }
        if (existing) {
          return reply(json({ ok: true, asset: publicAsset(existing),
            deduplicated: true }));
        }
        const r2Key = assetR2Key(game.id, sha256, valid.basename);
        try {
          await env.PACKAGES.put(r2Key, decoded.bytes, {
            httpMetadata: { contentType: valid.contentType },
            customMetadata: { gameId: game.id, sha256, name: valid.name },
          });
        } catch (e) {
          console.error("R2 asset put failed", e);
          return reply(fail(503, "Asset storage write failed; try again"));
        }
        const assetId = newId();
        try {
          await env.DB.prepare(
            `INSERT INTO game_assets
               (id, game_id, developer_id, name, kind, content_type,
                size_bytes, sha256, r2_key)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(assetId, game.id, user.id, valid.name, valid.kind,
            valid.contentType, valid.sizeBytes, sha256, r2Key).run();
        } catch (e) {
          if (/UNIQUE/i.test(String(e))) {
            const raced = await env.DB.prepare(
              `SELECT * FROM game_assets
                WHERE game_id = ? AND sha256 = ? AND name = ?`,
            ).bind(game.id, sha256, valid.name).first<GameAssetRow>();
            if (raced) {
              return reply(json({ ok: true, asset: publicAsset(raced),
                deduplicated: true }));
            }
          }
          throw e;
        }
        const created = await env.DB.prepare(
          "SELECT * FROM game_assets WHERE id = ?",
        ).bind(assetId).first<GameAssetRow>();
        return reply(json({ ok: true,
          asset: created ? publicAsset(created) : {
            id: assetId, gameId: game.id, name: valid.name,
            kind: valid.kind, contentType: valid.contentType,
            sizeBytes: valid.sizeBytes, sha256, r2Key, createdAt: null,
          },
          deduplicated: false }, 201));
      }

      // ---- Developer .gv upload (public, audit-protected) -------------
      // POST /api/developer/gv-upload  multipart/form-data:
      //   package: .gv file (required), gameId?: update this game,
      //   banner?: PNG/JPEG/WebP image (max 5MB; required for a NEW
      //   game, optional when updating), title?/description?/
      //   category?/version?: catalogue overrides (title required
      //   from form or manifest for a NEW game).
      // Any signed-in developer_enabled = 1 user (admins too). Unlike
      // the admin lane this NEVER goes live on upload: the version
      // lands in_review, the game status/current_version are
      // untouched, and an auditor job bound to the new version id +
      // content hash is created (and dispatched when configured)
      // from a synthesised ZIP of the decoded package
      // (developer-gv.ts). Publishing still needs that audit to PASS
      // plus admin approval (0022 gate). Audit protection is
      // mandatory: no R2 PACKAGES storage, or a failed audit-archive /
      // audit-job write, fails the whole upload closed (503) and
      // rolls back the version/game rows and R2 objects best-effort.
      // Container integrity + scene validation + clogic compile/scan
      // are the same checks as the admin lane; blocked/invalid
      // uploads create nothing.
      if (path === "/api/developer/gv-upload" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const isAdmin = user.is_admin === 1;
        if (user.developer_enabled !== 1 && !isAdmin) {
          return reply(fail(403, "Enable developer access first"));
        }
        let form: FormData;
        try { form = await req.formData(); } catch {
          return reply(fail(400,
            "Send the .gv file as multipart/form-data field \"package\""));
        }
        const file = form.get("package") ?? form.get("file");
        if (!(file instanceof File)) {
          return reply(fail(400,
            "multipart field \"package\" (.gv file) is required"));
        }
        const field = (name: string): string | null => {
          const v = form.get(name);
          return (typeof v === "string" && v.trim() !== "") ? v.trim() : null;
        };
        // Optional banner: magic-byte validated before anything is
        // written. A 0-byte file part counts as "no banner chosen".
        const bannerField = form.get("banner");
        let banner: { bytes: Uint8Array; contentType: string } | null = null;
        if (bannerField !== null && bannerField !== "") {
          if (!(bannerField instanceof File)) {
            return reply(fail(400,
              "multipart field \"banner\" must be an image file"));
          }
          if (bannerField.size > 0) {
            const bannerBytes = new Uint8Array(
              await bannerField.arrayBuffer());
            const check = validateBannerImage(bannerBytes);
            if (!check.ok) return reply(fail(check.status, check.error));
            banner = { bytes: bannerBytes, contentType: check.contentType };
          }
        }
        const bytes = new Uint8Array(await file.arrayBuffer());
        const parsed = await parseAdminGvPackage(bytes, file.name);
        if (!parsed.ok) return reply(fail(parsed.status, parsed.error));
        const pkg = parsed.pkg;
        // Only-file rule: banner comes from inside the .gv
        // (thumbnail.webp etc.) when no separate banner was chosen.
        if (!banner && pkg.embeddedBanner) {
          banner = { bytes: pkg.embeddedBanner.bytes,
            contentType: pkg.embeddedBanner.contentType };
        }

        let sceneObj: Record<string, unknown>;
        try {
          const sceneJson: unknown = JSON.parse(pkg.sceneText);
          if (typeof sceneJson !== "object" || sceneJson === null
              || Array.isArray(sceneJson)) throw new Error("not an object");
          sceneObj = sceneJson as Record<string, unknown>;
        } catch {
          return reply(fail(400,
            "Entry scene in the .gv file is not valid JSON"));
        }
        // Uncompiled logic gets compiled+scanned here (same as admin
        // lane and Studio deploy); blocked code is never stored.
        const clogic = sceneObj.clogic as
          { source?: unknown; language?: unknown; program?: unknown }
          | undefined;
        if (clogic?.source && !clogic.program) {
          const language = clogic.language === "cpp" ? "cpp"
            : clogic.language === "visual" ? "visual" : "c";
          const src = language === "visual"
            ? JSON.stringify(clogic.source) : String(clogic.source);
          const compiled = language === "cpp" ? compileCpp(src)
            : language === "visual"
              ? compileVisual(clogic.source as never) : compileC(src);
          if (!compiled.ok) {
            return reply(json({ ok: false,
              error: "Game logic in the .gv file failed the security scan; nothing was uploaded",
              errors: compiled.errors, flags: compiled.flags }, 400));
          }
          sceneObj = { ...sceneObj, clogic: { language,
            source: language === "visual" ? src : clogic.source,
            program: compiled.program,
            sourceHash: await sha256Hex(src) } };
        }
        const sceneErr = validateScene(sceneObj);
        if (sceneErr) {
          return reply(fail(400, `Invalid scene in .gv file: ${sceneErr}`));
        }
        // Server scripts: extract + compile/scan (fail-closed), strip
        // from the client scene. Source goes to the audit archive and
        // the server-only table, never to a client payload.
        const extractedScripts = extractServerScripts(sceneObj);
        if (!extractedScripts.ok) {
          return reply(json({ ok: false, error: extractedScripts.error,
            errors: extractedScripts.errors ?? [],
            flags: extractedScripts.flags ?? [] }, 400));
        }
        const serverScripts = extractedScripts.scripts;
        sceneObj = normalizeSceneSystems(extractedScripts.clientScene);
        const sceneJson = JSON.stringify(sceneObj);
        const sceneBytes = new TextEncoder().encode(sceneJson).length;
        if (sceneBytes > MAX_SCENE_BYTES) {
          return reply(fail(413, "Scene in the .gv file is over 2MB"));
        }

        // Resolve the game: explicit gameId, else the manifest gameId
        // when that game already exists, else a brand-new draft game
        // owned by the caller. An existing game must be the caller's
        // own (admins may update any game).
        const wantedGameId = field("gameId");
        let game: GameRow | null = null;
        if (wantedGameId) {
          game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
            .bind(wantedGameId).first<GameRow>();
          if (!game) return reply(fail(404, "Game not found"));
        } else if (pkg.manifestGameId) {
          game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
            .bind(pkg.manifestGameId).first<GameRow>();
        }
        if (game && game.developer_id !== user.id && !isAdmin) {
          return reply(fail(403,
            "You can only upload .gv versions for your own games"));
        }
        if (game && game.status === "taken_down" && !isAdmin) {
          return reply(fail(403,
            "This game was taken down by moderation"));
        }
        const isNewGame = !game;
        // Owner rule: a new post needs a title AND a banner. Title
        // comes from the form or the package manifest (never invented
        // from the filename); banner is the uploaded image.
        const formTitle = field("title");
        if (isNewGame && !formTitle && !pkg.title) {
          return reply(fail(400,
            "A title is required for a new game (form field \"title\" or a title in the .gv manifest)"));
        }
        if (isNewGame && !banner) {
          return reply(fail(400,
            "A banner image is required for a new game (embed thumbnail.webp in the .gv file or send multipart field \"banner\")"));
        }
        const title = formTitle ?? (game ? game.title : null)
          ?? pkg.title as string;
        const titleErr = validateGameTitle(title);
        if (titleErr) return reply(fail(400, titleErr));
        let category = field("category") ?? pkg.category
          ?? game?.category ?? "adventure";
        const catRow = await env.DB.prepare(
          "SELECT slug FROM game_categories WHERE slug = ?",
        ).bind(category).first<{ slug: string }>().catch(() => null);
        if (!catRow) category = "adventure";
        const maxPlayers = pkg.maxPlayers ?? game?.max_players ?? 20;
        const description = field("description")?.slice(0, 2000) ?? null;
        if (!game) {
          game = { id: newId(), developer_id: user.id, title,
            status: "draft", current_version_id: null,
            max_players: maxPlayers, thumbnail_url: null,
            category, description: description ?? "" };
        }
        const previousBannerUrl = game.thumbnail_url ?? null;
        const previousGameStatus = game.status;

        // Version: form override, else manifest, else 1.0.0; an
        // existing version number is never overwritten (patch bump).
        let version = field("version") ?? pkg.version ?? "1.0.0";
        if (!VERSION_RE.test(version)) {
          return reply(fail(400, "version must look like 1.0.0"));
        }
        const { results: existingRows } = await env.DB.prepare(
          "SELECT version FROM game_versions WHERE game_id = ?",
        ).bind(game.id).all<{ version: string }>();
        const existing = new Set(
          (existingRows ?? []).map((r) => r.version));
        const requestedVersion = version;
        for (let i = 0; existing.has(version) && i < 1000; i++) {
          version = bumpPatchVersion(version);
        }
        if (existing.has(version)) {
          return reply(fail(409, "Could not find a free version number"));
        }

        // Audit protection is mandatory, and the audit archive lives
        // in R2: without PACKAGES there is no safe upload. Fail
        // closed BEFORE inserting any row.
        if (!env.PACKAGES) {
          return reply(fail(503,
            "Package/audit storage is not configured (R2 PACKAGES binding missing); nothing was uploaded"));
        }
        const packages = env.PACKAGES;
        const packageSha256 = await sha256BytesHex(bytes);
        const sceneSha256 = await sha256Hex(sceneJson);
        const gvR2Key = `games/${game.id}/versions/${version}/package.gv`;
        const versionId = newId();
        const jobId = newId();
        const submissionId = newId();
        const warnings = [...pkg.warnings];
        let storedOriginal = false;
        let bannerStored = false;
        let bannerBackup: { bytes: Uint8Array; contentType: string }
          | null = null;
        let auditZipKey: string | null = null;
        let auditZipStored = false;
        let rowsInserted = false;
        // Best-effort rollback: rows, thumbnail pointer, R2 objects.
        // An overwritten banner is restored from the backup read
        // before the overwrite when one existed.
        const rollback = async () => {
          if (rowsInserted) {
            try {
              await env.DB.prepare(
                "DELETE FROM game_versions WHERE id = ?",
              ).bind(versionId).run();
            } catch { /* best-effort */ }
            try {
              if (isNewGame) {
                await env.DB.prepare("DELETE FROM games WHERE id = ?")
                  .bind(game.id).run();
              } else if (banner) {
                await env.DB.prepare(
                  "UPDATE games SET thumbnail_url = ? WHERE id = ?",
                ).bind(previousBannerUrl, game.id).run();
              }
            } catch { /* best-effort */ }
          }
          if (auditZipStored && auditZipKey) {
            try { await packages.delete(auditZipKey); } catch { /* */ }
          }
          if (storedOriginal) {
            try { await packages.delete(gvR2Key); } catch { /* */ }
          }
          if (bannerStored) {
            try {
              if (bannerBackup) {
                await packages.put(gameBannerR2Key(game.id),
                  bannerBackup.bytes, { httpMetadata: {
                    contentType: bannerBackup.contentType } });
              } else {
                await packages.delete(gameBannerR2Key(game.id));
              }
            } catch { /* best-effort */ }
          }
        };

        // Payload bytes to R2. Without server scripts the original
        // native v2 bytes are served as-is once published. WITH
        // server scripts the original contains server source, so it
        // is never stored: a stripped native container is rebuilt
        // and served instead (audit still binds the original hash).
        // v1/bare-scene serve the extracted (stripped) scene payload.
        let servedBytes = bytes;
        if (serverScripts.length && pkg.formatVersion === 2) {
          try {
            servedBytes = await rebuildClientNativePackage(pkg, sceneJson);
          } catch (e) {
            console.error("Developer .gv client package rebuild failed", e);
            return reply(fail(400,
              "This .gv package declares server scripts but its client package could not be rebuilt without them; nothing was uploaded"));
          }
        }
        const servedPackageSha256 = await sha256BytesHex(servedBytes);
        if (!serverScripts.length || pkg.formatVersion === 2) {
          try {
            await packages.put(gvR2Key, servedBytes, {
              httpMetadata: { contentType: "application/octet-stream" },
            });
            storedOriginal = true;
          } catch (e) {
            console.error("Developer .gv R2 put failed", e);
          }
        }
        const payloadFormat = (pkg.formatVersion === 2 && storedOriginal)
          ? 2 : 1;
        if (serverScripts.length && pkg.formatVersion === 2
            && payloadFormat !== 2) {
          // Stripped native payload could not be stored; serving the
          // scene alone would lose package assets. Fail closed.
          await rollback();
          return reply(fail(503,
            "Package storage failed; nothing was uploaded"));
        }
        // Audit binds the original uploaded package; clients verify
        // the served payload. They differ only when scripts stripped.
        const contentHash = payloadFormat === 2
          ? packageSha256 : sceneSha256;
        const servedContentHash = payloadFormat === 2
          ? servedPackageSha256 : sceneSha256;
        const packageSize = payloadFormat === 2
          ? servedBytes.length : sceneBytes;
        const scriptHashes = await serverScriptHashes(serverScripts);
        const manifest = {
          title, version, category, maxPlayers,
          description: description ?? game.description ?? "",
          entryScene: pkg.entryScene,
          formatVersion: pkg.formatVersion,
          payloadFormat,
          developerGvUpload: true,
          auditRequired: true,
          packageSha256,
          servedPackageSha256,
          sceneSha256,
          ...(serverScripts.length ? {
            serverScriptCount: serverScripts.length,
            serverScriptsHash:
              await serverScriptsCombinedHash(scriptHashes),
          } : {}),
          offlineSupported: true,
          characterSystem: { protected: true,
            characters: ["boy", "girl"],
            movement: "platform-controlled",
            animation: "platform-controlled" },
        };

        // Banner to R2 before the rows (mirror admin lane). For an
        // existing game the thumbnail pointer updates immediately —
        // a banner is catalogue artwork, not gameplay content — while
        // status/current_version/title stay exactly as they were
        // until the version is audited, approved and published.
        let bannerUrl = previousBannerUrl;
        if (banner) {
          if (!isNewGame && previousBannerUrl) {
            try {
              const old = await packages.get(gameBannerR2Key(game.id));
              if (old) {
                const oldBytes = typeof old.arrayBuffer === "function"
                  ? new Uint8Array(await old.arrayBuffer())
                  : (old.body instanceof Uint8Array ? old.body : null);
                if (oldBytes) {
                  bannerBackup = { bytes: oldBytes,
                    contentType: old.httpMetadata?.contentType
                      ?? "application/octet-stream" };
                }
              }
            } catch { /* no backup: rollback deletes the new banner */ }
          }
          try {
            await packages.put(gameBannerR2Key(game.id), banner.bytes, {
              httpMetadata: { contentType: banner.contentType },
            });
            bannerStored = true;
          } catch (e) {
            console.error("Developer .gv banner R2 put failed", e);
            await rollback();
            return reply(fail(503,
              "Banner could not be stored; nothing was uploaded"));
          }
          const bannerHash = await sha256BytesHex(banner.bytes);
          bannerUrl = `${url.origin}/api/games/`
            + `${encodeURIComponent(game.id)}/banner`
            + `?v=${bannerHash.slice(0, 12)}`;
        }

        try {
          await env.DB.batch([
            ...(isNewGame ? [env.DB.prepare(
              `INSERT INTO games
                 (id, developer_id, title, description, category,
                  max_players, thumbnail_url)
               VALUES (?, ?, ?, ?, ?, ?, ?)`,
            ).bind(game.id, user.id, title, description ?? "", category,
              maxPlayers, bannerUrl)] : []),
            env.DB.prepare(
              `INSERT INTO game_versions
                 (id, game_id, version, package_r2_key, manifest_json,
                  scene_json, status, content_hash, package_size,
                  engine_version, min_runtime_version, offline_supported,
                  validation_report)
               VALUES (?, ?, ?, ?, ?, ?, 'in_review', ?, ?, ?, ?, 1, ?)`,
            ).bind(versionId, game.id, version,
              storedOriginal ? gvR2Key : null,
              JSON.stringify(manifest), sceneJson, servedContentHash,
              packageSize, ENGINE_VERSION, RUNTIME_VERSION,
              JSON.stringify({ ok: true,
                source: "developer-gv-upload",
                formatVersion: pkg.formatVersion, packageSha256,
                serverScriptCount: serverScripts.length,
                audit: "pending", auditRequired: true,
                warnings: pkg.warnings })),
            ...serverScriptInsertStatements(env.DB, versionId, game.id,
              serverScripts, scriptHashes),
            ...(!isNewGame && banner ? [env.DB.prepare(
              `UPDATE games SET thumbnail_url = ?,
                 updated_at = datetime('now') WHERE id = ?`,
            ).bind(bannerUrl, game.id)] : []),
          ]);
          rowsInserted = true;
        } catch (e) {
          console.error("Developer .gv version insert failed", e);
          // A sequential fake/partial batch may have landed rows.
          rowsInserted = true;
          await rollback();
          if (/UNIQUE/i.test(String(e))) {
            return reply(fail(409,
              `Version ${version} already exists for this game; nothing was uploaded`));
          }
          if (serverScripts.length && isMissingTable(e)) {
            return reply(fail(503,
              "Server scripts are not available yet (migration 0024 pending); nothing was uploaded"));
          }
          return reply(fail(503,
            "Upload could not be stored; nothing was uploaded"));
        }

        // ---- Mandatory audit job, bound to version + content hash --
        const config = resolveAuditorConfig(env);
        const policyVersion = resolveAuditorPolicyVersion(env);
        const initialAuditStatus = config.enabled
          ? "queued" : "queued_disabled";
        const storedSourceUrl = `/api/audit/source/${jobId}`;
        let auditZipSha256: string;
        try {
          const auditZip = buildDeveloperGvAuditZip({
            manifest, sceneJson, packageSha256,
            formatVersion: pkg.formatVersion,
            assetCount: pkg.assetCount, warnings: pkg.warnings,
            serverScripts: serverScripts.map((script) => ({
              name: script.name, language: script.language,
              source: script.source })),
          });
          auditZipSha256 = await auditArchiveSha256(auditZip);
          auditZipKey = auditSourceR2Key(
            game.id, jobId, auditZipSha256, "gv-source.zip");
          await packages.put(auditZipKey, auditZip, {
            httpMetadata: { contentType: "application/zip" },
            customMetadata: { gameId: game.id, jobId,
              sha256: auditZipSha256, name: "gv-source.zip",
              format: "zip" },
          });
          auditZipStored = true;
          await env.DB.prepare(
            `INSERT INTO audit_jobs
               (id, game_id, developer_id, source_url, status,
                source_kind, source_sha256, source_r2_key, source_name,
                source_format, source_size_bytes, submission_id,
                status_detail, policy_version, version_id,
                version_content_hash)
             VALUES (?, ?, ?, ?, ?, 'archive', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(jobId, game.id, game.developer_id, storedSourceUrl,
            initialAuditStatus, auditZipSha256, auditZipKey,
            "gv-source.zip", "zip", auditZip.length, submissionId,
            initialAuditStatus, policyVersion, versionId,
            contentHash).run();
        } catch (e) {
          console.error("Developer .gv audit setup failed", e);
          await rollback();
          if (isMissingTable(e) || /no such column/i.test(String(e))) {
            return reply(fail(503,
              "Source audits are not available yet (migration 0020/0021/0022 pending); nothing was uploaded"));
          }
          return reply(fail(503,
            "Audit could not be started for this upload; nothing was uploaded"));
        }

        // Dispatch exactly like audit/submit's archive path. A
        // dispatch failure keeps the in_review version + queued job
        // (status dispatch_failed); it never publishes anything.
        let dispatched = false;
        let auditStatus: string = initialAuditStatus;
        if (config.enabled) {
          const callbackUrl = resolveAuditorCallbackUrl(env, url.origin);
          let dispatchSourceUrl = storedSourceUrl;
          if (callbackUrl) {
            const token = await createAuditSourceDownloadToken(
              env.AUDITOR_CALLBACK_SECRET as string, jobId);
            dispatchSourceUrl = auditSourceDownloadUrl(
              new URL(callbackUrl).origin, jobId, token);
          }
          const result = callbackUrl
            ? await dispatchAuditJob(env, {
                sourceUrl: dispatchSourceUrl, jobId, callbackUrl,
                submissionId,
                sourceObjectKey: auditZipKey ?? "",
                sourceSha256: auditZipSha256,
                policyVersion })
            : { ok: false as const, disabled: false as const,
                attempts: 0, category: "config" as const,
                reason: "AUDITOR_CALLBACK_URL is not a valid https URL" };
          dispatched = result.ok;
          auditStatus = result.ok ? "dispatched" : "dispatch_failed";
          if (!result.ok) {
            warnings.push(
              "Audit dispatch failed; the version stays in review and is not live");
          }
          try {
            await env.DB.prepare(
              `UPDATE audit_jobs
                  SET status = ?, error = ?,
                      dispatched_at = CASE WHEN ? = 1
                        THEN datetime('now') ELSE dispatched_at END,
                      updated_at = datetime('now')
                WHERE id = ?`,
            ).bind(auditStatus,
              result.ok ? null : sanitizeAuditText(
                `[${result.category}] ${result.reason}`, 500),
              result.ok ? 1 : 0, jobId).run();
          } catch (e) {
            console.error("Developer .gv audit status update failed", e);
          }
          try {
            await env.DB.prepare(
              `UPDATE audit_jobs
                  SET status_detail = ?, dispatch_attempts = ?,
                      dispatch_error_category = ?
                WHERE id = ?`,
            ).bind(auditStatus, result.attempts,
              result.ok ? null : result.category, jobId).run();
          } catch { /* pre-0021 tracking columns */ }
        } else {
          warnings.push(
            "Source auditor is not configured on this server; the audit job is queued_disabled and this version cannot publish until the auditor is enabled, passes, and an admin approves");
        }
        if (payloadFormat === 1) {
          await putPackageToR2(env, game.id, version, sceneJson);
        }
        await auditLog(env, user.id, "developer.gv_upload", "game",
          game.id,
          `${title} v${version} (${file.name}, format ${pkg.formatVersion}, audit ${auditStatus} job ${jobId})`)
          .catch(() => {});
        let job: AuditJobRow | null = null;
        try {
          job = await env.DB.prepare(
            "SELECT * FROM audit_jobs WHERE id = ?",
          ).bind(jobId).first<AuditJobRow>();
        } catch { /* response below is built from known state */ }
        return reply(json({ ok: true, published: false, live: false,
          status: "in_review",
          audit: { jobId, status: job?.status ?? auditStatus,
            enabled: config.enabled, dispatched,
            versionId, versionContentHash: contentHash,
            sourceSha256: auditZipSha256,
            job: job ? publicAuditJob(job) : null },
          game: { id: game.id,
            title: isNewGame ? title : game.title,
            uploadedTitle: title,
            status: previousGameStatus, isNew: isNewGame,
            updatedExisting: !isNewGame, bannerUrl },
          version: { id: versionId, version, status: "in_review",
            requestedVersion,
            versionAdjusted: version !== requestedVersion,
            formatVersion: pkg.formatVersion, payloadFormat,
            entryScene: pkg.entryScene, contentHash, packageSize,
            packageSha256, assetCount: pkg.assetCount,
            serverScriptCount: serverScripts.length,
            storedOriginal },
          message: config.enabled
            ? "Uploaded for review — not live yet. The source audit must PASS and an admin must approve before this version can be published."
            : "Uploaded for review — not live yet. The source auditor is not configured on this server, so the audit is queued_disabled; this version cannot be published until the auditor is enabled, passes, and an admin approves.",
          warnings }, 201));
      }

      // ---- Source auditor (migrations 0020+0021, see auditor.ts) -----
      // GET  /api/developer/audit/status -> {enabled} (boolean only)
      // POST /api/developer/games/:id/audit/submit
      //   {sourceUrl} (https GitHub-host allowlist) OR
      //   {archiveBase64, archiveName} (zip/tar magic, decoded cap
      //   10MiB -> private R2 PACKAGES audit-source/<game>/<job>/...).
      //   Owner + developer only. Dispatches the GameVerse-Auditor
      //   workflow ONLY when GITHUB_AUDITOR_TOKEN +
      //   AUDITOR_CALLBACK_SECRET are set; otherwise queued_disabled.
      //   Archive dispatch source_url is the backend download endpoint
      //   below with an expiring HMAC token (no signed R2 URLs).
      // GET  /api/audit/source/:jobId?token=<exp>.<hmac>
      //   Workflow-only private archive download (sha256-verified).
      // POST /api/audit/callback
      //   HMAC x-auditor-signature/timestamp (5-min window) when a
      //   signature is present, else legacy x-auditor-secret; replay
      //   nonce/fingerprint + idempotency claims, expanded
      //   findings/tools/artifacts rows (0021, best-effort pre-0021).
      //   503 while no callback secret is configured, 401 on mismatch.
      // GET  /api/developer/games/:id/audit/reports?limit&offset
      // GET  /api/developer/games/:id/audit/reports/:jobId (with markdown)
      //   Owner only. Pre-migration: submit/callback/detail 503, the
      //   list degrades to empty + unavailable (assets pattern).
      if (path === "/api/developer/audit/status" && req.method === "GET") {
        return reply(json({ ok: true, ...auditorStatus(env) }));
      }

      const auditSubmitMatch =
        /^\/api\/developer\/games\/([^/]+)\/audit\/submit$/.exec(path);
      if (auditSubmitMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        if (user.developer_enabled !== 1) {
          return reply(fail(403, "Enable developer access first"));
        }
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(auditSubmitMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403,
            "You can only audit source for your own games"));
        }
        const b = await body(req);
        const hasArchive = b.archiveBase64 !== undefined
          && b.archiveBase64 !== null && b.archiveBase64 !== "";
        const hasUrl = b.sourceUrl !== undefined && b.sourceUrl !== null
          && b.sourceUrl !== "";
        if (hasArchive && hasUrl) {
          return reply(fail(400,
            "Send either sourceUrl or archiveBase64, not both"));
        }
        // Optional version binding (0022 publish gate): the audit only
        // counts toward publishing when bound to that exact version.
        let boundVersion: PublishVersionRow | null = null;
        let boundHash: string | null = null;
        if (b.versionId !== undefined && b.versionId !== null && b.versionId !== "") {
          if (typeof b.versionId !== "string") {
            return reply(fail(400, "versionId must be a string"));
          }
          boundVersion = await env.DB.prepare(
            `SELECT id, game_id, version, status, scene_json,
                    manifest_json, content_hash
             FROM game_versions WHERE id = ?`,
          ).bind(b.versionId).first<PublishVersionRow>();
          if (!boundVersion || boundVersion.game_id !== game.id) {
            return reply(fail(404, "Version not found for this game"));
          }
          boundHash = await versionContentHash(boundVersion);
          if (boundVersion.content_hash
              && boundVersion.content_hash
                !== await versionServedHash(boundVersion)) {
            return reply(fail(409,
              "Stored version content does not match its content hash; deploy a new version"));
          }
        }
        // Optional Idempotency-Key: a retry returns the original job
        // instead of creating (and re-uploading) a second one.
        // Best-effort pre-0021 (table missing -> no dedupe).
        const idemKey = sanitizeAuditorNonce(
          req.headers.get("idempotency-key"));
        const idemScope = `submit:${user.id}:${game.id}`;
        if (idemKey) {
          try {
            const prior = await env.DB.prepare(
              `SELECT job_id FROM auditor_idempotency_keys
                WHERE scope = ? AND idempotency_key = ?`,
            ).bind(idemScope, idemKey).first<{ job_id: string | null }>();
            if (prior?.job_id) {
              const priorJob = await env.DB.prepare(
                "SELECT * FROM audit_jobs WHERE id = ?",
              ).bind(prior.job_id).first<AuditJobRow>();
              if (priorJob) {
                return reply(json({ ok: true,
                  enabled: auditorStatus(env).enabled,
                  dispatched: priorJob.status === "dispatched"
                    || priorJob.status === "running"
                    || priorJob.status === "completed",
                  deduplicated: true, job: publicAuditJob(priorJob) }));
              }
            }
          } catch { /* pre-0021: proceed without dedupe */ }
        }
        const config = resolveAuditorConfig(env);
        const jobId = newId();
        let submissionId = newId();
        const policyVersion = resolveAuditorPolicyVersion(env);
        let dispatchSourceUrl: string;
        let storedSourceUrl: string;
        let archiveMeta: { sha256: string; r2Key: string; name: string;
          format: AuditArchiveFormat; sizeBytes: number } | null = null;
        if (hasArchive) {
          const decoded = decodeAuditArchive(b.archiveBase64, b.archiveName);
          if (!decoded.ok) return reply(fail(decoded.status, decoded.reason));
          if (!env.PACKAGES) {
            return reply(fail(503,
              "Archive storage is not configured"
              + " (R2 PACKAGES binding missing)"));
          }
          const sha256 = await auditArchiveSha256(decoded.bytes);
          const r2Key = auditSourceR2Key(game.id, jobId, sha256, decoded.name);
          try {
            await env.PACKAGES.put(r2Key, decoded.bytes, {
              httpMetadata: { contentType: decoded.contentType },
              customMetadata: { gameId: game.id, jobId, sha256,
                name: decoded.name, format: decoded.format },
            });
          } catch (e) {
            console.error("R2 audit source put failed", e);
            return reply(fail(503, "Archive storage write failed; try again"));
          }
          archiveMeta = { sha256, r2Key, name: decoded.name,
            format: decoded.format, sizeBytes: decoded.bytes.length };
          // Tokenless path is what we store/show; the dispatch input
          // below carries the expiring HMAC token, never the R2 key.
          storedSourceUrl = `/api/audit/source/${jobId}`;
          dispatchSourceUrl = storedSourceUrl; // token added at dispatch
        } else {
          const source = validateAuditSourceUrl(b.sourceUrl);
          if (!source.ok) return reply(fail(400, source.reason));
          storedSourceUrl = source.url;
          dispatchSourceUrl = source.url;
        }
        try {
          if (archiveMeta) {
            await env.DB.prepare(
              `INSERT INTO audit_jobs
                 (id, game_id, developer_id, source_url, status,
                  source_kind, source_sha256, source_r2_key, source_name,
                  source_format, source_size_bytes, submission_id,
                  status_detail, policy_version)
               VALUES (?, ?, ?, ?, ?, 'archive', ?, ?, ?, ?, ?, ?, ?, ?)`,
            ).bind(jobId, game.id, user.id, storedSourceUrl,
              config.enabled ? "queued" : "queued_disabled",
              archiveMeta.sha256, archiveMeta.r2Key, archiveMeta.name,
              archiveMeta.format, archiveMeta.sizeBytes, submissionId,
              config.enabled ? "queued" : "queued_disabled",
              policyVersion).run();
          } else {
            await env.DB.prepare(
              `INSERT INTO audit_jobs
                 (id, game_id, developer_id, source_url, status)
               VALUES (?, ?, ?, ?, ?)`,
            ).bind(jobId, game.id, user.id, storedSourceUrl,
              config.enabled ? "queued" : "queued_disabled").run();
          }
        } catch (e) {
          // Do not orphan the uploaded archive when the job row failed.
          if (archiveMeta && env.PACKAGES) {
            try { await env.PACKAGES.delete(archiveMeta.r2Key); }
            catch { /* orphan cleanup is best-effort */ }
          }
          if (!isMissingTable(e) && !/no such column/i.test(String(e))) {
            throw e;
          }
          return reply(fail(503, archiveMeta
            ? "Archive audits are not available yet (migration 0021 pending)"
            : "Source audits are not available yet (migration 0020 pending)"));
        }
        if (boundVersion) {
          try {
            await env.DB.prepare(
              `UPDATE audit_jobs
                  SET version_id = ?, version_content_hash = ?
                WHERE id = ?`,
            ).bind(boundVersion.id, boundHash, jobId).run();
          } catch (e) {
            // Binding is the gate input: never dispatch an audit the
            // developer believes is bound when it is not recorded.
            try {
              await env.DB.prepare("DELETE FROM audit_jobs WHERE id = ?")
                .bind(jobId).run();
            } catch { /* best-effort */ }
            if (archiveMeta && env.PACKAGES) {
              try { await env.PACKAGES.delete(archiveMeta.r2Key); }
              catch { /* orphan cleanup is best-effort */ }
            }
            if (isMissingTable(e) || /no such column/i.test(String(e))) {
              return reply(fail(503,
                "Version-bound audits are not available yet (migration 0022 pending); nothing was queued"));
            }
            throw e;
          }
        }
        if (!archiveMeta) {
          // 0021 tracking columns, best-effort so URL submits keep
          // working pre-0021 (submission_id then falls back to jobId).
          try {
            await env.DB.prepare(
              `UPDATE audit_jobs
                  SET submission_id = ?, status_detail = ?,
                      policy_version = ?
                WHERE id = ?`,
            ).bind(submissionId,
              config.enabled ? "queued" : "queued_disabled",
              policyVersion, jobId).run();
          } catch { submissionId = jobId; }
        }
        if (idemKey) {
          try {
            await env.DB.prepare(
              `INSERT INTO auditor_idempotency_keys
                 (id, scope, idempotency_key, job_id, request_fingerprint,
                  response_status)
               VALUES (?, ?, ?, ?, ?, 201)`,
            ).bind(newId(), idemScope, idemKey, jobId,
              archiveMeta?.sha256 ?? storedSourceUrl).run();
          } catch { /* best-effort; UNIQUE race just loses dedupe */ }
        }
        let dispatched = false;
        if (config.enabled) {
          const callbackUrl = resolveAuditorCallbackUrl(env, url.origin);
          if (archiveMeta && callbackUrl) {
            const token = await createAuditSourceDownloadToken(
              env.AUDITOR_CALLBACK_SECRET as string, jobId);
            dispatchSourceUrl = auditSourceDownloadUrl(
              new URL(callbackUrl).origin, jobId, token);
          }
          const result = callbackUrl
            ? await dispatchAuditJob(env, {
                sourceUrl: dispatchSourceUrl, jobId, callbackUrl,
                submissionId,
                sourceObjectKey: archiveMeta?.r2Key ?? "",
                sourceSha256: archiveMeta?.sha256 ?? "",
                policyVersion })
            : { ok: false as const, disabled: false as const,
                attempts: 0, category: "config" as const,
                reason: "AUDITOR_CALLBACK_URL is not a valid https URL" };
          dispatched = result.ok;
          await env.DB.prepare(
            `UPDATE audit_jobs
                SET status = ?, error = ?,
                    dispatched_at = CASE WHEN ? = 1
                      THEN datetime('now') ELSE dispatched_at END,
                    updated_at = datetime('now')
              WHERE id = ?`,
          ).bind(result.ok ? "dispatched" : "dispatch_failed",
            result.ok ? null : sanitizeAuditText(
              `[${result.category}] ${result.reason}`, 500),
            result.ok ? 1 : 0, jobId).run();
          try {
            await env.DB.prepare(
              `UPDATE audit_jobs
                  SET status_detail = ?, dispatch_attempts = ?,
                      dispatch_error_category = ?
                WHERE id = ?`,
            ).bind(result.ok ? "dispatched" : "dispatch_failed",
              result.attempts,
              result.ok ? null : result.category, jobId).run();
          } catch { /* pre-0021 tracking columns */ }
        }
        const job = await env.DB.prepare(
          "SELECT * FROM audit_jobs WHERE id = ?",
        ).bind(jobId).first<AuditJobRow>();
        return reply(json({ ok: true, enabled: config.enabled, dispatched,
          authMethod: config.authMethod,
          job: job ? publicAuditJob(job) : {
            id: jobId, jobId, gameId: game.id, sourceUrl: storedSourceUrl,
            sourceKind: archiveMeta ? "archive" : "url",
            sourceSha256: archiveMeta?.sha256 ?? null,
            sourceName: archiveMeta?.name ?? null,
            sourceFormat: archiveMeta?.format ?? null,
            sourceSizeBytes: archiveMeta?.sizeBytes ?? null,
            hasArchive: Boolean(archiveMeta),
            submissionId, statusDetail: config.enabled
              ? (dispatched ? "dispatched" : "dispatch_failed")
              : "queued_disabled",
            policyVersion, dispatchAttempts: 0,
            dispatchErrorCategory: null,
            versionId: boundVersion?.id ?? null,
            versionContentHash: boundHash,
            status: config.enabled
              ? (dispatched ? "dispatched" : "dispatch_failed")
              : "queued_disabled",
            error: null, createdAt: null, updatedAt: null,
            dispatchedAt: null, completedAt: null,
          } }, 201));
      }

      // GET /api/audit/source/:jobId?token=<exp>.<hmac>
      // Private archive download for the auditor workflow only: token
      // is job-bound + expiring (6h), bytes are sha256-verified, and
      // the R2 key is never exposed. No session auth (the workflow
      // has none); a bad/expired token is a plain 401.
      const auditSourceMatch =
        /^\/api\/audit\/(?:source|jobs\/([^/]+)\/source\/download)$/
          .exec(path)
        ?? /^\/api\/audit\/source\/([^/]+)$/.exec(path);
      if (auditSourceMatch && req.method === "GET") {
        const jobId = decodeURIComponent(
          auditSourceMatch[1]
          ?? path.split("/").pop() as string);
        if (!env.AUDITOR_CALLBACK_SECRET) {
          return reply(fail(503,
            "Auditor source download is not enabled"
            + " (AUDITOR_CALLBACK_SECRET is not set)"));
        }
        const tokenOk = await verifyAuditSourceDownloadToken(
          env.AUDITOR_CALLBACK_SECRET, jobId,
          url.searchParams.get("token")
          ?? req.headers.get("x-auditor-download-token"));
        if (!tokenOk) return reply(fail(401, "Invalid or expired token"));
        let job: AuditJobRow | null;
        try {
          job = await env.DB.prepare(
            "SELECT * FROM audit_jobs WHERE id = ?",
          ).bind(jobId).first<AuditJobRow>();
        } catch (e) {
          if (!isMissingTable(e)) throw e;
          return reply(fail(503,
            "Source audits are not available yet (migration 0020 pending)"));
        }
        if (!job || !job.source_r2_key) {
          return reply(fail(404, "Audit source archive not found"));
        }
        if (!env.PACKAGES) {
          return reply(fail(503,
            "Archive storage is not configured"
            + " (R2 PACKAGES binding missing)"));
        }
        const object = await env.PACKAGES.get(job.source_r2_key);
        if (!object) return reply(fail(404, "Audit source bytes not found"));
        const bytes = new Uint8Array(await object.arrayBuffer());
        if (job.source_sha256
          && await auditArchiveSha256(bytes)
            !== job.source_sha256.toLowerCase()) {
          console.error("audit source integrity mismatch", job.id);
          return reply(fail(502,
            "Stored archive failed integrity verification"));
        }
        const format = (job.source_format ?? "zip") as AuditArchiveFormat;
        const name = (job.source_name ?? `source.${format}`)
          .replace(/[^A-Za-z0-9._-]/g, "_");
        return reply(new Response(bytes as BodyInit, {
          status: 200,
          headers: {
            "content-type": AUDIT_ARCHIVE_CONTENT_TYPES[format]
              ?? "application/octet-stream",
            "content-length": String(bytes.length),
            "content-disposition": `attachment; filename="${name}"`,
            "cache-control": "no-store",
            ...(job.source_sha256
              ? { "x-content-sha256": job.source_sha256 } : {}),
          },
        }));
      }

      if (path === "/api/audit/callback" && req.method === "POST") {
        // Raw body first: HMAC is over the exact bytes received.
        const rawBody = await req.text();
        let parsed: unknown = null;
        try { parsed = JSON.parse(rawBody); } catch { parsed = null; }
        const signatureHeader = req.headers.get("x-auditor-signature");
        const timestampHeader = req.headers.get("x-auditor-timestamp");
        const auth = await verifyAuditorCallbackAuth(env, {
          signature: signatureHeader,
          timestamp: timestampHeader,
          legacySecret: req.headers.get("x-auditor-secret"),
        }, rawBody);
        if (!auth.ok) return reply(fail(auth.status, auth.reason));
        const normalized = normalizeAuditCallback(parsed);
        if (!normalized.ok) return reply(fail(400, normalized.reason));
        const report = normalized.value;
        let job: AuditJobRow | null;
        try {
          job = await env.DB.prepare(
            "SELECT * FROM audit_jobs WHERE id = ?",
          ).bind(report.jobId).first<AuditJobRow>();
          if (!job) {
            try {
              job = await env.DB.prepare(
                "SELECT * FROM audit_jobs WHERE submission_id = ?",
              ).bind(report.jobId).first<AuditJobRow>();
            } catch { /* pre-0021: no submission_id column */ }
          }
        } catch (e) {
          if (!isMissingTable(e)) throw e;
          return reply(fail(503,
            "Source audits are not available yet (migration 0020 pending)"));
        }
        if (!job) return reply(fail(404, "Audit job not found"));
        // Terminal jobs are immutable: a late running/failed callback
        // must never downgrade a completed PASS (or flip a failure)
        // after the publish gate may have relied on it.
        if ((job.status === "completed" || job.status === "failed")
            && report.status !== job.status) {
          return reply(json({ ok: true, jobId: job.id,
            status: job.status, ignored: true,
            authMethod: auth.authMethod }));
        }
        // Replay / idempotency claims (migration 0021, best-effort
        // pre-migration): same fingerprint or idempotency key with the
        // same body = duplicate no-op 200; nonce/key reused with a
        // DIFFERENT body = 409. Claims are released if processing
        // throws, so a genuine retry is never burned by our failure.
        const nonce = sanitizeAuditorNonce(
          req.headers.get("x-auditor-nonce"));
        const idemKey = sanitizeAuditorNonce(
          req.headers.get("x-auditor-idempotency-key")
          ?? req.headers.get("idempotency-key"));
        const fingerprint = await auditorCallbackFingerprint(
          auth.authMethod, timestampHeader, signatureHeader, rawBody);
        const claimIds: { table: string; id: string }[] = [];
        const duplicate = () => reply(json({ ok: true, jobId: job.id,
          status: report.status, duplicate: true,
          authMethod: auth.authMethod }));
        try {
          const prior = await env.DB.prepare(
            `SELECT fingerprint, nonce FROM auditor_callbacks
              WHERE fingerprint = ?
                 OR (nonce IS NOT NULL AND nonce = ?)`,
          ).bind(fingerprint, nonce).first<
            { fingerprint: string; nonce: string | null }>();
          if (prior) {
            return prior.fingerprint === fingerprint
              ? duplicate()
              : reply(fail(409,
                  "Auditor nonce already used with a different payload"));
          }
          if (idemKey) {
            const priorKey = await env.DB.prepare(
              `SELECT request_fingerprint FROM auditor_idempotency_keys
                WHERE scope = ? AND idempotency_key = ?`,
            ).bind(`callback:${job.id}`, idemKey).first<
              { request_fingerprint: string }>();
            if (priorKey) {
              return priorKey.request_fingerprint === fingerprint
                ? duplicate()
                : reply(fail(409,
                    "Idempotency key already used with a different payload"));
            }
          }
          const callbackId = newId();
          await env.DB.prepare(
            `INSERT INTO auditor_callbacks
               (id, job_id, auth_method, nonce, fingerprint,
                timestamp_ms, status)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ).bind(callbackId, job.id, auth.authMethod, nonce, fingerprint,
            auth.timestampMs, report.status).run();
          claimIds.push({ table: "auditor_callbacks", id: callbackId });
          if (idemKey) {
            const keyId = newId();
            await env.DB.prepare(
              `INSERT INTO auditor_idempotency_keys
                 (id, scope, idempotency_key, job_id,
                  request_fingerprint, response_status)
               VALUES (?, ?, ?, ?, ?, 200)`,
            ).bind(keyId, `callback:${job.id}`, idemKey, job.id,
              fingerprint).run();
            claimIds.push({ table: "auditor_idempotency_keys", id: keyId });
          }
        } catch (e) {
          if (/UNIQUE/i.test(String(e))) return duplicate(); // claim race
          if (!isMissingTable(e)) throw e;
          claimIds.length = 0; // pre-0021: no replay store, proceed
        }
        const previousStatus = job.status;
        const terminal = report.status === "completed"
          || report.status === "failed";
        try {
          // One report row per job; a retried callback upserts in place.
          // Verdict (0022) is the publish-gate input; pre-0022 DBs fall
          // back to the 0020 shape and the gate stays closed there.
          try {
            await env.DB.prepare(
              `INSERT INTO audit_reports
                 (id, job_id, game_id, developer_id, status, verdict,
                  summary, findings_json, tools_json, report_markdown)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(job_id) DO UPDATE SET
                 status = excluded.status,
                 verdict = excluded.verdict,
                 summary = excluded.summary,
                 findings_json = excluded.findings_json,
                 tools_json = excluded.tools_json,
                 report_markdown = excluded.report_markdown,
                 updated_at = datetime('now')`,
            ).bind(newId(), job.id, job.game_id, job.developer_id,
              report.status, report.verdict, report.summary,
              report.findingsJson, report.toolsJson,
              report.reportMarkdown).run();
          } catch (e) {
            if (!/no such column/i.test(String(e))) throw e;
            await env.DB.prepare(
              `INSERT INTO audit_reports
                 (id, job_id, game_id, developer_id, status, summary,
                  findings_json, tools_json, report_markdown)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(job_id) DO UPDATE SET
                 status = excluded.status,
                 summary = excluded.summary,
                 findings_json = excluded.findings_json,
                 tools_json = excluded.tools_json,
                 report_markdown = excluded.report_markdown,
                 updated_at = datetime('now')`,
            ).bind(newId(), job.id, job.game_id, job.developer_id,
              report.status, report.summary, report.findingsJson,
              report.toolsJson, report.reportMarkdown).run();
          }
          await env.DB.prepare(
            `UPDATE audit_jobs
                SET status = ?, error = NULL,
                    completed_at = CASE WHEN ? = 1
                      THEN datetime('now') ELSE completed_at END,
                    updated_at = datetime('now')
              WHERE id = ?`,
          ).bind(report.status, terminal ? 1 : 0, job.id).run();
          try {
            await env.DB.prepare(
              "UPDATE audit_jobs SET status_detail = ? WHERE id = ?",
            ).bind(report.statusDetail, job.id).run();
          } catch { /* pre-0021 */ }
          // Expanded rows (0021): replace wholesale per callback so a
          // newer report supersedes partial running rows and retries
          // converge. Best-effort pre-migration.
          try {
            const findingRows = normalizeAuditorFindingRows(report.findings);
            const toolRows = normalizeAuditorToolRows(report.tools);
            const artifactRows =
              normalizeAuditorArtifactRows(report.artifacts);
            const stmts = [
              env.DB.prepare(
                "DELETE FROM auditor_findings WHERE job_id = ?")
                .bind(job.id),
              env.DB.prepare(
                "DELETE FROM auditor_tool_executions WHERE job_id = ?")
                .bind(job.id),
              env.DB.prepare(
                "DELETE FROM auditor_artifacts WHERE job_id = ?")
                .bind(job.id),
              ...findingRows.map((f) => env.DB.prepare(
                `INSERT OR IGNORE INTO auditor_findings
                   (id, job_id, fingerprint, tool, rule_id, severity,
                    category, title, file_path, start_line, end_line,
                    detail_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              ).bind(newId(), job.id, f.fingerprint, f.tool, f.ruleId,
                f.severity, f.category, f.title, f.filePath, f.startLine,
                f.endLine, f.detailJson)),
              ...toolRows.map((t) => env.DB.prepare(
                `INSERT OR IGNORE INTO auditor_tool_executions
                   (id, job_id, tool_name, status, exit_code, version,
                    reason, finding_count, duration_ms, detail_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              ).bind(newId(), job.id, t.toolName, t.status, t.exitCode,
                t.version, t.reason, t.findingCount, t.durationMs,
                t.detailJson)),
              ...artifactRows.map((a) => env.DB.prepare(
                `INSERT OR IGNORE INTO auditor_artifacts
                   (id, job_id, name, kind, url, sha256, size_bytes,
                    detail_json)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
              ).bind(newId(), job.id, a.name, a.kind, a.url, a.sha256,
                a.sizeBytes, a.detailJson)),
            ];
            if (env.DB.batch) await env.DB.batch(stmts);
            else for (const st of stmts) await st.run();
          } catch (e) {
            if (!isMissingTable(e)) throw e;
          }
        } catch (e) {
          for (const claim of claimIds) {
            try {
              await env.DB.prepare(
                `DELETE FROM ${claim.table} WHERE id = ?`,
              ).bind(claim.id).run();
            } catch { /* release is best-effort */ }
          }
          throw e;
        }
        // Notify the developer best-effort, once per terminal
        // transition (a retried identical callback does not re-notify).
        if (terminal && previousStatus !== report.status) {
          let gameTitle = "your game";
          try {
            const game = await env.DB.prepare(
              "SELECT title FROM games WHERE id = ?",
            ).bind(job.game_id).first<{ title: string }>();
            if (game?.title) gameTitle = game.title;
          } catch { /* title is cosmetic; notification still goes out */ }
          await createNotification(env, {
            userId: job.developer_id, actorId: null, type: "system",
            title: `Source audit ${report.status} for ${gameTitle}`
              .slice(0, 120),
            body: (report.summary
              || `Audit ${report.status}; open the audit report for details.`).slice(0, 500),
            data: { gameId: job.game_id, jobId: job.id, auditJobId: job.id },
          });
        }
        return reply(json({ ok: true, jobId: job.id,
          status: report.status, authMethod: auth.authMethod,
          ...(report.verdict ? { verdict: report.verdict } : {}) }));
      }

      const auditReportsMatch =
        /^\/api\/developer\/games\/([^/]+)\/audit\/reports(?:\/([^/]+))?$/
          .exec(path);
      if (auditReportsMatch && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
          .bind(auditReportsMatch[1]).first<GameRow>();
        if (!game) return reply(fail(404, "Game not found"));
        if (game.developer_id !== user.id) {
          return reply(fail(403,
            "You can only view audit reports for your own games"));
        }
        const enabled = auditorStatus(env).enabled;
        const selectJoined =
          `SELECT j.*, r.id AS report_id, r.status AS report_status,
                  r.verdict AS verdict,
                  r.summary AS summary, r.findings_json AS findings_json,
                  r.tools_json AS tools_json,
                  r.report_markdown AS report_markdown,
                  r.created_at AS report_created_at,
                  r.updated_at AS report_updated_at
             FROM audit_jobs j
             LEFT JOIN audit_reports r ON r.job_id = j.id`;
        const jobId = auditReportsMatch[2];
        if (jobId) {
          let row: AuditJobReportRow | null;
          try {
            row = await env.DB.prepare(
              `${selectJoined} WHERE j.game_id = ? AND j.id = ?`,
            ).bind(game.id, jobId).first<AuditJobReportRow>();
          } catch (e) {
            if (!isMissingTable(e) && !/no such column/i.test(String(e))) throw e;
            return reply(fail(503,
              "Source audits are not available yet (migration 0020/0022 pending)"));
          }
          if (!row) return reply(fail(404, "Audit job not found"));
          return reply(json({ ok: true, enabled,
            job: publicAuditJob(row),
            report: publicAuditReport(row, { includeMarkdown: true }) }));
        }
        const page = parsePagination(
          url.searchParams.get("limit"), url.searchParams.get("offset"),
          20, 100);
        if (!page.ok) return reply(fail(400, page.reason));
        try {
          const { results } = await env.DB.prepare(
            `${selectJoined} WHERE j.game_id = ?
              ORDER BY j.created_at DESC, j.id DESC LIMIT ? OFFSET ?`,
          ).bind(game.id, page.limit, page.offset)
            .all<AuditJobReportRow>();
          return reply(json({ ok: true, enabled,
            reports: (results ?? []).map((r) => publicAuditReport(r)),
            limit: page.limit, offset: page.offset }));
        } catch (e) {
          if (!isMissingTable(e) && !/no such column/i.test(String(e))) throw e;
          return reply(json({ ok: true, enabled, reports: [],
            limit: page.limit, offset: page.offset, unavailable: true,
            error: "Source audits are not available yet"
              + " (migration 0020 pending)" }));
        }
      }

      // ---- Website: game detail, reports, releases, profiles -----------
      const gameDetailMatch = /^\/api\/games\/([^/]+)$/.exec(path);
      if (gameDetailMatch && req.method === "GET") {
        // Public details: published games only, same fields as the list.
        const game = await env.DB.prepare(
          `SELECT g.id, g.developer_id, u.username AS developer_username,
                  g.title, g.description, g.category, g.thumbnail_url,
                  g.status, g.max_players, g.play_count, g.created_at,
                  g.updated_at, v.version AS current_version,
                  v.offline_supported AS offline_supported,
                  (SELECT ROUND(AVG(stars), 1) FROM game_ratings r WHERE r.game_id = g.id) AS rating_avg,
                  (SELECT COUNT(*) FROM game_ratings r WHERE r.game_id = g.id) AS rating_count
           FROM games g JOIN users u ON u.id = g.developer_id
           LEFT JOIN game_versions v ON v.id = g.current_version_id
           WHERE g.id = ? AND g.status = 'published'`,
        ).bind(gameDetailMatch[1]).first();
        if (!game) return reply(fail(404, "Game not found or not published"));
        return reply(json({ ok: true, game }));
      }



      // ---- Friends + room invites (migration 0012) -----------------
      if (path.startsWith("/api/friends") || path === "/api/users/search"
          || path.startsWith("/api/room-invites")) {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const nowMs = Date.now();
        if (path === "/api/users/search" && req.method === "GET") {
          const q = (url.searchParams.get("q") ?? "").trim().slice(0, 40);
          if (q.length < 2) return reply(json({ ok: true, users: [] }));
          const { results } = await env.DB.prepare(
            `SELECT id, username, character_type FROM users
              WHERE username LIKE ? COLLATE NOCASE AND id <> ?
                AND suspended_at IS NULL ORDER BY username LIMIT 20`,
          ).bind(`%${q}%`, user.id).all<any>();
          const users = [];
          for (const u of results ?? []) {
            const st = await friendStatus(env, user.id, u.id);
            users.push({ id: u.id, username: u.username,
              character: u.character_type ?? "boy",
              relation: !st ? "none" : st.status === "accepted" ? "friends"
                : st.status === "blocked" ? "blocked"
                : st.requester_id === user.id ? "outgoing" : "incoming" });
          }
          return reply(json({ ok: true, users }));
        }
        if (path === "/api/friends" && req.method === "GET") {
          const { results } = await env.DB.prepare(
            `SELECT f.requester_id, f.addressee_id, f.status,
                    u.id AS other_id, u.username, u.character_type
               FROM friend_links f
               JOIN users u ON u.id = CASE WHEN f.requester_id = ?
                 THEN f.addressee_id ELSE f.requester_id END
              WHERE f.requester_id = ? OR f.addressee_id = ?`,
          ).bind(user.id, user.id, user.id).all<any>();
          const friends = [], incoming = [], outgoing = [];
          for (const r of results ?? []) {
            const presence = await env.DB.prepare(
              `SELECT m.game_id, g.title, m.lobby_id, m.last_seen
                 FROM lobby_members m JOIN games g ON g.id = m.game_id
                WHERE m.user_id = ? ORDER BY m.last_seen DESC LIMIT 1`,
            ).bind(r.other_id).first<any>();
            const online = !!presence
              && nowMs - Number(presence.last_seen) < LOBBY_STALE_MS;
            const entry = { id: r.other_id, username: r.username,
              character: r.character_type ?? "boy", online,
              inGame: online ? { gameId: presence.game_id,
                title: presence.title } : null };
            if (r.status === "accepted") friends.push(entry);
            else if (r.status === "pending" && r.addressee_id === user.id)
              incoming.push(entry);
            else if (r.status === "pending") outgoing.push(entry);
          }
          return reply(json({ ok: true, friends, incoming, outgoing }));
        }
        if (path === "/api/friends/request" && req.method === "POST") {
          const b = await body(req);
          const name = typeof b.username === "string" ? b.username.trim() : "";
          const tid = typeof b.userId === "string" ? b.userId : "";
          const target = await env.DB.prepare(
            "SELECT id, username FROM users WHERE id = ? OR username = ? COLLATE NOCASE",
          ).bind(tid, name).first<{ id: string; username: string }>();
          if (!target) return reply(fail(404, "Player not found"));
          if (target.id === user.id) return reply(fail(400, "That is you"));
          const st = await friendStatus(env, user.id, target.id);
          if (st?.status === "accepted") return reply(fail(409, "Already friends"));
          if (st?.status === "blocked") return reply(fail(403, "Blocked"));
          if (st?.status === "pending") {
            if (st.requester_id === user.id)
              return reply(fail(409, "Request already sent"));
            await env.DB.prepare(
              `UPDATE friend_links SET status = 'accepted',
                 updated_at = datetime('now')
               WHERE requester_id = ? AND addressee_id = ?`,
            ).bind(target.id, user.id).run();
            await createNotification(env, {
              userId: target.id, actorId: user.id, type: "friend_accepted",
              title: `${user.username} accepted your friend request`,
              data: { fromUserId: user.id },
            });
            return reply(json({ ok: true, status: "accepted" }));
          }
          await env.DB.prepare(
            `INSERT INTO friend_links (requester_id, addressee_id, status)
             VALUES (?, ?, 'pending')`,
          ).bind(user.id, target.id).run();
          await createNotification(env, {
            userId: target.id, actorId: user.id, type: "friend_request",
            title: `${user.username} sent you a friend request`,
            data: { fromUserId: user.id },
          });
          return reply(json({ ok: true, status: "pending" }));
        }
        if (path === "/api/friends/respond" && req.method === "POST") {
          const b = await body(req);
          const other = typeof b.userId === "string" ? b.userId : "";
          if (b.action === "accept") {
            const r = await env.DB.prepare(
              `UPDATE friend_links SET status = 'accepted',
                 updated_at = datetime('now')
               WHERE requester_id = ? AND addressee_id = ?
                 AND status = 'pending'`,
            ).bind(other, user.id).run();
            if (!r.meta?.changes) return reply(fail(404, "No pending request"));
            await createNotification(env, {
              userId: other, actorId: user.id, type: "friend_accepted",
              title: `${user.username} accepted your friend request`,
              data: { fromUserId: user.id },
            });
            return reply(json({ ok: true, status: "accepted" }));
          }
          await env.DB.prepare(
            `DELETE FROM friend_links WHERE requester_id = ? AND addressee_id = ?
               AND status = 'pending'`,
          ).bind(other, user.id).run();
          return reply(json({ ok: true, status: "declined" }));
        }
        if ((path === "/api/friends/remove" || path === "/api/friends/block")
            && req.method === "POST") {
          const b = await body(req);
          const other = typeof b.userId === "string" ? b.userId : "";
          await env.DB.prepare(
            `DELETE FROM friend_links
              WHERE (requester_id = ? AND addressee_id = ?)
                 OR (requester_id = ? AND addressee_id = ?)`,
          ).bind(user.id, other, other, user.id).run();
          if (path.endsWith("/block") && other && other !== user.id) {
            await env.DB.prepare(
              `INSERT INTO friend_links (requester_id, addressee_id, status)
               VALUES (?, ?, 'blocked')`,
            ).bind(user.id, other).run();
          }
          return reply(json({ ok: true }));
        }
        if (path === "/api/room-invites" && req.method === "GET") {
          const { results } = await env.DB.prepare(
            `SELECT i.id, i.game_id, i.lobby_id, i.expires_at,
                    u.username AS from_username, g.title AS game_title,
                    l.invite_code, l.is_private
               FROM room_invites i
               JOIN users u ON u.id = i.from_user
               JOIN games g ON g.id = i.game_id
               JOIN game_lobbies l ON l.id = i.lobby_id
              WHERE i.to_user = ? AND i.status = 'pending'
                AND i.expires_at > ?
              ORDER BY i.created_at DESC LIMIT 20`,
          ).bind(user.id, nowMs).all<any>();
          return reply(json({ ok: true, invites: (results ?? []).map((r) => ({
            id: r.id, gameId: r.game_id, lobbyId: r.lobby_id,
            from: r.from_username, gameTitle: r.game_title,
            code: r.invite_code, isPrivate: !!r.is_private,
            mode: r.is_private ? "private" : "party",
            expiresAt: r.expires_at })) }));
        }
        const inviteMatch = /^\/api\/room-invites\/([^/]+)\/(accept|decline)$/
          .exec(path);
        if (inviteMatch && req.method === "POST") {
          const inv = await env.DB.prepare(
            `SELECT * FROM room_invites WHERE id = ? AND to_user = ?
               AND status = 'pending' AND expires_at > ?`,
          ).bind(inviteMatch[1], user.id, nowMs).first<any>();
          if (!inv) return reply(fail(404, "Invite not found or expired"));
          await env.DB.prepare(
            "UPDATE room_invites SET status = ? WHERE id = ?",
          ).bind(inviteMatch[2] === "accept" ? "accepted" : "declined",
            inv.id).run();
          return reply(json({ ok: true,
            gameId: inv.game_id, lobbyId: inv.lobby_id }));
        }
        return reply(fail(404, "Not found"));
      }

      // ---- Multiplayer 2.0 room WebSocket (Durable Object) -------
      const roomWsMatch = /^\/api\/games\/([^/]+)\/room\/ws$/.exec(path);
      if (roomWsMatch && req.method === "GET") {
        if (req.headers.get("upgrade")?.toLowerCase() !== "websocket") {
          return reply(fail(426, "WebSocket upgrade required"));
        }
        if (!env.ROOMS) return reply(fail(503, "Room server not deployed yet"));
        const gameId = roomWsMatch[1];
        const lobbyId = url.searchParams.get("lobbyId") ?? "";
        const user = await currentUser(req, env); // session verified once
        if (!user) return reply(fail(401, "Not signed in"));
        const roomGame = await env.DB.prepare(
          `SELECT g.id, g.status, g.max_players, v.scene_json, v.manifest_json
             FROM games g LEFT JOIN game_versions v ON v.id = g.current_version_id
            WHERE g.id = ?`,
        ).bind(gameId).first<{ id: string; status: string; max_players: number;
          scene_json: string | null; manifest_json: string | null }>();
        if (!roomGame || roomGame.status !== "published") {
          return reply(fail(404, "Game not found or not published"));
        }
        const capacity = declaredLobbyCapacity(
          roomGame.scene_json, roomGame.manifest_json)
          ?? clampLobbyCapacity(roomGame.max_players);
        const member = await env.DB.prepare(
          `SELECT slot, character, x, y, z FROM lobby_members
            WHERE game_id = ? AND user_id = ? AND lobby_id = ?`,
        ).bind(gameId, user.id, lobbyId).first<{ slot: number;
          character: string; x: number; y: number; z: number }>();
        if (!member) return reply(fail(403, "Join the lobby first"));
        const stub = env.ROOMS.get(env.ROOMS.idFromName(`${gameId}:${lobbyId}`));
        const headers = new Headers(req.headers);
        headers.set("x-gv-user-id", user.id);
        headers.set("x-gv-username", user.username);
        headers.set("x-gv-character", member.character);
        headers.set("x-gv-capacity", String(capacity));
        headers.set("x-gv-slot", String(member.slot));
        headers.set("x-gv-game-id", gameId);
        headers.set("x-gv-lobby-id", lobbyId);
        headers.set("x-gv-x", String(member.x));
        headers.set("x-gv-y", String(member.y));
        headers.set("x-gv-z", String(member.z));
        return stub.fetch(new Request(req.url, { headers }));
      }

      // ---- Multiplayer lobbies: developer-set size (1-50) ------
      const lobbyMatch = /^\/api\/games\/([^/]+)\/lobby\/(join|heartbeat|leave|members|private|party|invite|invite-status)$/.exec(path);
      if (lobbyMatch) {
        const gameId = lobbyMatch[1], action = lobbyMatch[2];
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const lobbyGame = await env.DB.prepare(
          `SELECT g.id, g.status, g.max_players,
                  v.scene_json, v.manifest_json
             FROM games g
             LEFT JOIN game_versions v ON v.id = g.current_version_id
            WHERE g.id = ?`,
        ).bind(gameId).first<{ id: string; status: string;
          max_players: number; scene_json: string | null;
          manifest_json: string | null }>();
        if (!lobbyGame || lobbyGame.status !== "published") {
          return reply(fail(404, "Game not found or not published"));
        }
        // Developer-controlled lobby size: scene declaration wins
        // (FarmVerse = 6 lands), then manifest, then the dashboard /
        // Studio games.max_players setting. Clamped to 1-50.
        const capacity = declaredLobbyCapacity(
          lobbyGame.scene_json, lobbyGame.manifest_json)
          ?? clampLobbyCapacity(lobbyGame.max_players);
        const now = Date.now();
        await lobbyExpire(env, gameId, now);
        let metas = await lobbyMetas(env, gameId);
        const priv = () => privateIdsOf(metas);
        const rebalance = async (ms: LobbyMemberRow[]) =>
          lobbyRebalance(env, gameId, ms, capacity, priv(),
            partyIdsOf(metas),
            await lobbyReservedSeats(env, gameId, now, ms));
        if (action === "join" && req.method === "POST") {
          const b = await body(req);
          const character = b.character === "girl" || b.character === "boy"
            ? b.character
            : (user.character_type === "girl" ? "girl" : "boy");
          let members = await lobbyAllMembers(env, gameId);
          // Targeted join: private room by lobbyId or invite code.
          let targetId: string | null = null;
          const wantId = typeof b.lobbyId === "string" ? b.lobbyId : "";
          const wantCode = typeof b.code === "string"
            ? b.code.trim().toUpperCase() : "";
          if (wantId || wantCode) {
            const meta = wantId ? metas.get(wantId)
              : [...metas.values()].find((m) => m.invite_code === wantCode);
            if (!meta) return reply(fail(404, "Room not found"));
            // Private room AND public party: targeted join needs owner /
            // accepted invite / code (randoms enter a party only via
            // plain matchmaking fill, never by guessing the lobbyId).
            // A player already inside (random fill) may rejoin directly.
            if (meta.owner_id && meta.owner_id !== user.id
                && meta.invite_code !== wantCode
                && !members.some((m) => m.user_id === user.id
                  && m.lobby_id === meta.id)) {
              const inv = await env.DB.prepare(
                `SELECT id FROM room_invites WHERE lobby_id = ?
                   AND to_user = ? AND status = 'accepted'`,
              ).bind(meta.id, user.id).first();
              if (!inv) return reply(fail(403,
                meta.is_private ? "Private room — you need an invite or the room code" : "Party room — you need an invite or the room code"));
            }
            if (members.filter((m) => m.lobby_id === meta.id).length >= capacity
                && !members.some((m) => m.user_id === user.id
                  && m.lobby_id === meta.id))
              return reply(fail(409, "Room is full"));
            targetId = meta.id;
          }
          const existing = members.find((m) => m.user_id === user.id);
          if (existing && targetId && existing.lobby_id !== targetId) {
            await env.DB.prepare(
              "DELETE FROM lobby_members WHERE game_id = ? AND user_id = ?",
            ).bind(gameId, user.id).run();
            members = members.filter((m) => m.user_id !== user.id);
          }
          const existing2 = members.find((m) => m.user_id === user.id);
          if (existing2) { const existing = existing2;
            existing.x = lobbyCoord(b.x); existing.y = lobbyCoord(b.y);
            existing.z = lobbyCoord(b.z); existing.rot = lobbyCoord(b.rot);
            existing.character = character; existing.username = user.username;
            existing.last_seen = now;
            await env.DB.prepare(
              `UPDATE lobby_members SET x = ?, y = ?, z = ?, rot = ?,
                 character = ?, username = ?, last_seen = ?
               WHERE game_id = ? AND user_id = ?`,
            ).bind(existing.x, existing.y, existing.z, existing.rot,
              character, user.username, now, gameId, user.id).run();
          } else {
            // Fullest lobby with space first; else reuse an empty
            // lobby row; else create a new lobby.
            const counts = new Map<string, number>();
            for (const m of members) counts.set(m.lobby_id, (counts.get(m.lobby_id) ?? 0) + 1);
            const { results: lobbyRows } = await env.DB.prepare(
              "SELECT id FROM game_lobbies WHERE game_id = ? ORDER BY created_at, id",
            ).bind(gameId).all<{ id: string }>();
            const known = (lobbyRows ?? []).map((r) => r.id)
              .filter((id) => !priv().has(id)); // public never fills private
            const reserved = targetId ? new Map<string, number>()
              : await lobbyReservedSeats(env, gameId, now, members);
            let lobbyId = targetId ?? known
              .filter((id) => (counts.get(id) ?? 0) > 0
                && (counts.get(id) ?? 0) + (reserved.get(id) ?? 0) < capacity)
              .sort((a, b2) => (counts.get(b2) ?? 0) - (counts.get(a) ?? 0)
                || (a < b2 ? -1 : 1))[0]
              ?? known.find((id) => !(counts.get(id) ?? 0));
            if (!lobbyId) {
              lobbyId = newId();
              await env.DB.prepare(
                "INSERT INTO game_lobbies (id, game_id) VALUES (?, ?)",
              ).bind(lobbyId, gameId).run();
            }
            const used = new Set(members.filter((m) => m.lobby_id === lobbyId)
              .map((m) => m.slot));
            let slot = 0;
            while (used.has(slot)) slot++;
            const row: LobbyMemberRow = {
              game_id: gameId, lobby_id: lobbyId, user_id: user.id, slot,
              username: user.username, character,
              x: lobbyCoord(b.x), y: lobbyCoord(b.y), z: lobbyCoord(b.z),
              rot: lobbyCoord(b.rot), last_seen: now,
            };
            await env.DB.prepare(
              `INSERT INTO lobby_members
                 (game_id, lobby_id, user_id, slot, username, character,
                  x, y, z, rot, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            ).bind(row.game_id, row.lobby_id, row.user_id, row.slot,
              row.username, row.character, row.x, row.y, row.z, row.rot,
              row.last_seen).run();
            members.push(row);
          }
          members = await rebalance(members);
          const st = lobbyState(members, user.id, capacity, metas);
          return reply(json({ ok: true, ...st,
            wsUrl: st ? `/api/games/${gameId}/room/ws?lobbyId=${st.lobbyId}` : null,
            protocol: 1 }));
        }
        if ((action === "private" || action === "party") && req.method === "POST") {
          const isPrivate = action === "private";
          const b = await body(req);
          const character = b.character === "girl" ? "girl" : "boy";
          const lobbyId = newId();
          let code = newInviteCode();
          for (let i = 0; i < 5; i++) {
            const clash = await env.DB.prepare(
              "SELECT id FROM game_lobbies WHERE invite_code = ?",
            ).bind(code).first();
            if (!clash) break;
            code = newInviteCode();
          }
          await env.DB.prepare(
            `INSERT INTO game_lobbies (id, game_id, is_private, owner_id, invite_code)
             VALUES (?, ?, ?, ?, ?)`,
          ).bind(lobbyId, gameId, isPrivate ? 1 : 0, user.id, code).run();
          await env.DB.prepare(
            "DELETE FROM lobby_members WHERE game_id = ? AND user_id = ?",
          ).bind(gameId, user.id).run();
          await env.DB.prepare(
            `INSERT INTO lobby_members
               (game_id, lobby_id, user_id, slot, username, character,
                x, y, z, rot, last_seen)
             VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(gameId, lobbyId, user.id, user.username, character,
            lobbyCoord(b.x), lobbyCoord(b.y), lobbyCoord(b.z),
            lobbyCoord(b.rot), now).run();
          metas = await lobbyMetas(env, gameId);
          const members = await lobbyAllMembers(env, gameId);
          const st = lobbyState(members, user.id, capacity, metas);
          return reply(json({ ok: true, ...st, inviteCode: code,
            wsUrl: `/api/games/${gameId}/room/ws?lobbyId=${lobbyId}`,
            protocol: 1 }));
        }
        if (action === "invite" && req.method === "POST") {
          const b = await body(req);
          const members = await lobbyAllMembers(env, gameId);
          const me = members.find((m) => m.user_id === user.id);
          if (!me) return reply(fail(409, "Join a room first"));
          const meta = metas.get(me.lobby_id);
          if (!meta?.owner_id)
            return reply(fail(400,
              "Create a room or Play with Friend to invite friends"));
          if (meta.owner_id !== user.id)
            return reply(fail(403, "Only the room owner can invite"));
          const targetName = typeof b.username === "string" ? b.username.trim() : "";
          const targetId = typeof b.userId === "string" ? b.userId : "";
          const target = await env.DB.prepare(
            "SELECT id, username FROM users WHERE id = ? OR username = ? COLLATE NOCASE",
          ).bind(targetId, targetName).first<{ id: string; username: string }>();
          if (!target) return reply(fail(404, "Player not found"));
          if (target.id === user.id) return reply(fail(400, "That is you"));
          if (!(await areFriends(env, user.id, target.id)))
            return reply(fail(403, "You can only invite friends"));
          const inviteId = newId();
          await env.DB.prepare(
            `INSERT INTO room_invites
               (id, game_id, lobby_id, from_user, to_user, status, expires_at)
             VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
          ).bind(inviteId, gameId, me.lobby_id, user.id, target.id,
            now + 10 * 60_000).run();
          await createNotification(env, {
            userId: target.id, actorId: user.id, type: "room_invite",
            title: `${user.username} invited you to play`,
            body: "Open your room invites to join before it expires.",
            data: { fromUserId: user.id, gameId, lobbyId: me.lobby_id,
              inviteId },
          });
          return reply(json({ ok: true, inviteId, invited: target.username }));
        }
        if (action === "invite-status" && req.method === "GET") {
          // Owner polls invite states for the details-page friend list:
          // pending (loading) -> accepted (tick) -> joined (in room).
          const members = await lobbyAllMembers(env, gameId);
          const me = members.find((m) => m.user_id === user.id);
          if (!me) return reply(fail(409, "Join a room first"));
          const meta = metas.get(me.lobby_id);
          if (!meta?.owner_id || meta.owner_id !== user.id)
            return reply(fail(403, "Only the room owner can see invites"));
          const { results } = await env.DB.prepare(
            `SELECT i.to_user, i.status, i.expires_at, u.username
               FROM room_invites i JOIN users u ON u.id = i.to_user
              WHERE i.game_id = ? AND i.lobby_id = ?
              ORDER BY i.created_at DESC LIMIT 50`,
          ).bind(gameId, me.lobby_id).all<any>();
          const memberIds = new Set(members
            .filter((m) => m.lobby_id === me.lobby_id)
            .map((m) => m.user_id));
          const seen = new Set<string>();
          const invites = [];
          for (const r of results ?? []) {
            if (seen.has(r.to_user)) continue;
            seen.add(r.to_user);
            const joined = memberIds.has(r.to_user);
            invites.push({ userId: r.to_user, username: r.username,
              status: joined ? "joined"
                : r.status === "pending" && r.expires_at <= now
                  ? "expired" : r.status,
              joined });
          }
          const st = lobbyState(members, user.id, capacity, metas);
          return reply(json({ ok: true, ...st, invites }));
        }
        if (action === "heartbeat" && req.method === "POST") {
          const b = await body(req);
          let members = await lobbyAllMembers(env, gameId);
          const me = members.find((m) => m.user_id === user.id);
          if (!me) return reply(fail(409, "Not in a lobby; join first"));
          me.x = lobbyCoord(b.x); me.y = lobbyCoord(b.y);
          me.z = lobbyCoord(b.z); me.rot = lobbyCoord(b.rot);
          me.last_seen = now;
          if (b.character === "girl" || b.character === "boy") me.character = b.character;
          await env.DB.prepare(
            `UPDATE lobby_members SET x = ?, y = ?, z = ?, rot = ?,
               character = ?, last_seen = ?
             WHERE game_id = ? AND user_id = ?`,
          ).bind(me.x, me.y, me.z, me.rot, me.character, now,
            gameId, user.id).run();
          members = await rebalance(members);
          return reply(json({ ok: true, ...lobbyState(members, user.id, capacity, metas) }));
        }
        if (action === "members" && req.method === "GET") {
          let members = await lobbyAllMembers(env, gameId);
          members = await rebalance(members);
          const st = lobbyState(members, user.id, capacity, metas);
          if (!st) return reply(fail(404, "Not in a lobby"));
          return reply(json({ ok: true, ...st }));
        }
        if (action === "leave" && req.method === "POST") {
          await env.DB.prepare(
            "DELETE FROM lobby_members WHERE game_id = ? AND user_id = ?",
          ).bind(gameId, user.id).run();
          const members = await lobbyAllMembers(env, gameId);
          await rebalance(members);
          return reply(json({ ok: true, left: true }));
        }
        return reply(fail(405, "Method not allowed"));
      }

      // ---- Gift drops (migration 0013) -------------------------------
      // Near another lobby member, drop ONE inventory item in front of
      // them. Only the named recipient can claim it, exactly once: the
      // claim is a single atomic UPDATE ... WHERE status='dropped', so
      // duplicate/parallel claims can never both succeed. The sender
      // deducts from their (save-based) farm inventory only after this
      // endpoint accepts; farm economy stays save-based as before.
      const giftMatch = /^\/api\/games\/([^/]+)\/gifts(?:\/([^/]+)\/claim)?$/
        .exec(path);
      if (giftMatch && (req.method === "GET" || req.method === "POST")) {
        const gameId = giftMatch[1], claimId = giftMatch[2] ?? null;
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const giftGame = await env.DB.prepare(
          `SELECT g.id, g.status, v.scene_json
             FROM games g
             LEFT JOIN game_versions v ON v.id = g.current_version_id
            WHERE g.id = ?`,
        ).bind(gameId).first<{ id: string; status: string;
          scene_json: string | null }>();
        if (!giftGame || giftGame.status !== "published") {
          return reply(fail(404, "Game not found or not published"));
        }
        const now = Date.now();
        const memberOf = (uid: string) => env.DB.prepare(
          `SELECT lobby_id, username, x, y, z, rot, last_seen
             FROM lobby_members WHERE game_id = ? AND user_id = ?`,
        ).bind(gameId, uid).first<{ lobby_id: string; username: string;
          x: number; y: number; z: number; rot: number;
          last_seen: number }>();
        const me = await memberOf(user.id);
        if (!me || now - Number(me.last_seen) > LOBBY_STALE_MS) {
          return reply(fail(403, "Join the lobby first"));
        }
        await env.DB.prepare(
          `UPDATE game_gifts SET status = 'expired'
            WHERE game_id = ? AND lobby_id = ? AND status = 'dropped'
              AND expires_at <= ?`,
        ).bind(gameId, me.lobby_id, now).run();
        const giftView = (r: any) => ({
          id: r.id, fromUserId: r.from_user, from: r.from_username ?? null,
          toUserId: r.to_user,
          item: { kind: r.item_kind, cropId: r.crop_id,
            mutation: r.mutation ?? null },
          x: r.x, y: r.y, z: r.z, expiresAt: r.expires_at,
        });
        if (req.method === "GET" && !claimId) {
          const { results } = await env.DB.prepare(
            `SELECT g.*, u.username AS from_username
               FROM game_gifts g JOIN users u ON u.id = g.from_user
              WHERE g.game_id = ? AND g.lobby_id = ?
                AND g.status = 'dropped' AND g.expires_at > ?
              ORDER BY g.created_at LIMIT 50`,
          ).bind(gameId, me.lobby_id, now).all<any>();
          return reply(json({ ok: true,
            gifts: (results ?? []).map(giftView) }));
        }
        if (req.method === "POST" && claimId) {
          const gift = await env.DB.prepare(
            `SELECT g.*, u.username AS from_username
               FROM game_gifts g JOIN users u ON u.id = g.from_user
              WHERE g.id = ? AND g.game_id = ?`,
          ).bind(claimId, gameId).first<any>();
          if (!gift) return reply(fail(404, "Gift not found"));
          if (gift.to_user !== user.id) {
            return reply(fail(403, "This gift is for another player"));
          }
          if (gift.lobby_id !== me.lobby_id) {
            return reply(fail(403, "Gift is in another lobby"));
          }
          if (Math.hypot(me.x - gift.x, me.z - gift.z) > 6) {
            return reply(fail(409, "Walk to the gift to collect it"));
          }
          // Atomic single-claim: only one request can flip dropped->claimed.
          const r = await env.DB.prepare(
            `UPDATE game_gifts SET status = 'claimed', claimed_at = ?
              WHERE id = ? AND to_user = ? AND status = 'dropped'
                AND expires_at > ?`,
          ).bind(now, claimId, user.id, now).run();
          if (!r.meta?.changes) {
            return reply(fail(409, "Gift already collected or expired"));
          }
          return reply(json({ ok: true, gift: giftView(gift) }));
        }
        if (req.method === "POST" && !claimId) {
          const b = await body(req);
          const toUserId = typeof b.toUserId === "string" ? b.toUserId : "";
          const item = isRecord(b.item) ? b.item : {};
          const kind = typeof item.kind === "string" ? item.kind : "";
          const cropId = typeof item.cropId === "string"
            ? item.cropId.slice(0, 64)
            : typeof item.kindId === "string"
              ? item.kindId.slice(0, 64) : "";
          const mutation = item.mutation === "golden"
            || item.mutation === "diamond" ? item.mutation : null;
          if (!toUserId || toUserId === user.id) {
            return reply(fail(400, "Choose another player"));
          }
          if (!["seed", "crop", "mutation"].includes(kind) || !cropId
              || (kind === "mutation") !== (mutation !== null)) {
            return reply(fail(400, "Invalid gift item"));
          }
          // Item kind must exist in this game's published growGrid
          // declaration (legacy farming alias for older scenes).
          let cropIds: string[] = [];
          try {
            const scene = giftGame.scene_json
              ? JSON.parse(giftGame.scene_json) : null;
            const kinds = scene?.systems?.growGrid?.itemKinds
              ?? scene?.farming?.crops;
            cropIds = Array.isArray(kinds)
              ? kinds.map((c: any) => String(c?.id ?? "")) : [];
          } catch { cropIds = []; }
          if (!cropIds.includes(cropId)) {
            return reply(fail(400, "That item does not exist in this game"));
          }
          const target = await memberOf(toUserId);
          if (!target || target.lobby_id !== me.lobby_id
              || now - Number(target.last_seen) > LOBBY_STALE_MS) {
            return reply(fail(403, "That player is not in your lobby"));
          }
          // Proximity (generous: lobby positions heartbeat, WS is live).
          if (Math.hypot(me.x - target.x, me.z - target.z) > 12) {
            return reply(fail(409, "Walk closer to gift"));
          }
          const pending = await env.DB.prepare(
            `SELECT COUNT(*) AS n FROM game_gifts
              WHERE from_user = ? AND status = 'dropped'
                AND expires_at > ?`,
          ).bind(user.id, now).first<{ n: number }>();
          if ((pending?.n ?? 0) >= 10) {
            return reply(fail(429, "Too many uncollected gifts"));
          }
          const id = newId();
          // Drop just in front of the recipient (their facing = rot).
          const x = target.x + Math.sin(target.rot || 0) * 1.2;
          const z = target.z + Math.cos(target.rot || 0) * 1.2;
          const expiresAt = now + 10 * 60_000;
          await env.DB.prepare(
            `INSERT INTO game_gifts
               (id, game_id, lobby_id, from_user, to_user, item_kind,
                crop_id, mutation, x, y, z, status, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'dropped', ?, ?)`,
          ).bind(id, gameId, me.lobby_id, user.id, toUserId, kind, cropId,
            mutation, x, target.y, z, now, expiresAt).run();
          await createNotification(env, {
            userId: toUserId, actorId: user.id, type: "gift_received",
            title: `${user.username} sent you a gift`,
            body: "Walk to the gift in the lobby to collect it.",
            data: { fromUserId: user.id, gameId, giftId: id,
              item: { kind, cropId, mutation } },
          });
          return reply(json({ ok: true, gift: {
            id, fromUserId: user.id, from: user.username,
            toUserId, item: { kind, cropId, mutation },
            x, y: target.y, z, expiresAt } }));
        }
        return reply(fail(405, "Method not allowed"));
      }

      // ---- Star ratings: one per user per game, upsert on re-rate ----
      const ratingMatch = /^\/api\/games\/([^/]+)\/rating$/.exec(path);
      if (ratingMatch && (req.method === "POST" || req.method === "GET")) {
        const game = await env.DB.prepare(
          "SELECT id, status FROM games WHERE id = ?",
        ).bind(ratingMatch[1]).first<{ id: string; status: string }>();
        if (!game || game.status !== "published") {
          return reply(fail(404, "Game not found or not published"));
        }
        const aggregate = () => env.DB.prepare(
          `SELECT ROUND(AVG(stars), 1) AS rating_avg, COUNT(*) AS rating_count
           FROM game_ratings WHERE game_id = ?`,
        ).bind(game.id).first<{ rating_avg: number | null; rating_count: number }>();
        if (req.method === "GET") {
          const user = await currentUser(req, env);
          const agg = await aggregate();
          let myRating: number | null = null;
          if (user) {
            const mine = await env.DB.prepare(
              "SELECT stars FROM game_ratings WHERE game_id = ? AND user_id = ?",
            ).bind(game.id, user.id).first<{ stars: number }>();
            myRating = mine ? mine.stars : null;
          }
          return reply(json({ ok: true, rating_avg: agg?.rating_avg ?? null,
            rating_count: agg?.rating_count ?? 0, my_rating: myRating }));
        }
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.stars !== "number" || !Number.isInteger(b.stars)
            || b.stars < 1 || b.stars > 5) {
          return reply(fail(400, "stars must be an integer 1-5"));
        }
        await env.DB.prepare(
          `INSERT INTO game_ratings (game_id, user_id, stars, updated_at)
           VALUES (?, ?, ?, datetime('now'))
           ON CONFLICT(game_id, user_id) DO UPDATE SET
             stars = excluded.stars, updated_at = datetime('now')`,
        ).bind(game.id, user.id, b.stars).run();
        const agg = await aggregate();
        return reply(json({ ok: true, rating_avg: agg?.rating_avg ?? null,
          rating_count: agg?.rating_count ?? 0, my_rating: b.stars }));
      }

      const reportMatch = /^\/api\/games\/([^/]+)\/report$/.exec(path);
      if (reportMatch && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.reason !== "string"
            || !(REPORT_REASONS as readonly string[]).includes(b.reason)) {
          return reply(fail(400, `reason must be one of: ${REPORT_REASONS.join(", ")}`));
        }
        if (b.details !== undefined
            && (typeof b.details !== "string" || b.details.length > 1000)) {
          return reply(fail(400, "details must be at most 1000 characters"));
        }
        const game = await env.DB.prepare("SELECT id FROM games WHERE id = ?")
          .bind(reportMatch[1]).first<{ id: string }>();
        if (!game) return reply(fail(404, "Game not found"));
        const id = newId();
        await env.DB.prepare(
          `INSERT INTO game_reports (id, user_id, game_id, reason, details, status)
           VALUES (?, ?, ?, ?, ?, 'open')`,
        ).bind(id, user.id, game.id, b.reason,
          typeof b.details === "string" ? b.details : "").run();
        return reply(json({ ok: true, report: { id, gameId: game.id,
          reason: b.reason, status: "open" } }, 201));
      }

      if (path === "/api/releases/latest" && req.method === "GET") {
        const release = await env.DB.prepare(
          `SELECT * FROM apk_releases WHERE release_status = 'approved'
           ORDER BY created_at DESC LIMIT 1`,
        ).first<ReleaseRow>();
        if (!release) return reply(fail(404, "No approved release yet"));
        return reply(json({ ok: true, release: publicRelease(release) }));
      }

      if (path === "/api/releases" && req.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT * FROM apk_releases WHERE release_status = 'approved'
           ORDER BY created_at DESC LIMIT 50`,
        ).all<ReleaseRow>();
        return reply(json({ ok: true, releases: results.map(publicRelease) }));
      }

      const publicUserMatch = /^\/api\/users\/([^/]+)$/.exec(path);
      if (publicUserMatch && req.method === "GET") {
        // Public profile only: never email, password hash, or admin flags.
        const row = await env.DB.prepare(
          `SELECT u.username,
                  COALESCE(u.display_name, p.display_name) AS display_name,
                  COALESCE(u.bio, p.bio) AS bio,
                  u.character_type, u.developer_enabled, u.created_at,
                  p.avatar_url
           FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id
           WHERE u.username = ? AND u.suspended_at IS NULL`,
        ).bind(decodeURIComponent(publicUserMatch[1])).first<{
          username: string; display_name: string | null; bio: string | null;
          character_type: string | null; developer_enabled: number;
          created_at: string; avatar_url: string | null;
        }>();
        if (!row) return reply(fail(404, "User not found"));
        return reply(json({ ok: true, user: {
          username: row.username,
          display_name: row.display_name, displayName: row.display_name,
          bio: row.bio,
          character_type: row.character_type, character: row.character_type,
          characterType: row.character_type,
          developer_enabled: row.developer_enabled,
          developerEnabled: row.developer_enabled === 1,
          created_at: row.created_at, joined: row.created_at,
          avatar_url: row.avatar_url, avatarUrl: row.avatar_url,
        } }));
      }

      if (path === "/api/me/profile" && req.method === "PATCH") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (b.displayName === undefined && b.bio === undefined
            && b.characterType === undefined) {
          return reply(fail(400, "Nothing to update"));
        }
        let displayName = user.display_name ?? user.profile_display_name ?? null;
        let bio = user.bio ?? user.profile_bio ?? null;
        let characterType = user.character_type;
        if (b.displayName !== undefined) {
          if (typeof b.displayName !== "string" || b.displayName.trim().length > 50) {
            return reply(fail(400, "displayName must be at most 50 characters"));
          }
          displayName = b.displayName.trim() || null;
        }
        if (b.bio !== undefined) {
          if (typeof b.bio !== "string" || b.bio.length > 500) {
            return reply(fail(400, "bio must be at most 500 characters"));
          }
          bio = b.bio;
        }
        if (b.characterType !== undefined) {
          if (!isCharacterType(b.characterType)) {
            return reply(fail(400, "characterType must be 'boy' or 'girl'"));
          }
          characterType = b.characterType;
        }
        // users.* is the website-facing copy (0008); user_profiles (0001)
        // is kept in sync so older readers see the same profile.
        await env.DB.batch([
          env.DB.prepare(
            `UPDATE users SET display_name = ?, bio = ?, character_type = ?,
                    updated_at = datetime('now') WHERE id = ?`,
          ).bind(displayName, bio, characterType, user.id),
          env.DB.prepare(
            `INSERT INTO user_profiles (user_id, display_name, bio)
             VALUES (?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET
               display_name = excluded.display_name, bio = excluded.bio`,
          ).bind(user.id, displayName, bio ?? ""),
        ]);
        const fresh = await env.DB.prepare(
          `SELECT u.*, p.avatar_url,
                  p.display_name AS profile_display_name, p.bio AS profile_bio
           FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id
           WHERE u.id = ?`,
        ).bind(user.id).first<UserRow>();
        return reply(json({ ok: true,
          user: publicUser(fresh ?? { ...user, display_name: displayName,
            bio, character_type: characterType }) }));
      }

      // ---- Account: change password, sessions, forgot/reset ------------
      if (path === "/api/auth/change-password" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.currentPassword !== "string"
            || !await verifyPassword(b.currentPassword, user.password_hash)) {
          return reply(fail(401, "Current password is incorrect"));
        }
        const err = validatePassword(b.newPassword);
        if (err) return reply(fail(400, err));
        const token = extractToken(req);
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(await hashPassword(String(b.newPassword)), user.id),
          // Revoke every other session; the current one stays signed in.
          env.DB.prepare(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
          ).bind(user.id, token ? await hashToken(token) : ""),
        ]);
        return reply(json({ ok: true }));
      }

      if (path === "/api/auth/sessions" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const token = extractToken(req);
        const currentHash = token ? await hashToken(token) : "";
        const { results } = await env.DB.prepare(
          `SELECT token_hash AS id, created_at, expires_at, last_seen_at
           FROM sessions WHERE user_id = ? ORDER BY created_at DESC`,
        ).bind(user.id).all<{ id: string; created_at: string;
          expires_at: string; last_seen_at: string | null }>();
        return reply(json({ ok: true, sessions: results.map((s) => ({
          // id is the stored SHA-256 token hash, never the token itself.
          id: s.id, created_at: s.created_at, created: s.created_at,
          expires_at: s.expires_at, expires: s.expires_at,
          last_seen_at: s.last_seen_at, current: s.id === currentHash,
        })) }));
      }

      const sessionMatch = /^\/api\/auth\/sessions\/([^/]+)$/.exec(path);
      if (sessionMatch && req.method === "DELETE") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const existing = await env.DB.prepare(
          "SELECT token_hash FROM sessions WHERE user_id = ? AND token_hash = ?",
        ).bind(user.id, decodeURIComponent(sessionMatch[1]))
          .first<{ token_hash: string }>();
        if (!existing) return reply(fail(404, "Session not found"));
        await env.DB.prepare(
          "DELETE FROM sessions WHERE user_id = ? AND token_hash = ?",
        ).bind(user.id, existing.token_hash).run();
        return reply(json({ ok: true, deleted: existing.token_hash }));
      }

      if (path === "/api/auth/forgot-password" && req.method === "POST") {
        const b = await body(req);
        const email = typeof b.email === "string" ? b.email.trim() : "";
        if (email) {
          const user = await env.DB.prepare(
            "SELECT id, suspended_at FROM users WHERE email = ?",
          ).bind(email).first<{ id: string; suspended_at: string | null }>();
          if (user && !user.suspended_at) {
            // Only the token hash is stored; the token is never
            // returned here. Email is sent only when the owner has
            // enabled it (EMAIL_ENABLED="true" + provider config, see
            // email-captcha.ts); while disabled this route behaves
            // exactly as before and no email is sent.
            const token = newSessionToken();
            const expires = new Date(Date.now() + 3600_000).toISOString();
            await env.DB.batch([
              env.DB.prepare(
                `UPDATE password_reset_tokens SET used_at = datetime('now')
                 WHERE user_id = ? AND used_at IS NULL`,
              ).bind(user.id),
              env.DB.prepare(
                `INSERT INTO password_reset_tokens
                   (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)`,
              ).bind(newId(), user.id, await hashToken(token), expires),
            ]);
            if (resolveEmailConfig(env).enabled) {
              const account = await env.DB.prepare(
                "SELECT email FROM users WHERE id = ?",
              ).bind(user.id).first<{ email: string }>();
              if (account) {
                const origin = env.ALLOWED_ORIGIN
                  ?? "https://gameverse-website.pages.dev";
                const sent = await sendEmail(env, {
                  to: account.email,
                  subject: "Reset your GameVerse password",
                  text: `Reset your GameVerse password:\n`
                    + `${origin}/reset-password?token=${token}\n`
                    + "The link expires in 60 minutes and can be used "
                    + "once. If you did not request it, ignore this email.",
                });
                if (!sent.ok) {
                  console.error("forgot-password email failed", sent.reason);
                }
              }
            }
          }
        }
        // Always the same generic response: no account enumeration.
        return reply(json({ ok: true, message:
          "If an account with that email exists, password reset instructions "
          + "will be sent once email delivery is enabled." }));
      }

      if (path === "/api/auth/reset-password" && req.method === "POST") {
        const b = await body(req);
        const err = validatePassword(b.newPassword);
        if (err) return reply(fail(400, err));
        if (typeof b.token !== "string" || !b.token) {
          return reply(fail(400, "Reset token is invalid or expired"));
        }
        const row = await env.DB.prepare(
          `SELECT id, user_id, expires_at, used_at FROM password_reset_tokens
           WHERE token_hash = ?`,
        ).bind(await hashToken(b.token)).first<{
          id: string; user_id: string; expires_at: string;
          used_at: string | null;
        }>();
        if (!row || row.used_at || new Date(row.expires_at).getTime() <= Date.now()) {
          return reply(fail(400, "Reset token is invalid or expired"));
        }
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(await hashPassword(String(b.newPassword)), row.user_id),
          env.DB.prepare(
            "UPDATE password_reset_tokens SET used_at = datetime('now') WHERE id = ?",
          ).bind(row.id),
          env.DB.prepare(
            `UPDATE password_reset_tokens SET used_at = datetime('now')
             WHERE user_id = ? AND used_at IS NULL`,
          ).bind(row.user_id),
          // A reset revokes every existing session.
          env.DB.prepare("DELETE FROM sessions WHERE user_id = ?")
            .bind(row.user_id),
        ]);
        return reply(json({ ok: true }));
      }

      // ---- Support tickets ----------------------------------------------
      if (path === "/api/support/tickets" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        if (typeof b.subject !== "string"
            || b.subject.trim().length < 3 || b.subject.trim().length > 120) {
          return reply(fail(400, "subject must be 3-120 characters"));
        }
        const category = b.category === undefined ? "other" : b.category;
        if (typeof category !== "string"
            || !(TICKET_CATEGORIES as readonly string[]).includes(category)) {
          return reply(fail(400, `category must be one of: ${TICKET_CATEGORIES.join(", ")}`));
        }
        if (typeof b.message !== "string"
            || b.message.trim().length < 1 || b.message.length > 4000) {
          return reply(fail(400, "message must be 1-4000 characters"));
        }
        const id = newId();
        await env.DB.prepare(
          `INSERT INTO support_tickets (id, user_id, subject, category, message, status)
           VALUES (?, ?, ?, ?, ?, 'open')`,
        ).bind(id, user.id, b.subject.trim(), category, b.message).run();
        return reply(json({ ok: true, ticket: { id, subject: b.subject.trim(),
          category, message: b.message, status: "open" } }, 201));
      }

      if (path === "/api/support/tickets" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const { results } = await env.DB.prepare(
          `SELECT id, subject, category, message, status, created_at
           FROM support_tickets WHERE user_id = ?
           ORDER BY created_at DESC LIMIT 100`,
        ).bind(user.id).all();
        return reply(json({ ok: true, tickets: results }));
      }

      // ---- Admin (users.is_admin = 1) ------------------------------------
      if (path.startsWith("/api/admin/")) {
        const admin = await currentUser(req, env);
        if (!admin) return reply(fail(401, "Not signed in"));
        if (admin.is_admin !== 1) return reply(fail(403, "Admin access required"));

        if (path === "/api/admin/stats" && req.method === "GET") {
          const row = await env.DB.prepare(
            `SELECT
               (SELECT COUNT(*) FROM users) AS users,
               (SELECT COUNT(*) FROM users WHERE developer_enabled = 1) AS developers,
               (SELECT COUNT(*) FROM games WHERE status = 'published') AS published_games,
               (SELECT COUNT(*) FROM games WHERE status = 'draft') AS draft_games,
               (SELECT COUNT(*) FROM game_reports WHERE status = 'open') AS open_reports,
               (SELECT COUNT(*) FROM support_tickets WHERE status = 'open') AS open_tickets`,
          ).first<{ users: number; developers: number; published_games: number;
            draft_games: number; open_reports: number; open_tickets: number }>();
          return reply(json({ ok: true, stats: {
            users: row?.users ?? 0, developers: row?.developers ?? 0,
            publishedGames: row?.published_games ?? 0,
            draftGames: row?.draft_games ?? 0,
            openReports: row?.open_reports ?? 0,
            openTickets: row?.open_tickets ?? 0,
          } }));
        }

        if (path === "/api/admin/users" && req.method === "GET") {
          const search = (url.searchParams.get("search") ?? "").trim();
          const like = `%${search.replace(/[\\%_]/g, "\\$&")}%`;
          const { results } = await env.DB.prepare(
            `SELECT id, username, email, character_type, developer_enabled,
                    is_admin, suspended_at, created_at
             FROM users
             WHERE username LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\'
             ORDER BY created_at DESC LIMIT 100`,
          ).bind(like, like).all<{ id: string; username: string;
            email: string; character_type: string | null;
            developer_enabled: number; is_admin: number;
            suspended_at: string | null; created_at: string }>();
          return reply(json({ ok: true, users: results.map((u) => ({
            ...u, status: u.suspended_at ? "suspended" : "active",
          })) }));
        }

        const suspendMatch = /^\/api\/admin\/users\/([^/]+)\/suspend$/.exec(path);
        if (suspendMatch && req.method === "POST") {
          const b = await body(req);
          if (typeof b.suspended !== "boolean") {
            return reply(fail(400, "suspended must be true or false"));
          }
          const target = await env.DB.prepare(
            "SELECT id, username FROM users WHERE id = ?",
          ).bind(suspendMatch[1]).first<{ id: string; username: string }>();
          if (!target) return reply(fail(404, "User not found"));
          if (target.id === admin.id && b.suspended) {
            return reply(fail(400, "You cannot suspend your own account"));
          }
          const stmts = [
            env.DB.prepare("UPDATE users SET suspended_at = ? WHERE id = ?")
              .bind(b.suspended ? new Date().toISOString() : null, target.id),
          ];
          // Suspension takes effect immediately: revoke live sessions too
          // (login and currentUser already reject suspended accounts).
          if (b.suspended) {
            stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?")
              .bind(target.id));
          }
          await env.DB.batch(stmts);
          await auditLog(env, admin.id,
            b.suspended ? "admin.user.suspend" : "admin.user.unsuspend",
            "user", target.id, target.username);
          return reply(json({ ok: true, user: { id: target.id,
            username: target.username,
            status: b.suspended ? "suspended" : "active" } }));
        }

        const moderateMatch = /^\/api\/admin\/games\/([^/]+)\/moderate$/.exec(path);
        if (moderateMatch && req.method === "POST") {
          const b = await body(req);
          if (b.action !== "suspend" && b.action !== "restore") {
            return reply(fail(400, "action must be 'suspend' or 'restore'"));
          }
          const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
            .bind(moderateMatch[1]).first<GameRow>();
          if (!game) return reply(fail(404, "Game not found"));
          // games.status has no 'suspended'; moderation takedown is
          // 'taken_down'. Restore republishes when a current version
          // exists, otherwise the game goes back to draft.
          const status = b.action === "suspend" ? "taken_down"
            : (game.current_version_id ? "published" : "draft");
          await env.DB.prepare(
            "UPDATE games SET status = ?, updated_at = datetime('now') WHERE id = ?",
          ).bind(status, game.id).run();
          await auditLog(env, admin.id, `admin.game.${b.action}`,
            "game", game.id, `${game.title}: ${game.status} -> ${status}`);
          return reply(json({ ok: true, game: { id: game.id, status } }));
        }

        // ---- Admin direct .gv upload (live immediately) ---------------
        // POST /api/admin/gv-upload  multipart/form-data:
        //   package: .gv file (required), gameId?: update this game,
        //   banner?: PNG/JPEG/WebP image (max 5MB) shown as the game
        //   banner/thumbnail, title?/description?/category?/version?:
        //   catalogue overrides.
        // Admin-only (this whole block already required is_admin = 1 on
        // the verified session). No source audit, no compile step, no
        // publish review: the version is inserted already published.
        // Container integrity + scene validation still run (admin-gv.ts).
        if (path === "/api/admin/gv-upload" && req.method === "POST") {
          let form: FormData;
          try { form = await req.formData(); } catch {
            return reply(fail(400,
              "Send the .gv file as multipart/form-data field \"package\""));
          }
          const file = form.get("package") ?? form.get("file");
          if (!(file instanceof File)) {
            return reply(fail(400, "multipart field \"package\" (.gv file) is required"));
          }
          const field = (name: string): string | null => {
            const v = form.get(name);
            return (typeof v === "string" && v.trim() !== "") ? v.trim() : null;
          };
          // Optional banner image: validated by magic bytes before
          // anything is written, so an invalid banner (or missing R2
          // storage) publishes nothing. A 0-byte file part counts as
          // "no banner chosen" (browsers send one for empty inputs).
          const bannerField = form.get("banner");
          let banner: { bytes: Uint8Array; contentType: string } | null = null;
          if (bannerField !== null && bannerField !== "") {
            if (!(bannerField instanceof File)) {
              return reply(fail(400,
                "multipart field \"banner\" must be an image file"));
            }
            if (bannerField.size > 0) {
              const bannerBytes = new Uint8Array(
                await bannerField.arrayBuffer());
              const check = validateBannerImage(bannerBytes);
              if (!check.ok) return reply(fail(check.status, check.error));
              if (!env.PACKAGES) {
                return reply(fail(503,
                  "Banner storage is not configured (R2 PACKAGES binding missing); nothing was published"));
              }
              banner = { bytes: bannerBytes, contentType: check.contentType };
            }
          }
          const bytes = new Uint8Array(await file.arrayBuffer());
          const parsed = await parseAdminGvPackage(bytes, file.name);
          if (!parsed.ok) return reply(fail(parsed.status, parsed.error));
          const pkg = parsed.pkg;
          // Only-file rule: banner comes from inside the .gv
          // (thumbnail.webp etc.) when no separate banner was
          // chosen. Without R2 it cannot be stored — publish
          // still goes ahead (scene fallback) with a warning,
          // unlike an explicitly chosen banner which fails closed.
          if (!banner && pkg.embeddedBanner) {
            if (env.PACKAGES) {
              banner = { bytes: pkg.embeddedBanner.bytes,
                contentType: pkg.embeddedBanner.contentType };
            } else {
              pkg.warnings.push(
                "Embedded banner in the .gv file was not stored: "
                + "R2 PACKAGES binding missing");
            }
          }

          // Entry scene must be a real, playable scene.
          let sceneObj: Record<string, unknown>;
          try {
            const sceneJson: unknown = JSON.parse(pkg.sceneText);
            if (typeof sceneJson !== "object" || sceneJson === null
                || Array.isArray(sceneJson)) throw new Error("not an object");
            sceneObj = sceneJson as Record<string, unknown>;
          } catch {
            return reply(fail(400, "Entry scene in the .gv file is not valid JSON"));
          }
          // Uncompiled C logic riding in the scene gets compiled+scanned
          // here so the live game actually runs (the admin uploads one
          // file and does nothing else); blocked code never goes live.
          const clogic = sceneObj.clogic as
            { source?: unknown; language?: unknown; program?: unknown } | undefined;
          if (clogic?.source && !clogic.program) {
            const language = clogic.language === "cpp" ? "cpp"
              : clogic.language === "visual" ? "visual" : "c";
            const src = language === "visual"
              ? JSON.stringify(clogic.source) : String(clogic.source);
            const compiled = language === "cpp" ? compileCpp(src)
              : language === "visual"
                ? compileVisual(clogic.source as never) : compileC(src);
            if (!compiled.ok) {
              return reply(json({ ok: false,
                error: "Game logic in the .gv file failed the security scan; nothing was published",
                errors: compiled.errors, flags: compiled.flags }, 400));
            }
            sceneObj = { ...sceneObj, clogic: { language,
              source: language === "visual" ? src : clogic.source,
              program: compiled.program,
              sourceHash: await sha256Hex(src) } };
          }
          const sceneErr = validateScene(sceneObj);
          if (sceneErr) return reply(fail(400, `Invalid scene in .gv file: ${sceneErr}`));
          // Server scripts: extract + compile/scan (fail-closed even
          // on the admin lane), strip from the client scene, store
          // server-side with the version. Source never serves.
          const extractedScripts = extractServerScripts(sceneObj);
          if (!extractedScripts.ok) {
            return reply(json({ ok: false, error: extractedScripts.error,
              errors: extractedScripts.errors ?? [],
              flags: extractedScripts.flags ?? [] }, 400));
          }
          const serverScripts = extractedScripts.scripts;
          sceneObj = normalizeSceneSystems(extractedScripts.clientScene);
          const sceneJson = JSON.stringify(sceneObj);
          const sceneBytes = new TextEncoder().encode(sceneJson).length;
          if (sceneBytes > MAX_SCENE_BYTES) {
            return reply(fail(413, "Scene in the .gv file is over 2MB"));
          }

          // Resolve the game: explicit gameId, else the manifest gameId
          // when that game already exists, else a brand-new game owned
          // by the admin account.
          const wantedGameId = field("gameId");
          let game: GameRow | null = null;
          if (wantedGameId) {
            game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
              .bind(wantedGameId).first<GameRow>();
            if (!game) return reply(fail(404, "Game not found"));
          } else if (pkg.manifestGameId) {
            game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
              .bind(pkg.manifestGameId).first<GameRow>();
          }
          const fileTitle = file.name.replace(/\.(gv|gvpkg)$/i, "")
            .replace(/[-_]+/g, " ").trim();
          const title = field("title")
            ?? (game ? game.title : null) ?? pkg.title ?? fileTitle;
          const titleErr = validateGameTitle(title);
          if (titleErr) return reply(fail(400, titleErr));
          let category = field("category") ?? pkg.category ?? "adventure";
          const catRow = await env.DB.prepare(
            "SELECT slug FROM game_categories WHERE slug = ?",
          ).bind(category).first<{ slug: string }>().catch(() => null);
          if (!catRow) category = "adventure";
          const maxPlayers = pkg.maxPlayers ?? game?.max_players ?? 20;
          const description = field("description")?.slice(0, 2000) ?? null;

          const isNewGame = !game;
          if (!game) {
            // Row is inserted in the publish batch below, so a later
            // failure (version, banner storage) leaves nothing behind.
            game = { id: newId(), developer_id: admin.id, title,
              status: "draft", current_version_id: null,
              max_players: maxPlayers, thumbnail_url: null };
          }
          const previousBannerUrl = game.thumbnail_url ?? null;

          // Version: form override, else manifest, else 1.0.0. An existing
          // version number is never overwritten — patch is auto-bumped so
          // the upload still goes live in one step.
          let version = field("version") ?? pkg.version ?? "1.0.0";
          if (!VERSION_RE.test(version)) {
            return reply(fail(400, "version must look like 1.0.0"));
          }
          const { results: existingRows } = await env.DB.prepare(
            "SELECT version FROM game_versions WHERE game_id = ?",
          ).bind(game.id).all<{ version: string }>();
          const existing = new Set((existingRows ?? []).map((r) => r.version));
          const requestedVersion = version;
          for (let i = 0; existing.has(version) && i < 1000; i++) {
            version = bumpPatchVersion(version);
          }
          if (existing.has(version)) {
            return reply(fail(409, "Could not find a free version number"));
          }

          // Payload: native v2 bytes are served as-is from R2 (assets
          // inside stay intact); v1/bare-scene uploads serve the
          // extracted scene JSON. Without R2 the scene payload is the
          // live fallback. WITH server scripts the original contains
          // server source and is never stored/served: native v2 is
          // rebuilt stripped, and storage failure fails closed
          // instead of falling back to a payload missing assets.
          const packageSha256 = await sha256BytesHex(bytes);
          const gvR2Key =
            `games/${game.id}/versions/${version}/package.gv`;
          let servedBytes = bytes;
          if (serverScripts.length && pkg.formatVersion === 2) {
            try {
              servedBytes = await rebuildClientNativePackage(pkg, sceneJson);
            } catch (e) {
              console.error("Admin .gv client package rebuild failed", e);
              return reply(fail(400,
                "This .gv package declares server scripts but its client package could not be rebuilt without them; nothing was published"));
            }
          }
          const servedPackageSha256 = await sha256BytesHex(servedBytes);
          let storedOriginal = false;
          if (env.PACKAGES
              && (!serverScripts.length || pkg.formatVersion === 2)) {
            try {
              await env.PACKAGES.put(gvR2Key, servedBytes, {
                httpMetadata: { contentType: "application/octet-stream" },
              });
              storedOriginal = true;
            } catch (e) {
              console.error("Admin .gv R2 put failed", e);
            }
          }
          const payloadFormat = (pkg.formatVersion === 2 && storedOriginal)
            ? 2 : 1;
          if (serverScripts.length && pkg.formatVersion === 2
              && payloadFormat !== 2) {
            return reply(fail(503,
              "Package storage is not available for a native .gv with server scripts; nothing was published"));
          }
          const contentHash = payloadFormat === 2
            ? servedPackageSha256 : await sha256Hex(sceneJson);
          const packageSize = payloadFormat === 2
            ? servedBytes.length : sceneBytes;
          const scriptHashes = await serverScriptHashes(serverScripts);
          const manifest = {
            title, version, category, maxPlayers,
            entryScene: pkg.entryScene,
            formatVersion: pkg.formatVersion,
            payloadFormat,
            adminDirectGv: true,
            packageSha256,
            servedPackageSha256,
            sceneSha256: await sha256Hex(sceneJson),
            ...(serverScripts.length ? {
              serverScriptCount: serverScripts.length,
              serverScriptsHash:
                await serverScriptsCombinedHash(scriptHashes),
            } : {}),
            offlineSupported: true,
            characterSystem: { protected: true, characters: ["boy", "girl"],
              movement: "platform-controlled",
              animation: "platform-controlled" },
          };
          // Banner: stored in R2 before publishing; a storage failure
          // fails the whole upload (nothing published) so the admin
          // never thinks a banner saved when it did not.
          let bannerUrl = previousBannerUrl;
          if (banner) {
            try {
              await env.PACKAGES!.put(gameBannerR2Key(game.id), banner.bytes, {
                httpMetadata: { contentType: banner.contentType },
              });
            } catch (e) {
              console.error("Admin .gv banner R2 put failed", e);
              return reply(fail(503,
                "Banner could not be stored; nothing was published"));
            }
            const bannerHash = await sha256BytesHex(banner.bytes);
            bannerUrl = `${url.origin}/api/games/`
              + `${encodeURIComponent(game.id)}/banner`
              + `?v=${bannerHash.slice(0, 12)}`;
          }
          const versionId = newId();
          try {
          await env.DB.batch([
            ...(isNewGame ? [env.DB.prepare(
              `INSERT INTO games (id, developer_id, title, description, category, max_players)
               VALUES (?, ?, ?, ?, ?, ?)`,
            ).bind(game.id, admin.id, title, description ?? "", category,
              maxPlayers)] : []),
            env.DB.prepare(
              "UPDATE game_versions SET status = 'superseded' WHERE game_id = ? AND status = 'published'",
            ).bind(game.id),
            env.DB.prepare(
              `INSERT INTO game_versions
                 (id, game_id, version, package_r2_key, manifest_json,
                  scene_json, status, content_hash, package_size,
                  engine_version, min_runtime_version, offline_supported,
                  validation_report, published_at)
               VALUES (?, ?, ?, ?, ?, ?, 'published', ?, ?, ?, ?, 1, ?,
                       datetime('now'))`,
            ).bind(versionId, game.id, version,
              storedOriginal ? gvR2Key : null,
              JSON.stringify(manifest), sceneJson, contentHash, packageSize,
              ENGINE_VERSION, RUNTIME_VERSION,
              JSON.stringify({ ok: true, source: "admin-direct-gv",
                formatVersion: pkg.formatVersion, packageSha256,
                serverScriptCount: serverScripts.length,
                audit: "skipped-admin", warnings: pkg.warnings })),
            ...serverScriptInsertStatements(env.DB, versionId, game.id,
              serverScripts, scriptHashes),
            env.DB.prepare(
              `UPDATE games SET status = 'published', current_version_id = ?,
                 title = ?, category = ?, max_players = ?,
                 description = COALESCE(?, description),
                 thumbnail_url = COALESCE(?, thumbnail_url),
                 updated_at = datetime('now') WHERE id = ?`,
            ).bind(versionId, title, category, maxPlayers, description,
              banner ? bannerUrl : null, game.id),
          ]);
          } catch (e) {
            if (serverScripts.length && isMissingTable(e)) {
              return reply(fail(503,
                "Server scripts are not available yet (migration 0024 pending); nothing was published"));
            }
            throw e;
          }
          if (payloadFormat === 1) {
            await putPackageToR2(env, game.id, version, sceneJson);
          }
          await auditLog(env, admin.id, "admin.gv_upload", "game", game.id,
            `${title} v${version} (${file.name}, format ${pkg.formatVersion}, audit skipped${banner ? ", banner updated" : ""})`);
          return reply(json({ ok: true, published: true, live: true,
            auditSkipped: true,
            game: { id: game.id, title, status: "published",
              isNew: isNewGame, updatedExisting: !isNewGame, bannerUrl },
            version: { id: versionId, version, status: "published",
              requestedVersion,
              versionAdjusted: version !== requestedVersion,
              formatVersion: pkg.formatVersion, payloadFormat,
              entryScene: pkg.entryScene, contentHash, packageSize,
              packageSha256, assetCount: pkg.assetCount,
              serverScriptCount: serverScripts.length,
              storedOriginal },
            warnings: pkg.warnings }, 201));
        }

        // ---- Publish gate queue (0022) --------------------------------
        // GET  /api/admin/publish-reviews?status=pending|approved|rejected
        // GET  /api/admin/publish-reviews/:id (incl. audit report detail)
        // POST /api/admin/publish-reviews/:id/approve -> publishes
        // POST /api/admin/publish-reviews/:id/reject {note}
        // GET  /api/admin/audit-jobs[/:jobId] — admin report visibility
        const reviewSelect =
          `SELECT pr.*, g.title AS game_title,
                  u.username AS developer_username,
                  v.version AS version, v.status AS version_status,
                  j.status AS audit_status, r.verdict AS audit_verdict,
                  r.summary AS audit_summary
           FROM publish_reviews pr
           JOIN games g ON g.id = pr.game_id
           JOIN users u ON u.id = pr.developer_id
           JOIN game_versions v ON v.id = pr.version_id
           LEFT JOIN audit_jobs j ON j.id = pr.audit_job_id
           LEFT JOIN audit_reports r ON r.job_id = j.id`;
        if (path === "/api/admin/publish-reviews" && req.method === "GET") {
          const status = url.searchParams.get("status") ?? "pending";
          if (!["pending", "approved", "rejected", "all"].includes(status)) {
            return reply(fail(400, "status filter is invalid"));
          }
          try {
            const { results } = await env.DB.prepare(
              `${reviewSelect}
               WHERE (? = 'all' OR pr.status = ?)
               ORDER BY pr.requested_at ASC, pr.id ASC LIMIT 100`,
            ).bind(status, status).all<PublishReviewRow>();
            return reply(json({ ok: true,
              reviews: (results ?? []).map(publicPublishReview) }));
          } catch (e) {
            if (isMissingTable(e) || /no such column/i.test(String(e))) {
              return reply(json({ ok: true, reviews: [], unavailable: true,
                error: "Publishing gate is not available yet (migration 0022 pending)" }));
            }
            throw e;
          }
        }
        const reviewMatch =
          /^\/api\/admin\/publish-reviews\/([^/]+)(?:\/(approve|reject))?$/
            .exec(path);
        if (reviewMatch && (req.method === "GET" && !reviewMatch[2]
            || req.method === "POST" && reviewMatch[2])) {
          let review: PublishReviewRow | null;
          try {
            review = await env.DB.prepare(
              `${reviewSelect} WHERE pr.id = ?`,
            ).bind(reviewMatch[1]).first<PublishReviewRow>();
          } catch (e) {
            if (isMissingTable(e) || /no such column/i.test(String(e))) {
              return reply(fail(503,
                "Publishing gate is not available yet (migration 0022 pending)"));
            }
            throw e;
          }
          if (!review) return reply(fail(404, "Publish review not found"));
          if (req.method === "GET") {
            let report: unknown = null;
            if (review.audit_job_id) {
              const row = await env.DB.prepare(
                `SELECT j.*, r.id AS report_id, r.status AS report_status,
                        r.verdict AS verdict, r.summary AS summary,
                        r.findings_json AS findings_json,
                        r.tools_json AS tools_json,
                        r.report_markdown AS report_markdown,
                        r.created_at AS report_created_at,
                        r.updated_at AS report_updated_at
                 FROM audit_jobs j
                 LEFT JOIN audit_reports r ON r.job_id = j.id
                 WHERE j.id = ?`,
              ).bind(review.audit_job_id).first<AuditJobReportRow>();
              if (row) report = publicAuditReport(row, { includeMarkdown: true });
            }
            return reply(json({ ok: true,
              review: publicPublishReview(review), report }));
          }
          if (review.status !== "pending") {
            return reply(fail(409,
              `This review was already ${review.status}`));
          }
          const b = await body(req);
          const note = typeof b.note === "string"
            ? sanitizeAuditText(b.note, 1000).trim() : "";
          if (reviewMatch[2] === "reject") {
            await env.DB.prepare(
              `UPDATE publish_reviews
                  SET status = 'rejected', decision_note = ?,
                      decided_by = ?, decided_at = datetime('now')
                WHERE id = ? AND status = 'pending'`,
            ).bind(note || null, admin.id, review.id).run();
            await auditLog(env, admin.id, "admin.publish.reject", "game",
              review.game_id,
              `${review.game_title ?? review.game_id} v${review.version ?? ""}: ${note}`);
            await createNotification(env, {
              userId: review.developer_id, actorId: admin.id, type: "system",
              title: `Publish rejected for ${review.game_title ?? "your game"}`.slice(0, 120),
              body: (note || "An admin rejected this version for publishing. Open Studio for the audit report and review status.").slice(0, 500),
              data: { gameId: review.game_id, versionId: review.version_id,
                reviewId: review.id },
            });
            return reply(json({ ok: true,
              review: { ...publicPublishReview(review),
                status: "rejected", decisionNote: note || null } }));
          }
          // Approve = publish, after re-validating everything the gate
          // relied on (game/version state, content hash, bound PASS
          // audit, clogic scan, asset refs). Any drift blocks here.
          const game = await env.DB.prepare("SELECT * FROM games WHERE id = ?")
            .bind(review.game_id).first<GameRow>();
          if (!game) return reply(fail(404, "Game not found"));
          if (game.status === "taken_down") {
            return reply(fail(403, "This game was taken down by moderation"));
          }
          const version = await env.DB.prepare(
            `SELECT id, game_id, version, status, scene_json,
                    manifest_json, content_hash
             FROM game_versions WHERE id = ?`,
          ).bind(review.version_id).first<PublishVersionRow>();
          if (!version || version.game_id !== game.id) {
            return reply(fail(404, "Version not found for this game"));
          }
          if (version.status === "rejected") {
            return reply(fail(403, "This version was rejected by moderation"));
          }
          if (version.status === "published") {
            return reply(fail(409, "This version is already published"));
          }
          const valid = await validateVersionForPublish(env, game.id, version);
          if (!valid.ok) return reply(fail(valid.status, valid.reason));
          if (valid.contentHash !== review.version_content_hash) {
            return reply(fail(409,
              "Version content changed since the publish request; the developer must re-audit and re-request"));
          }
          const auditJob = await findPassingAudit(
            env, game.id, version.id, valid.contentHash);
          if (!auditJob || auditJob.id !== review.audit_job_id) {
            return reply(fail(409,
              "The bound PASS audit is no longer valid for this version; publish blocked"));
          }
          await publishVersionNow(env, game.id, version, [
            env.DB.prepare(
              `UPDATE publish_reviews
                  SET status = 'approved', decision_note = ?,
                      decided_by = ?, decided_at = datetime('now')
                WHERE id = ? AND status = 'pending'`,
            ).bind(note || null, admin.id, review.id),
          ]);
          await auditLog(env, admin.id, "admin.publish.approve", "game",
            game.id,
            `${game.title} v${version.version} audit ${auditJob.id}`
            + (admin.id === review.developer_id ? " (self-approval by admin-developer)" : ""));
          await createNotification(env, {
            userId: review.developer_id, actorId: admin.id, type: "system",
            title: `Published: ${game.title} v${version.version}`.slice(0, 120),
            body: "An admin approved this version and it is now published for players.",
            data: { gameId: game.id, versionId: version.id,
              reviewId: review.id },
          });
          return reply(json({ ok: true, published: true,
            game: { id: game.id, status: "published" },
            version: { id: version.id, version: version.version,
              status: "published" },
            review: { ...publicPublishReview(review),
              status: "approved", decisionNote: note || null },
            assetRefs: valid.assetRefs }));
        }
        if (path === "/api/admin/audit-jobs" && req.method === "GET") {
          const status = url.searchParams.get("status");
          if (status !== null && !(AUDIT_JOB_STATUSES as readonly string[])
              .includes(status)) {
            return reply(fail(400, "status filter is invalid"));
          }
          try {
            const { results } = await env.DB.prepare(
              `SELECT j.*, r.id AS report_id, r.status AS report_status,
                      r.verdict AS verdict, r.summary AS summary,
                      r.findings_json AS findings_json,
                      r.tools_json AS tools_json,
                      r.report_markdown AS report_markdown,
                      r.created_at AS report_created_at,
                      r.updated_at AS report_updated_at
               FROM audit_jobs j
               LEFT JOIN audit_reports r ON r.job_id = j.id
               WHERE (? IS NULL OR j.status = ?)
               ORDER BY j.created_at DESC, j.id DESC LIMIT 100`,
            ).bind(status, status).all<AuditJobReportRow>();
            return reply(json({ ok: true, enabled: auditorStatus(env).enabled,
              jobs: (results ?? []).map((r) => publicAuditReport(r)) }));
          } catch (e) {
            if (isMissingTable(e) || /no such column/i.test(String(e))) {
              return reply(json({ ok: true, jobs: [], unavailable: true,
                error: "Source audits are not available yet (migration 0020/0022 pending)" }));
            }
            throw e;
          }
        }
        const adminAuditJobMatch =
          /^\/api\/admin\/audit-jobs\/([^/]+)$/.exec(path);
        if (adminAuditJobMatch && req.method === "GET") {
          let row: AuditJobReportRow | null;
          try {
            row = await env.DB.prepare(
              `SELECT j.*, r.id AS report_id, r.status AS report_status,
                      r.verdict AS verdict, r.summary AS summary,
                      r.findings_json AS findings_json,
                      r.tools_json AS tools_json,
                      r.report_markdown AS report_markdown,
                      r.created_at AS report_created_at,
                      r.updated_at AS report_updated_at
               FROM audit_jobs j
               LEFT JOIN audit_reports r ON r.job_id = j.id
               WHERE j.id = ?`,
            ).bind(adminAuditJobMatch[1]).first<AuditJobReportRow>();
          } catch (e) {
            if (isMissingTable(e) || /no such column/i.test(String(e))) {
              return reply(fail(503,
                "Source audits are not available yet (migration 0020/0022 pending)"));
            }
            throw e;
          }
          if (!row) return reply(fail(404, "Audit job not found"));
          return reply(json({ ok: true,
            job: publicAuditJob(row),
            report: publicAuditReport(row, { includeMarkdown: true }) }));
        }

        if (path === "/api/admin/reports" && req.method === "GET") {
          const status = url.searchParams.get("status");
          if (status !== null
              && !["open", "reviewing", "resolved", "dismissed"].includes(status)) {
            return reply(fail(400, "status filter is invalid"));
          }
          const { results } = await env.DB.prepare(
            `SELECT r.id, r.user_id, u.username AS reporter_username,
                    r.game_id, g.title AS game_title, r.reason, r.details,
                    r.status, r.created_at
             FROM game_reports r
             JOIN users u ON u.id = r.user_id
             JOIN games g ON g.id = r.game_id
             WHERE (? IS NULL OR r.status = ?)
             ORDER BY r.created_at DESC LIMIT 100`,
          ).bind(status, status).all();
          return reply(json({ ok: true, reports: results }));
        }

        const resolveMatch = /^\/api\/admin\/reports\/([^/]+)\/resolve$/.exec(path);
        if (resolveMatch && req.method === "POST") {
          const report = await env.DB.prepare(
            "SELECT id, status FROM game_reports WHERE id = ?",
          ).bind(resolveMatch[1]).first<{ id: string; status: string }>();
          if (!report) return reply(fail(404, "Report not found"));
          await env.DB.prepare(
            "UPDATE game_reports SET status = 'resolved' WHERE id = ?",
          ).bind(report.id).run();
          await auditLog(env, admin.id, "admin.report.resolve",
            "game_report", report.id, `was ${report.status}`);
          return reply(json({ ok: true,
            report: { id: report.id, status: "resolved" } }));
        }

        if (path === "/api/admin/code-scans" && req.method === "GET") {
          try { const { results } = await env.DB.prepare(
            `SELECT id, game_id, developer_id, ok, flags_json, source_hash, created_at
             FROM code_scans ORDER BY created_at DESC LIMIT 100`).all();
            return reply(json({ ok: true, scans: results }));
          } catch { return reply(json({ ok: true, scans: [] })); }
        }
        if (path === "/api/admin/audit" && req.method === "GET") {
          const { results } = await env.DB.prepare(
            `SELECT id, actor_id, action, target_type, target_id, detail,
                    created_at
             FROM audit_logs ORDER BY created_at DESC LIMIT 100`,
          ).all();
          return reply(json({ ok: true, logs: results }));
        }

        // ---- Phase 14: security events / risk / retention ---------------
        if (path === "/api/admin/security/events" && req.method === "GET") {
          const severity = url.searchParams.get("severity");
          const category = url.searchParams.get("category");
          if (severity !== null
              && !(SECURITY_SEVERITIES as readonly string[]).includes(severity)) {
            return reply(fail(400, "severity filter is invalid"));
          }
          if (category !== null
              && !(SECURITY_CATEGORIES as readonly string[]).includes(category)) {
            return reply(fail(400, "category filter is invalid"));
          }
          const limitRaw = Number(url.searchParams.get("limit") ?? 100);
          const limit = Number.isInteger(limitRaw)
            ? Math.max(1, Math.min(100, limitRaw)) : 100;
          try {
            const { results } = await env.DB.prepare(
              `SELECT id, category, severity, action, actor_id, target_type,
                      target_id, detail, created_at
               FROM security_events
               WHERE (? IS NULL OR severity = ?)
                 AND (? IS NULL OR category = ?)
               ORDER BY created_at DESC LIMIT ?`,
            ).bind(severity, severity, category, category, limit).all();
            return reply(json({ ok: true, events: results }));
          } catch { // pre-0015: report empty, never 500 the admin panel
            return reply(json({ ok: true, events: [], unavailable: ["security_events"] }));
          }
        }

        if (path === "/api/admin/security/risk" && req.method === "GET") {
          const unavailable: string[] = [];
          let events: { severity: string; created_at: string }[] = [];
          try {
            const { results } = await env.DB.prepare(
              `SELECT severity, created_at FROM security_events
               WHERE created_at > datetime('now', '-30 days')
               ORDER BY created_at DESC LIMIT 500`,
            ).all<{ severity: string; created_at: string }>();
            events = results;
          } catch { unavailable.push("security_events"); }
          let blockedCodeScans = 0;
          try {
            const row = await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM code_scans
               WHERE ok = 0 AND created_at > datetime('now', '-7 days')`,
            ).first<{ n: number }>();
            blockedCodeScans = row?.n ?? 0;
          } catch { unavailable.push("code_scans"); }
          let openFraudFlags = 0;
          try {
            const row = await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM economy_fraud_flags WHERE status = 'open'`,
            ).first<{ n: number }>();
            openFraudFlags = row?.n ?? 0;
          } catch { unavailable.push("economy_fraud_flags"); }
          // Phase 10: GV liability (wallet balances) vs immutable ledger.
          let reconciliation: ReturnType<typeof reconcileTotals> | null = null;
          try {
            const row = await env.DB.prepare(
              `SELECT (SELECT COALESCE(SUM(balance), 0) FROM gv_wallets) AS wallets,
                      (SELECT COALESCE(SUM(amount), 0) FROM gv_coin_ledger) AS ledger`,
            ).first<{ wallets: number; ledger: number }>();
            reconciliation = reconcileTotals(row?.ledger ?? 0, row?.wallets ?? 0);
          } catch { unavailable.push("gv_reconciliation"); }
          const risk = scoreSecurityRisk({ events, blockedCodeScans,
            openFraudFlags, ledgerMismatch: reconciliation ? !reconciliation.ok : false });
          return reply(json({ ok: true, risk, blockedCodeScans,
            openFraudFlags, reconciliation, unavailable }));
        }

        if (path === "/api/admin/security/retention" && req.method === "GET") {
          const plan = buildRetentionPlan();
          return reply(json({ ok: true, dryRun: true,
            statements: plan.statements.map(({ table, retainDays, cutoff, reason }) =>
              ({ table, retainDays, cutoff, reason })),
            protectedTables: plan.protectedTables }));
        }

        if (path === "/api/admin/security/retention" && req.method === "POST") {
          const b = await body(req);
          // Deleting rows needs an explicit, exact confirmation; anything
          // else is a dry run. Economy ledgers are never in the plan.
          if (b.confirm !== "DELETE_EXPIRED") {
            const plan = buildRetentionPlan();
            return reply(json({ ok: true, dryRun: true,
              hint: "POST { confirm: 'DELETE_EXPIRED' } to execute",
              statements: plan.statements.map(({ table, retainDays, cutoff }) =>
                ({ table, retainDays, cutoff })),
              protectedTables: plan.protectedTables }));
          }
          const plan = buildRetentionPlan();
          const results: { table: string; cutoff: string; ok: boolean }[] = [];
          for (const st of plan.statements) {
            try {
              await env.DB.prepare(st.sql).bind(...st.params).run();
              results.push({ table: st.table, cutoff: st.cutoff, ok: true });
            } catch { // table not migrated yet: skip, report honestly
              results.push({ table: st.table, cutoff: st.cutoff, ok: false });
            }
          }
          await auditLog(env, admin.id, "admin.security.retention",
            "database", "retention",
            results.map((r) => `${r.table}:${r.ok ? "ok" : "skipped"}`).join(","))
            .catch(() => {});
          await recordSecurityEvent(env, { category: "admin",
            severity: "medium", action: "admin.security.retention",
            actorId: admin.id, targetType: "database", targetId: "retention",
            detail: results.filter((r) => r.ok).map((r) => r.table).join(",") });
          return reply(json({ ok: true, dryRun: false, results,
            protectedTables: plan.protectedTables }));
        }
      }


      // ---- Proximity voice: signaling mailbox + presence ----------------
      if (path === "/api/voice/signal" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        const roomId = voiceRoomId(b.roomId);
        if (!isId(b.gameId) || !isId(b.toUser) || roomId === null) {
          return reply(fail(400, "gameId, toUser and a valid roomId are required"));
        }
        if (b.toUser === user.id) return reply(fail(400, "Cannot signal yourself"));
        if (!(VOICE_SIGNAL_TYPES as readonly string[]).includes(String(b.type))) {
          return reply(fail(400, "type must be offer, answer or ice"));
        }
        const payload = JSON.stringify(b.payload ?? null);
        if (payload === "null" || new TextEncoder().encode(payload).length > MAX_VOICE_PAYLOAD_BYTES) {
          return reply(fail(413, "Voice signal payload missing or over 16KB"));
        }
        if (!await publishedGame(env, b.gameId)) {
          return reply(fail(404, "Published game not found"));
        }
        // Lobby-scoped voice: only players currently in the same lobby
        // (fresh presence heartbeat) may signal each other.
        if (!await inVoiceLobby(env, b.gameId, roomId, user.id)
            || !await inVoiceLobby(env, b.gameId, roomId, b.toUser)) {
          return reply(fail(403, "Voice is lobby-only: both players must be in the same lobby"));
        }
        const recent = await env.DB.prepare(
          `SELECT COUNT(*) AS n FROM voice_signals
           WHERE from_user = ? AND created_at > datetime('now', '-1 minute')`,
        ).bind(user.id).first<{ n: number }>();
        if ((recent?.n ?? 0) >= VOICE_SIGNAL_RATE_PER_MIN) {
          return reply(fail(429, "Too many voice signals. Slow down."));
        }
        const id = newId();
        await env.DB.prepare(
          `INSERT INTO voice_signals (id, game_id, room_id, from_user, to_user, type, payload)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).bind(id, b.gameId, roomId, user.id, b.toUser, b.type, payload).run();
        return reply(json({ ok: true, id }, 201));
      }

      if (path === "/api/voice/signal" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const gameId = url.searchParams.get("gameId") ?? "";
        const roomId = voiceRoomId(url.searchParams.get("roomId"));
        if (!isId(gameId) || roomId === null) {
          return reply(fail(400, "gameId and a valid roomId are required"));
        }
        await voiceCleanup(env);
        if (!await inVoiceLobby(env, gameId, roomId, user.id)) {
          return reply(fail(403, "Voice is lobby-only: join the lobby first"));
        }
        const { results } = await env.DB.prepare(
          `SELECT id, from_user, type, payload, created_at FROM voice_signals
           WHERE to_user = ? AND game_id = ? AND room_id = ?
             AND created_at > datetime('now', '-2 minutes')
           ORDER BY created_at ASC LIMIT 50`,
        ).bind(user.id, gameId, roomId).all<any>();
        // Delivered = deleted: each signal is handed out exactly once.
        if (results.length) {
          await env.DB.batch(results.map((r: any) =>
            env.DB.prepare("DELETE FROM voice_signals WHERE id = ?").bind(r.id)));
        }
        return reply(json({ ok: true, signals: results.map((r: any) => ({
          id: r.id, fromUser: r.from_user, type: r.type,
          payload: JSON.parse(r.payload), createdAt: r.created_at,
        })) }));
      }

      if (path === "/api/voice/presence" && req.method === "POST") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const b = await body(req);
        const roomId = voiceRoomId(b.roomId);
        if (!isId(b.gameId) || roomId === null
            || !isNum(b.x) || !isNum(b.y) || !isNum(b.z)
            || !bounded(b.x, 100000) || !bounded(b.y, 100000) || !bounded(b.z, 100000)) {
          return reply(fail(400, "gameId, roomId and finite x/y/z are required"));
        }
        if (!await publishedGame(env, b.gameId)) {
          return reply(fail(404, "Published game not found"));
        }
        await env.DB.prepare(
          `INSERT INTO voice_presence (game_id, room_id, user_id, x, y, z, muted, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
           ON CONFLICT(game_id, room_id, user_id) DO UPDATE SET
             x = excluded.x, y = excluded.y, z = excluded.z,
             muted = excluded.muted, updated_at = datetime('now')`,
        ).bind(b.gameId, roomId, user.id, b.x, b.y, b.z, b.muted === false ? 0 : 1).run();
        return reply(json({ ok: true }));
      }

      if (path === "/api/voice/presence" && req.method === "GET") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const gameId = url.searchParams.get("gameId") ?? "";
        const roomId = voiceRoomId(url.searchParams.get("roomId"));
        if (!isId(gameId) || roomId === null) {
          return reply(fail(400, "gameId and a valid roomId are required"));
        }
        await voiceCleanup(env);
        const me = await env.DB.prepare(
          `SELECT x, y, z FROM voice_presence
           WHERE game_id = ? AND room_id = ? AND user_id = ?`,
        ).bind(gameId, roomId, user.id).first<{ x: number; y: number; z: number }>();
        if (!me) return reply(json({ ok: true, nearby: [], needPresence: true }));
        const { results } = await env.DB.prepare(
          `SELECT p.user_id, u.username, p.x, p.y, p.z, p.muted
           FROM voice_presence p JOIN users u ON u.id = p.user_id
           WHERE p.game_id = ? AND p.room_id = ? AND p.user_id != ?
             AND p.updated_at > datetime('now', '-${VOICE_PRESENCE_STALE_SEC} seconds')
           LIMIT 200`,
        ).bind(gameId, roomId, user.id).all<any>();
        const nearby = results
          .map((r: any) => {
            const distance = Math.hypot(r.x - me.x, r.y - me.y, r.z - me.z);
            return { userId: r.user_id, username: r.username,
              x: r.x, y: r.y, z: r.z, muted: r.muted === 1,
              distance: Math.round(distance * 100) / 100,
              volume: proximityVolume(distance),
              band: voiceVolumeBand(distance),
              // Client keeps its own subscribed set for true hysteresis;
              // this is the subscribe-side hint (inside 18u).
              inRange: shouldSubscribeVoice(distance, false) };
          })
          .filter((n: any) => n.distance <= PLATFORM.voiceUnsubscribeDistance)
          .sort((a: any, b2: any) => a.distance - b2.distance)
          .slice(0, PLATFORM.maxPlayersPerRoom - 1);
        return reply(json({ ok: true, nearby }));
      }

      if (path === "/api/voice/presence" && req.method === "DELETE") {
        const user = await currentUser(req, env);
        if (!user) return reply(fail(401, "Not signed in"));
        const gameId = url.searchParams.get("gameId") ?? "";
        const roomId = voiceRoomId(url.searchParams.get("roomId"));
        if (!isId(gameId) || roomId === null) {
          return reply(fail(400, "gameId and a valid roomId are required"));
        }
        await env.DB.batch([
          env.DB.prepare(
            "DELETE FROM voice_presence WHERE game_id = ? AND room_id = ? AND user_id = ?",
          ).bind(gameId, roomId, user.id),
          env.DB.prepare(
            "DELETE FROM voice_signals WHERE game_id = ? AND room_id = ? AND (from_user = ? OR to_user = ?)",
          ).bind(gameId, roomId, user.id, user.id),
        ]);
        return reply(json({ ok: true }));
      }

      return reply(fail(404, "Not found"));
    } catch (e) {
      console.error(e);
      return reply(fail(500, "Internal error"));
    }
  },
};
