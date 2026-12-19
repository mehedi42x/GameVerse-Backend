/**
 * Developer .gv upload audit archive synthesis.
 *
 * A public developer .gv upload is NOT live on upload (unlike the
 * admin direct lane in admin-gv.ts): the version lands in_review and
 * must pass the source auditor + admin approval publish gate. The
 * auditor workflow consumes a source archive (zip/tar), so the Worker
 * decodes the .gv it just verified and synthesises a ZIP containing
 * exactly what will be published — stored manifest, normalised entry
 * scene, and the C/C++/visual logic source when the scene carries
 * one — plus an AUDIT-README.txt tying the archive back to the
 * original package bytes (sha256 / format / asset count / warnings).
 *
 * The ZIP writer is deliberately minimal: stored (no compression),
 * CRC32, fixed 1980-01-01 DOS timestamp so the archive bytes are
 * deterministic for identical inputs. No dependency, no zip-bomb
 * surface: entry names are fixed literals chosen here, never taken
 * from the uploaded package.
 */

export interface ZipEntry {
  name: string;
  data: Uint8Array;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

/** Standard ZIP/PNG CRC-32 (IEEE, reflected). */
export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Build a stored-method ZIP archive. Entry names must be plain
 * relative paths (validated here so a future caller cannot smuggle
 * `../` or absolute names into an audit archive). Throws on names /
 * sizes a plain (non-ZIP64) archive cannot represent; callers treat
 * that as a failed audit-archive build and fail closed.
 */
export function buildStoredZip(entries: ZipEntry[]): Uint8Array {
  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  // Fixed DOS date/time: 1980-01-01 00:00:00 (deterministic bytes).
  const dosTime = 0;
  const dosDate = (0 << 9) | (1 << 5) | 1;
  for (const entry of entries) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(entry.name)
        || entry.name.includes("..") || entry.name.endsWith("/")) {
      throw new Error(`Invalid zip entry name: ${entry.name}`);
    }
    if (entry.data.length > 0xffffffff) {
      throw new Error(`Zip entry too large: ${entry.name}`);
    }
    const nameBytes = encoder.encode(entry.name);
    const crc = crc32(entry.data);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true); // local file header
    local.setUint16(4, 20, true); // version needed
    local.setUint16(6, 0x0800, true); // UTF-8 filename flag
    local.setUint16(8, 0, true); // method: stored
    local.setUint16(10, dosTime, true);
    local.setUint16(12, dosDate, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, entry.data.length, true); // compressed size
    local.setUint32(22, entry.data.length, true); // uncompressed size
    local.setUint16(26, nameBytes.length, true);
    local.setUint16(28, 0, true); // extra length
    chunks.push(new Uint8Array(local.buffer), nameBytes, entry.data);

    const dir = new DataView(new ArrayBuffer(46));
    dir.setUint32(0, 0x02014b50, true); // central directory header
    dir.setUint16(4, 20, true); // version made by
    dir.setUint16(6, 20, true); // version needed
    dir.setUint16(8, 0x0800, true);
    dir.setUint16(10, 0, true); // stored
    dir.setUint16(12, dosTime, true);
    dir.setUint16(14, dosDate, true);
    dir.setUint32(16, crc, true);
    dir.setUint32(20, entry.data.length, true);
    dir.setUint32(24, entry.data.length, true);
    dir.setUint16(28, nameBytes.length, true);
    // extra/comment/disk/attrs stay 0.
    dir.setUint32(42, offset, true); // local header offset
    central.push(new Uint8Array(dir.buffer), nameBytes);

    offset += 30 + nameBytes.length + entry.data.length;
    if (offset > 0xffffffff) throw new Error("Zip archive too large");
  }
  const centralSize = central.reduce((n, c) => n + c.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); // end of central directory
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, centralSize, true);
  end.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(end.buffer)];
  const out = new Uint8Array(all.reduce((n, c) => n + c.length, 0));
  let pos = 0;
  for (const chunk of all) {
    out.set(chunk, pos);
    pos += chunk.length;
  }
  return out;
}

export interface DeveloperGvAuditInput {
  /** The exact manifest object stored on the in_review version row. */
  manifest: Record<string, unknown>;
  /** Normalised scene JSON text stored on the version row. */
  sceneJson: string;
  /** SHA-256 hex of the original uploaded .gv bytes. */
  packageSha256: string;
  /** 2 = native binary .gv, 1 = v1 JSON container, 0 = bare scene. */
  formatVersion: number;
  assetCount: number;
  warnings: string[];
  /** Package-declared server scripts extracted from the scene. The
   * stored scene is stripped of them, so their source rides the audit
   * archive explicitly — the auditor must see exactly the server code
   * that will execute. */
  serverScripts?: { name: string; language: string; source: string }[];
}

/**
 * Synthesise the auditor source archive for a developer .gv upload:
 * manifest.json + scene.json + logic source (when the scene carries
 * clogic.source) + AUDIT-README.txt. The logic filename follows the
 * declared language so the auditor's C/C++ tools see a real source
 * file: logic.c / logic.cpp / visual.json.
 */
export function buildDeveloperGvAuditZip(
  input: DeveloperGvAuditInput,
): Uint8Array {
  const encoder = new TextEncoder();
  let scene: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(input.sceneJson);
    if (typeof parsed === "object" && parsed !== null
        && !Array.isArray(parsed)) {
      scene = parsed as Record<string, unknown>;
    }
  } catch { /* sceneJson is server-normalised; README still builds */ }
  const clogic = (typeof scene.clogic === "object" && scene.clogic !== null
    && !Array.isArray(scene.clogic))
    ? scene.clogic as Record<string, unknown> : null;
  const entries: ZipEntry[] = [
    { name: "manifest.json",
      data: encoder.encode(JSON.stringify(input.manifest, null, 2) + "\n") },
    { name: "scene.json", data: encoder.encode(input.sceneJson + "\n") },
  ];
  let logicName: string | null = null;
  if (clogic && clogic.source !== undefined && clogic.source !== null
      && clogic.source !== "") {
    const language = clogic.language === "cpp" ? "cpp"
      : clogic.language === "visual" ? "visual" : "c";
    logicName = language === "cpp" ? "logic.cpp"
      : language === "visual" ? "visual.json" : "logic.c";
    const source = typeof clogic.source === "string"
      ? clogic.source : JSON.stringify(clogic.source, null, 2);
    entries.push({ name: logicName, data: encoder.encode(source + "\n") });
  }
  const serverScriptNames: string[] = [];
  for (const script of input.serverScripts ?? []) {
    const ext = script.language === "cpp" ? "cpp"
      : script.language === "visual" ? "json" : "c";
    const entryName = `server-scripts/${script.name}.${ext}`;
    serverScriptNames.push(entryName);
    entries.push({ name: entryName,
      data: encoder.encode(script.source + "\n") });
  }
  const readme = [
    "GameVerse developer .gv upload — decoded audit source",
    "",
    "This archive was synthesised by the GameVerse backend from a",
    "developer-uploaded .gv package so the source auditor can inspect",
    "exactly what would be published. The uploaded version is",
    "in_review (not live): it still needs an auditor PASS bound to",
    "the version + content hash, then admin approval, before publish.",
    "",
    `packageSha256: ${input.packageSha256}`,
    `formatVersion: ${input.formatVersion}`,
    `assetCount: ${input.assetCount}`,
    `logicSource: ${logicName ?? "(none — scene carries no clogic.source)"}`,
    `serverScripts: ${serverScriptNames.length
      ? serverScriptNames.join(", ")
      : "(none — scene declares no serverScripts)"}`,
    "contents: manifest.json (stored manifest), scene.json"
      + " (normalised entry scene)"
      + (logicName ? `, ${logicName} (game logic source)` : "")
      + (serverScriptNames.length
        ? `, ${serverScriptNames.join(", ")} (server script source, `
          + "executed server-side only, stripped from the client package)"
        : "")
      + ", AUDIT-README.txt",
    "",
    "Package parse warnings:",
    ...(input.warnings.length
      ? input.warnings.map((w) => `- ${w}`) : ["- (none)"]),
    "",
  ].join("\n");
  entries.push({ name: "AUDIT-README.txt", data: encoder.encode(readme) });
  return buildStoredZip(entries);
}
