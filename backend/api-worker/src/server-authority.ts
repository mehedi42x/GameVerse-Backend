/**
 * GameVerse server-authoritative foundation (original implementation).
 *
 * One `ServerAuthority` instance owns the authoritative simulation state of
 * one room (one Durable Object): a DataModel-like instance tree that only
 * server code can mutate, generic RemoteEvent/RemoteFunction channels with
 * declared argument schemas, replication diffs derived from a change
 * journal, and a strict split between server-only declarations (never
 * serialised to a client) and client-visible declarations.
 *
 * `DataStoreService` is the persistent key-value logic (session locks,
 * optimistic-concurrency updates) over an injected storage adapter, so the
 * same logic runs on D1 in production and on an in-memory map in tests.
 * It is server-only by construction: no client message type reaches it.
 *
 * Nothing here knows any game concept. Games declare nodes, remotes and
 * stores; the platform validates shape, audience and rate, and replicates.
 */

export type JsonValue =
  | null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

export class AuthorityError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const MAX_JSON_DEPTH = 32;
const MAX_JSON_NODES = 10_000;
const MAX_JSON_STRING = 65_536;

/** Deep-clone a value, rejecting anything that is not bounded plain JSON. */
export function cloneJson(value: unknown, what = "value"): JsonValue {
  let nodes = 0;
  const walk = (v: unknown, depth: number): JsonValue => {
    if (++nodes > MAX_JSON_NODES) {
      throw new AuthorityError("value_too_large", `${what} exceeds ${MAX_JSON_NODES} nodes`);
    }
    if (depth > MAX_JSON_DEPTH) {
      throw new AuthorityError("value_too_deep", `${what} exceeds depth ${MAX_JSON_DEPTH}`);
    }
    if (v === null || typeof v === "boolean") return v;
    if (typeof v === "number") {
      if (!Number.isFinite(v)) throw new AuthorityError("invalid_value", `${what} must be finite`);
      return v;
    }
    if (typeof v === "string") {
      if (v.length > MAX_JSON_STRING) {
        throw new AuthorityError("value_too_large", `${what} string too long`);
      }
      return v;
    }
    if (Array.isArray(v)) return v.map((item) => walk(item, depth + 1));
    if (typeof v === "object") {
      const out: { [key: string]: JsonValue } = {};
      for (const [k, item] of Object.entries(v as Record<string, unknown>)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") {
          throw new AuthorityError("invalid_value", `${what} has forbidden key ${k}`);
        }
        out[k] = walk(item, depth + 1);
      }
      return out;
    }
    throw new AuthorityError("invalid_value", `${what} is not JSON data`);
  };
  return walk(value, 0);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/* ------------------------------------------------------------------ */
/* Server / client declaration separation                              */
/* ------------------------------------------------------------------ */

/**
 * Keys that mark a declaration subtree as server-only at any depth.
 * A node/object is also server-only when it declares
 * `context: "server"`, `visibility: "serverOnly"` or `serverOnly: true`.
 */
const SERVER_ONLY_KEYS = new Set([
  "server", "serverOnly", "serverScripts", "serverScriptService", "serverStorage",
]);

function isServerMarked(v: Record<string, unknown>): boolean {
  return v.context === "server" || v.visibility === "serverOnly" || v.serverOnly === true;
}

/** Tolerant clone for declarations: drops non-JSON and server-only parts. */
function clientClean(value: unknown, depth = 0): JsonValue | undefined {
  if (depth > MAX_JSON_DEPTH) return undefined;
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value === "string") return value.slice(0, MAX_JSON_STRING);
  if (Array.isArray(value)) {
    const out: JsonValue[] = [];
    for (const item of value) {
      if (isRecord(item) && isServerMarked(item)) continue;
      const clean = clientClean(item, depth + 1);
      if (clean !== undefined) out.push(clean);
    }
    return out;
  }
  if (isRecord(value)) {
    if (isServerMarked(value)) return undefined;
    const out: { [key: string]: JsonValue } = {};
    for (const [k, item] of Object.entries(value)) {
      if (SERVER_ONLY_KEYS.has(k)) continue;
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      const clean = clientClean(item, depth + 1);
      if (clean !== undefined) out[k] = clean;
    }
    return out;
  }
  return undefined;
}

export interface PartitionedDeclarations {
  /** Everything, for server code only. Never send this to a client. */
  server: Record<string, JsonValue>;
  /** Safe to serialise to any client. */
  client: Record<string, JsonValue>;
}

/**
 * Split package declarations into server and client views. Top-level
 * `shared` and `client` blocks are merged into the client view (client
 * wins); `server` and every server-marked subtree exist only server-side.
 */
export function partitionDeclarations(input: unknown): PartitionedDeclarations {
  const root = isRecord(input) ? input : {};
  const server = (clientCleanAll(root) ?? {}) as Record<string, JsonValue>;
  const client: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(root)) {
    if (SERVER_ONLY_KEYS.has(k) || k === "shared" || k === "client") continue;
    const clean = clientClean(v);
    if (clean !== undefined) client[k] = clean;
  }
  for (const block of ["shared", "client"] as const) {
    if (!isRecord(root[block])) continue;
    const clean = clientClean(root[block]);
    if (isRecord(clean)) Object.assign(client, clean);
  }
  return { server, client };
}

/** Tolerant clone keeping server parts (server view). */
function clientCleanAll(value: unknown, depth = 0): JsonValue | undefined {
  if (depth > MAX_JSON_DEPTH) return undefined;
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value === "string") return value.slice(0, MAX_JSON_STRING);
  if (Array.isArray(value)) {
    const out: JsonValue[] = [];
    for (const item of value) {
      const clean = clientCleanAll(item, depth + 1);
      if (clean !== undefined) out.push(clean);
    }
    return out;
  }
  if (isRecord(value)) {
    const out: { [key: string]: JsonValue } = {};
    for (const [k, item] of Object.entries(value)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      const clean = clientCleanAll(item, depth + 1);
      if (clean !== undefined) out[k] = clean;
    }
    return out;
  }
  return undefined;
}

/* ------------------------------------------------------------------ */
/* Remote argument schemas                                             */
/* ------------------------------------------------------------------ */

export type ArgSchema =
  | "string" | "number" | "integer" | "boolean" | "null" | "anyJson"
  | { type: "string"; maxLength?: number; pattern?: string }
  | { type: "number" | "integer"; min?: number; max?: number }
  | { type: "enum"; values: readonly (string | number | boolean)[] }
  | { type: "vec3"; maxAbs?: number }
  | { type: "array"; items: ArgSchema; maxItems?: number }
  | {
      type: "object";
      fields: Record<string, ArgSchema>;
      required?: readonly string[];
      /** Default false: undeclared fields are rejected, never passed on. */
      additional?: boolean;
    };

function validateValue(schema: ArgSchema, value: unknown, at: string): string | null {
  const s = (typeof schema === "string"
    ? { type: schema }
    : schema) as { type: string } & Record<string, unknown>;
  if (schema === "anyJson") {
    try { cloneJson(value, at); return null; } catch (e) { return (e as Error).message; }
  }
  switch (s.type) {
    case "string": {
      if (typeof value !== "string") return `${at} must be a string`;
      const max = (s.maxLength as number | undefined) ?? 1024;
      if (value.length > max) return `${at} exceeds ${max} characters`;
      const pattern = s.pattern as string | undefined;
      if (pattern && !(new RegExp(pattern)).test(value)) return `${at} has invalid format`;
      return null;
    }
    case "number":
    case "integer": {
      if (typeof value !== "number" || !Number.isFinite(value)) return `${at} must be a finite number`;
      if (s.type === "integer" && !Number.isInteger(value)) return `${at} must be an integer`;
      const min = s.min as number | undefined;
      const max = s.max as number | undefined;
      if (min !== undefined && value < min) return `${at} is below ${min}`;
      if (max !== undefined && value > max) return `${at} is above ${max}`;
      return null;
    }
    case "boolean":
      return typeof value === "boolean" ? null : `${at} must be a boolean`;
    case "null":
      return value === null ? null : `${at} must be null`;
    case "enum":
      return (s.values as readonly unknown[]).includes(value)
        ? null : `${at} is not an allowed value`;
    case "vec3": {
      if (!isRecord(value)) return `${at} must be a vec3 object`;
      const maxAbs = (s.maxAbs as number | undefined) ?? 100_000;
      for (const axis of ["x", "y", "z"]) {
        const n = value[axis];
        if (typeof n !== "number" || !Number.isFinite(n) || Math.abs(n) > maxAbs) {
          return `${at}.${axis} must be a finite number within ${maxAbs}`;
        }
      }
      return Object.keys(value).length === 3 ? null : `${at} must have exactly x, y, z`;
    }
    case "array": {
      if (!Array.isArray(value)) return `${at} must be an array`;
      const max = (s.maxItems as number | undefined) ?? 64;
      if (value.length > max) return `${at} exceeds ${max} items`;
      for (let i = 0; i < value.length; i++) {
        const err = validateValue(s.items as ArgSchema, value[i], `${at}[${i}]`);
        if (err) return err;
      }
      return null;
    }
    case "object": {
      if (!isRecord(value)) return `${at} must be an object`;
      const obj = s as unknown as Extract<ArgSchema, { type: "object" }>;
      for (const key of obj.required ?? Object.keys(obj.fields)) {
        if (!(key in value)) return `${at}.${key} is required`;
      }
      for (const [key, item] of Object.entries(value)) {
        const field = obj.fields[key];
        if (!field) {
          if (!obj.additional) return `${at}.${key} is not a declared field`;
          try { cloneJson(item, `${at}.${key}`); } catch (e) { return (e as Error).message; }
          continue;
        }
        const err = validateValue(field, item, `${at}.${key}`);
        if (err) return err;
      }
      return null;
    }
    default:
      return `${at} has unknown schema type ${s.type}`;
  }
}

/** Validate a positional argument list against declared schemas. */
export function validateArgs(
  schemas: readonly ArgSchema[], args: unknown,
): { ok: true; args: JsonValue[] } | { ok: false; error: string } {
  if (!Array.isArray(args)) return { ok: false, error: "args must be an array" };
  if (args.length !== schemas.length) {
    return { ok: false, error: `expected ${schemas.length} args, got ${args.length}` };
  }
  for (let i = 0; i < schemas.length; i++) {
    const err = validateValue(schemas[i], args[i], `args[${i}]`);
    if (err) return { ok: false, error: err };
  }
  try {
    return { ok: true, args: args.map((a, i) => cloneJson(a, `args[${i}]`)) };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/* ------------------------------------------------------------------ */
/* Instance tree + replication                                         */
/* ------------------------------------------------------------------ */

export type Visibility = "replicated" | "serverOnly";

export interface InstanceNode {
  id: string;
  className: string;
  name: string;
  parentId: string | null;
  props: Record<string, JsonValue>;
  attributes: Record<string, JsonValue>;
  visibility: Visibility;
  /** When set, only this user ever receives the node (and its subtree). */
  ownerUserId: string | null;
}

export type ClientNode = Omit<InstanceNode, "visibility">;

type Audience =
  | { scope: "all" }
  | { scope: "none" }
  | { scope: "owner"; ownerUserId: string };

interface JournalEntry {
  rev: number;
  nodeId: string;
  before: Audience;
  after: Audience;
  node: ClientNode | null; // client view after the change (null = destroyed)
}

export interface ReplicationDiff {
  revision: number;
  upserts: ClientNode[];
  removes: string[];
  /** True when the journal no longer reaches back; send a full snapshot. */
  resyncRequired: boolean;
}

export interface RemoteContext {
  userId: string;
  authority: ServerAuthority;
  nowMs: number;
}

export type RemoteResult =
  | { ok: true; value: JsonValue }
  | { ok: false; code: string; error: string };

interface RemoteDef {
  kind: "event" | "function";
  args: readonly ArgSchema[];
  result?: ArgSchema;
  maxCalls: number;
  windowMs: number;
  handler: (ctx: RemoteContext, ...args: JsonValue[]) => unknown;
}

const NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_:\-.]{0,127}$/;

export interface ServerAuthorityOptions {
  gameId: string;
  roomId: string;
  declarations?: unknown;
  /** Server -> one client delivery, injected by the room transport. */
  sendToClient?: (userId: string, envelope: Record<string, JsonValue>) => void;
  maxNodes?: number;
  journalCap?: number;
}

export class ServerAuthority {
  readonly gameId: string;
  readonly roomId: string;
  private nodes = new Map<string, InstanceNode>();
  private journal: JournalEntry[] = [];
  private remotes = new Map<string, RemoteDef>();
  private rate = new Map<string, number[]>();
  private syncedRev = new Map<string, number>();
  private declarations: PartitionedDeclarations;
  private sendToClient?: ServerAuthorityOptions["sendToClient"];
  private maxNodes: number;
  private journalCap: number;
  private seq = 0;
  revision = 0;

  constructor(options: ServerAuthorityOptions) {
    this.gameId = options.gameId;
    this.roomId = options.roomId;
    this.declarations = partitionDeclarations(options.declarations ?? {});
    this.sendToClient = options.sendToClient;
    this.maxNodes = options.maxNodes ?? 20_000;
    this.journalCap = options.journalCap ?? 5_000;
    // Fixed service roots. ServerStorage/ServerScriptService are
    // serverOnly, so anything parented under them can never replicate.
    this.seed("root", "DataModel", "Game", null, "replicated");
    this.seed("workspace", "Workspace", "Workspace", "root", "replicated");
    this.seed("players", "Players", "Players", "root", "replicated");
    this.seed("replicated-storage", "ReplicatedStorage", "ReplicatedStorage", "root", "replicated");
    this.seed("server-storage", "ServerStorage", "ServerStorage", "root", "serverOnly");
    this.seed("server-script-service", "ServerScriptService", "ServerScriptService", "root", "serverOnly");
  }

  private seed(
    id: string, className: string, name: string,
    parentId: string | null, visibility: Visibility,
  ): void {
    this.nodes.set(id, {
      id, className, name, parentId, props: {}, attributes: {},
      visibility, ownerUserId: null,
    });
  }

  /* Declarations ---------------------------------------------------- */

  /** Client-safe declarations. Safe to serialise to any client. */
  clientDeclarations(): Record<string, JsonValue> {
    return cloneJson(this.declarations.client) as Record<string, JsonValue>;
  }

  /** Full declarations including server scripts/rules. Server code only. */
  serverDeclarations(): Record<string, JsonValue> {
    return cloneJson(this.declarations.server) as Record<string, JsonValue>;
  }

  /* Tree reads (server) ---------------------------------------------- */

  getNode(id: string): InstanceNode | null {
    const n = this.nodes.get(id);
    return n ? { ...n, props: { ...n.props }, attributes: { ...n.attributes } } : null;
  }

  childrenOf(parentId: string): InstanceNode[] {
    return [...this.nodes.values()].filter((n) => n.parentId === parentId)
      .map((n) => this.getNode(n.id)!);
  }

  descendantsOf(id: string): InstanceNode[] {
    const out: InstanceNode[] = [];
    const walk = (parentId: string) => {
      for (const n of this.nodes.values()) {
        if (n.parentId === parentId) { out.push(this.getNode(n.id)!); walk(n.id); }
      }
    };
    walk(id);
    return out;
  }

  findChild(parentId: string, name: string): InstanceNode | null {
    for (const n of this.nodes.values()) {
      if (n.parentId === parentId && n.name === name) return this.getNode(n.id);
    }
    return null;
  }

  get nodeCount(): number {
    return this.nodes.size;
  }

  /* Tree writes (server code only; no client path reaches these) ----- */

  createInstance(input: {
    className: string;
    name: string;
    parentId?: string;
    id?: string;
    props?: Record<string, unknown>;
    attributes?: Record<string, unknown>;
    visibility?: Visibility;
    ownerUserId?: string | null;
  }): InstanceNode {
    if (!NAME_RE.test(input.className)) {
      throw new AuthorityError("invalid_class", `bad className ${input.className}`);
    }
    if (typeof input.name !== "string" || input.name.length === 0 || input.name.length > 128) {
      throw new AuthorityError("invalid_name", "name must be 1-128 characters");
    }
    const parentId = input.parentId ?? "workspace";
    if (!this.nodes.has(parentId)) {
      throw new AuthorityError("unknown_parent", `no parent ${parentId}`);
    }
    if (this.nodes.size >= this.maxNodes) {
      throw new AuthorityError("node_cap", `room node cap ${this.maxNodes} reached`);
    }
    const id = input.id ?? `n${++this.seq}`;
    if (!ID_RE.test(id)) throw new AuthorityError("invalid_id", `bad id ${id}`);
    if (this.nodes.has(id)) throw new AuthorityError("duplicate_id", `id ${id} exists`);
    const node: InstanceNode = {
      id,
      className: input.className,
      name: input.name,
      parentId,
      props: cloneJson(input.props ?? {}, "props") as Record<string, JsonValue>,
      attributes: cloneJson(input.attributes ?? {}, "attributes") as Record<string, JsonValue>,
      visibility: input.visibility ?? "replicated",
      ownerUserId: input.ownerUserId ?? null,
    };
    this.nodes.set(id, node);
    this.record([{ nodeId: id, before: { scope: "none" } }]);
    return this.getNode(id)!;
  }

  setProperty(
    id: string, key: string, value: unknown,
    options: { replicate?: boolean } = {},
  ): void {
    const node = this.mustGet(id);
    if (!NAME_RE.test(key)) throw new AuthorityError("invalid_key", `bad key ${key}`);
    node.props[key] = cloneJson(value, `props.${key}`);
    // replicate:false keeps high-frequency server state (e.g. position,
    // already sent by the binary movement snapshot) out of the journal,
    // while a later full snapshot still carries the current value.
    if (options.replicate !== false) {
      this.record([{ nodeId: id, before: this.audienceOf(node) }]);
    }
  }

  setAttribute(id: string, key: string, value: unknown): void {
    const node = this.mustGet(id);
    if (!NAME_RE.test(key)) throw new AuthorityError("invalid_key", `bad key ${key}`);
    node.attributes[key] = cloneJson(value, `attributes.${key}`);
    this.record([{ nodeId: id, before: this.audienceOf(node) }]);
  }

  /** Move a subtree; audience changes journal as upsert/remove per client. */
  reparent(id: string, parentId: string): void {
    const node = this.mustGet(id);
    if (id === "root") throw new AuthorityError("invalid_move", "root cannot move");
    if (!this.nodes.has(parentId)) {
      throw new AuthorityError("unknown_parent", `no parent ${parentId}`);
    }
    for (let p: string | null = parentId; p !== null; p = this.nodes.get(p)?.parentId ?? null) {
      if (p === id) throw new AuthorityError("cycle", "cannot parent a node under itself");
    }
    const before = this.subtreeAudiences(id);
    node.parentId = parentId;
    this.record(before);
  }

  setVisibility(id: string, visibility: Visibility, ownerUserId?: string | null): void {
    const node = this.mustGet(id);
    const before = this.subtreeAudiences(id);
    node.visibility = visibility;
    if (ownerUserId !== undefined) node.ownerUserId = ownerUserId;
    this.record(before);
  }

  destroy(id: string): boolean {
    if (id === "root" || !this.nodes.has(id)) return false;
    const before = this.subtreeAudiences(id);
    for (const { nodeId } of before) this.nodes.delete(nodeId);
    this.record(before);
    return true;
  }

  /** Player presence node under Players; id is `player:<userId>`. */
  upsertPlayerNode(userId: string, props: Record<string, unknown>): InstanceNode {
    const id = `player:${userId}`;
    const existing = this.nodes.get(id);
    if (!existing) {
      return this.createInstance({
        id, className: "Player", name: String(props.username ?? userId),
        parentId: "players", props,
      });
    }
    for (const [k, v] of Object.entries(props)) this.setProperty(id, k, v);
    return this.getNode(id)!;
  }

  removePlayerNode(userId: string): boolean {
    return this.destroy(`player:${userId}`);
  }

  /* Replication ------------------------------------------------------- */

  private mustGet(id: string): InstanceNode {
    const n = this.nodes.get(id);
    if (!n) throw new AuthorityError("unknown_node", `no node ${id}`);
    return n;
  }

  private audienceOf(node: InstanceNode): Audience {
    let owner: string | null = null;
    for (let n: InstanceNode | undefined = node; n; n = n.parentId ? this.nodes.get(n.parentId) : undefined) {
      if (n.visibility === "serverOnly") return { scope: "none" };
      if (n.ownerUserId) {
        if (owner && owner !== n.ownerUserId) return { scope: "none" };
        owner = n.ownerUserId;
      }
    }
    return owner ? { scope: "owner", ownerUserId: owner } : { scope: "all" };
  }

  private subtreeAudiences(id: string): Array<{ nodeId: string; before: Audience }> {
    const out = [{ nodeId: id, before: this.audienceOf(this.mustGet(id)) }];
    for (const d of this.descendantsOf(id)) {
      out.push({ nodeId: d.id, before: this.audienceOf(this.mustGet(d.id)) });
    }
    return out;
  }

  private clientView(node: InstanceNode): ClientNode {
    const { visibility: _visibility, ...rest } = node;
    // Defence in depth: server-marked keys/values inside props/attributes
    // are stripped even on a replicated node. Cleaned per entry so a
    // `serverOnly` prop cannot blank the whole bag.
    const cleanBag = (bag: Record<string, JsonValue>): Record<string, JsonValue> => {
      const out: Record<string, JsonValue> = {};
      for (const [k, v] of Object.entries(bag)) {
        if (SERVER_ONLY_KEYS.has(k)) continue;
        const clean = clientClean(v);
        if (clean !== undefined) out[k] = clean;
      }
      return out;
    };
    return { ...rest, props: cleanBag(node.props), attributes: cleanBag(node.attributes) };
  }

  private record(changes: Array<{ nodeId: string; before: Audience }>): void {
    if (changes.length === 0) return;
    this.revision += 1;
    for (const { nodeId, before } of changes) {
      const node = this.nodes.get(nodeId);
      this.journal.push({
        rev: this.revision,
        nodeId,
        before,
        after: node ? this.audienceOf(node) : { scope: "none" },
        node: node ? this.clientView(node) : null,
      });
    }
    if (this.journal.length > this.journalCap) {
      this.journal.splice(0, this.journal.length - this.journalCap);
    }
  }

  private visibleTo(audience: Audience, userId: string): boolean {
    return audience.scope === "all"
      || (audience.scope === "owner" && audience.ownerUserId === userId);
  }

  /** Full client-visible tree for one user (join / resync). */
  snapshotFor(userId: string): { revision: number; nodes: ClientNode[] } {
    const nodes: ClientNode[] = [];
    for (const node of this.nodes.values()) {
      if (this.visibleTo(this.audienceOf(node), userId)) nodes.push(this.clientView(node));
    }
    return { revision: this.revision, nodes };
  }

  /**
   * Coalesced diff since `sinceRev` for one user: latest state per node,
   * removes for nodes that were visible then and are not visible now
   * (destroyed, hidden, moved under a server-only parent, re-owned).
   */
  diffSince(sinceRev: number, userId: string): ReplicationDiff {
    const oldest = this.journal.length ? this.journal[0].rev : this.revision + 1;
    if (sinceRev > this.revision || sinceRev < oldest - 1) {
      return { revision: this.revision, upserts: [], removes: [], resyncRequired: true };
    }
    const firstBefore = new Map<string, Audience>();
    const last = new Map<string, JournalEntry>();
    for (const entry of this.journal) {
      if (entry.rev <= sinceRev) continue;
      if (!firstBefore.has(entry.nodeId)) firstBefore.set(entry.nodeId, entry.before);
      last.set(entry.nodeId, entry);
    }
    const upserts: ClientNode[] = [];
    const removes: string[] = [];
    for (const [nodeId, entry] of last) {
      if (entry.node && this.visibleTo(entry.after, userId)) upserts.push(entry.node);
      else if (this.visibleTo(firstBefore.get(nodeId)!, userId)) removes.push(nodeId);
    }
    return { revision: this.revision, upserts, removes, resyncRequired: false };
  }

  /** Mark a client as synced at `rev` (after welcome snapshot is sent). */
  markSynced(userId: string, rev: number): void {
    this.syncedRev.set(userId, rev);
  }

  forgetClient(userId: string): void {
    this.syncedRev.delete(userId);
    for (const key of [...this.rate.keys()]) {
      if (key.startsWith(`${userId}\n`)) this.rate.delete(key);
    }
  }

  /**
   * Send each recipient only its own diff (or a resync snapshot) and
   * advance its synced revision. Returns how many envelopes were sent.
   */
  flushReplication(
    recipients: ReadonlyArray<{ userId: string; send: (text: string) => void }>,
  ): number {
    let sent = 0;
    for (const { userId, send } of recipients) {
      const since = this.syncedRev.get(userId);
      if (since === undefined || since === this.revision) continue;
      const diff = this.diffSince(since, userId);
      const envelope = diff.resyncRequired
        ? { type: "replication_snapshot", ...this.snapshotFor(userId) }
        : {
            type: "replication", revision: diff.revision,
            upserts: diff.upserts, removes: diff.removes,
          };
      if (diff.resyncRequired || diff.upserts.length || diff.removes.length) {
        try { send(JSON.stringify(envelope)); sent += 1; } catch { /* dead socket */ }
      }
      this.syncedRev.set(userId, this.revision);
    }
    return sent;
  }

  /* Remotes ----------------------------------------------------------- */

  registerRemoteEvent(
    name: string,
    def: {
      args?: readonly ArgSchema[];
      maxCalls?: number;
      windowMs?: number;
      handler: RemoteDef["handler"];
    },
  ): void {
    this.register(name, "event", def);
  }

  registerRemoteFunction(
    name: string,
    def: {
      args?: readonly ArgSchema[];
      result?: ArgSchema;
      maxCalls?: number;
      windowMs?: number;
      handler: RemoteDef["handler"];
    },
  ): void {
    this.register(name, "function", def);
  }

  private register(
    name: string, kind: RemoteDef["kind"],
    def: { args?: readonly ArgSchema[]; result?: ArgSchema; maxCalls?: number; windowMs?: number; handler: RemoteDef["handler"] },
  ): void {
    if (!NAME_RE.test(name)) throw new AuthorityError("invalid_remote", `bad remote name ${name}`);
    if (this.remotes.has(name)) throw new AuthorityError("duplicate_remote", `remote ${name} exists`);
    this.remotes.set(name, {
      kind,
      args: def.args ?? [],
      result: def.result,
      maxCalls: def.maxCalls ?? (kind === "event" ? 60 : 30),
      windowMs: def.windowMs ?? 1000,
      handler: def.handler,
    });
  }

  hasRemote(name: string): boolean {
    return this.remotes.has(name);
  }

  private checkRate(userId: string, name: string, def: RemoteDef, nowMs: number): boolean {
    const key = `${userId}\n${name}`;
    const hits = (this.rate.get(key) ?? []).filter((t) => nowMs - t < def.windowMs);
    if (hits.length >= def.maxCalls) { this.rate.set(key, hits); return false; }
    hits.push(nowMs);
    this.rate.set(key, hits);
    return true;
  }

  private async dispatch(
    userId: string, name: unknown, args: unknown,
    kind: RemoteDef["kind"], nowMs: number,
  ): Promise<RemoteResult> {
    if (typeof name !== "string" || !this.remotes.has(name)) {
      return { ok: false, code: "unknown_remote", error: "unknown remote" };
    }
    const def = this.remotes.get(name)!;
    if (def.kind !== kind) {
      return { ok: false, code: "wrong_kind", error: `${name} is a remote ${def.kind}` };
    }
    if (!this.checkRate(userId, name, def, nowMs)) {
      return { ok: false, code: "rate_limited", error: "too many calls" };
    }
    const checked = validateArgs(def.args, args ?? []);
    if (!checked.ok) return { ok: false, code: "invalid_args", error: checked.error };
    let raw: unknown;
    try {
      // Identity is the server-verified userId; handlers never see a
      // client-claimed identity because the protocol has no field for it.
      raw = await def.handler({ userId, authority: this, nowMs }, ...checked.args);
    } catch {
      // Handler errors are server bugs; never leak their text to clients.
      return { ok: false, code: "handler_error", error: "remote handler failed" };
    }
    if (kind === "event") return { ok: true, value: null };
    if (def.result) {
      const err = validateValue(def.result, raw, "result");
      if (err) return { ok: false, code: "invalid_result", error: err };
    }
    try {
      return { ok: true, value: cloneJson(raw ?? null, "result") };
    } catch (e) {
      return { ok: false, code: "invalid_result", error: (e as Error).message };
    }
  }

  /** Client -> server fire-and-forget. Validated, rate-limited, sanitised. */
  fireFromClient(
    userId: string, name: unknown, args: unknown, nowMs = Date.now(),
  ): Promise<RemoteResult> {
    return this.dispatch(userId, name, args, "event", nowMs);
  }

  /** Client -> server request/response. Result is schema-checked. */
  invokeFromClient(
    userId: string, name: unknown, args: unknown, nowMs = Date.now(),
  ): Promise<RemoteResult> {
    return this.dispatch(userId, name, args, "function", nowMs);
  }

  private serverFire(userIds: readonly string[], name: string, args: unknown[]): number {
    const def = this.remotes.get(name);
    if (!def || def.kind !== "event") {
      throw new AuthorityError("unknown_remote", `no remote event ${name}`);
    }
    const checked = validateArgs(def.args, args);
    if (!checked.ok) throw new AuthorityError("invalid_args", checked.error);
    if (!this.sendToClient) return 0;
    const envelope: Record<string, JsonValue> = {
      type: "remote_event", name, args: checked.args,
    };
    let sent = 0;
    for (const userId of userIds) {
      try { this.sendToClient(userId, envelope); sent += 1; } catch { /* dead socket */ }
    }
    return sent;
  }

  /** Server -> one client. Args are validated against the declaration. */
  fireClient(userId: string, name: string, ...args: unknown[]): number {
    return this.serverFire([userId], name, args);
  }

  /** Server -> every listed client except one. */
  fireAllExcept(userIds: readonly string[], exceptUserId: string, name: string, ...args: unknown[]): number {
    return this.serverFire(userIds.filter((u) => u !== exceptUserId), name, args);
  }

  /** Server -> every listed client. */
  fireAllClients(userIds: readonly string[], name: string, ...args: unknown[]): number {
    return this.serverFire(userIds, name, args);
  }
}

/* ------------------------------------------------------------------ */
/* DataStore: persistent key-value with session lock                   */
/* ------------------------------------------------------------------ */

export interface DataStoreRecord {
  value: JsonValue | null;
  version: number;
  lockOwner: string | null;
  lockToken: string | null;
  lockExpiresAt: number;
}

/**
 * Storage adapter. `write` is compare-and-swap on `expectedVersion`
 * (0 = record must not exist yet) and returns false on conflict.
 */
export interface DataStoreAdapter {
  read(store: string, key: string): Promise<DataStoreRecord | null>;
  write(store: string, key: string, record: DataStoreRecord, expectedVersion: number): Promise<boolean>;
}

export class MemoryDataStoreAdapter implements DataStoreAdapter {
  private data = new Map<string, DataStoreRecord>();
  async read(store: string, key: string): Promise<DataStoreRecord | null> {
    const r = this.data.get(`${store}\n${key}`);
    return r ? { ...r, value: r.value === null ? null : cloneJson(r.value) } : null;
  }
  async write(
    store: string, key: string, record: DataStoreRecord, expectedVersion: number,
  ): Promise<boolean> {
    const id = `${store}\n${key}`;
    const current = this.data.get(id);
    if ((current?.version ?? 0) !== expectedVersion) return false;
    this.data.set(id, { ...record });
    return true;
  }
}

/** Structural subset of the D1 API, so no Cloudflare types are needed. */
export interface D1Like {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      first<T>(): Promise<T | null>;
      run(): Promise<{ meta: { changes: number } }>;
    };
  };
}

/**
 * D1 adapter over `game_datastores` (migration 0023), namespaced by game
 * so one game's stores can never read another game's keys.
 */
export class D1DataStoreAdapter implements DataStoreAdapter {
  private db: D1Like;
  private gameId: string;
  constructor(db: D1Like, gameId: string) {
    this.db = db;
    this.gameId = gameId;
  }

  async read(store: string, key: string): Promise<DataStoreRecord | null> {
    const row = await this.db.prepare(
      "SELECT value_json, version, lock_owner, lock_token, lock_expires_at " +
      "FROM game_datastores WHERE game_id = ? AND store_name = ? AND key = ?",
    ).bind(this.gameId, store, key).first<{
      value_json: string | null; version: number;
      lock_owner: string | null; lock_token: string | null; lock_expires_at: number;
    }>();
    if (!row) return null;
    return {
      value: row.value_json === null ? null : JSON.parse(row.value_json) as JsonValue,
      version: row.version,
      lockOwner: row.lock_owner,
      lockToken: row.lock_token,
      lockExpiresAt: row.lock_expires_at,
    };
  }

  async write(
    store: string, key: string, record: DataStoreRecord, expectedVersion: number,
  ): Promise<boolean> {
    const valueJson = record.value === null ? null : JSON.stringify(record.value);
    if (expectedVersion === 0) {
      const res = await this.db.prepare(
        "INSERT INTO game_datastores " +
        "(game_id, store_name, key, value_json, version, lock_owner, lock_token, lock_expires_at, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now')) ON CONFLICT(game_id, store_name, key) DO NOTHING",
      ).bind(this.gameId, store, key, valueJson, record.version,
        record.lockOwner, record.lockToken, record.lockExpiresAt).run();
      return res.meta.changes === 1;
    }
    const res = await this.db.prepare(
      "UPDATE game_datastores SET value_json = ?, version = ?, lock_owner = ?, " +
      "lock_token = ?, lock_expires_at = ?, updated_at = datetime('now') " +
      "WHERE game_id = ? AND store_name = ? AND key = ? AND version = ?",
    ).bind(valueJson, record.version, record.lockOwner, record.lockToken,
      record.lockExpiresAt, this.gameId, store, key, expectedVersion).run();
    return res.meta.changes === 1;
  }
}

const STORE_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_:\-.]{0,127}$/;
const MAX_VALUE_BYTES = 256 * 1024;
const CAS_RETRIES = 5;

export interface LockResult {
  ok: boolean;
  token?: string;
  owner?: string;
  expiresAt?: number;
}

export class DataStore {
  private adapter: DataStoreAdapter;
  readonly name: string;
  private now: () => number;
  constructor(adapter: DataStoreAdapter, name: string, now: () => number) {
    this.adapter = adapter;
    this.name = name;
    this.now = now;
  }

  private checkKey(key: string): void {
    if (!STORE_KEY_RE.test(key)) {
      throw new AuthorityError("invalid_key", `bad datastore key ${key}`);
    }
  }

  private checkValue(value: unknown): JsonValue {
    const clean = cloneJson(value, "datastore value");
    if (JSON.stringify(clean).length > MAX_VALUE_BYTES) {
      throw new AuthorityError("value_too_large", `value exceeds ${MAX_VALUE_BYTES} bytes`);
    }
    return clean;
  }

  private lockActive(record: DataStoreRecord | null): boolean {
    return !!record?.lockToken && record.lockExpiresAt > this.now();
  }

  private guardWrite(record: DataStoreRecord | null, lockToken?: string): void {
    if (this.lockActive(record) && record!.lockToken !== lockToken) {
      throw new AuthorityError("locked", `key is session-locked by ${record!.lockOwner}`);
    }
    if (lockToken && record?.lockToken !== lockToken) {
      throw new AuthorityError("lock_lost", "session lock expired or was taken over");
    }
  }

  async get(key: string): Promise<JsonValue | null> {
    this.checkKey(key);
    const record = await this.adapter.read(this.name, key);
    return record?.value ?? null;
  }

  async set(key: string, value: unknown, options: { lockToken?: string } = {}): Promise<number> {
    this.checkKey(key);
    const clean = this.checkValue(value);
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      this.guardWrite(current, options.lockToken);
      const next: DataStoreRecord = {
        value: clean,
        version: (current?.version ?? 0) + 1,
        lockOwner: current?.lockOwner ?? null,
        lockToken: current?.lockToken ?? null,
        lockExpiresAt: current?.lockExpiresAt ?? 0,
      };
      if (await this.adapter.write(this.name, key, next, current?.version ?? 0)) {
        return next.version;
      }
    }
    throw new AuthorityError("conflict", "datastore write conflicted repeatedly");
  }

  /**
   * Read-transform-write with CAS retry. The transform receives a clone
   * of the current value (or null) and returns the new value; returning
   * undefined aborts without writing.
   */
  async update(
    key: string,
    transform: (current: JsonValue | null) => unknown,
    options: { lockToken?: string } = {},
  ): Promise<JsonValue | null> {
    this.checkKey(key);
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      this.guardWrite(current, options.lockToken);
      const produced = transform(
        current?.value === null || current === null ? null : cloneJson(current.value),
      );
      if (produced === undefined) return current?.value ?? null;
      const next: DataStoreRecord = {
        value: this.checkValue(produced),
        version: (current?.version ?? 0) + 1,
        lockOwner: current?.lockOwner ?? null,
        lockToken: current?.lockToken ?? null,
        lockExpiresAt: current?.lockExpiresAt ?? 0,
      };
      if (await this.adapter.write(this.name, key, next, current?.version ?? 0)) {
        return cloneJson(next.value);
      }
    }
    throw new AuthorityError("conflict", "datastore update conflicted repeatedly");
  }

  async increment(
    key: string, delta: number, options: { lockToken?: string } = {},
  ): Promise<number> {
    if (!Number.isFinite(delta)) throw new AuthorityError("invalid_value", "delta must be finite");
    const value = await this.update(key, (current) => {
      const base = typeof current === "number" ? current : 0;
      return base + delta;
    }, options);
    return value as number;
  }

  /** Tombstone delete: value becomes null, version/lock history is kept. */
  async remove(key: string, options: { lockToken?: string } = {}): Promise<void> {
    this.checkKey(key);
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      if (!current) return;
      this.guardWrite(current, options.lockToken);
      const next: DataStoreRecord = { ...current, value: null, version: current.version + 1 };
      if (await this.adapter.write(this.name, key, next, current.version)) return;
    }
    throw new AuthorityError("conflict", "datastore remove conflicted repeatedly");
  }

  /**
   * Acquire the session lock for one key (one live session may write it).
   * Re-acquiring as the same owner refreshes the lease with a new token.
   * An expired lease may be taken over — that is the crash-recovery path.
   */
  async acquireSessionLock(
    key: string, ownerSessionId: string, ttlMs = 30_000,
  ): Promise<LockResult> {
    this.checkKey(key);
    if (!ownerSessionId) throw new AuthorityError("invalid_owner", "owner session id required");
    const ttl = Math.max(1_000, Math.min(ttlMs, 10 * 60_000));
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      if (this.lockActive(current) && current!.lockOwner !== ownerSessionId) {
        return { ok: false, owner: current!.lockOwner!, expiresAt: current!.lockExpiresAt };
      }
      const token = crypto.randomUUID();
      const expiresAt = this.now() + ttl;
      const next: DataStoreRecord = {
        value: current?.value ?? null,
        version: (current?.version ?? 0) + 1,
        lockOwner: ownerSessionId,
        lockToken: token,
        lockExpiresAt: expiresAt,
      };
      if (await this.adapter.write(this.name, key, next, current?.version ?? 0)) {
        return { ok: true, token, owner: ownerSessionId, expiresAt };
      }
    }
    throw new AuthorityError("conflict", "datastore lock conflicted repeatedly");
  }

  /** Extend a held lease. False when the lock is no longer ours. */
  async heartbeatSessionLock(key: string, token: string, ttlMs = 30_000): Promise<boolean> {
    this.checkKey(key);
    const ttl = Math.max(1_000, Math.min(ttlMs, 10 * 60_000));
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      if (!current || current.lockToken !== token) return false;
      const next: DataStoreRecord = {
        ...current, version: current.version + 1, lockExpiresAt: this.now() + ttl,
      };
      if (await this.adapter.write(this.name, key, next, current.version)) return true;
    }
    return false;
  }

  /** Release a held lease. False when the lock is no longer ours. */
  async releaseSessionLock(key: string, token: string): Promise<boolean> {
    this.checkKey(key);
    for (let attempt = 0; attempt < CAS_RETRIES; attempt++) {
      const current = await this.adapter.read(this.name, key);
      if (!current || current.lockToken !== token) return false;
      const next: DataStoreRecord = {
        ...current, version: current.version + 1,
        lockOwner: null, lockToken: null, lockExpiresAt: 0,
      };
      if (await this.adapter.write(this.name, key, next, current.version)) return true;
    }
    return false;
  }
}

export class DataStoreService {
  private adapter: DataStoreAdapter;
  private options: { now?: () => number };
  constructor(adapter: DataStoreAdapter, options: { now?: () => number } = {}) {
    this.adapter = adapter;
    this.options = options;
  }

  store(name: string): DataStore {
    if (!STORE_KEY_RE.test(name)) {
      throw new AuthorityError("invalid_store", `bad datastore name ${name}`);
    }
    return new DataStore(this.adapter, name, this.options.now ?? Date.now);
  }
}
