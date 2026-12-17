import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { sha256Hex, normalizeAuditCallback } from "../src/index.ts";
import { hashToken } from "../src/auth.ts";

// Publishing gate (migration 0022): PASS audit bound to version + admin
// approval before a never-published version goes live.

test("verdict ceiling: PASS downgraded by findings/tools, running none", () => {
  const base = { jobId: "j", status: "completed", verdict: "PASS" };
  const clean = normalizeAuditCallback({ ...base,
    findings: [{ severity: "low", title: "x" }],
    tools: [{ name: "cppcheck", status: "completed" }] });
  assert.equal(clean.ok && clean.value.verdict, "PASS");
  const high = normalizeAuditCallback({ ...base,
    findings: [{ severity: "high", title: "x" }], tools: [] });
  assert.equal(high.ok && high.value.verdict, "FAIL");
  const skipped = normalizeAuditCallback({ ...base, findings: [],
    tools: [{ name: "clamav", status: "skipped" }] });
  assert.equal(skipped.ok && skipped.value.verdict, "INCOMPLETE");
  const running = normalizeAuditCallback(
    { jobId: "j", status: "running", verdict: "PASS" });
  assert.equal(running.ok && running.value.verdict, null);
  const noTools = normalizeAuditCallback({ ...base, findings: [], tools: [] });
  assert.equal(noTools.ok && noTools.value.verdict, "INCOMPLETE");
  const missing = normalizeAuditCallback(
    { jobId: "j", status: "completed" });
  assert.equal(missing.ok && missing.value.verdict, null);
});

function fakeDb() {
  const users = new Map<string, any>();
  const sessions = new Map<string, string>();
  const games = new Map<string, any>();
  const versions = new Map<string, any>();
  const jobs = new Map<string, any>();
  const reports = new Map<string, any>();
  const reviews = new Map<string, any>();
  const notifications: any[] = [];
  const auditLogs: any[] = [];
  let clock = 0;
  const stamp = () => `2026-12-17 00:00:${String(++clock).padStart(2, "0")}`;
  const joinedJob = (job: any) => {
    const r = reports.get(job.id);
    return { ...job, report_id: r?.id ?? null,
      report_status: r?.status ?? null, verdict: r?.verdict ?? null,
      summary: r?.summary ?? null, findings_json: r?.findings_json ?? null,
      tools_json: r?.tools_json ?? null,
      report_markdown: r?.report_markdown ?? null,
      report_created_at: r?.created_at ?? null,
      report_updated_at: r?.updated_at ?? null };
  };
  const joinedReview = (pr: any) => {
    const j = pr.audit_job_id ? jobs.get(pr.audit_job_id) : null;
    const r = j ? reports.get(j.id) : null;
    return { ...pr, game_title: games.get(pr.game_id)?.title,
      developer_username: users.get(pr.developer_id)?.username,
      version: versions.get(pr.version_id)?.version,
      version_status: versions.get(pr.version_id)?.status,
      audit_status: j?.status ?? null, audit_verdict: r?.verdict ?? null,
      audit_summary: r?.summary ?? null };
  };
  const stmt = (sql: string) => ({
    args: [] as any[],
    bind(...a: any[]) { this.args = a; return this; },
    async first() {
      const a = this.args;
      if (sql.includes("FROM sessions")) {
        const uid = sessions.get(a[0] as string);
        return uid ? { ...users.get(uid), avatar_url: null } : null;
      }
      if (sql.includes("SELECT title FROM games")) {
        const g = games.get(a[0]);
        return g ? { title: g.title } : null;
      }
      if (sql.includes("FROM publish_reviews pr")) {
        const pr = reviews.get(a[0]);
        return pr ? joinedReview(pr) : null;
      }
      if (sql.includes("FROM publish_reviews")) {
        if (sql.includes("status = 'pending'")) {
          const pr = [...reviews.values()].find(
            (x) => x.version_id === a[0] && x.status === "pending");
          return pr ?? null;
        }
        return reviews.get(a[0]) ?? null;
      }
      if (sql.includes("JOIN audit_reports r ON r.job_id = j.id")
          && sql.includes("j.version_id")) {
        const job = [...jobs.values()].find((j) =>
          j.game_id === a[0] && j.version_id === a[1]
          && j.version_content_hash === a[2] && j.status === "completed"
          && reports.get(j.id)?.status === "completed"
          && reports.get(j.id)?.verdict === "PASS");
        return job ? { id: job.id } : null;
      }
      if (sql.includes("LEFT JOIN audit_reports")) {
        const job = jobs.get(a[a.length - 1]);
        if (!job) return null;
        if (sql.includes("j.game_id = ?") && job.game_id !== a[0]) return null;
        return joinedJob(job);
      }
      if (sql.includes("FROM auditor_callbacks")) return null;
      if (sql.includes("FROM auditor_idempotency_keys")) return null;
      if (sql.includes("SELECT * FROM games WHERE id")) {
        return games.get(a[0]) ?? null;
      }
      if (sql.includes("FROM game_versions WHERE id")) {
        return versions.get(a[0]) ?? null;
      }
      if (sql.includes("WHERE submission_id")) {
        return [...jobs.values()].find((j) => j.submission_id === a[0]) ?? null;
      }
      if (sql.includes("SELECT * FROM audit_jobs WHERE id")) {
        return jobs.get(a[0]) ?? null;
      }
      throw new Error("unhandled first: " + sql);
    },
    async all() {
      const a = this.args;
      if (sql.includes("FROM publish_reviews pr")) {
        const rows = [...reviews.values()]
          .filter((pr) => sql.includes("pr.game_id = ?")
            ? pr.game_id === a[0]
            : a[0] === "all" || pr.status === a[1])
          .map(joinedReview);
        return { results: rows };
      }
      if (sql.includes("LEFT JOIN audit_reports")) {
        const rows = [...jobs.values()]
          .filter((j) => sql.includes("j.game_id = ?")
            ? j.game_id === a[0]
            : a[0] === null || j.status === a[1])
          .map(joinedJob);
        return { results: rows };
      }
      throw new Error("unhandled all: " + sql);
    },
    async run() {
      const a = this.args;
      if (sql.startsWith("INSERT INTO audit_jobs")) {
        jobs.set(a[0], { id: a[0], game_id: a[1], developer_id: a[2],
          source_url: a[3], status: a[4], error: null, source_kind: "url",
          submission_id: null, status_detail: null, policy_version: null,
          version_id: null, version_content_hash: null,
          created_at: stamp(), updated_at: stamp(),
          dispatched_at: null, completed_at: null });
      } else if (sql.startsWith("INSERT INTO publish_reviews")) {
        reviews.set(a[0], { id: a[0], game_id: a[1], version_id: a[2],
          developer_id: a[3], audit_job_id: a[4],
          version_content_hash: a[5], status: "pending",
          decision_note: null, requested_at: stamp(),
          decided_by: null, decided_at: null });
      } else if (sql.startsWith("UPDATE publish_reviews")) {
        const pr = reviews.get(a[2]);
        if (pr && pr.status === "pending") {
          pr.status = sql.includes("'approved'") ? "approved" : "rejected";
          pr.decision_note = a[0]; pr.decided_by = a[1];
          pr.decided_at = stamp();
        }
      } else if (sql.startsWith("INSERT INTO audit_reports")) {
        const existing = reports.get(a[1]);
        reports.set(a[1], { id: existing?.id ?? a[0], job_id: a[1],
          game_id: a[2], developer_id: a[3], status: a[4],
          verdict: a[5], summary: a[6], findings_json: a[7],
          tools_json: a[8], report_markdown: a[9],
          created_at: existing?.created_at ?? stamp(), updated_at: stamp() });
      } else if (sql.startsWith("UPDATE audit_jobs")
          && sql.includes("completed_at")) {
        const job = jobs.get(a[2]);
        job.status = a[0]; job.error = null;
        if (a[1] === 1) job.completed_at = stamp();
      } else if (sql.startsWith("UPDATE audit_jobs")) {
        const job = jobs.get(a[a.length - 1]);
        if (sql.includes("version_id = ?")) {
          job.version_id = a[0]; job.version_content_hash = a[1];
        } else if (sql.includes("submission_id = ?")) {
          job.submission_id = a[0]; job.status_detail = a[1];
          job.policy_version = a[2];
        } else if (sql.includes("status_detail = ?")) {
          job.status_detail = a[0];
        }
      } else if (sql.includes("status = 'superseded'")) {
        for (const v of versions.values()) {
          if (v.game_id === a[0] && v.status === "published"
              && v.id !== a[1]) v.status = "superseded";
        }
      } else if (sql.includes("SET status = 'published', published_at")) {
        versions.get(a[0]).status = "published";
        versions.get(a[0]).published_at = stamp();
      } else if (sql.startsWith("UPDATE games SET status = 'published'")) {
        const g = games.get(a[2]);
        g.status = "published"; g.current_version_id = a[0];
        if (a[1] != null) g.max_players = a[1];
      } else if (sql.startsWith("INSERT INTO notifications")) {
        notifications.push({ id: a[0], user_id: a[1], title: a[3],
          body: a[4], data_json: a[6] });
      } else if (sql.startsWith("INSERT INTO audit_logs")) {
        auditLogs.push({ actor_id: a[1], action: a[2], detail: a[5] });
      } else if (sql.startsWith("DELETE FROM auditor_")
          || sql.includes("INSERT OR IGNORE INTO auditor_")
          || sql.startsWith("INSERT INTO auditor_callbacks")
          || sql.startsWith("INSERT INTO auditor_idempotency_keys")) {
        // expanded rows / replay claims: not under test here
      } else {
        throw new Error("unhandled run: " + sql);
      }
      return { success: true, meta: { changes: 1 } };
    },
  });
  return { users, sessions, games, versions, jobs, reports, reviews,
    notifications, auditLogs,
    prepare: (sql: string) => stmt(sql),
    batch: async (stmts: any[]) => { for (const s of stmts) await s.run(); } };
}

const ENABLED = { GITHUB_AUDITOR_TOKEN: "tok",
  AUDITOR_CALLBACK_SECRET: "cb-secret" };

async function setup() {
  const db = fakeDb();
  const mk = async (id: string, dev: number, admin = 0) => {
    db.users.set(id, { id, email: `${id}@x.com`, username: id,
      password_hash: "x", character_type: "boy", developer_enabled: dev,
      is_admin: admin, suspended_at: null, created_at: "now" });
    const token = `token-${id}`;
    db.sessions.set(await hashToken(token), id);
    return token;
  };
  const owner = await mk("u1", 1);
  const other = await mk("u2", 1);
  const admin = await mk("admin1", 1, 1);
  db.games.set("g1", { id: "g1", developer_id: "u1", title: "Gate Game",
    status: "draft", current_version_id: null, max_players: 20 });
  const scene = JSON.stringify({ format: "3d", version: 4, objects: [] });
  db.versions.set("v1", { id: "v1", game_id: "g1", version: "1.0.0",
    status: "in_review", scene_json: scene,
    manifest_json: JSON.stringify({ title: "Gate Game" }),
    content_hash: await sha256Hex(scene), published_at: null });
  const call = async (method: string, path: string, opts: {
    token?: string; body?: unknown; headers?: Record<string, string>;
    env?: Record<string, unknown>;
  } = {}) => {
    const env = { DB: db as any, ALLOWED_ORIGIN: "https://example.com",
      ...(opts.env ?? {}) };
    const res = await worker.fetch(new Request(`https://api.test${path}`, {
      method,
      headers: { "content-type": "application/json",
        ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
        ...(opts.headers ?? {}) },
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    }), env);
    return { status: res.status, data: await res.json() as any };
  };
  const auditPass = async (versionId?: string, verdict = "PASS") => {
    const sub = await call("POST", "/api/developer/games/g1/audit/submit", {
      token: owner, env: ENABLED,
      body: { sourceUrl: "https://github.com/a/b",
        ...(versionId ? { versionId } : {}) } });
    assert.equal(sub.status, 201, JSON.stringify(sub.data));
    const jobId = sub.data.job.id;
    const cb = await call("POST", "/api/audit/callback", {
      env: ENABLED, headers: { "x-auditor-secret": "cb-secret" },
      body: { jobId, status: "completed", verdict, summary: "done",
        findings: [], tools: [{ name: "cppcheck", status: "completed" }],
        reportMarkdown: "# ok" } });
    assert.equal(cb.status, 200, JSON.stringify(cb.data));
    return jobId;
  };
  return { db, owner, other, admin, call, auditPass };
}

test("gate: no audit / unbound audit / FAIL cannot request publish", async () => {
  const { db, owner, call, auditPass } = await setup();
  const noAudit = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  assert.equal(noAudit.status, 409);
  assert.equal(noAudit.data.code, "audit_pass_required");
  assert.equal(db.games.get("g1").status, "draft");
  assert.equal(db.reviews.size, 0);

  await auditPass(); // PASS but not bound to the version
  assert.equal((await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } })).status, 409);

  await auditPass("v1", "FAIL"); // bound but not PASS
  assert.equal((await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } })).status, 409);
  assert.equal(db.versions.get("v1").status, "in_review");
});

test("gate: bound PASS queues review; only admin approve publishes", async () => {
  const { db, owner, other, admin, call, auditPass } = await setup();
  const jobId = await auditPass("v1");
  assert.equal(db.jobs.get(jobId).version_id, "v1");
  assert.equal(db.reports.get(jobId).verdict, "PASS");

  // Developer report visibility includes the persisted verdict.
  const list = await call("GET", "/api/developer/games/g1/audit/reports",
    { token: owner });
  assert.equal(list.data.reports[0].verdict, "PASS");
  assert.equal(list.data.reports[0].versionId, "v1");

  const req = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  assert.equal(req.status, 202, JSON.stringify(req.data));
  assert.equal(req.data.published, false);
  assert.equal(req.data.status, "pending_admin_approval");
  assert.equal(db.games.get("g1").status, "draft");
  const reviewId = req.data.review.id;

  // Idempotent re-request returns the same pending review.
  const again = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  assert.equal(again.data.review.id, reviewId);
  assert.equal(db.reviews.size, 1);

  // Non-admin cannot see or decide the queue.
  assert.equal((await call("GET", "/api/admin/publish-reviews",
    { token: other })).status, 403);
  assert.equal((await call("POST",
    `/api/admin/publish-reviews/${reviewId}/approve`,
    { token: owner, body: {} })).status, 403);

  // Admin sees queue + report, approves -> actually published.
  const queue = await call("GET", "/api/admin/publish-reviews",
    { token: admin });
  assert.equal(queue.data.reviews.length, 1);
  assert.equal(queue.data.reviews[0].auditVerdict, "PASS");
  assert.equal(queue.data.reviews[0].gameTitle, "Gate Game");
  const detail = await call("GET",
    `/api/admin/publish-reviews/${reviewId}`, { token: admin });
  assert.equal(detail.data.report.verdict, "PASS");
  assert.equal(detail.data.report.reportMarkdown, "# ok");

  const approved = await call("POST",
    `/api/admin/publish-reviews/${reviewId}/approve`,
    { token: admin, body: { note: "looks good" } });
  assert.equal(approved.status, 200, JSON.stringify(approved.data));
  assert.equal(approved.data.published, true);
  assert.equal(db.games.get("g1").status, "published");
  assert.equal(db.versions.get("v1").status, "published");
  assert.equal(db.reviews.get(reviewId).status, "approved");
  assert.ok(db.auditLogs.some((l: any) =>
    l.action === "admin.publish.approve"));
  assert.ok(db.notifications.some((n: any) => n.user_id === "u1"));

  // Second decision is a conflict; owner sees the decision.
  assert.equal((await call("POST",
    `/api/admin/publish-reviews/${reviewId}/reject`,
    { token: admin, body: {} })).status, 409);
  const mine = await call("GET", "/api/developer/games/g1/publish-reviews",
    { token: owner });
  assert.equal(mine.data.reviews[0].status, "approved");
  assert.equal((await call("GET", "/api/developer/games/g1/publish-reviews",
    { token: other })).status, 403);
});

test("gate: admin reject keeps version unpublished, note visible", async () => {
  const { db, owner, admin, call, auditPass } = await setup();
  await auditPass("v1");
  const req = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  const reviewId = req.data.review.id;
  const rejected = await call("POST",
    `/api/admin/publish-reviews/${reviewId}/reject`,
    { token: admin, body: { note: "Fix the icon first" } });
  assert.equal(rejected.status, 200);
  assert.equal(db.games.get("g1").status, "draft");
  assert.equal(db.versions.get("v1").status, "in_review");
  const mine = await call("GET", "/api/developer/games/g1/publish-reviews",
    { token: owner });
  assert.equal(mine.data.reviews[0].status, "rejected");
  assert.equal(mine.data.reviews[0].decisionNote, "Fix the icon first");
  // Developer may re-request after rejection (new pending review).
  const again = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  assert.equal(again.status, 202);
  assert.notEqual(again.data.review.id, reviewId);
});

test("gate: tampered content after PASS blocks request and approve", async () => {
  const { db, owner, admin, call, auditPass } = await setup();
  await auditPass("v1");
  const req = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  const reviewId = req.data.review.id;
  // Scene bytes change under the same version row (hash now stale).
  db.versions.get("v1").scene_json = JSON.stringify({ evil: true });
  const approved = await call("POST",
    `/api/admin/publish-reviews/${reviewId}/approve`,
    { token: admin, body: {} });
  assert.equal(approved.status, 409);
  assert.equal(db.games.get("g1").status, "draft");
  assert.equal(db.reviews.get(reviewId).status, "pending");
});

test("gate: terminal callback cannot downgrade a completed PASS", async () => {
  const { db, call, auditPass } = await setup();
  const jobId = await auditPass("v1");
  const late = await call("POST", "/api/audit/callback", {
    env: ENABLED, headers: { "x-auditor-secret": "cb-secret" },
    body: { jobId, status: "failed", verdict: "FAIL", summary: "late" } });
  assert.equal(late.status, 200);
  assert.equal(late.data.ignored, true);
  assert.equal(db.jobs.get(jobId).status, "completed");
  assert.equal(db.reports.get(jobId).verdict, "PASS");
});

test("gate: already-published version republishes without new review", async () => {
  const { db, owner, call } = await setup();
  db.versions.get("v1").status = "superseded";
  db.games.get("g1").status = "draft";
  const res = await call("POST", "/api/developer/games/g1/publish",
    { token: owner, body: { versionId: "v1" } });
  assert.equal(res.status, 200, JSON.stringify(res.data));
  assert.equal(res.data.published, true);
  assert.equal(db.games.get("g1").status, "published");
  assert.equal(db.reviews.size, 0);
});

test("admin audit-jobs: list + detail, non-admin refused", async () => {
  const { owner, admin, call, auditPass } = await setup();
  const jobId = await auditPass("v1");
  assert.equal((await call("GET", "/api/admin/audit-jobs",
    { token: owner })).status, 403);
  const list = await call("GET", "/api/admin/audit-jobs", { token: admin });
  assert.equal(list.data.jobs.length, 1);
  assert.equal(list.data.jobs[0].verdict, "PASS");
  const detail = await call("GET", `/api/admin/audit-jobs/${jobId}`,
    { token: admin });
  assert.equal(detail.data.report.reportMarkdown, "# ok");
  assert.equal((await call("GET", "/api/admin/audit-jobs/nope",
    { token: admin })).status, 404);
});
