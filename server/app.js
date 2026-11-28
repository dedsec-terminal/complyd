// complyd API (Express 5). Runs as a Vercel function (api/index.js) or standalone
// (server/standalone.js).
//
// Security model
//  * Agents authenticate with a per-agent bearer token; only its SHA-256 is stored, and
//    the token is bound to the machine it was issued to (an agent cannot report for
//    another host).
//  * ADMIN_TOKEN gates visibility of real (non-demo) assets and every mutation.
//  * Fail closed: on Vercel, writes require durable storage (MONGODB_URI) and mutations
//    require ADMIN_TOKEN. The public demo is read-only.
//  * The server never sends commands to agents: remediation is done by the owner.

import express from "express";
import { createHash, randomBytes, timingSafeEqual, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createMemoryStore } from "./store/memory.js";
import { ingestProject, osvCache, loadIntel } from "./scanner.js";
import { recordAudit, verifyChain } from "./audit.js";
import { seedDemo, simulatedHeartbeat } from "./demo/seed.js";
import { resolvePolicy, PRESETS, checkExceptionRequest } from "../core/policy.js";
import { applyIntel } from "../core/intel.js";
import { enrichFinding, sortFindings, evaluateChecks, remediationMetrics } from "../core/compliance.js";
import { FRAMEWORKS, CHECKS } from "../core/controls.js";
import { toPoamCsv, toCycloneDx, TOOL } from "../core/reports.js";
import { loadSigningKey, signPack, verifyPack, publicKeyPem, keyId, sha256 } from "../core/evidence.js";

const ENV = process.env;
const ON_VERCEL = Boolean(ENV.VERCEL);
const ECOSYSTEMS = new Set(["npm", "PyPI", "Go", "Maven"]);
const LIMITS = { projects: 200, packages: 5000, name: 214, version: 64, root: 512 };

let ctxPromise = null;

async function loadSnapshot() {
  try {
    const raw = await readFile(new URL("./demo/advisory-snapshot.json", import.meta.url), "utf8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function createContext() {
  const snapshot = await loadSnapshot();
  let store;
  if (ENV.MONGODB_URI) {
    const { createMongoStore } = await import("./store/mongo.js");
    store = await createMongoStore(ENV.MONGODB_URI, ENV.MONGODB_DB || "complyd");
  } else {
    store = createMemoryStore();
  }
  await store.init();
  // The simulated fleet is seeded only into the ephemeral store unless explicitly
  // requested, so demo records never mix with real evidence in a durable database.
  const demoEnabled = store.durable ? ENV.COMPLYD_DEMO === "on" : ENV.COMPLYD_DEMO !== "off";
  if (demoEnabled && !(await store.getMeta("demo_seeded_at"))) await seedDemo(store, snapshot);
  return {
    store,
    snapshot,
    demoEnabled,
    policy: resolvePolicy(ENV.COMPLYD_POLICY || undefined),
    signingKey: loadSigningKey(ENV.EVIDENCE_SIGNING_KEY),
  };
}

function ctx() {
  if (!ctxPromise) ctxPromise = createContext().catch((e) => {
    ctxPromise = null;
    throw e;
  });
  return ctxPromise;
}

// ---------- auth helpers ----------

const tokenHash = (t) => createHash("sha256").update(String(t)).digest("hex");
const bearer = (req) => (req.get("authorization") || "").match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || "";

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

// Best-effort, per-instance throttle for failed credentials. On Vercel the client IP
// comes from the platform-set x-real-ip header; elsewhere from the socket (proxy
// headers are not trusted, so clients cannot rotate a spoofed X-Forwarded-For).
const failures = new Map();
const WINDOW = 15 * 60000;
function clientIp(req) {
  return (ON_VERCEL && req.get("x-real-ip")) || req.socket?.remoteAddress || "unknown";
}
function rateLimited(req) {
  const now = Date.now();
  const ip = clientIp(req);
  const list = (failures.get(ip) || []).filter((t) => now - t < WINDOW);
  if (list.length) failures.set(ip, list);
  else failures.delete(ip);
  return list.length >= 10;
}
function noteFailure(req) {
  const ip = clientIp(req);
  failures.set(ip, [...(failures.get(ip) || []), Date.now()].slice(-20));
  if (failures.size > 5000) failures.delete(failures.keys().next().value);
}

function isAdmin(req) {
  if (!ENV.ADMIN_TOKEN) return false;
  return safeEqual(bearer(req), ENV.ADMIN_TOKEN);
}

// Can this request see real (non-demo) assets?
function canSeeReal(req) {
  if (!ENV.ADMIN_TOKEN) return !ON_VERCEL; // local development without auth
  return isAdmin(req);
}

function requireAdmin(req, res, next) {
  if (!ENV.ADMIN_TOKEN) {
    if (ON_VERCEL) return res.status(403).json({ error: "this deployment is read-only: set ADMIN_TOKEN to enable changes" });
    req.actorKind = "local";
    return next();
  }
  if (!isAdmin(req)) {
    if (rateLimited(req)) return res.status(429).json({ error: "too many failed attempts; retry later" });
    noteFailure(req);
    return res.status(401).json({ error: "admin token required" });
  }
  req.actorKind = "admin";
  next();
}

// Fail closed: a hosted deployment accepts writes only with durable storage AND an
// admin token configured (the same condition systemInfo reports as read_only=false).
async function requireWritableStore(req, res, next) {
  const { store } = await ctx();
  if (ON_VERCEL && !store.durable) {
    return res.status(503).json({ error: "durable storage required: set MONGODB_URI to ingest real data (the public demo is read-only)" });
  }
  if (ON_VERCEL && !ENV.ADMIN_TOKEN) {
    return res.status(403).json({ error: "this deployment is read-only: set ADMIN_TOKEN to enable ingestion" });
  }
  next();
}

async function requireAgent(req, res, next) {
  const token = bearer(req);
  if (!token) return res.status(401).json({ error: "agent token required" });
  if (rateLimited(req)) return res.status(429).json({ error: "too many failed attempts" });
  const { store } = await ctx();
  const machine = await store.findMachineByTokenHash(tokenHash(token));
  if (!machine || machine.revoked) {
    noteFailure(req);
    return res.status(401).json({ error: "unknown or revoked agent token" });
  }
  req.machine = machine;
  next();
}

// ---------- validation ----------

const str = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;

function validateInventory(body) {
  if (!body || !Array.isArray(body.projects)) return "projects[] required";
  if (body.projects.length > LIMITS.projects) return `at most ${LIMITS.projects} projects per request`;
  for (const p of body.projects) {
    if (!str(p.root, LIMITS.root)) return "project.root required";
    if (!Array.isArray(p.packages) || p.packages.length > LIMITS.packages) return `project.packages must be an array of at most ${LIMITS.packages}`;
    if (p.errors !== undefined && (!Array.isArray(p.errors) || p.errors.length > 50)) return "project.errors must be an array";
    for (const k of p.packages) {
      if (!ECOSYSTEMS.has(k.ecosystem)) return `unsupported ecosystem ${String(k.ecosystem).slice(0, 20)}`;
      if (!str(k.name, LIMITS.name) || !str(k.version, LIMITS.version)) return "package name/version invalid";
    }
  }
  return null;
}

// ---------- state assembly ----------

function sanitizeMachine(m, now) {
  const { token_hash: _t, ...rest } = m;
  return { ...rest, last_heartbeat_at: simulatedHeartbeat(m, now) };
}

async function buildState(req) {
  const c = await ctx();
  const { store, policy } = c;
  const now = Date.now();
  const real = canSeeReal(req);
  const visible = (x) => x.demo || real;

  const machines = (await store.listMachines()).filter((m) => !m.revoked && visible(m)).map((m) => sanitizeMachine(m, now));
  const machineIds = new Set(machines.map((m) => m.id));
  const projects = (await store.listProjects()).filter((p) => machineIds.has(p.machine_id) && !p.removed);
  const projectIds = new Set(projects.map((p) => p.id));
  const raw = (await store.listFindings()).filter((f) => projectIds.has(f.project_id));
  const cves = [...new Set(raw.flatMap((f) => f.cves || []))];
  const intel = await loadIntel(store, c.snapshot, cves, { live: !raw.every((f) => f.demo) || !c.snapshot });
  const findings = sortFindings(applyIntel(raw, intel).map((f) => enrichFinding(f, policy, now)));
  const auditEntries = await store.allAudit();
  const audit = verifyChain(auditEntries);
  const advisoriesSyncedAt = await store.getMeta("advisories_synced_at");
  const compliance = evaluateChecks({ now, policy, machines, projects, findings, audit, advisories_synced_at: advisoriesSyncedAt });

  const open = findings.filter((f) => f.status !== "resolved");
  for (const m of machines) {
    const mine = open.filter((f) => f.machine_id === m.id);
    m.project_count = projects.filter((p) => p.machine_id === m.id).length;
    m.open_findings = mine.length;
    m.critical = mine.filter((f) => f.severity === "critical").length;
  }
  for (const p of projects) {
    const mine = open.filter((f) => f.project_id === p.id);
    p.open_findings = mine.length;
    p.hostname = machines.find((m) => m.id === p.machine_id)?.hostname;
  }

  return {
    generated_at: new Date(now).toISOString(),
    system: await systemInfo(req),
    machines,
    projects,
    findings,
    compliance,
    metrics: remediationMetrics(findings),
    intel: { kev: intel.kev_meta, epss_scored: Object.keys(intel.epss).length },
    advisories_synced_at: advisoriesSyncedAt,
    audit: { verified: audit.verified, count: audit.count, head: audit.head, broken_at: audit.broken_at },
  };
}

async function systemInfo(req) {
  const c = await ctx();
  return {
    name: TOOL.name,
    version: TOOL.version,
    storage: c.store.kind,
    durable: c.store.durable,
    demo: c.demoEnabled,
    read_only: ON_VERCEL && (!ENV.ADMIN_TOKEN || !c.store.durable),
    advisory_source: c.store.durable || !c.demoEnabled ? "live OSV / KEV / EPSS" : "OSV / KEV / EPSS snapshot taken at deploy time",
    admin_configured: Boolean(ENV.ADMIN_TOKEN),
    admin: isAdmin(req),
    enrollment_token_required: Boolean(ENV.ENROLLMENT_TOKEN),
    policy: { id: c.policy.id, name: c.policy.name },
    evidence_key_id: keyId(c.signingKey.publicKey),
    evidence_key_ephemeral: c.signingKey.ephemeral,
  };
}

// ---------- app ----------

export const app = express();
app.disable("x-powered-by");
app.set("trust proxy", false);
app.use(express.json({ limit: "2mb" }));
app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  res.set("X-Content-Type-Options", "nosniff");
  next();
});

const api = express.Router();

api.get("/health", (_req, res) => res.json({ ok: true }));
api.get("/system", async (req, res) => res.json(await systemInfo(req)));
api.get("/state", async (req, res) => res.json(await buildState(req)));

api.get("/inventory", async (req, res) => {
  const { store } = await ctx();
  const state = await buildState(req);
  const projectIds = new Set(state.projects.map((p) => p.id));
  const wanted = req.query.project_id ? [String(req.query.project_id)].filter((id) => projectIds.has(id)) : [...projectIds];
  const packages = [];
  for (const id of wanted) packages.push(...(await store.listPackages({ project_id: id })));
  const vulnerable = new Map();
  for (const f of state.findings.filter((x) => x.status !== "resolved")) {
    const k = `${f.project_id}:${f.package.ecosystem}:${f.package.name}`;
    vulnerable.set(k, [...(vulnerable.get(k) || []), { id: f.display_id, severity: f.severity }]);
  }
  res.json({
    packages: packages.map((p) => ({ ...p, findings: vulnerable.get(`${p.project_id}:${p.ecosystem}:${p.name}`) || [] })),
  });
});

api.get("/audit", async (req, res) => {
  const { store } = await ctx();
  const limit = Math.min(Number(req.query.limit) || 300, 2000);
  const all = await store.allAudit();
  const chain = verifyChain(all);
  const real = canSeeReal(req);
  const demoIds = new Set([...(await store.listMachines()).filter((m) => m.demo).map((m) => m.id)]);
  const demoProjects = new Set((await store.listProjects()).filter((p) => p.demo).map((p) => p.id));
  const demoFindings = new Set((await store.listFindings()).filter((f) => f.demo).map((f) => f.id));
  const visible = all.filter((e) => real || !e.target || demoIds.has(e.target) || demoProjects.has(e.target) || demoFindings.has(e.target));
  res.json({ chain, entries: visible.slice(-limit).reverse() });
});

api.get("/policy", async (_req, res) => {
  const { policy } = await ctx();
  res.json({ active: policy, presets: PRESETS, frameworks: FRAMEWORKS, checks: CHECKS.map(({ id, title, description, maps }) => ({ id, title, description, maps })) });
});

// ----- agent endpoints -----

api.post("/agent/enroll", requireWritableStore, async (req, res) => {
  const ip = clientIp(req);
  if (rateLimited(req)) return res.status(429).json({ error: "too many failed attempts" });
  const b = req.body || {};
  const { store: target } = await ctx();
  // Open enrollment is only allowed into the local, ephemeral store.
  if (target.durable && !ENV.ENROLLMENT_TOKEN) return res.status(403).json({ error: "enrollment disabled: set ENROLLMENT_TOKEN on a durable deployment" });
  if (ENV.ENROLLMENT_TOKEN && !safeEqual(b.enrollment_token || "", ENV.ENROLLMENT_TOKEN)) {
    noteFailure(req);
    return res.status(401).json({ error: "invalid enrollment token" });
  }
  if (!str(b.hostname, 255) || !str(b.os || "unknown", 32)) return res.status(400).json({ error: "hostname and os required" });
  const { store } = await ctx();
  const token = `cpd_${randomBytes(32).toString("base64url")}`;
  const machine = {
    id: `m_${randomUUID().replace(/-/g, "").slice(0, 20)}`, // server-assigned; agents cannot choose IDs
    hostname: b.hostname.slice(0, 255),
    os: String(b.os || "unknown").slice(0, 32),
    owner: str(b.owner, 120) ? b.owner : null,
    agent_version: str(b.agent_version, 32) ? b.agent_version : "unknown",
    token_hash: tokenHash(token),
    enrolled_at: new Date().toISOString(),
    last_heartbeat_at: new Date().toISOString(),
    demo: false,
  };
  await store.putMachine(machine);
  await recordAudit(store, { actor: `agent:${machine.hostname}`, action: "agent.enrolled", target: machine.id, detail: { hostname: machine.hostname, os: machine.os, ip_hash: sha256(ip || "").slice(0, 12) } });
  const { policy } = await ctx();
  res.status(201).json({ machine_id: machine.id, agent_token: token, policy: { id: policy.id } });
});

api.post("/agent/heartbeat", requireWritableStore, requireAgent, async (req, res) => {
  const { store } = await ctx();
  const b = req.body || {};
  const m = { ...req.machine, last_heartbeat_at: new Date().toISOString() };
  if (str(b.agent_version, 32)) m.agent_version = b.agent_version;
  if (Number.isInteger(b.projects)) m.reported_projects = b.projects;
  await store.putMachine(m);
  res.json({ ok: true, next_heartbeat_seconds: 60 });
});

api.post("/agent/inventory", requireWritableStore, requireAgent, async (req, res) => {
  const err = validateInventory(req.body);
  if (err) return res.status(400).json({ error: err });
  const c = await ctx();
  const cache = osvCache(c.store, null); // real assets never use the trimmed demo snapshot
  const results = [];
  for (const p of req.body.projects) {
    const packages = p.packages.map((k) => ({
      ecosystem: k.ecosystem,
      name: k.name,
      version: k.version,
      resolved: k.resolved !== false,
      direct: Boolean(k.direct),
      dev: Boolean(k.dev),
      manifest: str(k.manifest, 64) ? k.manifest : null,
    }));
    results.push(await ingestProject(c.store, {
      machine: req.machine,
      project: { root: p.root, name: str(p.name, 200) ? p.name : undefined, manifests: (p.manifests || []).slice(0, 20) },
      packages,
      cache,
      client_errors: (p.errors || []).map(String),
      removed: p.removed === true && packages.length === 0,
    }));
  }
  if (results.every((r) => r.status === "complete")) await c.store.setMeta("advisories_synced_at", new Date().toISOString());
  await c.store.putMachine({ ...req.machine, last_heartbeat_at: new Date().toISOString(), last_inventory_at: new Date().toISOString() });
  res.json({ ok: true, results });
});

// ----- governance (admin) -----

api.post("/findings/:id/exception", requireAdmin, requireWritableStore, async (req, res) => {
  const c = await ctx();
  const f = await c.store.getFinding(req.params.id);
  if (!f || f.demo) return res.status(404).json({ error: "finding not found" });
  const b = req.body || {};
  const request = {
    type: b.type,
    justification: String(b.justification || "").slice(0, 2000),
    requested_by: String(b.requested_by || "").trim().slice(0, 120),
    approved_by: String(b.approved_by || "").trim().slice(0, 120),
    days: Number(b.days),
  };
  const enriched = applyIntel([f], await loadIntel(c.store, c.snapshot, f.cves || []))[0];
  const reasons = checkExceptionRequest(enriched, request, c.policy);
  if (reasons.length) return res.status(422).json({ error: "exception refused by policy", reasons });
  const now = new Date();
  f.exception = {
    type: request.type,
    justification: request.justification,
    requested_by: request.requested_by,
    approved_by: request.approved_by,
    approved_at: now.toISOString(),
    expires_at: new Date(now.getTime() + request.days * 86400000).toISOString(),
  };
  await c.store.putFinding(f);
  await recordAudit(c.store, { actor: `user:${request.approved_by}`, action: "exception.approved", target: f.id, detail: { type: request.type, requested_by: request.requested_by, expires_at: f.exception.expires_at, via: req.actorKind } });
  res.json({ ok: true, exception: f.exception });
});

api.delete("/findings/:id/exception", requireAdmin, requireWritableStore, async (req, res) => {
  const c = await ctx();
  const f = await c.store.getFinding(req.params.id);
  if (!f || f.demo || !f.exception) return res.status(404).json({ error: "no exception to revoke" });
  const by = String(req.body?.revoked_by || "admin").slice(0, 120);
  await recordAudit(c.store, { actor: `user:${by}`, action: "exception.revoked", target: f.id, detail: { type: f.exception.type } });
  delete f.exception;
  await c.store.putFinding(f);
  res.json({ ok: true });
});

api.delete("/machines/:id", requireAdmin, requireWritableStore, async (req, res) => {
  const c = await ctx();
  const m = await c.store.getMachine(req.params.id);
  if (!m || m.demo) return res.status(404).json({ error: "machine not found" });
  // Soft revoke: the token stops working; history and findings are retained as evidence.
  await c.store.putMachine({ ...m, revoked: true, revoked_at: new Date().toISOString(), token_hash: null });
  await recordAudit(c.store, { actor: "admin", action: "agent.revoked", target: m.id, detail: { hostname: m.hostname } });
  res.json({ ok: true });
});

api.post("/advisories/sync", requireAdmin, requireWritableStore, async (_req, res) => {
  const c = await ctx();
  const machines = (await c.store.listMachines()).filter((m) => !m.demo && !m.revoked);
  const cache = { ...osvCache(c.store, null), getQuery: async () => null, getVuln: async () => null };
  const results = [];
  for (const m of machines) {
    for (const p of (await c.store.listProjects({ machine_id: m.id })).filter((x) => !x.removed)) {
      const packages = await c.store.listPackages({ project_id: p.id });
      if (!packages.length) continue; // nothing to re-evaluate; never treated as removal
      results.push(await ingestProject(c.store, { machine: m, project: p, packages, cache, actor: "system:advisory-sync" }));
    }
  }
  if (results.every((r) => r.status === "complete")) await c.store.setMeta("advisories_synced_at", new Date().toISOString());
  res.json({ ok: true, rescanned: results.length, results });
});

api.get("/admin/session", (req, res) => {
  res.json({ admin: isAdmin(req), admin_configured: Boolean(ENV.ADMIN_TOKEN) });
});

api.get("/admin/enrollment", requireAdmin, (_req, res) => {
  res.json({ enrollment_token: ENV.ENROLLMENT_TOKEN || null });
});

// ----- reports -----

async function assetsIndex(state) {
  const out = {};
  for (const p of state.projects) {
    const m = state.machines.find((x) => x.id === p.machine_id);
    out[p.id] = { project: p.name, root: p.root, hostname: m?.hostname, owner: p.owner || m?.owner };
  }
  return out;
}

api.get("/reports/poam.csv", async (req, res) => {
  const state = await buildState(req);
  const csv = toPoamCsv(state.findings, { assets: await assetsIndex(state) });
  res.set("Content-Type", "text/csv; charset=utf-8");
  res.set("Content-Disposition", `attachment; filename="complyd-poam-${state.generated_at.slice(0, 10)}.csv"`);
  res.send(csv);
});

api.get("/reports/sbom.json", async (req, res) => {
  const { store } = await ctx();
  const state = await buildState(req);
  const project = req.query.project_id ? state.projects.find((p) => p.id === req.query.project_id) : null;
  if (req.query.project_id && !project) return res.status(404).json({ error: "project not found" });
  const ids = project ? [project.id] : state.projects.map((p) => p.id);
  const packages = [];
  for (const id of ids) packages.push(...(await store.listPackages({ project_id: id })));
  const findings = state.findings.filter((f) => ids.includes(f.project_id));
  const bom = toCycloneDx({ name: project ? project.name : "complyd-fleet", packages: dedupePackages(packages), findings });
  res.set("Content-Disposition", `attachment; filename="sbom-${project ? project.name : "fleet"}.cdx.json"`);
  res.json(bom);
});

function dedupePackages(list) {
  const m = new Map();
  for (const p of list) m.set(`${p.ecosystem}:${p.name}@${p.version}`, p);
  return [...m.values()];
}

api.get("/reports/evidence.json", async (req, res) => {
  const c = await ctx();
  const state = await buildState(req);
  const pack = {
    schema: "complyd.evidence/v1",
    generated_at: state.generated_at,
    generator: { name: TOOL.name, version: TOOL.version },
    scope: {
      machines: state.machines.length,
      projects: state.projects.length,
      demo_data: state.machines.some((m) => m.demo),
      visibility: canSeeReal(req) ? "all assets" : "demo assets only (real assets require admin)",
      note: "Automated evidence for the technical slices of the listed controls. It does not by itself demonstrate compliance.",
    },
    policy: { id: c.policy.id, sha256: sha256(JSON.stringify(c.policy)), timelines: c.policy.timelines, kev: c.policy.kev },
    advisories: { osv_synced_at: state.advisories_synced_at, kev_catalog: state.intel.kev },
    checks: state.compliance.checks.map(({ id, title, status, summary, evidence }) => ({ id, title, status, summary, evidence })),
    frameworks: state.compliance.frameworks.map((fw) => ({ id: fw.id, name: fw.name, counts: fw.counts, controls: fw.controls.map(({ id, status, checks }) => ({ id, status, checks: checks.map((x) => x.check) })) })),
    gate: state.compliance.gate,
    remediation_metrics: state.metrics,
    findings: state.findings.map((f) => ({
      id: f.id,
      advisory: f.display_id,
      ids: f.ids,
      package: `${f.package.ecosystem}:${f.package.name}@${f.package.version}`,
      project_id: f.project_id,
      severity: f.severity,
      cvss: f.cvss_score,
      kev: Boolean(f.kev),
      status: f.status,
      first_seen: f.first_seen,
      due_at: f.sla.due_at,
      sla: f.sla.state,
      resolved_at: f.resolved_at || null,
      exception: f.exception ? { type: f.exception.type, approved_by: f.exception.approved_by, expires_at: f.exception.expires_at } : null,
    })),
    audit_checkpoint: state.audit,
  };
  const signed = signPack(pack, c.signingKey);
  res.set("Content-Disposition", `attachment; filename="complyd-evidence-${state.generated_at.slice(0, 10)}.json"`);
  res.json(signed);
});

api.get("/reports/public-key", async (_req, res) => {
  const { signingKey } = await ctx();
  res.json({ key_id: keyId(signingKey.publicKey), ephemeral: signingKey.ephemeral, pem: publicKeyPem(signingKey.publicKey) });
});

api.post("/reports/verify", async (req, res) => {
  const { signingKey } = await ctx();
  try {
    res.json(verifyPack(req.body, signingKey.publicKey));
  } catch (e) {
    res.status(400).json({ valid: false, reason: e.message });
  }
});

app.use("/api", api);
app.use("/api", (_req, res) => res.status(404).json({ error: "not found" }));

// Errors never leak stack traces.
app.use((err, _req, res, _next) => {
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "payload too large" });
  if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "invalid JSON" });
  console.error(err);
  res.status(500).json({ error: "internal error" });
});

export default app;
