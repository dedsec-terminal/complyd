// complyd API (Express 5): live multi-tenant fleets.
//
// Model
//  * A fleet is a tenant. Anyone can create one (rate-limited); the creator receives a
//    fleet admin key (stored as SHA-256) and a join code. Anyone with the fleet link can
//    view it; changes need the admin key.
//  * The community fleet is open to join with one command. Its data is minimised at
//    ingest: machines carry a self-chosen label (never a hostname) and projects only a
//    folder name (full paths never leave the agent).
//  * Every tenant query goes through store.forFleet(fleetId); the fleet is derived from
//    the verified credential (agent token / admin key), never from the request body.
//  * Credentials are scoped: join code -> enroll only; machine token -> ingest for that
//    machine only; admin key -> manage the fleet. No remote execution, ever.

import express from "express";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createMemoryStore } from "./store/memory.js";
import { ingestProject, osvCache, loadIntel, projectIdFor } from "./scanner.js";
import { seedDemo, simulatedHeartbeat } from "./demo/seed.js";
import { resolvePolicy, checkExceptionRequest } from "../core/policy.js";
import { applyIntel } from "../core/intel.js";
import { enrichFinding, sortFindings, evaluateChecks, remediationMetrics } from "../core/compliance.js";
import { toPoamCsv, TOOL } from "../core/reports.js";
import { loadSigningKey, signPack, verifyPack, publicKeyPem, keyId, sha256 } from "../core/evidence.js";

const ENV = process.env;
const ON_VERCEL = Boolean(ENV.VERCEL);
const DB_URL = ENV.DATABASE_URL || ENV.POSTGRES_URL || "";
const ECOSYSTEMS = new Set(["npm", "PyPI", "Go", "Maven"]);
const COMMUNITY = "community";
const LIMITS = {
  projectsPerRequest: 50,
  packagesPerProject: 5000,
  machinesPerFleet: 25,
  machinesCommunity: 150,
  projectsPerFleet: 100,
  totalFleets: Number(ENV.COMPLYD_MAX_FLEETS || 300),
};
const RATE = {
  fleetCreatePerIpHour: 3,
  fleetCreateGlobalDay: 60,
  joinPerIpHour: 10,
  communityJoinPerIpDay: 3,
  inventoryPerMachineHour: 30,
  heartbeatPerMachineHour: 120,
  authFailuresPerIp15m: 20,
};
const INACTIVE_DAYS = 30;
const COMMUNITY_IDLE_DAYS = 14;
const HOUR = 3600000;
const DAY = 24 * HOUR;

let ctxPromise = null;

async function loadSnapshot() {
  try {
    return JSON.parse(await readFile(new URL("./demo/advisory-snapshot.json", import.meta.url), "utf8"));
  } catch {
    return null;
  }
}

async function createContext() {
  const snapshot = await loadSnapshot();
  let store;
  if (DB_URL) {
    const { createPostgresStore } = await import("./store/postgres.js");
    store = await createPostgresStore(DB_URL);
  } else {
    store = createMemoryStore();
  }
  await store.init();
  const c = { store, snapshot, policy: resolvePolicy(ENV.COMPLYD_POLICY || undefined), signingKey: loadSigningKey(ENV.EVIDENCE_SIGNING_KEY) };
  await ensureCommunity(c);
  return c;
}

function ctx() {
  if (!ctxPromise) ctxPromise = createContext().catch((e) => {
    ctxPromise = null;
    throw e;
  });
  return ctxPromise;
}

// The community fleet always exists. Demo machines are (re)seeded whenever the bundled
// advisory snapshot changes, i.e. on every deploy, so demo data never goes stale.
async function ensureCommunity(c) {
  let fleet = await c.store.getFleetBySlug(COMMUNITY);
  if (!fleet) {
    fleet = {
      id: "fleet_community",
      slug: COMMUNITY,
      name: "Community fleet",
      community: true,
      open_join: true,
      permanent: true,
      admin_key_hash: ENV.COMMUNITY_ADMIN_KEY ? tokenHash(ENV.COMMUNITY_ADMIN_KEY) : null,
      created_at: new Date().toISOString(),
      last_active: new Date().toISOString(),
    };
    try {
      await c.store.createFleet(fleet);
    } catch {
      fleet = await c.store.getFleetBySlug(COMMUNITY); // another instance won the race
    }
  }
  const version = c.snapshot?.generated_at || "none";
  if (ENV.COMPLYD_DEMO !== "off" && (await c.store.getCache("demo:seed_version")) !== version) {
    const view = c.store.forFleet(fleet.id);
    for (const m of (await view.listMachines()).filter((x) => x.demo)) await view.deleteMachine(m.id);
    await seedDemo(c.store, view, c.snapshot);
    await c.store.updateFleet({ ...fleet, advisories_synced_at: c.snapshot?.generated_at || new Date().toISOString(), last_active: new Date().toISOString() });
    await c.store.setCache("demo:seed_version", version, 0);
  }
}

// ---------- helpers ----------

const tokenHash = (t) => createHash("sha256").update(String(t)).digest("hex");
const secret = (prefix, bytes = 32) => `${prefix}_${randomBytes(bytes).toString("base64url")}`;
const bearer = (req) => (req.get("authorization") || "").match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || "";
const str = (v, max) => typeof v === "string" && v.trim().length > 0 && v.length <= max;

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

function clientIp(req) {
  return (ON_VERCEL && req.get("x-real-ip")) || req.socket?.remoteAddress || "unknown";
}

// Current failed-credential count for this IP (read-only peek).
async function authFailures(store, req) {
  return Number((await store.getCache(`rl:authfail:${clientIp(req)}`)) || 0);
}

// Database-backed fixed-window limits work across serverless instances.
async function limited(store, key, windowMs, max) {
  return (await store.hit(`rl:${key}`, windowMs)) > max;
}

const ADJ = ["amber", "brisk", "cobalt", "dusky", "ember", "feral", "ghost", "hollow", "ivory", "jade", "lunar", "mossy", "neon", "onyx", "quiet", "rusty", "silent", "teal", "umbra", "velvet", "wired"];
const NOUN = ["badger", "comet", "falcon", "gecko", "heron", "ibis", "jackal", "kestrel", "lynx", "marten", "newt", "otter", "panda", "quokka", "raven", "shrike", "tapir", "viper", "wombat", "yak"];
const randomLabel = () => `${ADJ[randomBytes(1)[0] % ADJ.length]}-${NOUN[randomBytes(1)[0] % NOUN.length]}-${randomBytes(2).toString("hex")}`;
const cleanLabel = (v) => String(v || "").replace(/[^A-Za-z0-9._-]/g, "-").replace(/-+/g, "-").slice(0, 40).replace(/^-|-$/g, "");

async function fleetBySlug(req, res) {
  const c = await ctx();
  const slug = String(req.params.slug || "");
  if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
    res.status(404).json({ error: "fleet not found" });
    return null;
  }
  const fleet = await c.store.getFleetBySlug(slug);
  if (!fleet) {
    res.status(404).json({ error: "fleet not found" });
    return null;
  }
  return fleet;
}

function isFleetAdmin(req, fleet) {
  const key = bearer(req);
  return Boolean(key && fleet.admin_key_hash && safeEqual(tokenHash(key), fleet.admin_key_hash));
}

async function requireFleetAdmin(req, res, next) {
  const c = await ctx();
  const fleet = await fleetBySlug(req, res);
  if (!fleet) return;
  if ((await authFailures(c.store, req)) >= RATE.authFailuresPerIp15m) return res.status(429).json({ error: "too many failed attempts; retry later" });
  if (isFleetAdmin(req, fleet)) {
    req.fleet = fleet;
    return next();
  }
  await c.store.hit(`rl:authfail:${clientIp(req)}`, 15 * 60000);
  return res.status(401).json({ error: "fleet admin key required" });
}

async function requireAgent(req, res, next) {
  const c = await ctx();
  const token = bearer(req);
  if (!token) return res.status(401).json({ error: "agent token required" });
  if ((await authFailures(c.store, req)) >= RATE.authFailuresPerIp15m) return res.status(429).json({ error: "too many failed attempts; retry later" });
  const hit = await c.store.findMachineByTokenHash(tokenHash(token));
  if (!hit || hit.machine.revoked) {
    await c.store.hit(`rl:authfail:${clientIp(req)}`, 15 * 60000);
    return res.status(401).json({ error: "unknown or revoked agent token" });
  }
  const fleet = await c.store.getFleet(hit.fleetId);
  if (!fleet) return res.status(401).json({ error: "fleet no longer exists" });
  req.fleet = fleet;
  req.view = c.store.forFleet(fleet.id);
  req.machine = hit.machine;
  next();
}

function publicFleet(f) {
  return {
    slug: f.slug,
    name: f.name,
    community: Boolean(f.community),
    open_join: Boolean(f.open_join),
    created_at: f.created_at,
    machine_limit: f.community ? LIMITS.machinesCommunity : LIMITS.machinesPerFleet,
  };
}

function siteUrl(req) {
  return ENV.PUBLIC_URL || `${ON_VERCEL ? "https" : req.protocol}://${req.get("host")}`;
}

function joinCommand(req, fleet, code) {
  const site = siteUrl(req);
  const cloud = site.includes("complyd-ded.vercel.app") ? "" : ` --cloud ${site}`;
  return `npx github:dedsec-terminal/complyd-agent join ${fleet.slug}${code ? ` --code ${code}` : ""}${cloud}`;
}

// ---------- state ----------

async function buildState(fleet) {
  const c = await ctx();
  const view = c.store.forFleet(fleet.id);
  const now = Date.now();
  const machines = (await view.listMachines()).filter((m) => !m.revoked).map(({ token_hash: _t, ...m }) => ({ ...m, last_heartbeat_at: simulatedHeartbeat(m, now) }));
  const ids = new Set(machines.map((m) => m.id));
  const projects = (await view.listProjects()).filter((p) => ids.has(p.machine_id) && !p.removed);
  const pids = new Set(projects.map((p) => p.id));
  const raw = (await view.listFindings()).filter((f) => pids.has(f.project_id));
  const cves = [...new Set(raw.flatMap((f) => f.cves || []))];
  const intel = await loadIntel(c.store, c.snapshot, cves, { live: true });
  const findings = sortFindings(applyIntel(raw, intel).map((f) => enrichFinding(f, c.policy, now)));
  const compliance = evaluateChecks({ now, policy: c.policy, machines, projects, findings, advisories_synced_at: fleet.advisories_synced_at });
  const open = findings.filter((f) => f.status !== "resolved");
  for (const m of machines) {
    const mine = open.filter((f) => f.machine_id === m.id);
    m.project_count = projects.filter((p) => p.machine_id === m.id).length;
    m.open_findings = mine.length;
    m.critical = mine.filter((f) => f.severity === "critical").length;
  }
  for (const p of projects) {
    p.open_findings = open.filter((f) => f.project_id === p.id).length;
    p.machine_label = machines.find((m) => m.id === p.machine_id)?.label;
  }
  return {
    generated_at: new Date(now).toISOString(),
    fleet: publicFleet(fleet),
    policy: { id: c.policy.id, name: c.policy.name, timelines: c.policy.timelines, kev_days: c.policy.kev.days },
    machines,
    projects,
    findings,
    compliance,
    metrics: remediationMetrics(findings),
    intel: { kev: intel.kev_meta, epss_scored: Object.keys(intel.epss).length },
    advisories_synced_at: fleet.advisories_synced_at || null,
  };
}

// ---------- app ----------

export const app = express();
app.disable("x-powered-by");
app.set("trust proxy", false);
app.use(express.json({ limit: "1mb" }));
app.use((_req, res, next) => {
  res.set("Cache-Control", "no-store");
  res.set("X-Content-Type-Options", "nosniff");
  next();
});

const api = express.Router();

api.get("/health", (_req, res) => res.json({ ok: true }));

api.get("/system", async (_req, res) => {
  const c = await ctx();
  res.json({
    name: TOOL.name,
    version: TOOL.version,
    storage: c.store.kind,
    durable: c.store.durable,
    signups_open: ENV.COMPLYD_DISABLE_SIGNUPS !== "1" && (c.store.durable || !ON_VERCEL),
    community: COMMUNITY,
    evidence_key_id: keyId(c.signingKey.publicKey),
  });
});

// Create a fleet: one click, no account. Returns the admin key exactly once.
api.post("/fleets", async (req, res) => {
  const c = await ctx();
  if (ENV.COMPLYD_DISABLE_SIGNUPS === "1") return res.status(503).json({ error: "new fleets are temporarily disabled" });
  if (ON_VERCEL && !c.store.durable) return res.status(503).json({ error: "this deployment has no database configured" });
  const ip = clientIp(req);
  if (await limited(c.store, `fleet:ip:${ip}`, HOUR, RATE.fleetCreatePerIpHour)) return res.status(429).json({ error: "fleet creation limit reached for your network; try again in an hour" });
  if (await limited(c.store, "fleet:global", DAY, RATE.fleetCreateGlobalDay)) return res.status(429).json({ error: "daily fleet creation limit reached; try again tomorrow" });
  // Lazy cleanup of fleets inactive for 30 days (cascades to their records).
  for (const id of await c.store.staleFleets(new Date(Date.now() - INACTIVE_DAYS * DAY).toISOString())) await c.store.deleteFleet(id);
  if ((await c.store.countFleets()) >= LIMITS.totalFleets) return res.status(503).json({ error: "capacity reached; try again later" });

  const name = cleanLabel(req.body?.name).replace(/-/g, " ").trim() || "My fleet";
  const adminKey = secret("cfk");
  const joinCode = secret("cfj", 12);
  const slug = `${cleanLabel(name).toLowerCase().slice(0, 18) || "fleet"}-${randomBytes(6).toString("hex")}`.replace(/[^a-z0-9-]/g, "");
  const now = new Date().toISOString();
  const fleet = {
    id: `fleet_${randomBytes(10).toString("hex")}`,
    slug,
    name,
    community: false,
    open_join: false,
    admin_key_hash: tokenHash(adminKey),
    join_code: joinCode, // enroll-only capability, shown to admins, rotatable
    created_at: now,
    last_active: now,
  };
  await c.store.createFleet(fleet);
  res.status(201).json({
    fleet: publicFleet(fleet),
    admin_key: adminKey,
    join_code: joinCode,
    dashboard_url: `${siteUrl(req)}/dashboard/f/${slug}`,
    join_command: joinCommand(req, fleet, joinCode),
  });
});

api.get("/fleets/:slug", async (req, res) => {
  const fleet = await fleetBySlug(req, res);
  if (fleet) res.json({ fleet: publicFleet(fleet), join_command: fleet.open_join ? joinCommand(req, fleet) : null });
});

api.get("/fleets/:slug/state", async (req, res) => {
  const fleet = await fleetBySlug(req, res);
  if (fleet) res.json(await buildState(fleet));
});

// ----- fleet admin -----

api.get("/fleets/:slug/admin", requireFleetAdmin, (req, res) => {
  res.json({ ok: true, join_code: req.fleet.join_code || null, join_command: joinCommand(req, req.fleet, req.fleet.open_join ? null : req.fleet.join_code) });
});

api.post("/fleets/:slug/join-code/rotate", requireFleetAdmin, async (req, res) => {
  const c = await ctx();
  const join_code = secret("cfj", 12);
  await c.store.patchFleet(req.fleet.id, { join_code });
  res.json({ join_code, join_command: joinCommand(req, req.fleet, join_code) });
});

api.post("/fleets/:slug/admin-key/rotate", requireFleetAdmin, async (req, res) => {
  const c = await ctx();
  const admin_key = secret("cfk");
  await c.store.patchFleet(req.fleet.id, { admin_key_hash: tokenHash(admin_key) });
  res.json({ admin_key });
});

api.delete("/fleets/:slug", requireFleetAdmin, async (req, res) => {
  if (req.fleet.permanent) return res.status(400).json({ error: "the community fleet cannot be deleted" });
  const c = await ctx();
  await c.store.deleteFleet(req.fleet.id);
  res.json({ ok: true });
});

api.delete("/fleets/:slug/machines/:id", requireFleetAdmin, async (req, res) => {
  const c = await ctx();
  const view = c.store.forFleet(req.fleet.id);
  const m = await view.getMachine(String(req.params.id));
  if (!m) return res.status(404).json({ error: "machine not found" });
  await view.deleteMachine(m.id);
  res.json({ ok: true });
});

api.post("/fleets/:slug/findings/:id/exception", requireFleetAdmin, async (req, res) => {
  const c = await ctx();
  const view = c.store.forFleet(req.fleet.id);
  const f = await view.getFinding(String(req.params.id));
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
  f.exception = { type: request.type, justification: request.justification, requested_by: request.requested_by, approved_by: request.approved_by, approved_at: now.toISOString(), expires_at: new Date(now.getTime() + request.days * DAY).toISOString() };
  await view.putFindings([f]);
  res.json({ ok: true, exception: f.exception });
});

api.delete("/fleets/:slug/findings/:id/exception", requireFleetAdmin, async (req, res) => {
  const c = await ctx();
  const view = c.store.forFleet(req.fleet.id);
  const f = await view.getFinding(String(req.params.id));
  if (!f?.exception) return res.status(404).json({ error: "no exception to revoke" });
  delete f.exception;
  await view.putFindings([f]);
  res.json({ ok: true });
});

// ----- agent -----

api.post("/agent/join", async (req, res) => {
  const c = await ctx();
  if (ON_VERCEL && !c.store.durable) return res.status(503).json({ error: "this deployment has no database configured" });
  const ip = clientIp(req);
  if (await limited(c.store, `join:ip:${ip}`, HOUR, RATE.joinPerIpHour)) return res.status(429).json({ error: "too many enrollments from your network; try again later" });
  if ((await authFailures(c.store, req)) >= RATE.authFailuresPerIp15m) return res.status(429).json({ error: "too many failed attempts; retry later" });
  const b = req.body || {};
  const fleet = await c.store.getFleetBySlug(String(b.fleet || "").toLowerCase());
  if (!fleet) return res.status(404).json({ error: "fleet not found" });
  if (!fleet.open_join && !(b.join_code && fleet.join_code && safeEqual(b.join_code, fleet.join_code))) {
    await c.store.hit(`rl:authfail:${ip}`, 15 * 60000);
    return res.status(401).json({ error: "invalid join code for this fleet" });
  }
  if (fleet.community && (await limited(c.store, `join:community:${ip}`, DAY, RATE.communityJoinPerIpDay))) {
    return res.status(429).json({ error: "community fleet allows a few machines per network per day; create your own fleet instead" });
  }
  const view = c.store.forFleet(fleet.id);
  let machines = (await view.listMachines()).filter((m) => !m.demo);
  if (fleet.community) {
    // Community seats are recycled: machines silent for 14 days are removed.
    const cutoff = Date.now() - COMMUNITY_IDLE_DAYS * DAY;
    for (const m of machines.filter((x) => new Date(x.last_heartbeat_at).getTime() < cutoff)) await view.deleteMachine(m.id);
    machines = machines.filter((x) => new Date(x.last_heartbeat_at).getTime() >= cutoff);
  }
  const cap = fleet.community ? LIMITS.machinesCommunity : LIMITS.machinesPerFleet;
  if (machines.length >= cap) return res.status(409).json({ error: `this fleet is full (${cap} machines)` });

  // Community: never store hostnames. Private fleets: the agent's label (defaults to hostname).
  const label = (fleet.community ? cleanLabel(b.label) : cleanLabel(b.label || b.hostname)) || randomLabel();
  const token = secret("cpd");
  const now = new Date().toISOString();
  const machine = {
    id: `m_${randomBytes(10).toString("hex")}`,
    label,
    os: ["darwin", "linux", "win32"].includes(b.os) ? b.os : "other",
    agent_version: str(b.agent_version, 20) ? b.agent_version : "unknown",
    token_hash: tokenHash(token),
    enrolled_at: now,
    last_heartbeat_at: now,
    demo: false,
  };
  await view.putMachine(machine);
  await c.store.patchFleet(fleet.id, {});
  res.status(201).json({ machine_id: machine.id, label, agent_token: token, fleet: publicFleet(fleet), dashboard_url: `${siteUrl(req)}/dashboard/f/${fleet.slug}` });
});

api.post("/agent/heartbeat", requireAgent, async (req, res) => {
  const c = await ctx();
  if (await limited(c.store, `hb:${req.machine.id}`, HOUR, RATE.heartbeatPerMachineHour)) return res.status(429).json({ error: "heartbeat rate limit" });
  const ok = await req.view.patchMachine(req.machine.id, { last_heartbeat_at: new Date().toISOString(), ...(str(req.body?.agent_version, 20) ? { agent_version: req.body.agent_version } : {}) });
  if (!ok) return res.status(401).json({ error: "machine was removed" });
  await c.store.patchFleet(req.fleet.id, {});
  res.json({ ok: true });
});

function validateInventory(body) {
  if (!body || !Array.isArray(body.projects)) return "projects[] required";
  if (body.projects.length > LIMITS.projectsPerRequest) return `at most ${LIMITS.projectsPerRequest} projects per request`;
  for (const p of body.projects) {
    if (!p || typeof p !== "object") return "invalid project entry";
    if (p.manifests !== undefined && !Array.isArray(p.manifests)) return "project.manifests must be an array";
    if (!str(p.root_id, 128) || !/^[A-Za-z0-9_-]+$/.test(p.root_id)) return "project.root_id required";
    if (!Array.isArray(p.packages) || p.packages.length > LIMITS.packagesPerProject) return `project.packages must be an array of at most ${LIMITS.packagesPerProject}`;
    if (p.errors !== undefined && (!Array.isArray(p.errors) || p.errors.length > 50)) return "project.errors must be an array";
    for (const k of p.packages) {
      if (!k || typeof k !== "object") return "invalid package entry";
      if (!ECOSYSTEMS.has(k.ecosystem)) return `unsupported ecosystem ${String(k.ecosystem).slice(0, 20)}`;
      if (!str(k.name, 214) || !str(k.version, 64)) return "package name/version invalid";
    }
  }
  return null;
}

api.post("/agent/inventory", requireAgent, async (req, res) => {
  const c = await ctx();
  if (await limited(c.store, `inv:${req.machine.id}`, HOUR, RATE.inventoryPerMachineHour)) return res.status(429).json({ error: "scan upload limit reached for this machine; try again later" });
  const err = validateInventory(req.body);
  if (err) return res.status(400).json({ error: err });
  const existingIds = new Set((await req.view.listProjects()).filter((x) => !x.removed).map((x) => x.id));
  const cache = osvCache(c.store, null);
  const results = [];
  for (const p of req.body.projects) {
    const pid = projectIdFor(req.machine.id, p.root_id);
    if (p.removed === true && !existingIds.has(pid)) {
      results.push({ project_id: pid, status: "ignored" }); // nothing to remove; never create rows
      continue;
    }
    if (!existingIds.has(pid) && existingIds.size >= LIMITS.projectsPerFleet) {
      results.push({ project_id: pid, status: "rejected", error: `project limit (${LIMITS.projectsPerFleet}) reached` });
      continue;
    }
    existingIds.add(pid);
    const packages = p.packages.map((k) => ({ ecosystem: k.ecosystem, name: k.name, version: k.version, resolved: k.resolved !== false, direct: Boolean(k.direct), dev: Boolean(k.dev), manifest: str(k.manifest, 64) ? k.manifest : null }));
    results.push(
      await ingestProject(req.view, {
        machine: req.machine,
        project: { root: p.root_id, name: cleanLabel(p.name) || "project", manifests: (p.manifests || []).filter((m) => str(m, 64)) },
        packages,
        cache,
        client_errors: (p.errors || []).map(String),
        removed: p.removed === true && packages.length === 0,
      }),
    );
  }
  const now = new Date().toISOString();
  // Update-only: if an admin removed the machine while we were scanning, purge what we wrote.
  if (!(await req.view.patchMachine(req.machine.id, { last_heartbeat_at: now, last_inventory_at: now }))) {
    await req.view.deleteMachine(req.machine.id);
    return res.status(401).json({ error: "machine was removed" });
  }
  const scanned = results.filter((r) => r.status === "complete" || r.status === "incomplete");
  await c.store.patchFleet(req.fleet.id, scanned.length && scanned.every((r) => r.status === "complete") ? { advisories_synced_at: now } : {});
  res.json({ ok: true, results, dashboard_url: `${siteUrl(req)}/dashboard/f/${req.fleet.slug}` });
});

// ----- reports -----

api.get("/fleets/:slug/reports/poam.csv", async (req, res) => {
  const fleet = await fleetBySlug(req, res);
  if (!fleet) return;
  const state = await buildState(fleet);
  const assets = Object.fromEntries(state.projects.map((p) => [p.id, { project: p.name, root: "", hostname: p.machine_label }]));
  res.set("Content-Type", "text/csv; charset=utf-8");
  res.set("Content-Disposition", `attachment; filename="complyd-poam-${fleet.slug}-${state.generated_at.slice(0, 10)}.csv"`);
  res.send(toPoamCsv(state.findings, { assets }));
});

api.get("/fleets/:slug/reports/evidence.json", async (req, res) => {
  const c = await ctx();
  if (ON_VERCEL && !ENV.EVIDENCE_SIGNING_KEY) return res.status(503).json({ error: "evidence signing key not configured" });
  const fleet = await fleetBySlug(req, res);
  if (!fleet) return;
  const state = await buildState(fleet);
  const pack = {
    schema: "complyd.evidence/v2",
    generated_at: state.generated_at,
    generator: { name: TOOL.name, version: TOOL.version },
    fleet: { slug: fleet.slug, name: fleet.name, id: fleet.id },
    scope: {
      machines: state.machines.length,
      projects: state.projects.length,
      demo_machines: state.machines.filter((m) => m.demo).length,
      note: "Automated evidence for the dependency-security slice of the listed controls. Self-reported by enrolled agents; it does not by itself demonstrate compliance.",
    },
    policy: { id: c.policy.id, sha256: sha256(JSON.stringify(c.policy)), timelines: c.policy.timelines, kev_days: c.policy.kev.days },
    advisories: { synced_at: state.advisories_synced_at, kev_catalog: state.intel.kev },
    checks: state.compliance.checks.map(({ id, title, status, summary }) => ({ id, title, status, summary })),
    frameworks: state.compliance.frameworks.map((fw) => ({ id: fw.id, counts: fw.counts, controls: fw.controls.map(({ id, status }) => ({ id, status })) })),
    gate: { pass: state.compliance.gate.pass, violations: state.compliance.gate.violations.length },
    remediation_metrics: state.metrics,
    findings: state.findings.map((f) => ({
      id: f.id,
      advisory: f.display_id,
      package: `${f.package.ecosystem}:${f.package.name}@${f.package.version}`,
      severity: f.severity,
      kev: Boolean(f.kev),
      status: f.status,
      first_seen: f.first_seen,
      due_at: f.sla.due_at,
      sla: f.sla.state,
      resolved_at: f.resolved_at || null,
      exception: f.exception ? { type: f.exception.type, approved_by: f.exception.approved_by, expires_at: f.exception.expires_at } : null,
    })),
  };
  res.set("Content-Disposition", `attachment; filename="complyd-evidence-${fleet.slug}-${state.generated_at.slice(0, 10)}.json"`);
  res.json(signPack(pack, c.signingKey));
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
app.use((err, _req, res, _next) => {
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "payload too large" });
  if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "invalid JSON" });
  console.error(err);
  res.status(500).json({ error: "internal error" });
});

export default app;
