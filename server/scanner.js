// Inventory ingestion and the finding lifecycle.
//
// Finding identity = machine + project + ecosystem + package name + canonical advisory.
// The version is deliberately NOT part of the identity: upgrading to another still-
// vulnerable version keeps the original discovery date (the SLA clock never resets).
// Findings auto-resolve only after a COMPLETE scan of the same project no longer
// detects them; failed or partial scans never close findings.

import { createHash } from "node:crypto";
import { scanPackages, normalizePackageName } from "../core/osv.js";
import { fetchKev, fetchEpss } from "../core/intel.js";
import { recordAudit } from "./audit.js";

const HOUR = 3600000;
const sha = (s) => createHash("sha256").update(s).digest("hex");

export function projectIdFor(machineId, root) {
  return `p_${sha(`${machineId}:${String(root).toLowerCase()}`).slice(0, 20)}`;
}

export function findingIdFor(projectId, f) {
  return `f_${sha(`${projectId}:${f.package.ecosystem}:${normalizePackageName(f.package.ecosystem, f.package.name)}:${f.advisory_id}`).slice(0, 20)}`;
}

export function osvCache(store, snapshot) {
  return {
    async getQuery(k) {
      return (await store.getCache(`q:${k}`)) || snapshot?.queries?.[k] || null;
    },
    async setQuery(k, ids) {
      await store.setCache(`q:${k}`, ids, 6 * HOUR);
    },
    async getVuln(id) {
      return (await store.getCache(`v:${id}`)) || snapshot?.vulns?.[id] || null;
    },
    async setVuln(id, rec) {
      await store.setCache(`v:${id}`, rec, 24 * HOUR);
    },
  };
}

/**
 * Ingest one project inventory and reconcile findings.
 * input: { machine, project: { root, name, manifests }, packages, now, cache, actor, fetchImpl }
 */
export async function ingestProject(store, input) {
  const now = input.now || new Date().toISOString();
  const { machine } = input;
  const projectId = projectIdFor(machine.id, input.project.root);
  const prev = await store.getProject(projectId);
  const packages = input.packages.map((p) => ({ ...p, project_id: projectId, machine_id: machine.id }));
  const snapshotHash = sha(JSON.stringify(packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`).sort()));

  let scan;
  try {
    scan = await scanPackages(packages, { cache: input.cache, fetchImpl: input.fetchImpl });
  } catch (e) {
    scan = { findings: [], errors: [e.message], scanned: 0 };
  }
  const complete = scan.errors.length === 0;

  const project = {
    ...(prev || {}),
    id: projectId,
    machine_id: machine.id,
    name: input.project.name || String(input.project.root).split(/[\\/]/).pop(),
    root: input.project.root,
    manifests: input.project.manifests || [],
    ecosystems: [...new Set(packages.map((p) => p.ecosystem))],
    package_count: packages.length,
    snapshot_hash: snapshotHash,
    last_inventory_at: now,
    last_scan_at: now,
    last_scan_status: complete ? "complete" : "incomplete",
    last_scan_errors: scan.errors.slice(0, 5),
    demo: Boolean(machine.demo),
    owner: machine.owner || prev?.owner || null,
  };
  await store.putProject(project);
  await store.setPackages(projectId, packages);

  const existing = new Map((await store.listFindings({ project_id: projectId })).map((f) => [f.id, f]));
  const seen = new Set();
  let opened = 0;
  let reopened = 0;
  let resolved = 0;
  const actor = input.actor || `agent:${machine.hostname}`;

  for (const hit of scan.findings) {
    const pkg = packages.find((p) => p.ecosystem === hit.package.ecosystem && p.name === hit.package.name && p.version === hit.package.version) || hit.package;
    const id = findingIdFor(projectId, hit);
    seen.add(id);
    const prior = existing.get(id);
    const finding = {
      ...(prior || {}),
      ...hit,
      id,
      project_id: projectId,
      machine_id: machine.id,
      package: { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version, resolved: pkg.resolved !== false, direct: Boolean(pkg.direct), dev: Boolean(pkg.dev), manifest: pkg.manifest || null },
      first_seen: prior?.first_seen || now,
      last_seen: now,
      demo: Boolean(machine.demo),
    };
    if (!prior) {
      finding.status = "open";
      opened += 1;
      await recordAudit(store, { at: now, actor, action: "finding.opened", target: id, detail: { advisory: hit.display_id, package: `${pkg.name}@${pkg.version}`, severity: hit.severity } });
    } else if (prior.status === "resolved") {
      finding.status = "open";
      delete finding.resolved_at;
      delete finding.resolution;
      reopened += 1;
      await recordAudit(store, { at: now, actor, action: "finding.reopened", target: id, detail: { advisory: hit.display_id, original_discovery: prior.first_seen } });
    }
    await store.putFinding(finding);
  }

  if (complete) {
    for (const [id, f] of existing) {
      if (seen.has(id) || f.status === "resolved") continue;
      const current = packages.find((p) => p.ecosystem === f.package.ecosystem && normalizePackageName(p.ecosystem, p.name) === normalizePackageName(f.package.ecosystem, f.package.name));
      const closed = {
        ...f,
        status: "resolved",
        resolved_at: now,
        resolution: current ? `upgraded to ${current.version}` : "package removed",
        closure_evidence: { scan_at: now, snapshot_hash: snapshotHash, scan_status: "complete" },
      };
      await store.putFinding(closed);
      resolved += 1;
      await recordAudit(store, { at: now, actor: "system:scanner", action: "finding.resolved", target: id, detail: { advisory: f.display_id, resolution: closed.resolution, snapshot_hash: snapshotHash.slice(0, 16) } });
    }
  }

  await recordAudit(store, {
    at: now,
    actor,
    action: complete ? "scan.completed" : "scan.incomplete",
    target: projectId,
    detail: { project: project.name, packages: packages.length, opened, reopened, resolved, errors: scan.errors.length },
  });
  return { project_id: projectId, status: project.last_scan_status, packages: packages.length, findings: scan.findings.length, opened, reopened, resolved };
}

/** KEV + EPSS, cached in the store for 12h. Falls back to the bundled snapshot. */
export async function loadIntel(store, snapshot, cves, { live = true } = {}) {
  let kev = (await store.getCache("intel:kev")) || null;
  let meta = (await store.getCache("intel:kev_meta")) || null;
  if (!kev && live) {
    try {
      const catalog = await fetchKev();
      kev = catalog.entries;
      meta = { catalog_version: catalog.catalog_version, released: catalog.released, count: catalog.count, fetched_at: new Date().toISOString() };
      await store.setCache("intel:kev", kev, 12 * HOUR);
      await store.setCache("intel:kev_meta", meta, 12 * HOUR);
    } catch {
      /* fall through to snapshot */
    }
  }
  if (!kev) {
    kev = snapshot?.kev || {};
    meta = snapshot?.kev_meta ? { ...snapshot.kev_meta, fetched_at: snapshot.generated_at, source: "build snapshot" } : null;
  }
  let epss = { ...(snapshot?.epss || {}), ...((await store.getCache("intel:epss")) || {}) };
  const missing = cves.filter((c) => !epss[c]);
  if (missing.length && live) {
    try {
      Object.assign(epss, await fetchEpss(missing));
      await store.setCache("intel:epss", epss, 12 * HOUR);
    } catch {
      /* EPSS is optional */
    }
  }
  return { kev, kev_meta: meta, epss };
}
