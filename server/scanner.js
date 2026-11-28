// Inventory ingestion and the finding lifecycle (fleet-scoped).
//
// * Finding identity = project + ecosystem + package name + canonical advisory. The
//   version is not part of it, and an existing finding whose advisory IDs overlap is
//   reused, so neither upgrades-to-another-vulnerable-version nor a newly published
//   alias resets the original discovery date (the SLA clock).
// * Findings auto-resolve only after a COMPLETE scan of the same project; agent-side
//   parse errors or advisory lookup failures make a scan incomplete.
// * Package lists are not persisted. Only counts and derived findings are stored.

import { createHash } from "node:crypto";
import { scanPackages, normalizePackageName } from "../core/osv.js";
import { fetchKev, fetchEpss } from "../core/intel.js";

const HOUR = 3600000;
const sha = (s) => createHash("sha256").update(s).digest("hex");

export function projectIdFor(machineId, root) {
  return `p_${sha(`${machineId}:${String(root).toLowerCase()}`).slice(0, 20)}`;
}

export function findingIdFor(projectId, f) {
  return `f_${sha(`${projectId}:${f.package.ecosystem}:${normalizePackageName(f.package.ecosystem, f.package.name)}:${f.advisory_id}`).slice(0, 20)}`;
}

// Advisory caches are global (public data shared across fleets); the demo snapshot
// is only consulted for the seeded demo machines.
export function osvCache(store, snapshot = null) {
  return {
    async getQuery(k) {
      return (await store.getCache(`q:${k}`)) || snapshot?.queries?.[k] || null;
    },
    async setQuery(k, ids) {
      if (ids.length) await store.setCache(`q:${k}`, ids, 6 * HOUR); // clean packages are not retained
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
 * input: { machine, project: { root, name, manifests }, packages, client_errors, removed,
 *          now, cache, fetchImpl }
 * fleet: a fleet-scoped store view (store.forFleet(id)).
 */
export async function ingestProject(fleet, input) {
  const now = input.now || new Date().toISOString();
  const { machine } = input;
  const projectId = projectIdFor(machine.id, input.project.root);
  const prev = await fleet.getProject(projectId);
  const packages = input.packages;

  let scan;
  try {
    scan = await scanPackages(packages, { cache: input.cache, fetchImpl: input.fetchImpl });
  } catch (e) {
    scan = { findings: [], errors: [e.message], scanned: 0 };
  }
  const clientErrors = (input.client_errors || []).map((e) => `agent: ${String(e).slice(0, 200)}`);
  scan.errors = [...clientErrors, ...scan.errors];
  const complete = scan.errors.length === 0;

  const project = {
    ...(prev || {}),
    id: projectId,
    machine_id: machine.id,
    name: input.project.name,
    manifests: (input.project.manifests || []).slice(0, 20),
    ecosystems: [...new Set(packages.map((p) => p.ecosystem))],
    package_count: packages.length,
    direct_count: packages.filter((p) => p.direct).length,
    last_inventory_at: now,
    last_scan_at: now,
    last_scan_status: complete ? "complete" : "incomplete",
    last_scan_errors: scan.errors.slice(0, 5),
    removed: Boolean(input.removed),
    demo: Boolean(machine.demo),
  };
  await fleet.putProject(project);

  const existing = new Map((await fleet.listFindings({ project_id: projectId })).map((f) => [f.id, f]));
  const seen = new Set();
  const writes = [];
  let opened = 0;
  let reopened = 0;
  let resolved = 0;

  const grouped = new Map();
  for (const hit of scan.findings) {
    const key = findingIdFor(projectId, hit);
    const g = grouped.get(key);
    if (!g) grouped.set(key, { ...hit, versions: [hit.package.version] });
    else g.versions.push(hit.package.version);
  }
  const findExisting = (hit, key) => {
    if (existing.has(key)) return existing.get(key);
    const ids = new Set(hit.ids);
    return [...existing.values()].find(
      (f) =>
        !seen.has(f.id) &&
        f.package.ecosystem === hit.package.ecosystem &&
        normalizePackageName(f.package.ecosystem, f.package.name) === normalizePackageName(hit.package.ecosystem, hit.package.name) &&
        (f.ids || []).some((x) => ids.has(x)),
    );
  };

  for (const [key, hit] of grouped) {
    const pkg = packages.find((p) => p.ecosystem === hit.package.ecosystem && p.name === hit.package.name && p.version === hit.package.version) || hit.package;
    const prior = findExisting(hit, key);
    const id = prior?.id || key;
    seen.add(id);
    const { versions, ...rest } = hit;
    const finding = {
      ...(prior || {}),
      ...rest,
      id,
      project_id: projectId,
      machine_id: machine.id,
      package: { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version, resolved: pkg.resolved !== false, direct: Boolean(pkg.direct), dev: Boolean(pkg.dev), manifest: pkg.manifest || null },
      affected_versions: [...new Set(versions)],
      first_seen: prior?.first_seen || now,
      last_seen: now,
      demo: Boolean(machine.demo),
    };
    if (!prior) {
      finding.status = "open";
      opened += 1;
    } else if (prior.status === "resolved") {
      finding.status = "open";
      delete finding.resolved_at;
      delete finding.resolution;
      delete finding.closure_evidence;
      if (finding.exception) finding.previous_exception = finding.exception; // never carries over
      delete finding.exception;
      reopened += 1;
    }
    writes.push(finding);
  }

  if (complete) {
    for (const [id, f] of existing) {
      if (seen.has(id) || f.status === "resolved") continue;
      const current = packages.find((p) => p.ecosystem === f.package.ecosystem && normalizePackageName(p.ecosystem, p.name) === normalizePackageName(f.package.ecosystem, f.package.name));
      writes.push({
        ...f,
        status: "resolved",
        resolved_at: now,
        resolution: input.removed ? "project removed from monitored folders" : current ? `upgraded to ${current.version}` : "package removed",
        closure_evidence: { scan_at: now, scan_status: "complete", packages_scanned: packages.length },
      });
      resolved += 1;
    }
  }
  await fleet.putFindings(writes);
  return { project_id: projectId, status: project.last_scan_status, packages: packages.length, findings: grouped.size, opened, reopened, resolved, errors: scan.errors.slice(0, 3) };
}

/** KEV + EPSS, cached globally for 12h. Falls back to the bundled snapshot. */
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
      /* fall back to snapshot */
    }
  }
  if (!kev) {
    kev = snapshot?.kev || {};
    meta = snapshot?.kev_meta ? { ...snapshot.kev_meta, fetched_at: snapshot.generated_at, source: "deploy-time snapshot" } : null;
  }
  const epss = { ...(snapshot?.epss || {}), ...((await store.getCache("intel:epss")) || {}) };
  const missing = cves.filter((c) => !epss[c]);
  if (missing.length && live) {
    try {
      Object.assign(epss, await fetchEpss(missing.slice(0, 200)));
      await store.setCache("intel:epss", epss, 12 * HOUR);
    } catch {
      /* EPSS is optional */
    }
  }
  return { kev, kev_meta: meta, epss };
}
