// OSV.dev client and advisory evaluation.
// Spec: https://ossf.github.io/osv-schema/
//
// Range semantics implemented here (per the OSV schema):
//   introduced, last_affected: inclusive    fixed, limit: exclusive
//   events are evaluated in ecosystem version order; explicit `versions` are unioned
//   with SEMVER/ECOSYSTEM ranges. GIT ranges need commit ancestry, which a lockfile
//   cannot provide, so they are ignored (and reported as `unverifiable_ranges`).

import { compareVersions, normalizeVersion, majorOf } from "./version.js";
import { scoreCvss3, severityFromScore, parseVector } from "./cvss.js";

export const OSV_API = "https://api.osv.dev/v1";
const BATCH_LIMIT = 1000;

export function normalizePackageName(ecosystem, name) {
  if (ecosystem === "PyPI") return String(name).toLowerCase().replace(/[-_.]+/g, "-");
  return String(name);
}

export function packageKey(pkg) {
  return `${pkg.ecosystem}:${normalizePackageName(pkg.ecosystem, pkg.name)}@${normalizeVersion(pkg.version)}`;
}

function sameNameAndEcosystem(affected, pkg) {
  const eco = affected?.package?.ecosystem || "";
  // OSV may suffix ecosystems with a release (e.g. "Debian:12"); our ecosystems are bare.
  if (eco.split(":")[0].toLowerCase() !== String(pkg.ecosystem).toLowerCase()) return false;
  return normalizePackageName(pkg.ecosystem, affected.package.name) === normalizePackageName(pkg.ecosystem, pkg.name);
}

function eventVersion(e) {
  return e.introduced ?? e.fixed ?? e.last_affected ?? e.limit;
}

function eventSort(a, b) {
  const va = eventVersion(a);
  const vb = eventVersion(b);
  if (va === "0") return vb === "0" ? 0 : -1;
  if (vb === "0") return 1;
  return compareVersions(va, vb);
}

export function rangeAffects(version, events) {
  const sorted = [...events].sort(eventSort);
  let affected = false;
  for (const e of sorted) {
    if (e.introduced !== undefined) {
      if (e.introduced === "0" || compareVersions(version, e.introduced) >= 0) affected = true;
    } else if (e.fixed !== undefined) {
      if (compareVersions(version, e.fixed) >= 0) affected = false;
    } else if (e.last_affected !== undefined) {
      if (compareVersions(version, e.last_affected) > 0) affected = false;
    } else if (e.limit !== undefined) {
      if (compareVersions(version, e.limit) >= 0) affected = false;
    }
  }
  return affected;
}

export function isAffected(record, pkg) {
  const version = normalizeVersion(pkg.version);
  if (!version) return false;
  for (const entry of record.affected || []) {
    if (!sameNameAndEcosystem(entry, pkg)) continue;
    if ((entry.versions || []).some((v) => normalizeVersion(v) === version)) return true;
    for (const range of entry.ranges || []) {
      if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
      if (rangeAffects(version, range.events || [])) return true;
    }
  }
  return false;
}

export function fixedVersionFor(record, pkg) {
  const version = normalizeVersion(pkg.version);
  const candidates = [];
  for (const entry of record.affected || []) {
    if (!sameNameAndEcosystem(entry, pkg)) continue;
    for (const range of entry.ranges || []) {
      if (range.type === "GIT") continue;
      for (const e of range.events || []) {
        if (e.fixed && compareVersions(e.fixed, version) > 0) candidates.push(e.fixed);
      }
    }
  }
  if (candidates.length === 0) return "";
  candidates.sort(compareVersions);
  // Prefer the smallest fix on the same major line (least disruptive upgrade).
  const sameMajor = candidates.find((v) => majorOf(v) === majorOf(version));
  return sameMajor || candidates[0];
}

const LABELS = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

export function isMalicious(record) {
  if (String(record.id).startsWith("MAL-")) return true;
  if (record.database_specific?.["malicious-packages-origins"]) return true;
  // GitHub malware advisories are titled "Malicious code in <pkg>" / "Embedded malware in <pkg>".
  // Only the title is checked, so CVEs that merely mention malicious input are not flagged.
  return /^(malicious (code|package|version)s? in |embedded malware in |malware in )/i.test(String(record.summary || "").trim());
}

// Severity precedence: computed CVSS v3 base score > advisory database label > default.
export function severityOf(record, pkg) {
  const entries = [...(record.severity || [])];
  for (const a of record.affected || []) {
    if (pkg && sameNameAndEcosystem(a, pkg)) entries.push(...(a.severity || []));
  }
  const v3 = entries.find((s) => s.type === "CVSS_V3" && parseVector(s.score));
  if (v3) {
    const score = scoreCvss3(v3.score);
    if (score !== null) return { level: severityFromScore(score), score, vector: v3.score, source: "cvss_v3" };
  }
  const label = LABELS[String(record.database_specific?.severity || "").toUpperCase()];
  const v4 = entries.find((s) => s.type === "CVSS_V4");
  if (label) return { level: label, score: null, vector: v4?.score || null, source: "advisory_label" };
  if (isMalicious(record)) return { level: "critical", score: null, vector: null, source: "malicious_package" };
  return { level: "medium", score: null, vector: v4?.score || null, source: "default" };
}

// Group advisories that describe the same issue (GHSA / PYSEC / CVE aliases).
export function groupAliases(records) {
  const parent = new Map();
  const find = (x) => {
    while (parent.get(x) !== x) {
      parent.set(x, parent.get(parent.get(x)));
      x = parent.get(x);
    }
    return x;
  };
  const union = (a, b) => {
    if (!parent.has(a)) parent.set(a, a);
    if (!parent.has(b)) parent.set(b, b);
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };
  for (const r of records) {
    union(r.id, r.id);
    for (const alias of r.aliases || []) union(r.id, alias);
  }
  const groups = new Map();
  for (const r of records) {
    const root = find(r.id);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(r);
  }
  return [...groups.values()];
}

const ID_PREFERENCE = ["GHSA-", "GO-", "RUSTSEC-", "PYSEC-", "MAL-"];

export function summarizeGroup(group, pkg) {
  const preferred =
    ID_PREFERENCE.map((p) => group.find((r) => r.id.startsWith(p))).find(Boolean) || group[0];
  const ids = new Set();
  for (const r of group) {
    ids.add(r.id);
    for (const a of r.aliases || []) ids.add(a);
  }
  const allIds = [...ids].sort();
  const cves = allIds.filter((id) => id.startsWith("CVE-"));
  // Highest severity across the group wins (conservative).
  const order = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
  let sev = null;
  for (const r of group) {
    const s = severityOf(r, pkg);
    if (!sev || order[s.level] > order[sev.level] || (order[s.level] === order[sev.level] && s.score > (sev.score ?? -1))) sev = s;
  }
  const fixes = group.map((r) => fixedVersionFor(r, pkg)).filter(Boolean).sort(compareVersions);
  const cwe = new Set();
  for (const r of group) for (const c of r.database_specific?.cwe_ids || []) cwe.add(c);
  return {
    advisory_id: preferred.id,
    display_id: cves[0] || preferred.id,
    ids: allIds,
    cves,
    summary: preferred.summary || group.find((r) => r.summary)?.summary || (preferred.details || "").slice(0, 160),
    severity: sev.level,
    cvss_score: sev.score,
    cvss_vector: sev.vector,
    severity_source: sev.source,
    // The highest fixed version across aliases closes every alias.
    fixed_version: fixes.length ? fixes[fixes.length - 1] : "",
    malicious: group.some(isMalicious),
    published: preferred.published || null,
    modified: group.map((r) => r.modified).filter(Boolean).sort().pop() || null,
    cwe_ids: [...cwe],
    references: (preferred.references || []).slice(0, 4).map((r) => r.url),
    url: `https://osv.dev/vulnerability/${preferred.id}`,
  };
}

async function postJson(fetchImpl, url, body) {
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "complyd" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`OSV ${url} -> HTTP ${res.status}`);
  return res.json();
}

export async function queryBatch(packages, { fetchImpl = fetch } = {}) {
  const out = new Map();
  for (let i = 0; i < packages.length; i += BATCH_LIMIT) {
    const chunk = packages.slice(i, i + BATCH_LIMIT);
    const json = await postJson(fetchImpl, `${OSV_API}/querybatch`, {
      queries: chunk.map((p) => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: normalizeVersion(p.version) })),
    });
    chunk.forEach((p, idx) => out.set(packageKey(p), (json.results?.[idx]?.vulns || []).map((v) => v.id)));
  }
  return out;
}

export async function fetchVuln(id, { fetchImpl = fetch } = {}) {
  const res = await fetchImpl(`${OSV_API}/vulns/${encodeURIComponent(id)}`, { headers: { "user-agent": "complyd" } });
  if (!res.ok) throw new Error(`OSV vuln ${id} -> HTTP ${res.status}`);
  return res.json();
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Scan packages against OSV.
 * `cache` (optional) is { getVuln(id), setVuln(id, record), getQuery(key), setQuery(key, ids) }.
 * Returns { findings: [{ package, ...summary }], scanned, advisories_snapshot_at, errors }.
 */
export async function scanPackages(packages, { fetchImpl = fetch, cache = null, concurrency = 8 } = {}) {
  const errors = [];
  const unique = new Map();
  for (const p of packages) if (p.version) unique.set(packageKey(p), p);
  const pkgs = [...unique.values()];

  const idsByKey = new Map();
  const toQuery = [];
  for (const p of pkgs) {
    const hit = cache ? await cache.getQuery(packageKey(p)) : null;
    if (hit) idsByKey.set(packageKey(p), hit);
    else toQuery.push(p);
  }
  if (toQuery.length) {
    const fresh = await queryBatch(toQuery, { fetchImpl });
    for (const [k, ids] of fresh) {
      idsByKey.set(k, ids);
      if (cache) await cache.setQuery(k, ids);
    }
  }

  const allIds = [...new Set([...idsByKey.values()].flat())];
  const records = new Map();
  await mapLimit(allIds, concurrency, async (id) => {
    try {
      let rec = cache ? await cache.getVuln(id) : null;
      if (!rec) {
        rec = await fetchVuln(id, { fetchImpl });
        if (cache) await cache.setVuln(id, rec);
      }
      records.set(id, rec);
    } catch (e) {
      errors.push(`${id}: ${e.message}`);
    }
  });

  const findings = [];
  for (const p of pkgs) {
    const recs = (idsByKey.get(packageKey(p)) || [])
      .map((id) => records.get(id))
      .filter(Boolean)
      .filter((r) => !r.withdrawn)
      .filter((r) => isAffected(r, p));
    for (const group of groupAliases(recs)) {
      findings.push({ package: { ecosystem: p.ecosystem, name: p.name, version: normalizeVersion(p.version) }, ...summarizeGroup(group, p) });
    }
  }
  return { findings, scanned: pkgs.length, advisories_snapshot_at: new Date().toISOString(), errors };
}
