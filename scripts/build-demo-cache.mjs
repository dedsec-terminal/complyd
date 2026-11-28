// Snapshot the advisory data the demo fleet needs (OSV records, KEV entries, EPSS
// scores) so the serverless demo starts instantly without calling external APIs.
// Run at build time; the server falls back to live lookups if the file is missing.
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanPackages, normalizePackageName } from "../core/osv.js";
import { fetchKev, fetchEpss } from "../core/intel.js";
import { allDemoPackages } from "../server/demo/fleet.js";

const out = fileURLToPath(new URL("../server/demo/advisory-snapshot.json", import.meta.url));
const pkgs = allDemoPackages();
const queries = {};
const vulns = {};
const cache = {
  getQuery: async () => null,
  setQuery: async (k, ids) => (queries[k] = ids),
  getVuln: async () => null,
  setVuln: async (id, rec) => (vulns[id] = rec),
};

const started = Date.now();
const result = await scanPackages(pkgs, { cache });
if (result.errors.length) {
  console.error("OSV errors:", result.errors);
  process.exit(1);
}

// Trim records to what matching needs, keeping only affected entries for demo packages.
const names = new Set(pkgs.map((p) => `${p.ecosystem}:${normalizePackageName(p.ecosystem, p.name)}`));
for (const [id, r] of Object.entries(vulns)) {
  vulns[id] = {
    id: r.id,
    aliases: r.aliases,
    summary: r.summary,
    details: r.summary ? undefined : (r.details || "").slice(0, 300),
    published: r.published,
    modified: r.modified,
    withdrawn: r.withdrawn,
    severity: r.severity,
    database_specific: r.database_specific ? { severity: r.database_specific.severity, cwe_ids: r.database_specific.cwe_ids, "malicious-packages-origins": r.database_specific["malicious-packages-origins"] ? true : undefined } : undefined,
    references: (r.references || []).slice(0, 4),
    affected: (r.affected || []).filter((a) => names.has(`${(a.package?.ecosystem || "").split(":")[0]}:${normalizePackageName(a.package?.ecosystem, a.package?.name || "")}`)).map((a) => ({ package: a.package, ranges: (a.ranges || []).filter((x) => x.type !== "GIT"), versions: a.versions, severity: a.severity })),
  };
}

const cves = [...new Set(result.findings.flatMap((f) => f.cves))];
let kev = {};
let kevMeta = null;
try {
  const catalog = await fetchKev();
  kevMeta = { catalog_version: catalog.catalog_version, released: catalog.released, count: catalog.count };
  for (const c of cves) if (catalog.entries[c]) kev[c] = catalog.entries[c];
} catch (e) {
  console.warn("KEV unavailable:", e.message);
}
let epss = {};
try {
  epss = await fetchEpss(cves);
} catch (e) {
  console.warn("EPSS unavailable:", e.message);
}

writeFileSync(out, JSON.stringify({ generated_at: new Date().toISOString(), queries, vulns, kev, kev_meta: kevMeta, epss }));
const sev = {};
for (const f of result.findings) sev[f.severity] = (sev[f.severity] || 0) + 1;
console.log(`advisory snapshot: ${pkgs.length} packages, ${Object.keys(vulns).length} records, ${result.findings.length} grouped findings ${JSON.stringify(sev)}, KEV hits: ${Object.keys(kev).join(", ") || "none"}, malicious: ${result.findings.filter((f) => f.malicious).map((f) => f.package.name).join(", ") || "none"} (${Date.now() - started}ms)`);
