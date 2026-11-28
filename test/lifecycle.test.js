import { test } from "node:test";
import assert from "node:assert/strict";
import { createMemoryStore } from "../server/store/memory.js";
import { ingestProject } from "../server/scanner.js";
import { verifyChain } from "../server/audit.js";
import { evaluateGate, resolvePolicy } from "../core/policy.js";

// Offline advisory cache: package key -> advisory ids, id -> record.
function fakeCache(queries, vulns) {
  return {
    getQuery: async (k) => queries[k] || [],
    setQuery: async () => {},
    getVuln: async (id) => vulns[id],
    setVuln: async () => {},
  };
}
const noNet = () => {
  throw new Error("network disabled in tests");
};
const adv = (id, aliases, name, fixed) => ({
  id,
  aliases,
  summary: `${id} summary`,
  database_specific: { severity: "HIGH" },
  affected: [{ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }],
});
const machine = { id: "m1", hostname: "host" };
const project = { root: "/src/app", name: "app" };
const pkg = (name, version) => ({ ecosystem: "npm", name, version, resolved: true, direct: true });

test("SLA clock survives a new preferred alias and duplicate versions collapse", async () => {
  const store = createMemoryStore();
  const t0 = "2026-01-01T00:00:00.000Z";
  // Day 0: only a CVE-style record is known.
  let cache = fakeCache({ "npm:lib@1.0.0": ["OSV-1"] }, { "OSV-1": adv("OSV-1", ["CVE-2026-1"], "lib", "2.0.0") });
  await ingestProject(store, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: t0, fetchImpl: noNet });
  const [first] = await store.listFindings();

  // Later a GHSA (preferred alias) is published for the same issue, and a second
  // vulnerable version appears in the lockfile.
  const recs = { "GHSA-a": adv("GHSA-a", ["CVE-2026-1", "OSV-1"], "lib", "2.0.0"), "OSV-1": adv("OSV-1", ["CVE-2026-1"], "lib", "2.0.0") };
  cache = fakeCache({ "npm:lib@1.0.0": ["GHSA-a", "OSV-1"], "npm:lib@1.5.0": ["GHSA-a", "OSV-1"] }, recs);
  await ingestProject(store, { machine, project, packages: [pkg("lib", "1.0.0"), pkg("lib", "1.5.0")], cache, now: "2026-02-01T00:00:00.000Z", fetchImpl: noNet });
  const all = await store.listFindings();
  assert.equal(all.length, 1, "one finding, not a new one per alias or version");
  assert.equal(all[0].id, first.id);
  assert.equal(all[0].first_seen, t0, "original discovery date retained");
  assert.equal(all[0].status, "open");
  assert.deepEqual(all[0].affected_versions.sort(), ["1.0.0", "1.5.0"]);
});

test("incomplete scans never close findings; reopened findings drop old exceptions", async () => {
  const store = createMemoryStore();
  const cache = fakeCache({ "npm:lib@1.0.0": ["GHSA-a"] }, { "GHSA-a": adv("GHSA-a", [], "lib", "2.0.0") });
  await ingestProject(store, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: "2026-01-01T00:00:00Z", fetchImpl: noNet });

  // Corrupt lockfile: agent reports an error and an empty package list.
  const r = await ingestProject(store, { machine, project, packages: [], client_errors: ["package-lock.json: Unexpected token"], cache, now: "2026-01-02T00:00:00Z", fetchImpl: noNet });
  assert.equal(r.status, "incomplete");
  let [f] = await store.listFindings();
  assert.equal(f.status, "open", "not closed by an incomplete scan");

  // Upgrade -> complete scan closes it with evidence.
  const fixedCache = fakeCache({ "npm:lib@2.0.0": [] }, {});
  await ingestProject(store, { machine, project, packages: [pkg("lib", "2.0.0")], cache: fixedCache, now: "2026-01-03T00:00:00Z", fetchImpl: noNet });
  [f] = await store.listFindings();
  assert.equal(f.status, "resolved");
  assert.equal(f.closure_evidence.scan_status, "complete");

  // Give it an exception, then regress: the exception must not silently carry over.
  await store.putFinding({ ...f, exception: { type: "risk_acceptance", approved_by: "b", requested_by: "a", justification: "x".repeat(25), expires_at: "2027-01-01T00:00:00Z" } });
  await ingestProject(store, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: "2026-01-04T00:00:00Z", fetchImpl: noNet });
  [f] = await store.listFindings();
  assert.equal(f.status, "open");
  assert.equal(f.exception, undefined);
  assert.equal(f.first_seen, "2026-01-01T00:00:00Z");
  assert.equal(verifyChain(await store.allAudit()).verified, true);
});

test("risk acceptance never suppresses KEV or malicious findings at the gate", () => {
  const p = resolvePolicy("fedramp-legacy");
  const ex = { type: "risk_acceptance", approved_by: "b", expires_at: new Date(Date.now() + 864e5).toISOString() };
  const base = { id: "f", display_id: "CVE-1", status: "open", severity: "medium", first_seen: new Date().toISOString(), package: { name: "x", version: "1" }, exception: ex };
  assert.equal(evaluateGate([{ ...base, kev: { cve: "CVE-1" } }], p).pass, false);
  assert.equal(evaluateGate([{ ...base, malicious: true }], p).pass, false);
  assert.equal(evaluateGate([{ ...base, kev: { cve: "CVE-1" }, exception: { ...ex, type: "false_positive" } }], p).pass, true);
});
