import { test } from "node:test";
import assert from "node:assert/strict";
import { createMemoryStore } from "../server/store/memory.js";
import { ingestProject } from "../server/scanner.js";
import { evaluateGate, resolvePolicy } from "../core/policy.js";

function fakeCache(queries, vulns) {
  return { getQuery: async (k) => queries[k] || [], setQuery: async () => {}, getVuln: async (id) => vulns[id], setVuln: async () => {} };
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
const machine = { id: "m1", label: "host" };
const project = { root: "rootid123", name: "app" };
const pkg = (name, version) => ({ ecosystem: "npm", name, version, resolved: true, direct: true });

async function fleetView() {
  const store = createMemoryStore();
  await store.createFleet({ id: "f1", slug: "one" });
  return { store, view: store.forFleet("f1") };
}

test("SLA clock survives a new preferred alias and duplicate versions collapse", async () => {
  const { view } = await fleetView();
  const t0 = "2026-01-01T00:00:00.000Z";
  let cache = fakeCache({ "npm:lib@1.0.0": ["OSV-1"] }, { "OSV-1": adv("OSV-1", ["CVE-2026-1"], "lib", "2.0.0") });
  await ingestProject(view, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: t0, fetchImpl: noNet });
  const [first] = await view.listFindings();

  const recs = { "GHSA-a": adv("GHSA-a", ["CVE-2026-1", "OSV-1"], "lib", "2.0.0"), "OSV-1": adv("OSV-1", ["CVE-2026-1"], "lib", "2.0.0") };
  cache = fakeCache({ "npm:lib@1.0.0": ["GHSA-a", "OSV-1"], "npm:lib@1.5.0": ["GHSA-a", "OSV-1"] }, recs);
  await ingestProject(view, { machine, project, packages: [pkg("lib", "1.0.0"), pkg("lib", "1.5.0")], cache, now: "2026-02-01T00:00:00.000Z", fetchImpl: noNet });
  const all = await view.listFindings();
  assert.equal(all.length, 1);
  assert.equal(all[0].id, first.id);
  assert.equal(all[0].first_seen, t0);
  assert.deepEqual(all[0].affected_versions.sort(), ["1.0.0", "1.5.0"]);
});

test("incomplete scans never close findings; reopened findings drop old exceptions", async () => {
  const { view } = await fleetView();
  const cache = fakeCache({ "npm:lib@1.0.0": ["GHSA-a"] }, { "GHSA-a": adv("GHSA-a", [], "lib", "2.0.0") });
  await ingestProject(view, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: "2026-01-01T00:00:00Z", fetchImpl: noNet });
  const r = await ingestProject(view, { machine, project, packages: [], client_errors: ["package-lock.json: Unexpected token"], cache, now: "2026-01-02T00:00:00Z", fetchImpl: noNet });
  assert.equal(r.status, "incomplete");
  let [f] = await view.listFindings();
  assert.equal(f.status, "open");

  await ingestProject(view, { machine, project, packages: [pkg("lib", "2.0.0")], cache: fakeCache({}, {}), now: "2026-01-03T00:00:00Z", fetchImpl: noNet });
  [f] = await view.listFindings();
  assert.equal(f.status, "resolved");
  assert.equal(f.closure_evidence.scan_status, "complete");

  await view.putFindings([{ ...f, exception: { type: "risk_acceptance", approved_by: "b", requested_by: "a", justification: "x".repeat(25), expires_at: "2027-01-01T00:00:00Z" } }]);
  await ingestProject(view, { machine, project, packages: [pkg("lib", "1.0.0")], cache, now: "2026-01-04T00:00:00Z", fetchImpl: noNet });
  [f] = await view.listFindings();
  assert.equal(f.status, "open");
  assert.equal(f.exception, undefined);
  assert.equal(f.first_seen, "2026-01-01T00:00:00Z");
});

test("fleet views are isolated from each other", async () => {
  const store = createMemoryStore();
  await store.createFleet({ id: "a", slug: "fleet-a" });
  await store.createFleet({ id: "b", slug: "fleet-b" });
  const a = store.forFleet("a");
  const b = store.forFleet("b");
  await a.putMachine({ id: "m1", token_hash: "h1" });
  await a.putFindings([{ id: "f1", project_id: "p1", machine_id: "m1" }]);
  assert.equal((await b.listMachines()).length, 0);
  assert.equal(await b.getMachine("m1"), undefined);
  assert.equal(await b.getFinding("f1"), undefined);
  assert.equal((await store.findMachineByTokenHash("h1")).fleetId, "a");
  await store.deleteFleet("a");
  assert.equal(await store.findMachineByTokenHash("h1"), null);
});

test("risk acceptance never suppresses KEV or malicious findings at the gate", () => {
  const p = resolvePolicy("fedramp-legacy");
  const ex = { type: "risk_acceptance", approved_by: "b", expires_at: new Date(Date.now() + 864e5).toISOString() };
  const base = { id: "f", display_id: "CVE-1", status: "open", severity: "medium", first_seen: new Date().toISOString(), package: { name: "x", version: "1" }, exception: ex };
  assert.equal(evaluateGate([{ ...base, kev: { cve: "CVE-1" } }], p).pass, false);
  assert.equal(evaluateGate([{ ...base, malicious: true }], p).pass, false);
  assert.equal(evaluateGate([{ ...base, kev: { cve: "CVE-1" }, exception: { ...ex, type: "false_positive" } }], p).pass, true);
});
