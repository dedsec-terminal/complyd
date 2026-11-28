// Runs the production Postgres store SQL against PGlite (in-process Postgres).
import { test } from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";
import { createPostgresStore } from "../server/store/postgres.js";
import { ingestProject } from "../server/scanner.js";

async function store() {
  const db = new PGlite();
  const query = async (text, params = []) => (await db.query(text, params)).rows;
  const s = await createPostgresStore("", { query });
  await s.init();
  return s;
}

test("postgres store: fleets, scoping, cascade, counters, cache", async () => {
  const s = await store();
  const now = new Date().toISOString();
  await s.createFleet({ id: "fa", slug: "fleet-a", name: "A", last_active: now });
  await s.createFleet({ id: "fb", slug: "fleet-b", name: "B", last_active: "2020-01-01T00:00:00.000Z" });
  await assert.rejects(s.createFleet({ id: "fc", slug: "fleet-a", last_active: now }));
  assert.equal((await s.getFleetBySlug("fleet-a")).name, "A");
  assert.equal(await s.countFleets(), 2);
  assert.deepEqual(await s.staleFleets(new Date(Date.now() - 864e5).toISOString()), ["fb"]);

  const a = s.forFleet("fa");
  const b = s.forFleet("fb");
  await a.putMachine({ id: "m1", label: "x", token_hash: "tok1" });
  await a.putProject({ id: "p1", machine_id: "m1", name: "app" });
  await a.putFindings([
    { id: "f1", project_id: "p1", machine_id: "m1", status: "open" },
    { id: "f2", project_id: "p1", machine_id: "m1", status: "open" },
  ]);
  await a.putFindings([{ id: "f1", project_id: "p1", machine_id: "m1", status: "resolved" }]);
  assert.equal((await a.getFinding("f1")).status, "resolved");
  assert.equal((await a.listFindings({ project_id: "p1" })).length, 2);
  assert.equal((await b.listFindings()).length, 0, "no cross-tenant reads");
  assert.equal(await b.getMachine("m1"), null);
  assert.equal((await s.findMachineByTokenHash("tok1")).fleetId, "fa");

  await s.updateFleet({ id: "fa", slug: "fleet-a", name: "A2", last_active: now });
  assert.equal((await s.getFleet("fa")).name, "A2");

  assert.equal(await s.hit("rl:x", 60000), 1);
  assert.equal(await s.hit("rl:x", 60000), 2);
  assert.equal(await s.hit("rl:x", 60000), 3);
  await s.setCache("k", { v: [1, 2] }, 60000);
  assert.deepEqual(await s.getCache("k"), { v: [1, 2] });
  await s.setCache("gone", 1, -1000);
  assert.equal(await s.getCache("gone"), null);

  await s.deleteFleet("fa");
  assert.equal(await s.findMachineByTokenHash("tok1"), null, "cascade deletes machines");
  assert.equal((await a.listFindings()).length, 0, "cascade deletes findings");
});

test("postgres store: full ingest lifecycle", async () => {
  const s = await store();
  await s.createFleet({ id: "f", slug: "lab", last_active: new Date().toISOString() });
  const view = s.forFleet("f");
  const rec = { id: "GHSA-a", aliases: ["CVE-1"], database_specific: { severity: "HIGH" }, affected: [{ package: { ecosystem: "npm", name: "lib" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }] };
  const cache = { getQuery: async (k) => (k === "npm:lib@1.0.0" ? ["GHSA-a"] : []), setQuery: async () => {}, getVuln: async () => rec, setVuln: async () => {} };
  const machine = { id: "m1", label: "box" };
  await view.putMachine({ ...machine, token_hash: "t" });
  const r = await ingestProject(view, { machine, project: { root: "r1", name: "app" }, packages: [{ ecosystem: "npm", name: "lib", version: "1.0.0" }], cache, fetchImpl: () => { throw new Error("offline"); } });
  assert.equal(r.status, "complete");
  assert.equal(r.findings, 1);
  await ingestProject(view, { machine, project: { root: "r1", name: "app" }, packages: [{ ecosystem: "npm", name: "lib", version: "2.0.0" }], cache, fetchImpl: () => { throw new Error("offline"); } });
  const [f] = await view.listFindings();
  assert.equal(f.status, "resolved");
  assert.equal(f.resolution, "upgraded to 2.0.0");
});

test("postgres store: patch writes never revert rotations or resurrect machines", async () => {
  const s = await store();
  await s.createFleet({ id: "f", slug: "lab", join_code: "old", admin_key_hash: "h-old", last_active: new Date().toISOString() });
  await s.patchFleet("f", { join_code: "new" }); // admin rotates
  await s.patchFleet("f", { advisories_synced_at: "2026-01-01" }); // agent upload finishes later
  const f = await s.getFleet("f");
  assert.equal(f.join_code, "new");
  assert.equal(f.admin_key_hash, "h-old");
  assert.equal(f.advisories_synced_at, "2026-01-01");

  const v = s.forFleet("f");
  await v.putMachine({ id: "m", token_hash: "tok", label: "a" });
  assert.equal(await v.patchMachine("m", { last_heartbeat_at: "x", token_hash: "evil" }), true);
  assert.equal((await s.findMachineByTokenHash("tok")).machine.last_heartbeat_at, "x", "token hash unchanged");
  await v.deleteMachine("m"); // admin removes it
  assert.equal(await v.patchMachine("m", { last_heartbeat_at: "y" }), false, "in-flight heartbeat cannot recreate it");
  assert.equal(await s.findMachineByTokenHash("tok"), null);
});
