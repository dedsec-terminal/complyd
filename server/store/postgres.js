// Postgres store (Neon serverless driver over HTTP, ideal for Vercel functions).
// Documents are stored as JSONB; every tenant table is keyed by (fleet_id, id) and
// every query in forFleet() is filtered by fleet_id.
// Package lists are never persisted: only counts and the findings derived from them.

import { neon } from "@neondatabase/serverless";

const SCHEMA = [
  `create table if not exists fleets (
     id text primary key,
     slug text unique not null,
     doc jsonb not null,
     last_active timestamptz not null default now())`,
  `create table if not exists machines (
     fleet_id text not null references fleets(id) on delete cascade,
     id text not null,
     token_hash text unique,
     doc jsonb not null,
     primary key (fleet_id, id))`,
  `create table if not exists projects (
     fleet_id text not null references fleets(id) on delete cascade,
     id text not null,
     machine_id text not null,
     doc jsonb not null,
     primary key (fleet_id, id))`,
  `create table if not exists findings (
     fleet_id text not null references fleets(id) on delete cascade,
     id text not null,
     project_id text not null,
     machine_id text not null,
     doc jsonb not null,
     primary key (fleet_id, id))`,
  `create index if not exists findings_project on findings (fleet_id, project_id)`,
  `create table if not exists kv (
     key text primary key,
     value jsonb not null,
     expires_at timestamptz)`,
  `create index if not exists kv_expires on kv (expires_at)`,
];

// `query` can be injected (tests run the same SQL against an in-process Postgres).
export async function createPostgresStore(url, { query } = {}) {
  const sql = query ? null : neon(url);
  const q = query || ((text, params = []) => sql.query(text, params));
  const docs = (rows) => rows.map((r) => r.doc);

  return {
    kind: "postgres",
    durable: true,
    async init() {
      for (const stmt of SCHEMA) await q(stmt);
      // Opportunistic cleanup of expired cache / counter rows.
      await q("delete from kv where expires_at is not null and expires_at < now()");
    },

    async createFleet(f) {
      await q("insert into fleets (id, slug, doc, last_active) values ($1, $2, $3, $4)", [f.id, f.slug, JSON.stringify(f), f.last_active]);
    },
    async getFleet(id) { return (await q("select doc from fleets where id = $1", [id]))[0]?.doc || null; },
    async getFleetBySlug(slug) { return (await q("select doc from fleets where slug = $1", [slug]))[0]?.doc || null; },
    async updateFleet(f) { await q("update fleets set doc = $2, last_active = $3 where id = $1", [f.id, JSON.stringify(f), f.last_active]); },
    // Merge only the given fields so concurrent writers (e.g. a key rotation and an
    // agent upload) never overwrite each other's changes with a stale snapshot.
    async patchFleet(id, patch) {
      await q("update fleets set doc = doc || $2::jsonb, last_active = greatest(last_active, now()) where id = $1", [id, JSON.stringify(patch)]);
    },
    async deleteFleet(id) { await q("delete from fleets where id = $1", [id]); },
    async countFleets() { return Number((await q("select count(*)::int as n from fleets"))[0].n); },
    async staleFleets(beforeIso) {
      return (await q("select id from fleets where last_active < $1 and coalesce((doc->>'permanent')::boolean, false) = false limit 50", [beforeIso])).map((r) => r.id);
    },

    async findMachineByTokenHash(hash) {
      const r = (await q("select fleet_id, doc from machines where token_hash = $1", [hash]))[0];
      return r ? { fleetId: r.fleet_id, machine: r.doc } : null;
    },

    forFleet(fleetId) {
      return {
        fleetId,
        async getMachine(id) { return (await q("select doc from machines where fleet_id = $1 and id = $2", [fleetId, id]))[0]?.doc || null; },
        async listMachines() { return docs(await q("select doc from machines where fleet_id = $1", [fleetId])); },
        async putMachine(m) {
          const doc = { ...m, fleet_id: fleetId };
          await q(
            `insert into machines (fleet_id, id, token_hash, doc) values ($1, $2, $3, $4)
             on conflict (fleet_id, id) do update set token_hash = excluded.token_hash, doc = excluded.doc`,
            [fleetId, m.id, m.token_hash || null, JSON.stringify(doc)],
          );
        },
        // Update-only: never re-creates a machine an admin deleted mid-request, and never
        // touches its token hash.
        async patchMachine(id, patch) {
          const { token_hash: _t, id: _i, fleet_id: _f, ...safe } = patch;
          const r = await q("update machines set doc = doc || $3::jsonb where fleet_id = $1 and id = $2 returning id", [fleetId, id, JSON.stringify(safe)]);
          return r.length > 0;
        },
        async deleteMachine(id) {
          await q("delete from findings where fleet_id = $1 and machine_id = $2", [fleetId, id]);
          await q("delete from projects where fleet_id = $1 and machine_id = $2", [fleetId, id]);
          await q("delete from machines where fleet_id = $1 and id = $2", [fleetId, id]);
        },
        async getProject(id) { return (await q("select doc from projects where fleet_id = $1 and id = $2", [fleetId, id]))[0]?.doc || null; },
        async listProjects() { return docs(await q("select doc from projects where fleet_id = $1", [fleetId])); },
        async putProject(p) {
          await q(
            `insert into projects (fleet_id, id, machine_id, doc) values ($1, $2, $3, $4)
             on conflict (fleet_id, id) do update set doc = excluded.doc`,
            [fleetId, p.id, p.machine_id, JSON.stringify({ ...p, fleet_id: fleetId })],
          );
        },
        async getFinding(id) { return (await q("select doc from findings where fleet_id = $1 and id = $2", [fleetId, id]))[0]?.doc || null; },
        async listFindings(filter = {}) {
          if (filter.project_id) return docs(await q("select doc from findings where fleet_id = $1 and project_id = $2", [fleetId, filter.project_id]));
          return docs(await q("select doc from findings where fleet_id = $1", [fleetId]));
        },
        // One round trip per batch (findings for a whole scan).
        async putFindings(list) {
          if (!list.length) return;
          const rows = list.map((f) => ({ ...f, fleet_id: fleetId }));
          await q(
            `insert into findings (fleet_id, id, project_id, machine_id, doc)
             select $1, x->>'id', x->>'project_id', x->>'machine_id', x from jsonb_array_elements($2::jsonb) as x
             on conflict (fleet_id, id) do update set doc = excluded.doc`,
            [fleetId, JSON.stringify(rows)],
          );
        },
      };
    },

    async getCache(key) {
      return (await q("select value from kv where key = $1 and (expires_at is null or expires_at > now())", [key]))[0]?.value ?? null;
    },
    async setCache(key, value, ttlMs) {
      await q(
        `insert into kv (key, value, expires_at) values ($1, $2, $3)
         on conflict (key) do update set value = excluded.value, expires_at = excluded.expires_at`,
        [key, JSON.stringify(value), ttlMs ? new Date(Date.now() + ttlMs).toISOString() : null],
      );
    },
    // Atomic fixed-window counter (safe across serverless instances).
    async hit(key, windowMs) {
      const r = await q(
        `insert into kv (key, value, expires_at) values ($1, '1'::jsonb, $2)
         on conflict (key) do update set
           value = case when kv.expires_at < now() then '1'::jsonb else to_jsonb((kv.value)::int + 1) end,
           expires_at = case when kv.expires_at < now() then excluded.expires_at else kv.expires_at end
         returning (value)::int as n`,
        [key, new Date(Date.now() + windowMs).toISOString()],
      );
      return Number(r[0].n);
    },
  };
}
