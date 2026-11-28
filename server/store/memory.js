// In-memory store for local development and tests. Same interface as postgres.js.
// Every tenant record lives under a fleet; `forFleet(id)` returns a view that can
// only touch that fleet's records, so cross-tenant access is structurally impossible.

const clone = (x) => (x === undefined || x === null ? x : structuredClone(x));

export function createMemoryStore() {
  const fleets = new Map(); // id -> fleet
  const data = new Map(); // fleetId -> { machines, projects, findings }
  const kv = new Map(); // key -> { value, expires }

  const bucket = (fleetId) => {
    if (!data.has(fleetId)) data.set(fleetId, { machines: new Map(), projects: new Map(), findings: new Map() });
    return data.get(fleetId);
  };

  return {
    kind: "memory",
    durable: false,
    async init() {},

    // ---- fleets ----
    async createFleet(f) {
      if ([...fleets.values()].some((x) => x.slug === f.slug)) throw new Error("slug taken");
      fleets.set(f.id, clone(f));
    },
    async getFleet(id) { return clone(fleets.get(id)); },
    async getFleetBySlug(slug) { return clone([...fleets.values()].find((f) => f.slug === slug)); },
    async updateFleet(f) { fleets.set(f.id, clone(f)); },
    async patchFleet(id, patch) {
      const f = fleets.get(id);
      if (f) fleets.set(id, { ...f, ...clone(patch), last_active: new Date().toISOString() });
    },
    async deleteFleet(id) { fleets.delete(id); data.delete(id); },
    async countFleets() { return fleets.size; },
    async staleFleets(beforeIso) { return [...fleets.values()].filter((f) => !f.permanent && f.last_active < beforeIso).map((f) => f.id); },

    // Machine tokens are globally unique; the lookup returns the owning fleet.
    async findMachineByTokenHash(hash) {
      for (const [fleetId, b] of data) for (const m of b.machines.values()) if (m.token_hash === hash) return { fleetId, machine: clone(m) };
      return null;
    },

    forFleet(fleetId) {
      const b = bucket(fleetId);
      return {
        fleetId,
        async getMachine(id) { return clone(b.machines.get(id)); },
        async listMachines() { return [...b.machines.values()].map(clone); },
        async putMachine(m) { b.machines.set(m.id, clone({ ...m, fleet_id: fleetId })); },
        async patchMachine(id, patch) {
          const m = b.machines.get(id);
          if (!m) return false;
          const { token_hash: _t, id: _i, fleet_id: _f, ...safe } = patch;
          b.machines.set(id, { ...m, ...clone(safe) });
          return true;
        },
        async deleteMachine(id) {
          b.machines.delete(id);
          for (const [pid, p] of b.projects) if (p.machine_id === id) b.projects.delete(pid);
          for (const [fid, f] of b.findings) if (f.machine_id === id) b.findings.delete(fid);
        },
        async getProject(id) { return clone(b.projects.get(id)); },
        async listProjects() { return [...b.projects.values()].map(clone); },
        async putProject(p) { b.projects.set(p.id, clone({ ...p, fleet_id: fleetId })); },
        async getFinding(id) { return clone(b.findings.get(id)); },
        async listFindings(filter = {}) {
          return [...b.findings.values()].filter((f) => !filter.project_id || f.project_id === filter.project_id).map(clone);
        },
        async putFindings(list) { for (const f of list) b.findings.set(f.id, clone({ ...f, fleet_id: fleetId })); },
      };
    },

    // ---- global kv: advisory caches, rate-limit counters, flags ----
    async getCache(k) {
      const hit = kv.get(k);
      if (!hit) return null;
      if (hit.expires && hit.expires < Date.now()) { kv.delete(k); return null; }
      return clone(hit.value);
    },
    async setCache(k, value, ttlMs) { kv.set(k, { value: clone(value), expires: ttlMs ? Date.now() + ttlMs : null }); },
    // Atomically increment a fixed-window counter; returns the new count.
    async hit(key, windowMs) {
      const now = Date.now();
      const cur = kv.get(key);
      if (!cur || (cur.expires && cur.expires < now)) {
        kv.set(key, { value: 1, expires: now + windowMs });
        return 1;
      }
      cur.value += 1;
      return cur.value;
    },
  };
}
