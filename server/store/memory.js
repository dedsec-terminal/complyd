// In-memory store. Used for local development and for the read-only public demo.
// Not durable and not shared between serverless instances, so the server refuses
// agent writes on Vercel unless MongoDB is configured.

export function createMemoryStore() {
  const machines = new Map();
  const projects = new Map();
  const packages = new Map(); // projectId -> []
  const findings = new Map();
  const audit = [];
  const meta = new Map();
  const cache = new Map();

  const clone = (x) => (x === undefined || x === null ? x : structuredClone(x));

  return {
    kind: "memory",
    durable: false,
    async init() {},

    async getMachine(id) { return clone(machines.get(id)); },
    async findMachineByTokenHash(hash) { return clone([...machines.values()].find((m) => m.token_hash === hash)); },
    async listMachines() { return [...machines.values()].map(clone); },
    async putMachine(m) { machines.set(m.id, clone(m)); },
    async deleteMachine(id) {
      machines.delete(id);
      for (const [pid, p] of projects) if (p.machine_id === id) { projects.delete(pid); packages.delete(pid); }
      for (const [fid, f] of findings) if (f.machine_id === id) findings.delete(fid);
    },

    async listProjects(filter = {}) {
      return [...projects.values()].filter((p) => !filter.machine_id || p.machine_id === filter.machine_id).map(clone);
    },
    async getProject(id) { return clone(projects.get(id)); },
    async putProject(p) { projects.set(p.id, clone(p)); },

    async setPackages(projectId, list) { packages.set(projectId, clone(list)); },
    async listPackages(filter = {}) {
      const ids = filter.project_id ? [filter.project_id] : [...packages.keys()];
      return ids.flatMap((id) => (packages.get(id) || []).map(clone));
    },

    async listFindings(filter = {}) {
      return [...findings.values()]
        .filter((f) => (!filter.project_id || f.project_id === filter.project_id) && (!filter.machine_id || f.machine_id === filter.machine_id))
        .map(clone);
    },
    async getFinding(id) { return clone(findings.get(id)); },
    async putFinding(f) { findings.set(f.id, clone(f)); },

    async auditHead() { return clone(audit[audit.length - 1]) || null; },
    // `build(head)` returns the next entry; called synchronously so ordering is linear.
    async appendAudit(build) {
      const entry = build(audit[audit.length - 1] || null);
      audit.push(clone(entry));
      return entry;
    },
    async listAudit({ limit = 500 } = {}) { return audit.slice(-limit).reverse().map(clone); },
    async allAudit() { return audit.map(clone); },

    async getMeta(k) { return clone(meta.get(k)); },
    async setMeta(k, v) { meta.set(k, clone(v)); },

    async getCache(k) {
      const hit = cache.get(k);
      if (!hit) return null;
      if (hit.expires < Date.now()) { cache.delete(k); return null; }
      return hit.value;
    },
    async setCache(k, value, ttlMs) { cache.set(k, { value, expires: Date.now() + ttlMs }); },
  };
}
