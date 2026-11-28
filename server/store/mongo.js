// MongoDB store (durable). Enabled when MONGODB_URI is set.
// Audit appends use a unique `seq` index: concurrent writers that race on the same
// head get a duplicate-key error and retry, so the hash chain stays linear.

export async function createMongoStore(uri, dbName = "complyd") {
  const { MongoClient } = await import("mongodb");
  const client = new MongoClient(uri, { maxPoolSize: 5, serverSelectionTimeoutMS: 8000 });
  await client.connect();
  const db = client.db(dbName);
  const c = (name) => db.collection(name);
  const strip = (doc) => {
    if (!doc) return doc;
    const { _id, ...rest } = doc;
    return rest;
  };

  return {
    kind: "mongodb",
    durable: true,
    async init() {
      await Promise.all([
        c("machines").createIndex({ id: 1 }, { unique: true }),
        c("machines").createIndex({ token_hash: 1 }),
        c("projects").createIndex({ id: 1 }, { unique: true }),
        c("packages").createIndex({ project_id: 1 }),
        c("findings").createIndex({ id: 1 }, { unique: true }),
        c("findings").createIndex({ project_id: 1 }),
        c("audit").createIndex({ seq: 1 }, { unique: true }),
        c("meta").createIndex({ key: 1 }, { unique: true }),
        c("cache").createIndex({ key: 1 }, { unique: true }),
        c("cache").createIndex({ expires: 1 }, { expireAfterSeconds: 0 }),
      ]);
    },

    async getMachine(id) { return strip(await c("machines").findOne({ id })); },
    async findMachineByTokenHash(hash) { return strip(await c("machines").findOne({ token_hash: hash })); },
    async listMachines() { return (await c("machines").find({}).toArray()).map(strip); },
    async putMachine(m) { await c("machines").replaceOne({ id: m.id }, m, { upsert: true }); },
    async deleteMachine(id) {
      const ids = (await c("projects").find({ machine_id: id }).toArray()).map((p) => p.id);
      await Promise.all([
        c("machines").deleteOne({ id }),
        c("projects").deleteMany({ machine_id: id }),
        c("packages").deleteMany({ project_id: { $in: ids } }),
        c("findings").deleteMany({ machine_id: id }),
      ]);
    },

    async listProjects(filter = {}) { return (await c("projects").find(filter.machine_id ? { machine_id: filter.machine_id } : {}).toArray()).map(strip); },
    async getProject(id) { return strip(await c("projects").findOne({ id })); },
    async putProject(p) { await c("projects").replaceOne({ id: p.id }, p, { upsert: true }); },

    async setPackages(projectId, list) {
      await c("packages").deleteMany({ project_id: projectId });
      if (list.length) await c("packages").insertMany(list.map((p) => ({ ...p, project_id: projectId })));
    },
    async listPackages(filter = {}) { return (await c("packages").find(filter.project_id ? { project_id: filter.project_id } : {}).toArray()).map(strip); },

    async listFindings(filter = {}) {
      const q = {};
      if (filter.project_id) q.project_id = filter.project_id;
      if (filter.machine_id) q.machine_id = filter.machine_id;
      return (await c("findings").find(q).toArray()).map(strip);
    },
    async getFinding(id) { return strip(await c("findings").findOne({ id })); },
    async putFinding(f) { await c("findings").replaceOne({ id: f.id }, f, { upsert: true }); },

    async auditHead() { return strip(await c("audit").find({}).sort({ seq: -1 }).limit(1).next()); },
    async appendAudit(build) {
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const head = strip(await c("audit").find({}).sort({ seq: -1 }).limit(1).next());
        const entry = build(head || null);
        try {
          await c("audit").insertOne({ ...entry });
          return entry;
        } catch (e) {
          if (e?.code !== 11000) throw e; // duplicate seq: another writer won, rebuild on new head
        }
      }
      throw new Error("audit append contention");
    },
    async listAudit({ limit = 500 } = {}) { return (await c("audit").find({}).sort({ seq: -1 }).limit(limit).toArray()).map(strip); },
    async allAudit() { return (await c("audit").find({}).sort({ seq: 1 }).toArray()).map(strip); },

    async getMeta(key) { return (await c("meta").findOne({ key }))?.value; },
    async setMeta(key, value) { await c("meta").replaceOne({ key }, { key, value }, { upsert: true }); },

    async getCache(key) {
      const doc = await c("cache").findOne({ key });
      if (!doc || doc.expires < new Date()) return null;
      return doc.value;
    },
    async setCache(key, value, ttlMs) { await c("cache").replaceOne({ key }, { key, value, expires: new Date(Date.now() + ttlMs) }, { upsert: true }); },
  };
}
