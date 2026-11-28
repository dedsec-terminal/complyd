// Replays the simulated fleet history through the real ingestion pipeline so the
// demo has genuine discovery dates, auto-resolutions, exceptions and an audit chain.
import { createHash } from "node:crypto";
import { DEMO_MACHINES, DEMO_PROJECTS, DEMO_EXCEPTIONS, parseSpec } from "./fleet.js";
import { ingestProject, osvCache, projectIdFor } from "../scanner.js";
import { recordAudit } from "../audit.js";

const DAY = 86400000;
const ROOT_MANIFEST = { npm: "package-lock.json", PyPI: "requirements.txt", Go: "go.mod", Maven: "pom.xml" };

export async function seedDemo(store, snapshot, { now = Date.now() } = {}) {
  const at = (daysAgo, offsetMin = 0) => new Date(now - daysAgo * DAY + offsetMin * 60000).toISOString();
  const offline = () => {
    throw new Error("demo seeding uses the bundled advisory snapshot only");
  };
  const cache = osvCache(store, snapshot);

  // Build a single chronological timeline of events.
  const timeline = [];
  for (const m of DEMO_MACHINES) {
    const first = Math.max(...DEMO_PROJECTS.filter((p) => p.machine === m.id).flatMap((p) => p.history.map((h) => h.days_ago)));
    timeline.push({ t: now - (first + 3) * DAY, kind: "enroll", machine: m, daysAgo: first + 3 });
  }
  for (const p of DEMO_PROJECTS) {
    p.history.forEach((h, i) => timeline.push({ t: now - h.days_ago * DAY + i * 60000, kind: "scan", project: p, snapshot: h }));
  }
  for (const e of DEMO_EXCEPTIONS) timeline.push({ t: now - e.days_ago * DAY + 3600000, kind: "exception", exception: e });
  timeline.sort((a, b) => a.t - b.t);

  for (const ev of timeline) {
    const when = new Date(ev.t).toISOString();
    if (ev.kind === "enroll") {
      const m = ev.machine;
      await store.putMachine({
        id: m.id,
        hostname: m.hostname,
        os: m.os,
        owner: m.owner,
        agent_version: "1.0.0",
        enrolled_at: when,
        last_heartbeat_at: when,
        demo: true,
        simulated_heartbeat: m.heartbeat,
      });
      await recordAudit(store, { at: when, actor: "admin:m.chen", action: "agent.enrolled", target: m.id, detail: { hostname: m.hostname, os: m.os } });
    } else if (ev.kind === "scan") {
      const p = ev.project;
      const machine = await store.getMachine(p.machine);
      const packages = ev.snapshot.packages.map((e) => {
        const pkg = parseSpec(e);
        return { ...pkg, resolved: true, direct: true, dev: false, manifest: ROOT_MANIFEST[pkg.ecosystem] };
      });
      await ingestProject(store, { machine, project: { root: p.root, name: p.name, manifests: p.manifests }, packages, now: when, cache, fetchImpl: offline });
    } else if (ev.kind === "exception") {
      const e = ev.exception;
      const p = DEMO_PROJECTS.find((x) => x.id === e.project);
      const projectId = projectIdFor(p.machine, p.root);
      const targets = (await store.listFindings({ project_id: projectId })).filter((f) => f.package.name === e.package && f.status !== "resolved");
      for (const f of targets) {
        f.exception = {
          type: e.type,
          justification: e.justification,
          requested_by: e.requested_by,
          approved_by: e.approved_by,
          approved_at: when,
          expires_at: new Date(ev.t + e.days * DAY).toISOString(),
        };
        await store.putFinding(f);
        await recordAudit(store, { at: when, actor: `user:${e.approved_by}`, action: "exception.approved", target: f.id, detail: { type: e.type, requested_by: e.requested_by, expires_at: f.exception.expires_at } });
      }
    }
  }
  await store.setMeta("advisories_synced_at", snapshot?.generated_at || new Date(now).toISOString());
  await store.setMeta("demo_seeded_at", new Date(now).toISOString());
}

// Deterministic simulated heartbeat so demo agents look live without real traffic.
export function simulatedHeartbeat(machine, now = Date.now()) {
  if (!machine.demo) return machine.last_heartbeat_at;
  const jitter = parseInt(createHash("sha1").update(machine.id).digest("hex").slice(0, 4), 16) % 45;
  if (machine.simulated_heartbeat === "stale") return new Date(now - 3 * DAY - jitter * 60000).toISOString();
  return new Date(now - (jitter + 5) * 1000).toISOString();
}
