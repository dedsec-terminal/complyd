// Seeds the community fleet with a few clearly-labelled demo machines so a visitor
// never lands on an empty dashboard. History is replayed through the real ingestion
// pipeline (real package versions, real advisory data from the deploy-time snapshot).
// Real machines that join the community fleet appear alongside them.
import { createHash } from "node:crypto";
import { DEMO_MACHINES, DEMO_PROJECTS, DEMO_EXCEPTIONS, parseSpec } from "./fleet.js";
import { ingestProject, osvCache, projectIdFor } from "../scanner.js";

const DAY = 86400000;
const ROOT_MANIFEST = { npm: "package-lock.json", PyPI: "requirements.txt", Go: "go.mod", Maven: "pom.xml" };

export async function seedDemo(store, fleet, snapshot, { now = Date.now() } = {}) {
  const offline = () => {
    throw new Error("demo seeding uses the bundled advisory snapshot only");
  };
  const cache = osvCache(store, snapshot);
  const timeline = [];
  for (const m of DEMO_MACHINES) {
    const first = Math.max(...DEMO_PROJECTS.filter((p) => p.machine === m.id).flatMap((p) => p.history.map((h) => h.days_ago)));
    timeline.push({ t: now - (first + 3) * DAY, kind: "enroll", machine: m });
  }
  for (const p of DEMO_PROJECTS) p.history.forEach((h, i) => timeline.push({ t: now - h.days_ago * DAY + i * 60000, kind: "scan", project: p, snapshot: h }));
  for (const e of DEMO_EXCEPTIONS) timeline.push({ t: now - e.days_ago * DAY + 3600000, kind: "exception", exception: e });
  timeline.sort((a, b) => a.t - b.t);

  for (const ev of timeline) {
    const when = new Date(ev.t).toISOString();
    if (ev.kind === "enroll") {
      const m = ev.machine;
      await fleet.putMachine({ id: m.id, label: `demo/${m.hostname}`, os: m.os, owner: m.owner, agent_version: "1.1.0", enrolled_at: when, last_heartbeat_at: when, demo: true, simulated_heartbeat: m.heartbeat });
    } else if (ev.kind === "scan") {
      const p = ev.project;
      const machine = await fleet.getMachine(p.machine);
      const packages = ev.snapshot.packages.map((e) => {
        const pkg = parseSpec(e);
        return { ...pkg, resolved: true, direct: true, dev: false, manifest: ROOT_MANIFEST[pkg.ecosystem] };
      });
      await ingestProject(fleet, { machine, project: { root: p.root, name: p.name, manifests: p.manifests }, packages, now: when, cache, fetchImpl: offline });
    } else {
      const e = ev.exception;
      const p = DEMO_PROJECTS.find((x) => x.id === e.project);
      const targets = (await fleet.listFindings({ project_id: projectIdFor(p.machine, p.root) })).filter((f) => f.package.name === e.package && f.status !== "resolved");
      await fleet.putFindings(
        targets.map((f) => ({
          ...f,
          exception: { type: e.type, justification: e.justification, requested_by: e.requested_by, approved_by: e.approved_by, approved_at: when, expires_at: new Date(ev.t + e.days * DAY).toISOString() },
        })),
      );
    }
  }
}

// Deterministic simulated heartbeat so demo agents look live without real traffic.
export function simulatedHeartbeat(machine, now = Date.now()) {
  if (!machine.demo) return machine.last_heartbeat_at;
  const jitter = parseInt(createHash("sha1").update(machine.id).digest("hex").slice(0, 4), 16) % 45;
  if (machine.simulated_heartbeat === "stale") return new Date(now - 3 * DAY - jitter * 60000).toISOString();
  return new Date(now - (jitter + 5) * 1000).toISOString();
}
