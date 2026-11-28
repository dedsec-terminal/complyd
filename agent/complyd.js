#!/usr/bin/env node
// complyd agent. Zero dependencies (Node >= 18).
//
//   complyd join community               join the public community fleet
//   complyd join <fleet> --code <code>   join a private fleet
//   complyd scan [path]                  offline scan + policy gate (CI friendly)
//
// Privacy: the agent reads dependency lockfiles/manifests only and uploads package
// names + versions, the project folder name and a one-way hash of its path. Full
// paths, file contents, environment variables and hostnames (on the community fleet)
// never leave the machine. It opens no ports and never executes server instructions.

import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseProject, SUPPORTED_MANIFESTS } from "../core/manifests.js";
import { scanPackages, packageKey } from "../core/osv.js";
import { fetchKev, fetchEpss, applyIntel } from "../core/intel.js";
import { resolvePolicy, evaluateGate } from "../core/policy.js";
import { enrichFinding, sortFindings } from "../core/compliance.js";
import { TOOL } from "../core/reports.js";

const VERSION = TOOL.version;
const DEFAULT_CLOUD = process.env.COMPLYD_CLOUD || "https://complyd-ded.vercel.app";
const HOME = process.env.COMPLYD_HOME || (process.platform === "win32" && process.env.APPDATA ? path.join(process.env.APPDATA, "complyd") : path.join(os.homedir(), ".complyd"));
const CONFIG = path.join(HOME, "config.json");
const IGNORE = new Set(["node_modules", ".git", ".hg", "dist", "build", "out", ".next", ".nuxt", "coverage", ".venv", "venv", "env", "__pycache__", ".tox", "target", "vendor", ".terraform", ".cache"]);
const MAX_FILE = 20 * 1024 * 1024;

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const [red, green, yellow, dim, bold] = ["31", "32", "33", "2", "1"].map(paint);
const sha = (s) => createHash("sha256").update(s).digest("hex");

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const [k, inline] = a.slice(2).split("=");
      if (inline !== undefined) out[k] = inline;
      else if (argv[i + 1] && !argv[i + 1].startsWith("--")) out[k] = argv[++i];
      else out[k] = true;
    } else out._.push(a);
  }
  return out;
}

// ---------- discovery ----------

export function discoverProjects(roots, { maxDepth = 6 } = {}) {
  const projects = [];
  const visit = (dir, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const files = {};
    const readErrors = [];
    for (const e of entries) {
      if (!e.isFile() || !SUPPORTED_MANIFESTS.includes(e.name)) continue;
      try {
        const full = path.join(dir, e.name);
        if (fs.statSync(full).size <= MAX_FILE) files[e.name] = fs.readFileSync(full, "utf8");
        else readErrors.push(`${e.name}: larger than 20 MB, not scanned`);
      } catch (err) {
        readErrors.push(`${e.name}: unreadable (${err.code || err.message})`);
      }
    }
    if (Object.keys(files).length || readErrors.length) {
      const parsed = parseProject(files);
      const errors = [...readErrors, ...parsed.errors];
      if (parsed.packages.length || errors.length) {
        projects.push({ root: dir, root_id: sha(path.resolve(dir).toLowerCase()).slice(0, 32), name: path.basename(dir), manifests: parsed.manifests, packages: parsed.packages, errors });
      }
    }
    if (depth >= maxDepth) return;
    for (const e of entries) if (e.isDirectory() && !IGNORE.has(e.name) && !e.name.startsWith(".")) visit(path.join(dir, e.name), depth + 1);
  };
  for (const r of roots) visit(path.resolve(r), 0);
  return projects;
}

// ---------- cloud ----------

function readConfig() {
  try {
    return JSON.parse(fs.readFileSync(CONFIG, "utf8"));
  } catch {
    return null;
  }
}

function writeConfig(cfg) {
  fs.mkdirSync(HOME, { recursive: true });
  fs.writeFileSync(CONFIG, JSON.stringify(cfg, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(CONFIG, 0o600);
  } catch {
    /* not supported on this platform */
  }
}

async function api(cloud, token, method, route, body) {
  const res = await fetch(`${cloud.replace(/\/$/, "")}/api${route}`, {
    method,
    headers: { "content-type": "application/json", "user-agent": `complyd-agent/${VERSION}`, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

function checkCloud(cloud) {
  const u = new URL(cloud);
  if (u.protocol !== "https:" && !["127.0.0.1", "localhost", "::1"].includes(u.hostname)) {
    throw new Error("refusing to send credentials over plain HTTP to a remote host; use https://");
  }
}

const MAX_BODY = 700 * 1024; // stay well under the server's 1 MB limit

async function upload(cfg, projects) {
  const payload = projects.map((p) => ({ root_id: p.root_id, name: p.name, manifests: p.manifests, packages: p.packages, errors: p.errors, removed: Boolean(p.removed) }));
  const batches = [];
  let cur = [];
  let size = 0;
  for (const item of payload) {
    const n = Buffer.byteLength(JSON.stringify(item));
    if (cur.length && (size + n > MAX_BODY || cur.length >= 20)) {
      batches.push(cur);
      cur = [];
      size = 0;
    }
    cur.push(item);
    size += n;
  }
  if (cur.length) batches.push(cur);
  const results = [];
  const send = async (batch) => {
    try {
      results.push(...(await api(cfg.cloud, cfg.agent_token, "POST", "/agent/inventory", { projects: batch })).results);
    } catch (e) {
      if (/too large|HTTP 413/i.test(e.message) && batch.length > 1) {
        const mid = Math.ceil(batch.length / 2);
        await send(batch.slice(0, mid));
        await send(batch.slice(mid));
      } else throw e;
    }
  };
  for (const b of batches) await send(b);
  return results;
}

function summarize(projects, results) {
  const totals = results.reduce((a, r) => ({ findings: a.findings + (r.findings || 0), resolved: a.resolved + (r.resolved || 0) }), { findings: 0, resolved: 0 });
  const pkgs = projects.reduce((a, p) => a + p.packages.length, 0);
  console.log(`  ${projects.length} project(s), ${pkgs} packages scanned, ${bold(totals.findings)} open finding(s)${totals.resolved ? `, ${green(`${totals.resolved} resolved`)}` : ""}`);
  for (const r of results.filter((x) => x.status !== "complete")) console.log(yellow(`  ! ${r.status}: ${(r.errors || [r.error]).filter(Boolean).join("; ")}`));
}

async function cmdJoin(args) {
  const fleet = String(args._[1] || "").toLowerCase();
  if (!fleet) throw new Error("usage: complyd join <fleet> [--code CODE] [--path DIR] [--label NAME] [--watch]");
  const cloud = String(args.cloud || DEFAULT_CLOUD).replace(/\/$/, "");
  checkCloud(cloud);
  const roots = String(args.path || process.cwd()).split(";").map((r) => path.resolve(r.trim()));
  const projects = discoverProjects(roots);

  console.log(bold(`complyd ${VERSION}`) + dim(` -> ${cloud}`));
  console.log(`  scanning ${roots.join(", ")}: ${projects.length} project(s) found`);
  console.log(dim("  uploads only: package names + versions, folder name, hashed path. Nothing else leaves this machine."));
  if (!projects.length) console.log(yellow("  no supported lockfiles here (package-lock.json, requirements.txt, poetry.lock, uv.lock, Pipfile.lock, go.mod, pom.xml). Use --path to point at your code."));

  const joined = await api(cloud, null, "POST", "/agent/join", {
    fleet,
    join_code: args.code || process.env.COMPLYD_JOIN_CODE || undefined,
    label: args.label || undefined,
    hostname: fleet === "community" ? undefined : os.hostname(),
    os: process.platform,
    agent_version: VERSION,
  });
  const cfg = { cloud, fleet: joined.fleet.slug, machine_id: joined.machine_id, label: joined.label, agent_token: joined.agent_token, roots, dashboard_url: joined.dashboard_url, joined_at: new Date().toISOString() };
  writeConfig(cfg);
  console.log(green(`  joined "${joined.fleet.name}" as ${joined.label}`));

  if (projects.length) summarize(projects, await upload(cfg, projects));
  console.log(`\n  dashboard: ${bold(joined.dashboard_url)}`);
  console.log(dim(`  config saved to ${CONFIG}. Re-scan anytime: complyd sync   (keep watching: complyd sync --watch)`));
  if (args.watch) await watch(cfg, args);
}

async function cmdSync(args) {
  const cfg = readConfig();
  if (!cfg?.agent_token) throw new Error("not joined yet: run `complyd join community` first");
  const projects = discoverProjects(cfg.roots);
  summarize(projects, await upload(cfg, projects));
  console.log(`  dashboard: ${cfg.dashboard_url}`);
  if (args.watch) await watch(cfg, args);
}

async function watch(cfg, args) {
  const minutes = Math.max(5, Number(args.interval || 15));
  const roots = new Map();
  const snapshot = () => {
    const projects = discoverProjects(cfg.roots);
    for (const p of projects) roots.set(p.root_id, p.root);
    return projects;
  };
  let last = new Map(snapshot().map((p) => [p.root_id, sha(JSON.stringify(p.packages))]));
  let lastFull = Date.now();
  const FULL_MS = 6 * 3600000; // re-upload everything every 6h so newly disclosed advisories are matched
  console.log(dim(`  watching: heartbeat every minute, rescan every ${minutes} min (Ctrl+C to stop)`));
  setInterval(() => api(cfg.cloud, cfg.agent_token, "POST", "/agent/heartbeat", { agent_version: VERSION }).catch((e) => console.error(yellow(`heartbeat failed: ${e.message}`))), 60000);
  setInterval(async () => {
    try {
      const projects = snapshot();
      const now = new Map(projects.map((p) => [p.root_id, sha(JSON.stringify(p.packages))]));
      const full = Date.now() - lastFull > FULL_MS;
      const changed = projects.filter((p) => full || last.get(p.root_id) !== now.get(p.root_id) || p.errors.length);
      if (full) lastFull = Date.now();
      for (const id of last.keys()) {
        if (now.has(id)) continue;
        // Only report removal when the folder itself is gone; a transient read failure is not a fix.
        if (!fs.existsSync(roots.get(id) || "")) changed.push({ root_id: id, name: "removed", manifests: [], packages: [], errors: [], removed: true });
        else now.set(id, last.get(id));
      }
      if (changed.length) {
        await upload(cfg, changed);
        console.log(`${new Date().toISOString()} synced ${changed.length} changed project(s)`);
      }
      last = now;
    } catch (e) {
      console.error(yellow(`sync failed: ${e.message}`));
    }
  }, minutes * 60000);
  await new Promise(() => {});
}

function cmdStatus() {
  const cfg = readConfig();
  if (!cfg) return console.log("Not joined. Run: complyd join community");
  const { agent_token: _t, ...safe } = cfg;
  console.log(JSON.stringify({ ...safe, config: CONFIG }, null, 2));
}

function cmdLeave() {
  if (fs.existsSync(CONFIG)) fs.rmSync(CONFIG);
  console.log("Local config removed. Ask the fleet admin to remove this machine from the dashboard.");
}

// ---------- offline scan (CI) ----------

async function cmdScan(args) {
  const target = path.resolve(args._[1] || ".");
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) throw new Error(`scan target is not a directory: ${target}`);
  const policy = args.policy && fs.existsSync(args.policy) ? resolvePolicy(JSON.parse(fs.readFileSync(args.policy, "utf8"))) : resolvePolicy(args.policy || undefined);
  const now = Date.now();
  const projects = discoverProjects([target], { maxDepth: 8 });
  const all = projects.flatMap((p) => p.packages);
  const scan = await scanPackages(all, {});
  const errors = [...scan.errors, ...projects.flatMap((p) => p.errors)];
  const intel = { kev: {}, epss: {} };
  try {
    intel.kev = (await fetchKev()).entries;
  } catch (e) {
    if (policy.gate.fail_on_kev) errors.push(e.message); // KEV rule can't be evaluated: fail closed
  }
  try {
    intel.epss = await fetchEpss(scan.findings.flatMap((f) => f.cves));
  } catch {
    /* optional */
  }
  const findings = [];
  for (const p of projects) {
    for (const hit of scan.findings) {
      const pkg = p.packages.find((k) => packageKey(k) === packageKey(hit.package));
      if (!pkg) continue;
      const location = path.relative(target, path.join(p.root, pkg.manifest || p.manifests[0])).replace(/\\/g, "/");
      findings.push({ ...hit, id: `${location}#${pkg.name}@${pkg.version}#${hit.advisory_id}`, status: "open", first_seen: new Date(now).toISOString(), location, package: { ...hit.package, resolved: pkg.resolved, direct: pkg.direct, dev: pkg.dev } });
    }
  }
  const enriched = sortFindings(applyIntel(findings, intel).map((f) => enrichFinding(f, policy, now)));
  const gate = evaluateGate(enriched, policy, now);
  if (errors.length) {
    gate.pass = false;
    gate.violations.unshift({ rule: "scan_incomplete", message: "scan incomplete: failing closed" });
  }
  const report = {
    schema: "complyd.scan/v2",
    generated_at: new Date(now).toISOString(),
    scanner: { name: TOOL.name, version: VERSION },
    policy: { id: policy.id, sha256: sha(JSON.stringify(policy)) },
    scan: { status: errors.length ? "incomplete" : "complete", projects: projects.length, packages: all.length, errors },
    gate,
    findings: enriched.map((f) => ({ id: f.id, advisory: f.display_id, ids: f.ids, severity: f.severity, cvss: f.cvss_score, kev: Boolean(f.kev), malicious: f.malicious, priority: f.priority, package: f.package, location: f.location, fixed_version: f.fixed_version, due_at: f.sla.due_at, controls: f.controls, url: f.url })),
  };
  if (args.json) fs.writeFileSync(args.json, JSON.stringify(report, null, 2));
  if (!args.quiet) {
    for (const f of report.findings.slice(0, 40)) {
      const sev = f.severity === "critical" || f.severity === "high" ? red : f.severity === "medium" ? yellow : dim;
      console.log(`${sev(f.severity.padEnd(8))} ${f.priority} ${bold(f.advisory.padEnd(20))} ${f.package.name}@${f.package.version}${f.fixed_version ? dim(` -> ${f.fixed_version}`) : ""}${f.kev ? red(" KEV") : ""}${f.malicious ? red(" MALICIOUS") : ""}  ${dim(f.location)}`);
    }
    if (report.findings.length > 40) console.log(dim(`... ${report.findings.length - 40} more (use --json)`));
    console.log(`\n${all.length} packages, ${report.findings.length} findings, scan ${report.scan.status}`);
    console.log(gate.pass ? green(`gate: PASS (${policy.id})`) : red(`gate: FAIL - ${gate.violations.length} violation(s) (${policy.id})`));
  }
  if (errors.length) process.exitCode = 2;
  else if (!gate.pass && !args["no-fail"]) process.exitCode = 1;
}

function usage() {
  console.log(`complyd ${VERSION} - dependency compliance agent

  complyd join community [--path DIR] [--label NAME] [--watch]
  complyd join <fleet> --code <JOIN_CODE> [--path DIR] [--label NAME] [--watch]
  complyd sync [--watch]          re-scan and upload using the saved config
  complyd status | leave
  complyd scan [DIR] [--policy fedramp-legacy|soc2|strict] [--json out.json] [--no-fail]

  Dashboard: ${DEFAULT_CLOUD}/dashboard
  Exit codes (scan): 0 pass, 1 gate failed, 2 scan incomplete`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (args.version || cmd === "version") return console.log(VERSION);
  const commands = { join: cmdJoin, sync: cmdSync, status: cmdStatus, leave: cmdLeave, scan: cmdScan };
  return (commands[cmd] || usage)(args);
}

const self = fileURLToPath(import.meta.url);
const invoked = process.argv[1] ? fs.realpathSync(path.resolve(process.argv[1])) : "";
// The single-file build (npm package / installer) is always a CLI entry point.
if (process.env.COMPLYD_BUNDLE === "1" || invoked === fs.realpathSync(self)) {
  main().catch((e) => {
    console.error(red(`error: ${e.message}`));
    process.exitCode = 2;
  });
}
