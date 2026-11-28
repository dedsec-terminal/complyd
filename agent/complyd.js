#!/usr/bin/env node
// complyd agent and CI scanner. Zero dependencies (Node >= 20).
//
//   complyd scan [path]           pre-deployment / CI scan with policy gate
//   complyd setup                 enroll this machine with a complyd cloud
//   complyd start                 run the monitoring agent (heartbeat + inventory)
//   complyd status                show enrollment and last activity
//   complyd verify <evidence>     verify a signed evidence pack
//
// The agent only reads dependency manifests and sends package names and versions.
// It opens no ports and never executes instructions from the server.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { parseProject, SUPPORTED_MANIFESTS } from "../core/manifests.js";
import { scanPackages } from "../core/osv.js";
import { fetchKev, fetchEpss, applyIntel } from "../core/intel.js";
import { resolvePolicy, evaluateGate, slaStatus } from "../core/policy.js";
import { enrichFinding, sortFindings } from "../core/compliance.js";
import { toSarif, toCycloneDx, toPoamCsv, TOOL } from "../core/reports.js";
import { verifyPack, sha256 } from "../core/evidence.js";

const VERSION = TOOL.version;
const HOME = process.env.COMPLYD_HOME || (process.platform === "win32" && process.env.APPDATA ? path.join(process.env.APPDATA, "complyd") : path.join(os.homedir(), ".complyd"));
const CONFIG = path.join(HOME, "config.json");
const STATE = path.join(HOME, "state.json");
const IGNORE = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "out", ".next", ".nuxt", "coverage", ".venv", "venv", "env", "__pycache__", ".tox", "target", "vendor", ".terraform", ".cache"]);
const MAX_FILE = 20 * 1024 * 1024;
const MAX_DEPTH = 8;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = (s) => c("31", s);
const green = (s) => c("32", s);
const yellow = (s) => c("33", s);
const dim = (s) => c("2", s);
const bold = (s) => c("1", s);

// ---------- args ----------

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

export function discoverProjects(roots, { maxDepth = MAX_DEPTH } = {}) {
  const projects = [];
  const visit = (dir, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const files = {};
    for (const e of entries) {
      if (e.isFile() && SUPPORTED_MANIFESTS.includes(e.name)) {
        const full = path.join(dir, e.name);
        try {
          if (fs.statSync(full).size <= MAX_FILE) files[e.name] = fs.readFileSync(full, "utf8");
        } catch {
          /* unreadable file: skip */
        }
      }
    }
    if (Object.keys(files).length) {
      const parsed = parseProject(files);
      if (parsed.packages.length || parsed.errors.length) {
        projects.push({
          root: dir,
          name: projectName(dir, files),
          manifests: parsed.manifests,
          packages: parsed.packages,
          errors: parsed.errors,
          digests: Object.fromEntries(Object.entries(files).map(([n, t]) => [n, sha256(t)])),
          texts: files,
        });
      }
    }
    if (depth >= maxDepth) return;
    for (const e of entries) {
      if (e.isDirectory() && !IGNORE.has(e.name) && !e.name.startsWith(".")) visit(path.join(dir, e.name), depth + 1);
    }
  };
  for (const r of roots) visit(path.resolve(r), 0);
  return projects;
}

function projectName(dir, files) {
  try {
    if (files["package.json"]) return JSON.parse(files["package.json"]).name || path.basename(dir);
  } catch {
    /* fall back to directory name */
  }
  return path.basename(dir);
}

function manifestLines(projects, base) {
  const lines = {};
  for (const p of projects) {
    for (const [name, text] of Object.entries(p.texts)) {
      const rel = path.relative(base, path.join(p.root, name)) || name;
      const rows = text.split(/\r?\n/);
      for (const pkg of p.packages.filter((x) => x.manifest === name)) {
        const short = pkg.ecosystem === "Maven" ? pkg.name.split(":")[1] : pkg.name;
        const needle = [`"node_modules/${pkg.name}"`, `"${pkg.name}"`, `<artifactId>${short}</artifactId>`, `${pkg.name} `, `${pkg.name}==`, `name = "${pkg.name}"`];
        const idx = rows.findIndex((r) => needle.some((n) => r.includes(n)));
        if (idx >= 0) lines[`${rel.replace(/\\/g, "/")}#${pkg.name}`] = idx + 1;
      }
    }
  }
  return lines;
}

// ---------- scan (CI / pre-deployment) ----------

function loadPolicy(arg) {
  if (!arg) return resolvePolicy();
  if (fs.existsSync(arg)) return resolvePolicy(JSON.parse(fs.readFileSync(arg, "utf8")));
  return resolvePolicy(arg);
}

function gitCommit(cwd) {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { cwd, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return null;
  }
}

async function cmdScan(args) {
  const target = path.resolve(args._[1] || ".");
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) throw new Error(`scan target is not a directory: ${target}`);
  const policy = loadPolicy(args.policy);
  const now = Date.now();
  const projects = discoverProjects([target]);
  if (!args.quiet) console.error(dim(`complyd ${VERSION}: ${projects.length} project(s) under ${target}, policy ${policy.id}`));

  const all = projects.flatMap((p) => p.packages.map((k) => ({ ...k, project: p.root })));
  const scan = await scanPackages(all, {});
  let kevMeta = null;
  let intel = { kev: {}, epss: {} };
  const intelErrors = [];
  if (!args["no-intel"]) {
    try {
      const catalog = await fetchKev();
      intel.kev = catalog.entries;
      kevMeta = { catalog_version: catalog.catalog_version, released: catalog.released };
    } catch (e) {
      // The KEV rule cannot be evaluated without the catalog: fail closed, not open.
      if (policy.gate.fail_on_kev) intelErrors.push(e.message);
      else console.error(yellow(`warning: ${e.message}`));
    }
    try {
      intel.epss = await fetchEpss(scan.findings.flatMap((f) => f.cves));
    } catch (e) {
      console.error(yellow(`warning: EPSS unavailable (${e.message})`));
    }
  }

  // Expand per-project findings (scanPackages dedupes packages across projects).
  const findings = [];
  for (const p of projects) {
    for (const hit of scan.findings) {
      const pkg = p.packages.find((k) => k.ecosystem === hit.package.ecosystem && k.name === hit.package.name && k.version === hit.package.version);
      if (!pkg) continue;
      const rel = path.relative(target, path.join(p.root, pkg.manifest || p.manifests[0])).replace(/\\/g, "/");
      findings.push({
        ...hit,
        id: `${rel}#${hit.package.name}@${hit.package.version}#${hit.advisory_id}`,
        status: "open",
        first_seen: new Date(now).toISOString(),
        project: path.relative(target, p.root).replace(/\\/g, "/") || ".",
        location: rel,
        package: { ...hit.package, resolved: pkg.resolved, direct: pkg.direct, dev: pkg.dev, manifest: pkg.manifest },
      });
    }
  }
  const enriched = sortFindings(applyIntel(findings, intel).map((f) => enrichFinding(f, policy, now)));
  const scanErrors = [...scan.errors, ...intelErrors, ...projects.flatMap((p) => p.errors)];
  const incomplete = scanErrors.length > 0;
  const gate = evaluateGate(enriched, policy, now);
  // An incomplete scan is a gate failure in the report too, so the JSON evidence, the
  // exit code and the OPA decision all agree.
  if (incomplete) {
    gate.violations.unshift({ rule: "scan_incomplete", message: "scan incomplete: failing closed" });
    gate.pass = false;
  }

  const report = {
    schema: "complyd.scan/v1",
    generated_at: new Date(now).toISOString(),
    provenance: {
      scanner: { name: TOOL.name, version: VERSION },
      commit: gitCommit(target),
      target: path.basename(target),
      policy: { id: policy.id, sha256: sha256(JSON.stringify(policy)) },
      advisories: { source: "OSV.dev", queried_at: scan.advisories_snapshot_at, kev_catalog: kevMeta },
      manifests: projects.flatMap((p) => Object.entries(p.digests).map(([n, d]) => ({ path: path.relative(target, path.join(p.root, n)).replace(/\\/g, "/"), sha256: d }))),
    },
    scan: { status: incomplete ? "incomplete" : "complete", projects: projects.length, packages: all.length, errors: scanErrors },
    policy,
    gate: {
      ...gate,
      rationale: {
        severity: `Policy blocks open findings at: ${policy.gate.fail_on_severity.join(", ")}.`,
        kev: "Known-exploited vulnerabilities (CISA KEV) are actively exploited and must not ship.",
        malicious_package: "Known-malicious packages indicate supply-chain compromise.",
        scan_incomplete: "Advisory lookups, the KEV catalog or manifest parsing failed; an unverified scan cannot pass.",
        overdue: "Findings past their remediation timeline breach policy.",
      },
    },
    findings: enriched.map((f) => ({
      id: f.id,
      advisory_id: f.advisory_id,
      display_id: f.display_id,
      ids: f.ids,
      summary: f.summary,
      severity: f.severity,
      cvss_score: f.cvss_score,
      severity_source: f.severity_source,
      kev: f.kev,
      epss: f.epss,
      malicious: f.malicious,
      priority: f.priority,
      status: f.status,
      package: f.package,
      project: f.project,
      location: f.location,
      fixed_version: f.fixed_version,
      first_seen: f.first_seen,
      due_at: f.sla.due_at,
      sla_state: f.sla.state,
      controls: f.controls,
      url: f.url,
    })),
  };

  if (args.json) writeOut(args.json, JSON.stringify(report, null, 2));
  if (args.sarif) writeOut(args.sarif, JSON.stringify(toSarif(enriched, { manifestLines: manifestLines(projects, target) }), null, 2));
  if (args.sbom) {
    const pkgs = new Map(all.map((p) => [`${p.ecosystem}:${p.name}@${p.version}`, p]));
    writeOut(args.sbom, JSON.stringify(toCycloneDx({ name: path.basename(target), packages: [...pkgs.values()], findings: enriched }), null, 2));
  }
  if (args.poam) writeOut(args.poam, toPoamCsv(enriched, { assets: {} }));
  if (args["opa-data"]) writeOut(args["opa-data"], JSON.stringify({ complyd: { policy } }, null, 2));
  if (args.summary || process.env.GITHUB_STEP_SUMMARY) writeSummary(args.summary || process.env.GITHUB_STEP_SUMMARY, report);

  if (!args.quiet) printReport(report);
  const enforce = args["no-fail"] ? false : true;
  if (incomplete && enforce) {
    console.error(red("scan incomplete: failing closed (advisory lookups failed or manifests could not be parsed)"));
    process.exitCode = 2;
  } else if (!gate.pass && enforce) process.exitCode = 1;
}

function writeOut(file, text) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(file, text);
}

function printReport(r) {
  const sev = { critical: red, high: red, medium: yellow, low: dim };
  console.log();
  if (r.findings.length === 0) console.log(green("No known vulnerabilities in scanned dependencies."));
  for (const f of r.findings.slice(0, 50)) {
    const tag = f.kev ? red(" KEV") : f.malicious ? red(" MALICIOUS") : "";
    console.log(`${(sev[f.severity] || dim)(f.severity.padEnd(8))} ${f.priority} ${bold(f.display_id.padEnd(20))} ${f.package.name}@${f.package.version}${f.fixed_version ? dim(` -> ${f.fixed_version}`) : ""}${tag}  ${dim(f.location)}`);
  }
  if (r.findings.length > 50) console.log(dim(`... ${r.findings.length - 50} more (see --json)`));
  console.log();
  console.log(`${r.scan.packages} packages, ${r.findings.length} findings, scan ${r.scan.status}`);
  if (r.gate.pass) console.log(green(`gate: PASS (policy ${r.policy.id})`));
  else {
    console.log(red(`gate: FAIL - ${r.gate.violations.length} violation(s) under policy ${r.policy.id}`));
    const rules = [...new Set(r.gate.violations.map((v) => v.rule))];
    for (const rule of rules) console.log(red(`  ${rule}: ${r.gate.violations.filter((v) => v.rule === rule).length}`) + dim(`  (${r.gate.rationale[rule]})`));
  }
}

function writeSummary(file, r) {
  const rows = r.findings.slice(0, 25).map((f) => `| ${f.severity} | ${f.priority} | [${f.display_id}](${f.url}) | \`${f.package.name}@${f.package.version}\` | ${f.fixed_version || "none"} | ${f.kev ? "yes" : ""} | ${(f.controls["nist-800-53"] || []).join(", ")} |`);
  const md = [
    `## complyd compliance gate: ${r.gate.pass ? "PASS" : "FAIL"}`,
    "",
    `Policy \`${r.policy.id}\` · ${r.scan.packages} packages · ${r.findings.length} findings · scan ${r.scan.status} · commit \`${(r.provenance.commit || "n/a").slice(0, 12)}\``,
    "",
    r.findings.length ? "| Severity | Priority | Advisory | Package | Fix | KEV | NIST 800-53 |\n|---|---|---|---|---|---|---|\n" + rows.join("\n") : "No known vulnerabilities.",
    "",
  ].join("\n");
  fs.appendFileSync(file, md);
}

// ---------- agent ----------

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
    fs.chmodSync(CONFIG, 0o600); // enforce even if the file already existed
  } catch {
    /* not supported on this platform */
  }
}

function writeState(patch) {
  let s = {};
  try {
    s = JSON.parse(fs.readFileSync(STATE, "utf8"));
  } catch {
    /* first run */
  }
  fs.mkdirSync(HOME, { recursive: true });
  fs.writeFileSync(STATE, JSON.stringify({ ...s, ...patch }, null, 2));
}

async function api(cfg, method, route, body) {
  const res = await fetch(`${cfg.cloud.replace(/\/$/, "")}/api${route}`, {
    method,
    headers: { "content-type": "application/json", ...(cfg.agent_token ? { authorization: `Bearer ${cfg.agent_token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

async function cmdSetup(args) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (q, def) => (args.yes ? def : (await rl.question(`${q}${def ? dim(` [${def}]`) : ""}: `)).trim() || def);
  try {
    const existing = readConfig() || {};
    const cloud = String(args.cloud || (await ask("complyd cloud URL", existing.cloud || "http://127.0.0.1:8787"))).replace(/\/$/, "");
    const u = new URL(cloud);
    if (u.protocol !== "https:" && !["127.0.0.1", "localhost", "::1"].includes(u.hostname)) {
      throw new Error("refusing to send an agent token over plain HTTP to a remote host; use https://");
    }
    const defaults = [path.join(os.homedir(), "projects"), path.join(os.homedir(), "src"), path.join(os.homedir(), "source")].filter((d) => fs.existsSync(d));
    const rootsIn = args.roots || (await ask("Folders to monitor (separate with ;)", (existing.roots || defaults).join(";") || process.cwd()));
    const roots = String(rootsIn).split(";").map((r) => path.resolve(r.trim())).filter(Boolean);
    const enrollmentToken = args.token || process.env.COMPLYD_ENROLLMENT_TOKEN || (args.yes ? "" : await ask("Enrollment token (leave empty if the server does not require one)", ""));
    const owner = args.owner || (await ask("Owner / team (optional)", os.userInfo().username));
    const res = await api({ cloud }, "POST", "/agent/enroll", { hostname: os.hostname(), os: process.platform, owner, agent_version: VERSION, enrollment_token: enrollmentToken || undefined });
    writeConfig({ cloud, machine_id: res.machine_id, agent_token: res.agent_token, roots, enrolled_at: new Date().toISOString() });
    console.log(green(`Enrolled ${os.hostname()} as ${res.machine_id}.`));
    console.log(`Config saved to ${CONFIG} (contains the agent token; keep it private).`);
    console.log(`Start monitoring with: ${bold("complyd start")}`);
  } finally {
    rl.close();
  }
}

async function sendInventory(cfg, projects) {
  const payload = projects.map((p) => ({ root: p.root, name: p.name, manifests: p.manifests, packages: p.packages, errors: p.errors || [], removed: Boolean(p.removed) }));
  for (let i = 0; i < payload.length; i += 25) await api(cfg, "POST", "/agent/inventory", { projects: payload.slice(i, i + 25) });
}

async function cmdStart(args) {
  const cfg = readConfig();
  if (!cfg?.agent_token) throw new Error("not enrolled: run `complyd setup` first");
  const intervalMin = Number(args.interval || 15);
  const sent = new Map();
  console.log(`complyd agent ${VERSION} monitoring ${cfg.roots.join(", ")} -> ${cfg.cloud}`);

  const heartbeat = async () => {
    try {
      await api(cfg, "POST", "/agent/heartbeat", { agent_version: VERSION, projects: sent.size });
      writeState({ last_heartbeat_at: new Date().toISOString(), last_error: null });
    } catch (e) {
      writeState({ last_error: `heartbeat: ${e.message}` });
      console.error(yellow(`heartbeat failed: ${e.message}`));
    }
  };
  let running = false;
  let lastFull = 0;
  const FULL_RESEND_MS = 12 * 3600000; // keep inventory fresh server-side even if unchanged
  const inventory = async (reason) => {
    if (running) return;
    running = true;
    try {
      const projects = discoverProjects(cfg.roots);
      const full = Date.now() - lastFull > FULL_RESEND_MS;
      const changed = projects.filter((p) => {
        const h = sha256(JSON.stringify([p.packages, p.errors]));
        if (!full && sent.get(p.root) === h && !p.errors.length) return false;
        sent.set(p.root, h);
        return true;
      });
      // Projects that disappeared from the monitored folders are reported as removed.
      const present = new Set(projects.map((p) => p.root));
      for (const root of [...sent.keys()]) {
        if (!present.has(root)) {
          changed.push({ root, name: path.basename(root), manifests: [], packages: [], errors: [], removed: true });
          sent.delete(root);
        }
      }
      if (full) lastFull = Date.now();
      if (changed.length) {
        await sendInventory(cfg, changed);
        console.log(`${new Date().toISOString()} ${reason}: sent ${changed.length}/${projects.length} project inventories`);
      }
      writeState({ last_inventory_at: new Date().toISOString(), projects: projects.length });
    } catch (e) {
      for (const p of sent.keys()) sent.delete(p); // resend everything next time
      writeState({ last_error: `inventory: ${e.message}` });
      console.error(yellow(`inventory failed: ${e.message}`));
    } finally {
      running = false;
    }
  };

  await heartbeat();
  await inventory("startup");
  setInterval(heartbeat, 60000 + Math.floor(Math.random() * 10000));
  setInterval(() => inventory("scheduled"), intervalMin * 60000);
  // React to manifest edits where recursive watching is supported (Windows/macOS).
  if (process.platform !== "linux") {
    let timer;
    for (const root of cfg.roots) {
      try {
        fs.watch(root, { recursive: true }, (_e, file) => {
          if (!file || !SUPPORTED_MANIFESTS.includes(path.basename(String(file)))) return;
          clearTimeout(timer);
          timer = setTimeout(() => inventory("manifest-change"), 2000);
        });
      } catch {
        /* watching is best effort */
      }
    }
  }
}

async function cmdStatus() {
  const cfg = readConfig();
  let state = {};
  try {
    state = JSON.parse(fs.readFileSync(STATE, "utf8"));
  } catch {
    /* no state yet */
  }
  if (!cfg) return console.log("Not enrolled. Run `complyd setup`.");
  let reachable = "unknown";
  try {
    await api({ cloud: cfg.cloud }, "GET", "/health");
    reachable = "ok";
  } catch (e) {
    reachable = e.message;
  }
  console.log(JSON.stringify({ machine_id: cfg.machine_id, cloud: cfg.cloud, cloud_reachable: reachable, roots: cfg.roots, enrolled_at: cfg.enrolled_at, ...state, config: CONFIG }, null, 2));
}

async function cmdVerify(args) {
  const file = args._[1];
  if (!file) throw new Error("usage: complyd verify <evidence.json> [--key public.pem | --cloud URL]");
  const pack = JSON.parse(fs.readFileSync(file, "utf8"));
  let pem;
  if (args.key) pem = fs.readFileSync(args.key, "utf8");
  else if (args.cloud) pem = (await api({ cloud: String(args.cloud) }, "GET", "/reports/public-key")).pem;
  else throw new Error("provide --key <public.pem> (obtained out of band) or --cloud <url>");
  const r = verifyPack(pack, pem);
  if (r.valid) console.log(green(`VALID: signed by ${r.key_id}, payload sha256 ${r.payload_sha256}`));
  else {
    console.log(red(`INVALID: ${r.reason}`));
    process.exitCode = 1;
  }
  if (pack.signature?.ephemeral_key) console.log(yellow("note: signed with an ephemeral demo key; it changes on every server restart."));
}

function usage() {
  console.log(`complyd ${VERSION} - dependency compliance agent and CI gate

Usage:
  complyd scan [path] [--policy fedramp-legacy|soc2|strict|policy.json]
               [--json report.json] [--sarif out.sarif] [--sbom sbom.cdx.json]
               [--poam poam.csv] [--opa-data data.json] [--summary file.md] [--no-fail] [--no-intel] [--quiet]
  complyd setup [--cloud URL] [--roots "a;b"] [--token ENROLLMENT_TOKEN] [--yes]
  complyd start [--interval minutes]
  complyd status
  complyd verify <evidence.json> (--key public.pem | --cloud URL)

Exit codes (scan): 0 gate passed, 1 gate failed, 2 scan incomplete (fails closed).`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (args.version || cmd === "version") return console.log(VERSION);
  switch (cmd) {
    case "scan":
      return cmdScan(args);
    case "setup":
    case "enroll":
      return cmdSetup(args);
    case "start":
      return cmdStart(args);
    case "status":
      return cmdStatus();
    case "verify":
      return cmdVerify(args);
    default:
      return usage();
  }
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  main().catch((e) => {
    console.error(red(`error: ${e.message}`));
    process.exitCode = 2;
  });
}
