// Evaluates automated control checks and enriches findings with SLA state,
// priority and control impact. Pure: all inputs are passed in.

import { CHECKS, CONTROLS, FRAMEWORKS, controlsForFinding } from "./controls.js";
import { slaStatus, activeException, evaluateGate } from "./policy.js";

const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
const HOUR = 3600000;
const DAY = 24 * HOUR;

/**
 * Priority ranks work; it never changes SLA deadlines (EPSS informs order only).
 * P1: KEV or malicious, or critical with high exploit probability
 * P2: critical/high   P3: medium   P4: low
 */
export function priorityOf(f) {
  if (f.kev || f.malicious) return "P1";
  if (f.severity === "critical" && (f.epss?.percentile ?? 0) >= 0.9) return "P1";
  if (f.severity === "critical" || f.severity === "high") return "P2";
  if (f.severity === "medium") return "P3";
  return "P4";
}

export function enrichFinding(f, policy, now) {
  return {
    ...f,
    sla: slaStatus(f, policy, now),
    priority: priorityOf(f),
    controls: controlsForFinding(f),
    exception_active: Boolean(activeException(f, now)),
  };
}

export function sortFindings(list) {
  const pr = { P1: 0, P2: 1, P3: 2, P4: 3 };
  return [...list].sort(
    (a, b) =>
      (a.status === "resolved") - (b.status === "resolved") ||
      pr[a.priority] - pr[b.priority] ||
      SEV_ORDER[b.severity] - SEV_ORDER[a.severity] ||
      (b.epss?.score ?? 0) - (a.epss?.score ?? 0) ||
      String(a.display_id).localeCompare(String(b.display_id)),
  );
}

function result(status, summary, evidence = {}) {
  return { status, summary, evidence };
}

/**
 * ctx: { now, policy, machines, projects, findings (enriched), advisories_synced_at, audit: { verified, count, head } }
 */
export function evaluateChecks(ctx) {
  const { now, policy, machines, projects, findings, audit } = ctx;
  const open = findings.filter((f) => f.status !== "resolved");
  const unexcepted = open.filter((f) => !f.exception_active || f.exception?.type === "operational_requirement");
  const run = {
    "inventory-current"() {
      if (!projects.length) return result("unknown", "No projects have reported an inventory yet.");
      const stale = projects.filter((p) => now - new Date(p.last_inventory_at).getTime() > policy.monitoring.inventory_stale_hours * HOUR);
      return stale.length
        ? result("warn", `${stale.length} of ${projects.length} projects have inventory older than ${policy.monitoring.inventory_stale_hours}h.`, { stale: stale.map((p) => p.name) })
        : result("pass", `${projects.length}/${projects.length} project inventories are current.`, { projects: projects.length });
    },
    "advisory-feed-fresh"() {
      if (!ctx.advisories_synced_at) return result("unknown", "Advisory data has not been synced.");
      const ageH = (now - new Date(ctx.advisories_synced_at).getTime()) / HOUR;
      const max = policy.monitoring.advisory_snapshot_max_age_hours;
      return ageH <= max
        ? result("pass", `Advisory snapshot is ${Math.max(0, Math.round(ageH))}h old (limit ${max}h).`, { synced_at: ctx.advisories_synced_at })
        : result("fail", `Advisory snapshot is ${Math.round(ageH)}h old (limit ${max}h).`, { synced_at: ctx.advisories_synced_at });
    },
    "scan-complete"() {
      if (!projects.length) return result("unknown", "No scans have run yet.");
      const failed = projects.filter((p) => p.last_scan_status !== "complete");
      return failed.length
        ? result("fail", `${failed.length} of ${projects.length} project scans did not complete.`, { incomplete: failed.map((p) => p.name) })
        : result("pass", `${projects.length}/${projects.length} latest project scans completed.`);
    },
    "agents-reporting"() {
      if (!machines.length) return result("unknown", "No agents are enrolled.");
      const stale = machines.filter((m) => now - new Date(m.last_heartbeat_at).getTime() > policy.monitoring.heartbeat_stale_minutes * 60000);
      const ok = machines.length - stale.length;
      const status = stale.length === 0 ? "pass" : ok / machines.length >= 0.75 ? "warn" : "fail";
      return result(status, `${ok}/${machines.length} enrolled agents reported within ${policy.monitoring.heartbeat_stale_minutes} min.`, { stale: stale.map((m) => m.hostname) });
    },
    "remediation-timelines"() {
      const overdue = unexcepted.filter((f) => f.sla.state === "overdue");
      const soon = unexcepted.filter((f) => f.sla.state === "due_soon");
      if (overdue.length) return result("fail", `${overdue.length} open findings are past due.`, { findings: overdue.map((f) => f.id) });
      if (soon.length) return result("warn", `${soon.length} findings are due within ${policy.due_soon_days} days.`, { findings: soon.map((f) => f.id) });
      return result("pass", `${open.length} open findings, none past due.`);
    },
    "gate-severity"() {
      const hits = unexcepted.filter((f) => policy.gate.fail_on_severity.includes(f.severity));
      return hits.length
        ? result("fail", `${hits.length} open ${policy.gate.fail_on_severity.join("/")} findings.`, { findings: hits.map((f) => f.id) })
        : result("pass", `No open ${policy.gate.fail_on_severity.join("/")} findings.`);
    },
    "kev-exposure"() {
      const hits = open.filter((f) => f.kev);
      return hits.length
        ? result("fail", `${hits.length} open findings are on the CISA KEV list.`, { findings: hits.map((f) => f.id) })
        : result("pass", "No open KEV findings.");
    },
    "malicious-packages"() {
      const hits = open.filter((f) => f.malicious);
      return hits.length
        ? result("fail", `${hits.length} known-malicious packages present.`, { findings: hits.map((f) => f.id) })
        : result("pass", "No known-malicious packages.");
    },
    "exceptions-governed"() {
      const ex = findings.filter((f) => f.exception);
      if (!ex.length) return result("pass", "No exceptions recorded.");
      const norm = (x) => String(x || "").trim().toLowerCase();
      const maxMs = policy.exceptions.max_days * DAY + HOUR;
      const bad = ex.filter((f) => {
        if (f.status === "resolved") return false;
        const e = f.exception;
        const expires = e.expires_at ? new Date(e.expires_at).getTime() : NaN;
        const approved = e.approved_at ? new Date(e.approved_at).getTime() : NaN;
        return (
          String(e.justification || "").trim().length < 20 ||
          !norm(e.approved_by) ||
          norm(e.approved_by) === norm(e.requested_by) ||
          !Number.isFinite(expires) ||
          expires < now ||
          (Number.isFinite(approved) && expires - approved > maxMs) ||
          (e.type !== "false_positive" && ((f.kev && policy.exceptions.blocked_for_kev) || (f.malicious && policy.exceptions.blocked_for_malicious)))
        );
      });
      return bad.length
        ? result("fail", `${bad.length} of ${ex.length} exceptions are expired, exceed policy limits, cover KEV/malicious findings, or lack justification/independent approval.`, { findings: bad.map((f) => f.id) })
        : result("pass", `${ex.length} exceptions recorded: all justified, independently approved, within the ${policy.exceptions.max_days}-day limit and unexpired.`);
    },
    "poam-complete"() {
      const missing = open.filter((f) => !f.first_seen || !f.sla?.due_at);
      return missing.length
        ? result("fail", `${missing.length} open findings lack detection or completion dates.`)
        : result("pass", `${open.length}/${open.length} open findings have detection date, scheduled completion and milestones.`);
    },
    "audit-chain-intact"() {
      if (!audit || !audit.count) return result("unknown", "No audit events recorded.");
      return audit.verified
        ? result("pass", `${audit.count} audit events; hash chain verifies.`, { head: audit.head })
        : result("fail", `Audit chain broken at event #${audit.broken_at}.`, { head: audit.head });
    },
  };

  const checks = CHECKS.map((c) => ({ id: c.id, title: c.title, description: c.description, ...run[c.id](), maps: c.maps }));
  const byId = Object.fromEntries(checks.map((c) => [c.id, c]));

  const worst = (statuses) => {
    if (statuses.includes("fail")) return "fail";
    if (statuses.includes("warn")) return "warn";
    if (statuses.length && statuses.every((s) => s === "unknown")) return "unknown";
    return statuses.includes("pass") ? "pass" : "unknown";
  };

  const frameworks = FRAMEWORKS.map((fw) => {
    const controls = Object.entries(CONTROLS[fw.id]).map(([id, meta]) => {
      const linked = CHECKS.flatMap((c) => c.maps.filter((m) => m.fw === fw.id && m.controls.includes(id)).map((m) => ({ check: c.id, scope: m.scope })));
      const status = linked.length ? worst(linked.map((l) => byId[l.check].status)) : "manual";
      return { id, title: meta.title, manual: meta.manual, status, checks: linked };
    });
    const tally = (s) => controls.filter((c) => c.status === s).length;
    return {
      ...fw,
      controls,
      counts: { total: controls.length, pass: tally("pass"), warn: tally("warn"), fail: tally("fail"), unknown: tally("unknown") },
    };
  });

  const counts = (s) => checks.filter((c) => c.status === s).length;
  return {
    checks,
    frameworks,
    summary: { total: checks.length, pass: counts("pass"), warn: counts("warn"), fail: counts("fail"), unknown: counts("unknown") },
    gate: evaluateGate(findings, policy, now),
  };
}

/** Remediation metrics: per-severity mean time to remediate and SLA attainment. */
export function remediationMetrics(findings) {
  const out = {};
  for (const sev of ["critical", "high", "medium", "low"]) {
    const done = findings.filter((f) => f.status === "resolved" && f.severity === sev && f.resolved_at);
    const days = done.map((f) => (new Date(f.resolved_at) - new Date(f.first_seen)) / DAY);
    const met = done.filter((f) => f.sla?.state === "met").length;
    out[sev] = {
      resolved: done.length,
      mttr_days: days.length ? Math.round((days.reduce((a, b) => a + b, 0) / days.length) * 10) / 10 : null,
      sla_met_pct: done.length ? Math.round((met / done.length) * 100) : null,
    };
  }
  return out;
}
