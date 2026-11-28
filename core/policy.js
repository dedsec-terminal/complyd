// Policy-as-code: remediation timelines, CI gate rules and exception limits.
// The same JSON document is evaluated here (dashboard, agent, CI) and loaded as
// `data.complyd.policy` by the OPA/Rego gate in policy/rego, so the rules never drift.

export const SEVERITIES = ["critical", "high", "medium", "low"];

const BASE = {
  version: 1,
  timelines: {
    // Days from the ORIGINAL discovery date, never from the CVE publish date.
    critical: 30,
    high: 30,
    medium: 90,
    low: 180,
  },
  kev: {
    // Organizational policy. BOD 22-01 binds federal agencies; CSPs commonly adopt it.
    enabled: true,
    days: 14,
    // When true, the CISA catalog due date also applies (earliest wins). An old catalog
    // date makes a newly discovered KEV overdue on arrival, which is shown explicitly.
    use_catalog_due_date: false,
  },
  due_soon_days: 7,
  gate: {
    fail_on_severity: ["critical"],
    fail_on_kev: true,
    fail_on_malicious: true,
    fail_on_overdue: true,
    count_unresolved_versions: true,
  },
  exceptions: {
    max_days: 90,
    require_justification: true,
    require_distinct_approver: true,
    // KEV and malicious findings cannot be risk-accepted through self-service.
    blocked_for_kev: true,
    blocked_for_malicious: true,
  },
  monitoring: {
    heartbeat_stale_minutes: 15,
    inventory_stale_hours: 24,
    advisory_snapshot_max_age_hours: 24,
  },
};

export const PRESETS = {
  "fedramp-legacy": {
    id: "fedramp-legacy",
    name: "FedRAMP legacy ConMon timeframes",
    description:
      "High (incl. CVSS critical) 30 days, Moderate 90 days, Low 180 days from discovery, as in the legacy FedRAMP ConMon strategy. FedRAMP's newer Vulnerability Detection and Response rules use impact/reachability-based windows instead; this preset does not implement those.",
    ...BASE,
  },
  soc2: {
    id: "soc2",
    name: "SOC 2 typical internal SLA",
    description:
      "SOC 2 does not prescribe timelines; auditors test against the organization's own policy. These are common internal targets.",
    ...BASE,
    timelines: { critical: 15, high: 30, medium: 60, low: 120 },
  },
  strict: {
    id: "strict",
    name: "Strict (internet-facing production)",
    description: "Aggressive internal targets for exposed services. High gates fail the build too.",
    ...BASE,
    timelines: { critical: 7, high: 14, medium: 30, low: 90 },
    kev: { ...BASE.kev, days: 7 },
    gate: { ...BASE.gate, fail_on_severity: ["critical", "high"] },
  },
};

export const DEFAULT_POLICY_ID = "fedramp-legacy";

function isPlainObject(x) {
  return x && typeof x === "object" && !Array.isArray(x);
}

function deepMerge(base, over) {
  if (!isPlainObject(over)) return base;
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) out[k] = isPlainObject(v) && isPlainObject(base[k]) ? deepMerge(base[k], v) : v;
  return out;
}

/** Resolve a preset id or a policy object (optionally `extends` a preset) and validate it. */
export function resolvePolicy(input) {
  let policy;
  if (!input) policy = PRESETS[DEFAULT_POLICY_ID];
  else if (typeof input === "string") {
    if (!PRESETS[input]) throw new Error(`unknown policy preset "${input}" (expected one of ${Object.keys(PRESETS).join(", ")})`);
    policy = PRESETS[input];
  } else {
    const base = PRESETS[input.extends || DEFAULT_POLICY_ID];
    if (!base) throw new Error(`unknown policy preset "${input.extends}"`);
    policy = deepMerge(base, input);
    policy.id = input.id || `${base.id}+custom`;
  }
  const errors = validatePolicy(policy);
  if (errors.length) throw new Error(`invalid policy: ${errors.join("; ")}`);
  return policy;
}

export function validatePolicy(p) {
  const errors = [];
  for (const s of SEVERITIES) {
    const d = p?.timelines?.[s];
    if (!Number.isInteger(d) || d < 1 || d > 3650) errors.push(`timelines.${s} must be an integer number of days (1-3650)`);
  }
  if (!Number.isInteger(p?.kev?.days) || p.kev.days < 1) errors.push("kev.days must be a positive integer");
  if (!Array.isArray(p?.gate?.fail_on_severity) || p.gate.fail_on_severity.some((s) => !SEVERITIES.includes(s)))
    errors.push("gate.fail_on_severity must list severities");
  if (!Number.isInteger(p?.exceptions?.max_days) || p.exceptions.max_days < 1) errors.push("exceptions.max_days must be a positive integer");
  return errors;
}

const DAY = 86400000;

/** Remediation due date for a finding under a policy. */
export function dueDate(finding, policy) {
  const discovered = new Date(finding.first_seen).getTime();
  const sev = SEVERITIES.includes(finding.severity) ? finding.severity : "medium";
  let due = discovered + policy.timelines[sev] * DAY;
  let basis = `${sev} timeline (${policy.timelines[sev]}d)`;
  if (finding.kev && policy.kev.enabled) {
    const kevDue = discovered + policy.kev.days * DAY;
    if (kevDue < due) {
      due = kevDue;
      basis = `KEV policy (${policy.kev.days}d)`;
    }
    if (policy.kev.use_catalog_due_date && finding.kev.due_date) {
      const cat = new Date(`${finding.kev.due_date}T23:59:59Z`).getTime();
      if (cat < due) {
        due = cat;
        basis = "CISA KEV catalog due date";
      }
    }
  }
  return { due_at: new Date(due).toISOString(), basis };
}

/** SLA state at `now`. Accepted exceptions pause the clock until they expire. */
export function slaStatus(finding, policy, now = Date.now()) {
  const t = typeof now === "number" ? now : new Date(now).getTime();
  const { due_at, basis } = dueDate(finding, policy);
  const dueMs = new Date(due_at).getTime();
  if (finding.status === "resolved") {
    const resolvedMs = new Date(finding.resolved_at).getTime();
    return { due_at, basis, state: resolvedMs <= dueMs ? "met" : "missed", days_remaining: null };
  }
  const exception = activeException(finding, t);
  if (exception && exception.type !== "operational_requirement") {
    return { due_at, basis, state: "excepted", days_remaining: Math.ceil((dueMs - t) / DAY) };
  }
  const days = Math.ceil((dueMs - t) / DAY);
  const state = t > dueMs ? "overdue" : days <= policy.due_soon_days ? "due_soon" : "on_track";
  return { due_at, basis, state, days_remaining: days };
}

export function activeException(finding, now = Date.now()) {
  const e = finding.exception;
  if (!e || !e.approved_by) return null;
  if (e.expires_at && new Date(e.expires_at).getTime() < now) return null;
  return e;
}

/** Validate a requested exception against policy. Returns a list of reasons it is refused. */
export function checkExceptionRequest(finding, request, policy, now = Date.now()) {
  const reasons = [];
  const p = policy.exceptions;
  const types = ["risk_acceptance", "false_positive", "operational_requirement"];
  if (!types.includes(request.type)) reasons.push(`type must be one of ${types.join(", ")}`);
  if (p.require_justification && String(request.justification || "").trim().length < 20)
    reasons.push("a justification of at least 20 characters is required");
  const norm = (x) => String(x || "").trim().toLowerCase().replace(/\s+/g, " ");
  if (!norm(request.requested_by) || !norm(request.approved_by)) reasons.push("named requester and approver are required");
  if (p.require_distinct_approver && norm(request.requested_by) && norm(request.requested_by) === norm(request.approved_by))
    reasons.push("approver must be different from the requester (separation of duties)");
  const days = Number(request.days);
  if (!Number.isInteger(days) || days < 1 || days > p.max_days) reasons.push(`duration must be 1-${p.max_days} days`);
  if (finding.kev && p.blocked_for_kev && request.type !== "false_positive")
    reasons.push("KEV findings cannot be risk-accepted; remediate or file a formal deviation request");
  if (finding.malicious && p.blocked_for_malicious && request.type !== "false_positive")
    reasons.push("malicious-package findings cannot be risk-accepted");
  return reasons;
}

/**
 * CI / pre-deployment gate. Returns { pass, violations[] }.
 * Excepted findings (active, approved) do not fail the gate, with two exceptions:
 * operational requirements still fail it, and KEV / malicious findings are only
 * suppressed by an approved false-positive determination (never by risk acceptance,
 * including acceptances recorded before the advisory was added to KEV).
 */
export function evaluateGate(findings, policy, now = Date.now()) {
  const violations = [];
  for (const f of findings) {
    if (f.status === "resolved") continue;
    const ex = activeException(f, now);
    if (ex?.type === "false_positive") continue;
    if (!policy.gate.count_unresolved_versions && f.package?.resolved === false) continue;
    const id = `${f.display_id} in ${f.package.name}@${f.package.version}`;
    const excepted = ex && ex.type === "risk_acceptance";
    if (policy.gate.fail_on_malicious && f.malicious) violations.push({ rule: "malicious_package", finding: f.id, message: `${id}: known malicious package` });
    if (policy.gate.fail_on_kev && f.kev) violations.push({ rule: "kev", finding: f.id, message: `${id}: listed in CISA KEV` });
    if (excepted) continue;
    if (policy.gate.fail_on_severity.includes(f.severity))
      violations.push({ rule: "severity", finding: f.id, message: `${id}: ${f.severity} severity` });
    if (policy.gate.fail_on_overdue && slaStatus(f, policy, now).state === "overdue")
      violations.push({ rule: "overdue", finding: f.id, message: `${id}: past remediation due date` });
  }
  return { pass: violations.length === 0, violations };
}
