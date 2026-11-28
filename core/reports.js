// Report generators: POA&M-style CSV, CycloneDX 1.5 SBOM, SARIF 2.1.0, and
// RFC 8785-style canonical JSON for signing evidence packs.

export const TOOL = { name: "complyd", version: "1.1.1", uri: "https://github.com/dedsec-terminal/complyd" };

// ---------- canonical JSON (RFC 8785 JCS subset: sorted keys, no whitespace) ----------

export function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("non-finite number in evidence");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v === undefined ? null : v)).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
}

// ---------- CSV ----------

// Neutralize spreadsheet formula injection (CWE-1236) and quote every cell.
export function csvCell(value) {
  let s = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export function toCsv(rows) {
  return rows.map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

const RISK = { critical: "High", high: "High", medium: "Moderate", low: "Low" };
const day = (iso) => (iso ? String(iso).slice(0, 10) : "");

/**
 * POA&M-style export. Column names follow the legacy FedRAMP POA&M template; this is a
 * subset, not a submission-ready template.
 */
export function toPoamCsv(findings, { assets = {}, now = new Date().toISOString() } = {}) {
  const header = [
    "POA&M ID", "Controls", "Weakness Name", "Weakness Description", "Weakness Detector Source",
    "Weakness Source Identifier", "Asset Identifier", "Point of Contact", "Resources Required",
    "Overall Remediation Plan", "Original Detection Date", "Scheduled Completion Date",
    "Planned Milestones", "Status Date", "Vendor Dependency", "Original Risk Rating",
    "Adjusted Risk Rating", "Risk Adjustment", "False Positive", "Operational Requirement",
    "Deviation Rationale", "Approved By", "Deviation Expires", "BOD 22-01 Tracking", "BOD 22-01 Due Date",
    "CVE", "Service Name", "Status", "Comments",
  ];
  const rows = [header];
  const items = findings.filter((f) => f.status !== "resolved");
  items.forEach((f, i) => {
    const asset = assets[f.project_id] || {};
    const ex = f.exception_active ? f.exception : null;
    const fix = f.fixed_version;
    const plan = fix
      ? `Upgrade ${f.package.name} from ${f.package.version} to ${fix} or later, run regression tests, redeploy, confirm closure on rescan.`
      : `No fixed version published. Track vendor advisory; evaluate removal, replacement or compensating controls.`;
    const due = day(f.sla?.due_at);
    rows.push([
      `V-${String(f.id).replace(/^f_/, "").slice(0, 12)}`,
      (f.controls?.["nist-800-53"] || []).join(", "),
      f.summary || f.display_id,
      `${f.package.ecosystem} package ${f.package.name}@${f.package.version}${f.package.resolved === false ? " (declared range, unresolved)" : ""} in ${asset.project || f.project_id} is affected by ${f.ids.join(" / ")}.${f.cvss_score != null ? ` CVSS ${f.cvss_score}.` : ""}`,
      "complyd dependency scan (OSV.dev)",
      f.advisory_id,
      `${asset.hostname || f.machine_id}:${asset.root || ""}`,
      asset.owner || "Unassigned",
      "None (dependency upgrade)",
      plan,
      day(f.first_seen),
      due,
      fix ? `1) Upgrade in development by ${due}; 2) Verified closed by rescan by ${due}` : `1) Vendor check-in; 2) Decision on replacement by ${due}`,
      day(now),
      fix ? "No" : "Yes",
      RISK[f.severity] || "Moderate",
      ex?.type === "risk_acceptance" ? "Low" : RISK[f.severity] || "Moderate",
      ex?.type === "risk_acceptance" ? "Yes" : "No",
      ex?.type === "false_positive" ? "Yes" : "No",
      ex?.type === "operational_requirement" ? "Yes" : "No",
      ex?.justification || "",
      ex?.approved_by || "",
      day(ex?.expires_at),
      f.kev ? "Yes" : "No",
      f.kev?.due_date || "",
      (f.cves || []).join(", "),
      asset.project || "",
      f.sla?.state === "overdue" ? "Open - overdue" : ex ? `Open - ${ex.type.replace("_", " ")}` : "Open",
      f.malicious ? "Known-malicious package: remove immediately and investigate the host." : "",
    ]);
  });
  return toCsv(rows);
}

// ---------- package URLs ----------

export function purl(p) {
  const v = encodeURIComponent(p.version);
  switch (p.ecosystem) {
    case "npm": {
      if (p.name.startsWith("@")) {
        const [scope, name] = p.name.split("/");
        return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(name)}@${v}`;
      }
      return `pkg:npm/${encodeURIComponent(p.name)}@${v}`;
    }
    case "PyPI":
      return `pkg:pypi/${p.name.toLowerCase().replace(/[-_.]+/g, "-")}@${v}`;
    case "Maven": {
      const [g, a] = p.name.split(":");
      return `pkg:maven/${g}/${a}@${v}`;
    }
    case "Go":
      return `pkg:golang/${p.name}@v${p.version.replace(/^v/, "")}`;
    default:
      return `pkg:generic/${encodeURIComponent(p.name)}@${v}`;
  }
}

// ---------- CycloneDX ----------

export function toCycloneDx({ name, packages, findings = [], now = new Date().toISOString(), serial }) {
  const components = packages.map((p) => ({
    type: "library",
    "bom-ref": purl(p),
    name: p.name,
    version: p.version,
    purl: purl(p),
    scope: p.dev ? "optional" : "required",
    properties: [
      { name: "complyd:ecosystem", value: p.ecosystem },
      { name: "complyd:direct", value: String(Boolean(p.direct)) },
      { name: "complyd:resolved", value: String(p.resolved !== false) },
    ],
  }));
  const vulns = new Map();
  for (const f of findings.filter((x) => x.status !== "resolved")) {
    const v = vulns.get(f.advisory_id) || {
      id: f.display_id,
      source: { name: "OSV", url: f.url },
      references: f.ids.filter((i) => i !== f.display_id).map((id) => ({ id, source: { name: id.startsWith("CVE-") ? "NVD" : "OSV" } })),
      ratings: [
        f.cvss_score != null
          ? { score: f.cvss_score, severity: f.severity, method: "CVSSv31", vector: f.cvss_vector }
          : { severity: f.severity, method: "other" },
      ],
      description: f.summary,
      recommendation: f.fixed_version ? `Upgrade to ${f.fixed_version}` : "No fixed version available",
      affects: [],
    };
    const ref = purl(f.package);
    if (!v.affects.some((a) => a.ref === ref)) v.affects.push({ ref });
    vulns.set(f.advisory_id, v);
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: serial || `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: now,
      tools: { components: [{ type: "application", name: TOOL.name, version: TOOL.version }] },
      component: { type: "application", name, "bom-ref": `complyd:${name}` },
    },
    components,
    vulnerabilities: [...vulns.values()],
  };
}

// ---------- SARIF ----------

const SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };
const DEFAULT_SCORE = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.5" };

export function toSarif(findings, { manifestLines = {} } = {}) {
  const rules = new Map();
  const results = [];
  for (const f of findings.filter((x) => x.status !== "resolved")) {
    if (!rules.has(f.advisory_id)) {
      rules.set(f.advisory_id, {
        id: f.advisory_id,
        name: f.display_id,
        shortDescription: { text: (f.summary || f.display_id).slice(0, 200) },
        fullDescription: { text: `${f.summary || ""} (${f.ids.join(", ")})` },
        helpUri: f.url,
        help: { text: f.fixed_version ? `Upgrade to ${f.fixed_version} or later.` : "No fixed version is available." },
        properties: {
          "security-severity": f.cvss_score != null ? String(f.cvss_score) : DEFAULT_SCORE[f.severity] || "5.5",
          tags: ["security", "vulnerability", "dependency", ...(f.kev ? ["kev"] : []), ...(f.malicious ? ["malicious"] : [])],
        },
      });
    }
    const manifest = f.package.manifest || "package.json";
    const uri = f.location || manifest;
    const line = manifestLines[`${uri}#${f.package.name}`] || 1;
    results.push({
      ruleId: f.advisory_id,
      level: f.kev || f.malicious ? "error" : SARIF_LEVEL[f.severity] || "warning",
      message: {
        text: `${f.package.name}@${f.package.version} is affected by ${f.display_id} (${f.severity}${f.kev ? ", CISA KEV" : ""}).${f.fixed_version ? ` Fixed in ${f.fixed_version}.` : ""}`,
      },
      locations: [{ physicalLocation: { artifactLocation: { uri: uri.replace(/\\/g, "/") }, region: { startLine: line } } }],
      partialFingerprints: { "complyd/v1": `${f.package.ecosystem}:${f.package.name}:${f.advisory_id}` },
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{ tool: { driver: { name: TOOL.name, version: TOOL.version, informationUri: TOOL.uri, rules: [...rules.values()] } }, results }],
  };
}
