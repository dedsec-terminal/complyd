import { Copy } from "../ui.jsx";

const STAGES = [
  { stage: "Design", what: "architecture.json", engine: "OPA · policy/rego/design.rego", controls: "SC-7, SC-8, SC-28, IA-2, AU-2, AU-11, AC-6", desc: "Validate the declared design (data classification, MFA, encryption, logging, boundary protection) before code exists." },
  { stage: "Build", what: "Lockfiles & manifests", engine: "complyd scan + OPA · gate.rego", controls: "RA-5, SI-2, SI-3, SI-5", desc: "Scan resolved dependencies against OSV, KEV and EPSS; the JSON policy and the Rego policy must agree (parity check)." },
  { stage: "Pre-deploy", what: "terraform show -json plan", engine: "OPA · policy/rego/terraform.rego", controls: "SC-7, CM-7, AC-3, AC-6, SC-28", desc: "Block internet-exposed admin ports, public buckets, unencrypted storage and wildcard IAM before apply." },
  { stage: "Operate", what: "Enrolled developer machines", engine: "complyd agent → cloud", controls: "CM-8, RA-5, CA-7, CA-5", desc: "Continuous inventory, discovery-dated SLAs, POA&M, exceptions and signed evidence (this dashboard)." },
];

const TF_RULES = [
  ["TF-SG-ADMIN-OPEN", "SSH/RDP open to 0.0.0.0/0", "SC-7, CM-7"],
  ["TF-S3-PUBLIC", "S3 public access block not fully enabled", "AC-3, SC-7"],
  ["TF-EBS-UNENCRYPTED", "EBS volume not encrypted", "SC-28"],
  ["TF-RDS-UNENCRYPTED", "RDS storage not encrypted", "SC-28"],
  ["TF-RDS-PUBLIC", "RDS publicly accessible", "SC-7"],
  ["TF-IAM-WILDCARD", "IAM Allow *:* on *", "AC-6"],
];
const DESIGN_RULES = [
  ["DES-BOUNDARY", "Internet-facing component without WAF/gateway", "SC-7"],
  ["DES-MFA", "User-facing component without MFA", "IA-2(1), IA-2(2)"],
  ["DES-UNIQUE-ID", "Shared (non-unique) user identities", "IA-2"],
  ["DES-TRANSIT", "Sensitive data flow not encrypted", "SC-8, SC-8(1)"],
  ["DES-AT-REST", "Sensitive data store not encrypted", "SC-28, SC-28(1)"],
  ["DES-LOGGING", "Component emits no security logs", "AU-2, AU-12"],
  ["DES-RETENTION", "Log retention below 90 days", "AU-11"],
  ["DES-LEAST-PRIV", "Service account with admin scope", "AC-6"],
];

const WORKFLOW = `# .github/workflows/compliance-gate.yml (excerpt)
- run: node agent/complyd.js scan . --policy policy/complyd.policy.json \\
       --json out/report.json --opa-data out/opa-data.json \\
       --sarif out/complyd.sarif --sbom out/sbom.cdx.json --poam out/poam.csv
- uses: github/codeql-action/upload-sarif@v3      # findings in GitHub code scanning
  with: { sarif_file: out/complyd.sarif }
- run: opa test policy/rego                         # policy unit tests
- run: |                                            # OPA must agree with the scanner
    opa eval -d policy/rego -d out/opa-data.json -i out/report.json \\
      --fail-defined 'not data.complyd.gate.parity'
- run: opa eval -d policy/rego -i examples/terraform/plan.json \\
       --fail-defined 'data.complyd.terraform.deny[_]'`;

const REGO = `deny contains v if {
  policy.gate.fail_on_kev
  some f in counted
  is_object(f.kev)
  v := {"rule": "kev", "finding": f.id,
        "message": sprintf("%s in %s@%s: listed in CISA KEV", [...])}
}`;

function RuleTable({ rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Rule</th><th>Detects</th><th>NIST 800-53</th></tr></thead>
        <tbody>{rows.map(([id, d, c]) => <tr key={id}><td className="mono">{id}</td><td>{d}</td><td className="mono sub-text">{c}</td></tr>)}</tbody>
      </table>
    </div>
  );
}

export default function Pipeline() {
  return (
    <div className="stack">
      <div className="card">
        <h2>Compliance checks across the SDLC</h2>
        <p className="hint">The same policy-as-code runs at every stage, so a control is checked when it is cheapest to fix.</p>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Stage</th><th>Input</th><th>Engine</th><th>Controls evidenced</th><th>Purpose</th></tr></thead>
            <tbody>{STAGES.map((s) => <tr key={s.stage}><td><strong>{s.stage}</strong></td><td className="mono sub-text">{s.what}</td><td className="sub-text">{s.engine}</td><td className="mono sub-text">{s.controls}</td><td>{s.desc}</td></tr>)}</tbody>
          </table>
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>Terraform plan rules</h2>
          <p className="hint">Evaluated by OPA on <span className="mono">terraform show -json</span> output. Unit-tested with passing and failing fixtures.</p>
          <RuleTable rows={TF_RULES} />
        </div>
        <div className="card">
          <h2>Design-phase rules</h2>
          <p className="hint">Design-time assertions on a declarative <span className="mono">architecture.json</span>; implementation is then verified by the Terraform rules.</p>
          <RuleTable rows={DESIGN_RULES} />
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>CI workflow</h2>
          <p className="hint">Exit codes: 0 pass · 1 gate failed · 2 scan incomplete (fails closed).</p>
          <Copy text={WORKFLOW} />
        </div>
        <div className="card">
          <h2>Rego excerpt (gate.rego)</h2>
          <p className="hint">Reads the same JSON policy as the scanner via <span className="mono">data.complyd.policy</span>, so thresholds never drift.</p>
          <Copy text={REGO} />
          <div className="section-title">Run locally</div>
          <Copy text={`node agent/complyd.js scan path/to/repo --policy strict\nopa eval -d policy/rego -i examples/design/architecture.json 'data.complyd.design.deny'`} />
        </div>
      </div>
    </div>
  );
}
