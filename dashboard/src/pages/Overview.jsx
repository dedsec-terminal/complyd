import { Link } from "react-router-dom";
import { SEV, SEV_COLOR, SLA_META, SegBar, Sev, Sla, Stat, Status, ago } from "../ui.jsx";

const CTRL_PARTS = [
  ["pass", "Passing", "var(--good)"],
  ["warn", "At risk", "var(--warning)"],
  ["fail", "Failing", "var(--critical)"],
  ["unknown", "No data", "var(--neutral)"],
];

export default function Overview({ state }) {
  const open = state.findings.filter((f) => f.status !== "resolved");
  const overdue = open.filter((f) => f.sla.state === "overdue");
  const kev = open.filter((f) => f.kev);
  const { summary, frameworks, gate, checks } = state.compliance;
  const online = state.machines.filter((m) => Date.now() - new Date(m.last_heartbeat_at) < 15 * 60000).length;
  const top = open.filter((f) => f.priority === "P1").slice(0, 8);

  return (
    <div className="stack">
      <div className="grid g4">
        <Stat label="Automated checks passing" value={`${summary.pass}/${summary.total}`} foot={`${summary.fail} failing · ${summary.warn} at risk`} />
        <Stat label="Open findings" value={open.length} foot={`${open.filter((f) => f.severity === "critical").length} critical · ${state.projects.length} projects`} />
        <Stat label="Past remediation due date" value={overdue.length} foot={`${open.filter((f) => f.sla.state === "due_soon").length} due within 7 days`} />
        <Stat label="Known exploited (CISA KEV)" value={kev.length} foot={`${online}/${state.machines.length} agents reporting`} />
      </div>

      <div className="grid g3">
        <div className="card span2">
          <div className="card-head">
            <div>
              <h2>Control coverage by framework</h2>
              <p className="hint" style={{ margin: 0 }}>Status of controls that have automated checks. Counts are controls in complyd's catalog, not the full framework.</p>
            </div>
            <Link to="/compliance" className="btn small">Controls →</Link>
          </div>
          {frameworks.map((fw) => (
            <div className="fw-row" key={fw.id}>
              <div className="name">{fw.short}</div>
              <SegBar label={`${fw.short} controls`} parts={CTRL_PARTS.map(([k, l, c]) => ({ label: l, value: fw.counts[k], color: c }))} />
              <div className="ratio">{fw.counts.pass}/{fw.counts.total} pass</div>
            </div>
          ))}
        </div>
        <div className="card">
          <h2>Pre-deployment gate</h2>
          <p className="hint">Would today's fleet state pass the CI policy gate?</p>
          <div style={{ fontSize: 28, fontWeight: 700, color: gate.pass ? "var(--good-text)" : "var(--critical-text)" }}>{gate.pass ? "✓ PASS" : "✕ FAIL"}</div>
          <p className="muted" style={{ fontSize: 13 }}>
            {gate.pass ? "No blocking findings." : `${gate.violations.length} blocking violations across ${new Set(gate.violations.map((v) => v.finding)).size} findings.`}
          </p>
          {!gate.pass && (
            <div className="legend" style={{ display: "grid", gap: 4 }}>
              {[...new Set(gate.violations.map((v) => v.rule))].map((r) => (
                <span key={r}>
                  <span className="badge b-fail">{r.replace("_", " ")}</span> <b>{gate.violations.filter((v) => v.rule === r).length}</b>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="grid g2">
        <div className="card">
          <h2>Open findings by severity</h2>
          <p className="hint">CVSS v3.1 base score computed from the advisory vector, or the advisory's own label when no vector exists.</p>
          <SegBar label="Severity" parts={SEV.map((s) => ({ label: s[0].toUpperCase() + s.slice(1), value: open.filter((f) => f.severity === s).length, color: SEV_COLOR[s] }))} />
        </div>
        <div className="card">
          <h2>Remediation timeline status</h2>
          <p className="hint">Measured from original discovery under policy <span className="mono">{state.system.policy.id}</span>.</p>
          <SegBar label="SLA" parts={["overdue", "due_soon", "on_track", "excepted"].map((k) => ({ label: SLA_META[k].label, value: open.filter((f) => f.sla.state === k).length, color: SLA_META[k].color }))} />
        </div>
      </div>

      <div className="grid g3">
        <div className="card span2">
          <div className="card-head">
            <h2>Fix first (P1)</h2>
            <Link to="/findings?priority=P1" className="btn small">All findings →</Link>
          </div>
          <p className="hint">KEV-listed, malicious, or critical with EPSS ≥ 90th percentile. Priority orders work; it never moves a due date.</p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Advisory</th><th>Package</th><th>Asset</th><th>Severity</th><th>Due</th></tr>
              </thead>
              <tbody>
                {top.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <Link to={`/findings?id=${f.id}`} className="mono">{f.display_id}</Link>
                      <div>{f.kev && <span className="badge b-kev">KEV</span>} {f.malicious && <span className="badge b-mal">Malicious</span>}</div>
                    </td>
                    <td className="mono">{f.package.name}@{f.package.version}</td>
                    <td>{state.projects.find((p) => p.id === f.project_id)?.name}<div className="sub-text">{state.projects.find((p) => p.id === f.project_id)?.hostname}</div></td>
                    <td><Sev value={f.severity} /></td>
                    <td><Sla sla={f.sla} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card">
          <h2>Mean time to remediate</h2>
          <p className="hint">Resolved findings, discovery → verified closure on rescan (SI-2(3) evidence).</p>
          <div className="mttr">
            {SEV.map((s) => (
              <div key={s}>
                <div className="k">{s}</div>
                <div className="v">{state.metrics[s].mttr_days ?? "—"}<span className="sub-text">{state.metrics[s].mttr_days != null ? " d" : ""}</span></div>
                <div className="sub-text">{state.metrics[s].resolved} closed · {state.metrics[s].sla_met_pct ?? "—"}% on time</div>
              </div>
            ))}
          </div>
          <div className="section-title">Audit trail</div>
          <div className="muted" style={{ fontSize: 13 }}>
            {state.audit.verified ? "✓" : "✕"} {state.audit.count} events · chain {state.audit.verified ? "verifies" : `broken at #${state.audit.broken_at}`}
            <div className="sub-text mono">head {state.audit.head?.slice(0, 16)}…</div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <h2>Automated control checks</h2>
          <span className="sub-text">KEV catalog {state.intel.kev?.catalog_version || "n/a"} · fetched {ago(state.intel.kev?.fetched_at)}</span>
        </div>
        {checks.map((c) => (
          <div className="check-row" key={c.id}>
            <div><Status value={c.status} /></div>
            <div>
              <div className="t">{c.title}</div>
              <div className="sub-text">{c.summary}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
