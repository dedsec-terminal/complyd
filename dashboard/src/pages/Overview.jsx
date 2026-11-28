import { Link } from "react-router-dom";
import { Copy, Due, Parts, SEV, SEV_SHADE, SLA, Sev, Stat, Status, online } from "../ui.jsx";

const CTRL = [
  ["pass", "Passing", "var(--s1)"],
  ["warn", "At risk", "var(--s2)"],
  ["fail", "Failing", "var(--alert)"],
  ["unknown", "No data", "var(--s4)"],
];

export default function Overview({ state, slug }) {
  const open = state.findings.filter((f) => f.status !== "resolved");
  const { summary, frameworks, gate, checks } = state.compliance;
  const live = state.machines.filter(online).length;
  const top = open.filter((f) => f.priority === "P1").slice(0, 6);
  const project = (id) => state.projects.find((p) => p.id === id);

  if (state.machines.length === 0) {
    return (
      <div className="card">
        <h2>No machines yet</h2>
        <p className="hint">Add the first machine from the Join tab. Fleet admins see the ready-to-run command there.</p>
        {state.fleet.community && <Copy text="npx github:dedsec-terminal/complyd-agent join community" />}
        <Link className="btn solid mt" to={`/f/${slug}/join`}>open join tab →</Link>
      </div>
    );
  }

  return (
    <div className="stack">
      <div className="grid g4">
        <Stat label="automated checks passing" value={`${summary.pass}/${summary.total}`} foot={`${summary.fail} failing · ${summary.warn} at risk`} />
        <Stat label="open findings" value={open.length} foot={`${open.filter((f) => f.severity === "critical").length} critical · ${state.projects.length} projects`} />
        <Stat label="past deadline" value={open.filter((f) => f.sla.state === "overdue").length} foot={`${open.filter((f) => f.sla.state === "due_soon").length} due within 7 days`} />
        <Stat label="known exploited (kev)" value={open.filter((f) => f.kev).length} foot={`${live}/${state.machines.length} machines reporting`} />
      </div>

      <div className="grid g3">
        <div className="card span2">
          <h2>Controls by framework</h2>
          <p className="hint">Controls with automated checks in complyd's catalog, not the whole framework.</p>
          {frameworks.map((fw) => (
            <div className="fw-row" key={fw.id}>
              <div className="name">{fw.short}</div>
              <Parts label={fw.short} parts={CTRL.map(([k, l, s]) => ({ label: l, value: fw.counts[k], shade: s }))} />
              <div className="ratio">{fw.counts.pass}/{fw.counts.total} pass</div>
            </div>
          ))}
        </div>
        <div className="card">
          <h2>Deploy gate</h2>
          <p className="hint">Would this fleet pass a CI policy gate today?</p>
          <div className="stat"><div className="value" style={{ color: gate.pass ? "var(--hi)" : "var(--alert)" }}>{gate.pass ? "PASS" : "FAIL"}</div></div>
          <p className="sub">{gate.pass ? "No blocking findings." : `${gate.violations.length} blocking violations`}</p>
          <div className="chips mt">
            {[...new Set(gate.violations.map((v) => v.rule))].map((r) => (
              <span key={r} className="badge b-fail">{r.replace("_", " ")} {gate.violations.filter((v) => v.rule === r).length}</span>
            ))}
          </div>
        </div>
      </div>

      <div className="grid g2">
        <div className="card">
          <h2>Severity</h2>
          <p className="hint">CVSS 3.1 scores are computed from each advisory's vector.</p>
          <Parts label="severity" parts={SEV.map((s) => ({ label: s, value: open.filter((f) => f.severity === s).length, shade: SEV_SHADE[s] }))} />
        </div>
        <div className="card">
          <h2>Deadlines</h2>
          <p className="hint">Counted from first discovery: {state.policy.timelines.critical}/{state.policy.timelines.high}/{state.policy.timelines.medium}/{state.policy.timelines.low} days, KEV {state.policy.kev_days}.</p>
          <Parts label="deadlines" parts={["overdue", "due_soon", "on_track", "excepted"].map((k) => ({ label: SLA[k].label, value: open.filter((f) => f.sla.state === k).length, shade: SLA[k].shade }))} />
        </div>
      </div>

      <div className="grid g3">
        <div className="card span2">
          <div className="row"><h2>Fix first</h2><span className="spacer" /><Link className="btn" to={`/f/${slug}/findings?priority=P1`}>all findings</Link></div>
          <p className="hint">Known-exploited, malicious, or critical with high exploit probability (EPSS).</p>
          {top.length === 0 ? <p className="sub">Nothing at P1. Nice.</p> : (
            <div className="tw">
              <table>
                <thead><tr><th>advisory</th><th>package</th><th>where</th><th>sev</th><th>deadline</th></tr></thead>
                <tbody>
                  {top.map((f) => (
                    <tr key={f.id}>
                      <td className="strong"><Link to={`/f/${slug}/findings?id=${f.id}`}>{f.display_id}</Link> {f.kev && <span className="badge b-kev">kev</span>} {f.malicious && <span className="badge b-mal">malicious</span>}</td>
                      <td>{f.package.name}@{f.package.version}</td>
                      <td>{project(f.project_id)?.name}<div className="sub">{project(f.project_id)?.machine_label}</div></td>
                      <td><Sev value={f.severity} /></td>
                      <td><Due sla={f.sla} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="card time-to-fix">
          <h2>Time to fix</h2>
          <p className="hint">Average days from discovery to a verified fix (SI-2(3)).</p>
          <div className="mttr">
            {SEV.map((s) => (
              <div key={s}>
                <div className="label">{s}</div>
                <div className="v">{state.metrics[s].mttr_days ?? "—"}</div>
                <div className="sub">{state.metrics[s].resolved} fixed{state.metrics[s].sla_met_pct != null ? ` · ${state.metrics[s].sla_met_pct}% on time` : ""}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="card">
        <h2>Automated checks</h2>
        {checks.map((c) => (
          <div className="check" key={c.id}>
            <div><Status value={c.status} /></div>
            <div><div className="t">{c.title}</div><div className="sub">{c.summary}</div></div>
          </div>
        ))}
      </div>
    </div>
  );
}
