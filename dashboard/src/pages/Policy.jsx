import { useMemo, useState } from "react";
import { PRESETS, evaluateGate, slaStatus } from "../../../core/policy.js";
import { SLA_META, SegBar } from "../ui.jsx";

// What-if: re-evaluates every open finding under each preset in the browser using
// the same policy module the server and CI scanner use.
export default function Policy({ state }) {
  const [pick, setPick] = useState(state.system.policy.id in PRESETS ? state.system.policy.id : "fedramp-legacy");
  const open = state.findings.filter((f) => f.status !== "resolved");
  const sims = useMemo(() => {
    const now = Date.now();
    return Object.values(PRESETS).map((p) => {
      const states = open.map((f) => slaStatus(f, p, now).state);
      const count = (s) => states.filter((x) => x === s).length;
      return { p, overdue: count("overdue"), due_soon: count("due_soon"), on_track: count("on_track"), excepted: count("excepted"), gate: evaluateGate(open, p, now) };
    });
  }, [state.generated_at]);
  const chosen = PRESETS[pick];

  return (
    <div className="stack">
      <div className="card">
        <h2>What-if: the same fleet under each policy preset</h2>
        <p className="hint">Changing the policy changes due dates and gate decisions, never the findings. Active policy: <span className="mono">{state.system.policy.id}</span>.</p>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Preset</th><th>Timelines (crit / high / med / low)</th><th style={{ minWidth: 260 }}>Open findings by timeline</th><th>Gate</th></tr></thead>
            <tbody>
              {sims.map((s) => (
                <tr key={s.p.id} className="clickable" onClick={() => setPick(s.p.id)}>
                  <td><strong>{s.p.name}</strong><div className="sub-text mono">{s.p.id}{s.p.id === state.system.policy.id && " · active"}</div></td>
                  <td className="mono">{["critical", "high", "medium", "low"].map((k) => s.p.timelines[k]).join(" / ")} d<div className="sub-text">KEV {s.p.kev.days} d</div></td>
                  <td><SegBar label={s.p.name} parts={["overdue", "due_soon", "on_track", "excepted"].map((k) => ({ label: SLA_META[k].label, value: s[k], color: SLA_META[k].color }))} /></td>
                  <td>{s.gate.pass ? <span className="badge b-pass">✓ pass</span> : <span className="badge b-fail">✕ {s.gate.violations.length} violations</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>{chosen.name}</h2>
          <p className="hint">{chosen.description}</p>
          <dl className="kv">
            <dt>Clock starts</dt><dd>Original discovery date (never the CVE publish date); re-detection keeps the original date.</dd>
            <dt>KEV</dt><dd>{chosen.kev.days} days (organizational policy){chosen.kev.use_catalog_due_date ? "; CISA catalog due date also applies" : "; the CISA catalog due date is shown for reference"}</dd>
            <dt>Gate blocks</dt><dd>{[...chosen.gate.fail_on_severity, chosen.gate.fail_on_kev && "KEV", chosen.gate.fail_on_malicious && "malicious packages", chosen.gate.fail_on_overdue && "overdue findings"].filter(Boolean).join(", ")}</dd>
            <dt>Exceptions</dt><dd>Max {chosen.exceptions.max_days} days, justification required, approver must differ from requester; KEV and malicious findings cannot be risk-accepted.</dd>
          </dl>
        </div>
        <div className="card">
          <h2>Policy as code</h2>
          <p className="hint">The JSON consumed by the dashboard, the CLI and (as <span className="mono">data.complyd.policy</span>) the OPA gate.</p>
          <pre className="code" style={{ maxHeight: 420, overflow: "auto" }}>{JSON.stringify(chosen, null, 2)}</pre>
        </div>
      </div>
    </div>
  );
}
