import { useState } from "react";
import { Status } from "../ui.jsx";

export default function Compliance({ state }) {
  const { frameworks, checks } = state.compliance;
  const [fwId, setFwId] = useState(frameworks[0].id);
  const fw = frameworks.find((f) => f.id === fwId);
  const byId = Object.fromEntries(checks.map((c) => [c.id, c]));

  return (
    <div className="stack">
      <div className="banner" style={{ margin: 0 }}>
        <span aria-hidden="true">ⓘ</span>
        <div>
          complyd automates the <strong>dependency-security slice</strong> of each control below and says exactly which slice under "Automated scope". The
          "Still needs" column lists the evidence a control owner must supply. A passing row means its automated checks pass, not that the control is fully implemented.
        </div>
      </div>
      <div className="tabs" role="tablist">
        {frameworks.map((f) => (
          <button key={f.id} role="tab" aria-selected={f.id === fwId} className={f.id === fwId ? "active" : ""} onClick={() => setFwId(f.id)}>
            {f.short} <span className="sub-text">{f.counts.pass}/{f.counts.total}</span>
          </button>
        ))}
      </div>
      <p className="note" style={{ margin: 0 }}>
        <strong>{fw.name}.</strong> {fw.note}
      </p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Control</th><th>Status</th><th>Automated checks & scope</th><th>Still needs (manual evidence)</th></tr>
          </thead>
          <tbody>
            {fw.controls.map((c) => (
              <tr key={c.id}>
                <td style={{ minWidth: 170 }}>
                  <div className="mono" style={{ fontWeight: 600 }}>{c.id}</div>
                  <div className="sub-text">{c.title}</div>
                </td>
                <td><Status value={c.status} /></td>
                <td style={{ minWidth: 260 }}>
                  {c.checks.map((l) => (
                    <div key={l.check} style={{ marginBottom: 6 }}>
                      <Status value={byId[l.check].status} /> <span style={{ fontWeight: 500 }}>{byId[l.check].title}</span>
                      <div className="sub-text">{l.scope}</div>
                    </div>
                  ))}
                </td>
                <td className="sub-text" style={{ minWidth: 220 }}>{c.manual}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2>Check results & evidence</h2>
        <p className="hint">Each check runs on every state refresh against live data. The same results are signed into the evidence pack.</p>
        {checks.map((c) => (
          <div className="check-row" key={c.id}>
            <div><Status value={c.status} /></div>
            <div>
              <div className="t">{c.title} <span className="sub-text mono">{c.id}</span></div>
              <div className="sub-text">{c.description}</div>
              <div style={{ fontSize: 13, marginTop: 4 }}>{c.summary}</div>
              <div className="ctl-chips" style={{ marginTop: 6 }}>
                {c.maps.flatMap((m) => m.controls.map((id) => <span key={m.fw + id} className="badge b-outline">{frameworks.find((f) => f.id === m.fw).short} {id}</span>))}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
