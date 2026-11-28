import { useState } from "react";
import { controlGuideUrl } from "../../../core/controls.js";
import { Status } from "../ui.jsx";

export default function Compliance({ state }) {
  const { frameworks, checks } = state.compliance;
  const [fwId, setFwId] = useState(frameworks[0].id);
  const fw = frameworks.find((f) => f.id === fwId);
  const byId = Object.fromEntries(checks.map((c) => [c.id, c]));
  return (
    <div className="stack">
      <div className="notice">
        complyd automates the <b>dependency-security slice</b> of each control and says exactly which slice. A passing control means its automated checks pass, not that the whole control is implemented. "Still needs" lists the manual evidence an owner must supply.
      </div>
      <div className="filters">
        {frameworks.map((f) => (
          <button key={f.id} className={`btn${f.id === fwId ? " solid" : ""}`} onClick={() => setFwId(f.id)}>
            {f.short} {f.counts.pass}/{f.counts.total}
          </button>
        ))}
      </div>
      <p className="sub">{fw.name}. {fw.note}</p>
      <div className="tw">
        <table>
          <thead><tr><th>control</th><th>status</th><th>automated by</th><th>still needs</th></tr></thead>
          <tbody>
            {fw.controls.map((c) => (
              <tr key={c.id}>
                <td className="strong" style={{ minWidth: 160 }}>
                  <a href={controlGuideUrl(fw.id, c.id)}>{c.id}</a>
                  <div className="sub">{c.title}</div>
                </td>
                <td><Status value={c.status} /></td>
                <td style={{ minWidth: 240 }}>
                  {c.checks.map((l) => (
                    <div key={l.check} style={{ marginBottom: 6 }}>
                      <span className="strong">{byId[l.check].title}</span>
                      <div className="sub">{l.scope}</div>
                    </div>
                  ))}
                </td>
                <td className="sub" style={{ minWidth: 200 }}>{c.manual}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
