import { Link } from "react-router-dom";
import { send } from "../api.js";
import { ago, fmtDate } from "../ui.jsx";

const OS = { darwin: "macOS", linux: "Linux", win32: "Windows" };

export default function Assets({ state, refresh }) {
  const stale = (m) => Date.now() - new Date(m.last_heartbeat_at) > 15 * 60000;
  const canEdit = state.system.admin || (!state.system.admin_configured && !state.system.read_only);
  const revoke = async (m) => {
    if (!window.confirm(`Revoke ${m.hostname}? Its token stops working and its data is removed.`)) return;
    try {
      await send("DELETE", `/machines/${m.id}`);
      refresh();
    } catch (e) {
      window.alert(e.message);
    }
  };
  return (
    <div className="stack">
      <div className="grid g2">
        {state.machines.map((m) => (
          <div className="card" key={m.id}>
            <div className="card-head">
              <div>
                <h2>{m.hostname}</h2>
                <div className="sub-text">{OS[m.os] || m.os} · agent {m.agent_version} · owner {m.owner || "unassigned"}</div>
              </div>
              <span className={`badge ${stale(m) ? "b-fail" : "b-pass"}`}>{stale(m) ? "✕ not reporting" : "✓ reporting"}</span>
            </div>
            <div className="sub-text" style={{ marginBottom: 10 }}>
              Last heartbeat {ago(m.last_heartbeat_at)} · enrolled {fmtDate(m.enrolled_at)} {m.demo && <span className="badge b-unknown">demo</span>}
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Project</th><th>Manifests</th><th className="num">Packages</th><th className="num">Open</th><th>Scan</th></tr></thead>
                <tbody>
                  {state.projects.filter((p) => p.machine_id === m.id).map((p) => (
                    <tr key={p.id}>
                      <td><Link to={`/findings?project=${p.id}`}>{p.name}</Link><div className="sub-text mono" style={{ overflowWrap: "anywhere" }}>{p.root}</div></td>
                      <td className="sub-text mono">{p.manifests.join(", ")}</td>
                      <td className="num">{p.package_count}</td>
                      <td className="num">{p.open_findings}</td>
                      <td><span className={`badge ${p.last_scan_status === "complete" ? "b-pass" : "b-fail"}`}>{p.last_scan_status}</span><div className="sub-text">{ago(p.last_scan_at)}</div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!m.demo && canEdit && <button className="btn small mt" onClick={() => revoke(m)}>Revoke agent</button>}
          </div>
        ))}
      </div>
      {state.machines.length === 0 && <div className="card">No machines enrolled. <Link to="/enroll">Enroll one →</Link></div>}
    </div>
  );
}
