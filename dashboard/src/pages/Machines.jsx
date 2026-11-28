import { Link } from "react-router-dom";
import { del } from "../api.js";
import { ago, online } from "../ui.jsx";

const OS = { darwin: "macOS", linux: "Linux", win32: "Windows" };

export default function Machines({ state, slug, isAdmin, refresh }) {
  const remove = async (m) => {
    if (!window.confirm(`Remove ${m.label}? Its token stops working and its findings are deleted.`)) return;
    try {
      await del(`/fleets/${slug}/machines/${m.id}`, { slug });
      refresh();
    } catch (e) {
      window.alert(e.message);
    }
  };
  const machines = [...state.machines].sort((a, b) => Number(a.demo) - Number(b.demo) || new Date(b.enrolled_at) - new Date(a.enrolled_at));
  return (
    <div className="stack">
      <p className="sub">{state.machines.filter((m) => !m.demo).length} real · {state.machines.filter((m) => m.demo).length} demo · limit {state.fleet.machine_limit}</p>
      <div className="grid g2">
        {machines.map((m) => (
          <div className="card" key={m.id}>
            <div className="row">
              <h2>{m.label}</h2>
              <span className="spacer" />
              <span className={`badge ${online(m) ? "b-pass" : "b-low"}`}>{online(m) ? "active" : "idle"}</span>
            </div>
            <p className="sub">{OS[m.os] || m.os} · agent {m.agent_version} · seen {ago(m.last_heartbeat_at)}{m.demo && " · demo"}</p>
            <div className="tw mt">
              <table>
                <thead><tr><th>project</th><th className="num">pkgs</th><th className="num">open</th><th>scan</th></tr></thead>
                <tbody>
                  {state.projects.filter((p) => p.machine_id === m.id).map((p) => (
                    <tr key={p.id}>
                      <td className="strong">{p.name}<div className="sub">{p.manifests.join(", ")}</div></td>
                      <td className="num">{p.package_count}</td>
                      <td className="num">{p.open_findings}</td>
                      <td><span className={`badge ${p.last_scan_status === "complete" ? "b-pass" : "b-fail"}`}>{p.last_scan_status}</span><div className="sub">{ago(p.last_scan_at)}</div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {isAdmin && !m.demo && <button className="btn mt" onClick={() => remove(m)}>remove machine</button>}
          </div>
        ))}
      </div>
      {state.machines.length === 0 && <div className="card">No machines yet. <Link to={`/f/${slug}/join`}>Add one →</Link></div>}
    </div>
  );
}
