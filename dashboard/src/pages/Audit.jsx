import { useEffect, useMemo, useState } from "react";
import { getJson } from "../api.js";
import { Empty, fmtDateTime } from "../ui.jsx";

export default function Audit({ state }) {
  const [data, setData] = useState(null);
  const [action, setAction] = useState("");
  useEffect(() => {
    getJson("/audit?limit=2000").then(setData).catch(() => setData({ entries: [], chain: {} }));
  }, [state.generated_at]);
  const actions = useMemo(() => [...new Set((data?.entries || []).map((e) => e.action))].sort(), [data]);
  const rows = (data?.entries || []).filter((e) => !action || e.action === action);

  return (
    <div className="stack">
      <div className="card">
        <h2>Chain integrity</h2>
        <p className="hint">Each event stores the SHA-256 of its canonical content plus the previous event's hash. Verification recomputes every link. This is tamper-evident, not tamper-proof: the signed evidence pack carries the head hash as an external checkpoint.</p>
        {data && (
          <div className={data.chain.verified ? "ok-box" : "error-box"}>
            {data.chain.verified ? `✓ ${data.chain.count} events verified · head ${data.chain.head?.slice(0, 24)}…` : `✕ Chain broken at event #${data.chain.broken_at}`}
          </div>
        )}
      </div>
      <div className="filters">
        <select className="select" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Action">
          <option value="">All actions</option>
          {actions.map((a) => <option key={a}>{a}</option>)}
        </select>
        <span className="sub-text">{rows.length} events shown</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th className="num">#</th><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th><th>Hash</th></tr></thead>
          <tbody>
            {rows.slice(0, 500).map((e) => (
              <tr key={e.seq}>
                <td className="num mono">{e.seq}</td>
                <td className="mono" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{fmtDateTime(e.at)}</td>
                <td>{e.actor}</td>
                <td><span className="badge b-outline">{e.action}</span></td>
                <td className="sub-text mono" style={{ fontSize: 11.5, maxWidth: 420, overflowWrap: "anywhere" }}>{Object.entries(e.detail || {}).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ")}</td>
                <td className="mono sub-text" style={{ fontSize: 11 }}>{e.hash.slice(0, 10)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!data ? <Empty>Loading…</Empty> : rows.length === 0 && <Empty>No events.</Empty>}
      </div>
    </div>
  );
}
