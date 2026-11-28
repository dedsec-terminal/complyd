import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { getJson, send } from "../api.js";
import { Copy, Empty, Sev, Sla, fmtDate, fmtDateTime } from "../ui.jsx";

const FW_SHORT = { "nist-800-53": "NIST 800-53", fedramp: "FedRAMP", soc2: "SOC 2", iso27001: "ISO 27001" };

function fixCommand(f, project) {
  const v = f.fixed_version;
  if (!v) return null;
  const n = f.package.name;
  switch (f.package.ecosystem) {
    case "npm":
      return `npm install ${n}@${v}`;
    case "PyPI":
      return project?.manifests?.includes("poetry.lock") ? `poetry add "${n}>=${v}"` : `pip install "${n}>=${v}"   # then pin ${n}==${v} in requirements.txt`;
    case "Go":
      return `go get ${n}@v${v} && go mod tidy`;
    case "Maven":
      return `<!-- pom.xml --> <version>${v}</version>  <!-- ${n} -->`;
    default:
      return null;
  }
}

function Drawer({ f, state, onClose, refresh }) {
  const project = state.projects.find((p) => p.id === f.project_id);
  const machine = state.machines.find((m) => m.id === f.machine_id);
  const [events, setEvents] = useState([]);
  useEffect(() => {
    getJson("/audit?limit=2000").then((r) => setEvents(r.entries.filter((e) => e.target === f.id).reverse())).catch(() => setEvents([]));
  }, [f.id]);
  const cmd = fixCommand(f, project);
  const canEdit = !f.demo && (!state.system.admin_configured || state.system.admin) && !state.system.read_only;

  return (
    <>
      <div className="drawer-bg" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label={`Finding ${f.display_id}`}>
        <button className="btn small" onClick={onClose} style={{ float: "right" }}>Close</button>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          <Sev value={f.severity} />
          <span className="badge b-accent">{f.priority}</span>
          {f.kev && <span className="badge b-kev">CISA KEV</span>}
          {f.malicious && <span className="badge b-mal">Malicious package</span>}
          <Sla sla={f.sla} />
          {f.status === "resolved" && <span className="badge b-pass">Resolved</span>}
        </div>
        <h2 className="mono">{f.display_id}</h2>
        <div className="muted">{f.summary}</div>

        <dl className="kv">
          <dt>Package</dt>
          <dd className="mono">{f.package.ecosystem} · {f.package.name}@{f.package.version}{f.package.resolved === false && <span className="badge b-warn" style={{ marginLeft: 6 }}>declared range</span>}</dd>
          <dt>Fixed in</dt>
          <dd className="mono">{f.fixed_version || "no fix published"}</dd>
          <dt>Asset</dt>
          <dd>{project?.name} on {machine?.hostname}<div className="sub-text mono">{project?.root}</div></dd>
          <dt>CVSS</dt>
          <dd>{f.cvss_score ?? "—"} <span className="sub-text">({f.severity_source.replace("_", " ")})</span>{f.cvss_vector && <div className="sub-text mono">{f.cvss_vector}</div>}</dd>
          <dt>EPSS</dt>
          <dd>{f.epss ? `${(f.epss.score * 100).toFixed(2)}% probability · ${Math.round(f.epss.percentile * 100)}th percentile` : "—"}</dd>
          {f.kev && (<><dt>KEV</dt><dd>Added {f.kev.date_added}; CISA catalog due date {f.kev.due_date}{f.kev.ransomware && " · used in ransomware campaigns"}</dd></>)}
          <dt>Discovered</dt>
          <dd>{fmtDateTime(f.first_seen)}</dd>
          <dt>Remediation due</dt>
          <dd>{fmtDate(f.sla.due_at)} <span className="sub-text">({f.sla.basis})</span></dd>
          {f.resolved_at && (<><dt>Resolved</dt><dd>{fmtDateTime(f.resolved_at)} · {f.resolution}<div className="sub-text">Closure evidence: complete rescan, snapshot {f.closure_evidence?.snapshot_hash?.slice(0, 12)}…</div></dd></>)}
          <dt>Advisory IDs</dt>
          <dd className="mono" style={{ fontSize: 12 }}>{f.ids.join(", ")}</dd>
        </dl>

        <div className="section-title">Control impact</div>
        <div className="ctl-chips">
          {Object.entries(f.controls).flatMap(([fw, ids]) => ids.map((id) => <span key={fw + id} className="badge b-outline">{FW_SHORT[fw]} {id}</span>))}
        </div>

        {f.status !== "resolved" && cmd && (
          <>
            <div className="section-title">Remediate (run by the project owner)</div>
            <Copy text={cmd} />
            <p className="note">complyd never pushes commands to machines. After the upgrade, the agent's next scan verifies closure automatically.</p>
          </>
        )}

        <div className="section-title">Exception</div>
        {f.exception ? (
          <dl className="kv" style={{ marginTop: 0 }}>
            <dt>Type</dt><dd>{f.exception.type.replace("_", " ")}{!f.exception_active && <span className="badge b-fail" style={{ marginLeft: 6 }}>expired</span>}</dd>
            <dt>Justification</dt><dd>{f.exception.justification}</dd>
            <dt>Requested by</dt><dd>{f.exception.requested_by}</dd>
            <dt>Approved by</dt><dd>{f.exception.approved_by} on {fmtDate(f.exception.approved_at)}</dd>
            <dt>Expires</dt><dd>{fmtDate(f.exception.expires_at)}</dd>
          </dl>
        ) : canEdit && f.status !== "resolved" ? (
          <ExceptionForm f={f} onDone={refresh} />
        ) : (
          <p className="note">No exception. {f.demo ? "Demo findings are read-only." : state.system.read_only ? "This deployment is read-only." : "Sign in as admin to record one."}</p>
        )}

        <div className="section-title">Timeline (audit trail)</div>
        <div className="timeline">
          {events.length === 0 && <span className="sub-text">No events.</span>}
          {events.map((e) => (
            <div key={e.seq}>
              <span className="mono sub-text">#{e.seq} {fmtDateTime(e.at)}</span>
              <div><strong>{e.action}</strong> by {e.actor}</div>
            </div>
          ))}
        </div>
        <div className="section-title">References</div>
        <a href={f.url} target="_blank" rel="noreferrer">{f.url}</a>
        {f.references.map((r) => (
          <div key={r} style={{ fontSize: 12.5, overflowWrap: "anywhere" }}><a href={r} target="_blank" rel="noreferrer">{r}</a></div>
        ))}
      </aside>
    </>
  );
}

function ExceptionForm({ f, onDone }) {
  const [form, setForm] = useState({ type: "risk_acceptance", justification: "", requested_by: "", approved_by: "", days: 30 });
  const [err, setErr] = useState(null);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    try {
      await send("POST", `/findings/${f.id}/exception`, { ...form, days: Number(form.days) });
      setErr(null);
      onDone();
    } catch (ex) {
      setErr(ex.body?.reasons || [ex.message]);
    }
  };
  return (
    <form className="form" onSubmit={submit}>
      <label>Type
        <select className="select" value={form.type} onChange={set("type")}>
          <option value="risk_acceptance">Risk acceptance</option>
          <option value="false_positive">False positive</option>
          <option value="operational_requirement">Operational requirement (stays open in POA&M)</option>
        </select>
      </label>
      <label>Justification<textarea rows={3} value={form.justification} onChange={set("justification")} /></label>
      <div className="grid g2" style={{ gap: 10 }}>
        <label>Requested by<input className="input" value={form.requested_by} onChange={set("requested_by")} /></label>
        <label>Approved by (must differ)<input className="input" value={form.approved_by} onChange={set("approved_by")} /></label>
      </div>
      <label>Duration (days)<input className="input" type="number" min="1" value={form.days} onChange={set("days")} /></label>
      {err && <div className="error-box">{err.map((r) => <div key={r}>{r}</div>)}</div>}
      <button className="btn primary" type="submit">Record exception</button>
    </form>
  );
}

export default function Findings({ state, refresh }) {
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const status = params.get("status") || "open";
  const sev = params.get("severity") || "";
  const sla = params.get("sla") || "";
  const priority = params.get("priority") || "";
  const project = params.get("project") || "";
  const selected = state.findings.find((f) => f.id === params.get("id"));
  const setParam = (k, v) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next, { replace: true });
  };

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return state.findings.filter(
      (f) =>
        (status === "all" || (status === "open" ? f.status !== "resolved" : f.status === status)) &&
        (!sev || f.severity === sev) &&
        (!sla || f.sla.state === sla) &&
        (!priority || f.priority === priority) &&
        (!project || f.project_id === project) &&
        (!needle || [f.display_id, f.package.name, ...f.ids].some((x) => String(x).toLowerCase().includes(needle))),
    );
  }, [state.findings, q, status, sev, sla, priority, project]);

  return (
    <div>
      <div className="filters">
        <input className="input grow" placeholder="Search advisory, CVE or package…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search findings" />
        <select className="select" value={status} onChange={(e) => setParam("status", e.target.value === "open" ? "" : e.target.value)} aria-label="Status">
          <option value="open">Open</option><option value="resolved">Resolved</option><option value="all">All</option>
        </select>
        <select className="select" value={priority} onChange={(e) => setParam("priority", e.target.value)} aria-label="Priority">
          <option value="">Any priority</option>{["P1", "P2", "P3", "P4"].map((p) => <option key={p}>{p}</option>)}
        </select>
        <select className="select" value={sev} onChange={(e) => setParam("severity", e.target.value)} aria-label="Severity">
          <option value="">Any severity</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select className="select" value={sla} onChange={(e) => setParam("sla", e.target.value)} aria-label="Timeline">
          <option value="">Any timeline</option><option value="overdue">Overdue</option><option value="due_soon">Due soon</option><option value="on_track">On track</option><option value="excepted">Excepted</option><option value="met">Met</option><option value="missed">Missed</option>
        </select>
        <select className="select" value={project} onChange={(e) => setParam("project", e.target.value)} aria-label="Project">
          <option value="">All projects</option>{state.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <span className="sub-text">{rows.length} findings</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Priority</th><th>Advisory</th><th>Package → fix</th><th>Asset</th><th>Severity</th><th className="num">EPSS</th><th>Due</th><th>Timeline</th></tr>
          </thead>
          <tbody>
            {rows.slice(0, 400).map((f) => {
              const p = state.projects.find((x) => x.id === f.project_id);
              return (
                <tr key={f.id} className="clickable" onClick={() => setParam("id", f.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setParam("id", f.id)}>
                  <td><span className="badge b-accent">{f.priority}</span></td>
                  <td>
                    <div className="mono">{f.display_id}</div>
                    <div style={{ display: "flex", gap: 4, marginTop: 2 }}>{f.kev && <span className="badge b-kev">KEV</span>}{f.malicious && <span className="badge b-mal">Malicious</span>}{f.exception && <span className="badge b-unknown">exception</span>}</div>
                  </td>
                  <td className="mono" style={{ fontSize: 12.5 }}>{f.package.name}@{f.package.version}<div className="sub-text">→ {f.fixed_version || "no fix"}</div></td>
                  <td>{p?.name}<div className="sub-text">{p?.hostname}</div></td>
                  <td><Sev value={f.severity} />{f.cvss_score != null && <div className="sub-text">{f.cvss_score}</div>}</td>
                  <td className="num mono">{f.epss ? `${(f.epss.score * 100).toFixed(1)}%` : "—"}</td>
                  <td className="mono" style={{ fontSize: 12.5, whiteSpace: "nowrap" }}>{fmtDate(f.sla.due_at)}</td>
                  <td><Sla sla={f.sla} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <Empty>No findings match these filters.</Empty>}
      </div>
      {selected && <Drawer f={selected} state={state} refresh={refresh} onClose={() => setParam("id", "")} />}
    </div>
  );
}
