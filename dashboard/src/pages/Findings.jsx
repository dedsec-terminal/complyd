import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { del, post } from "../api.js";
import { Copy, Due, Sev, fmtDate, fmtTime } from "../ui.jsx";

const FW = { "nist-800-53": "NIST", fedramp: "FedRAMP", soc2: "SOC 2", iso27001: "ISO" };

function fixCommand(f) {
  const v = f.fixed_version;
  if (!v) return null;
  const n = f.package.name;
  return { npm: `npm install ${n}@${v}`, PyPI: `pip install "${n}>=${v}"`, Go: `go get ${n}@v${v} && go mod tidy`, Maven: `<!-- pom.xml: ${n} --> <version>${v}</version>` }[f.package.ecosystem] || null;
}

function ExceptionForm({ f, slug, refresh }) {
  const [form, setForm] = useState({ type: "risk_acceptance", justification: "", requested_by: "", approved_by: "", days: 30 });
  const [err, setErr] = useState(null);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    try {
      await post(`/fleets/${slug}/findings/${f.id}/exception`, { ...form, days: Number(form.days) }, { slug });
      setErr(null);
      refresh();
    } catch (ex) {
      setErr(ex.body?.reasons || [ex.message]);
    }
  };
  return (
    <form className="form" onSubmit={submit}>
      <label>type
        <select value={form.type} onChange={set("type")}>
          <option value="risk_acceptance">risk acceptance</option>
          <option value="false_positive">false positive</option>
          <option value="operational_requirement">operational requirement (stays open)</option>
        </select>
      </label>
      <label>justification<textarea rows={3} value={form.justification} onChange={set("justification")} /></label>
      <div className="grid g2" style={{ gap: 10 }}>
        <label>requested by<input className="input" value={form.requested_by} onChange={set("requested_by")} /></label>
        <label>approved by (different person)<input className="input" value={form.approved_by} onChange={set("approved_by")} /></label>
      </div>
      <label>days<input className="input" type="number" min="1" value={form.days} onChange={set("days")} /></label>
      {err && <div className="err">{err.map((r) => <div key={r}>{r}</div>)}</div>}
      <button className="btn solid">record exception</button>
    </form>
  );
}

function Drawer({ f, state, slug, isAdmin, refresh, onClose }) {
  const project = state.projects.find((p) => p.id === f.project_id);
  const cmd = fixCommand(f);
  const [actionErr, setActionErr] = useState("");
  const closeRef = useRef(null);
  useEffect(() => {
    const previous = document.activeElement;
    closeRef.current?.focus();
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      previous?.focus?.();
    };
  }, [onClose]);
  return (
    <>
      <div className="drawer-bg" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={f.display_id}>
        <button ref={closeRef} className="btn" style={{ float: "right" }} onClick={onClose}>close (esc)</button>
        <div className="chips">
          <Sev value={f.severity} /><span className="badge">{f.priority}</span>
          {f.kev && <span className="badge b-kev">cisa kev</span>}
          {f.malicious && <span className="badge b-mal">malicious</span>}
          <Due sla={f.sla} />{f.status === "resolved" && <span className="badge b-pass">resolved</span>}
        </div>
        <h2>{f.display_id}</h2>
        <p className="sub">{f.summary}</p>
        <dl className="kv">
          <dt>package</dt><dd className="strong">{f.package.ecosystem} · {f.package.name}@{f.package.version}{f.affected_versions?.length > 1 && ` (+${f.affected_versions.length - 1} more versions)`}</dd>
          <dt>fixed in</dt><dd>{f.fixed_version || "no fix published"}</dd>
          <dt>where</dt><dd>{project?.name} on {project?.machine_label}</dd>
          <dt>cvss</dt><dd>{f.cvss_score ?? "—"} <span className="sub">({f.severity_source.replace("_", " ")})</span></dd>
          <dt>epss</dt><dd>{f.epss ? `${(f.epss.score * 100).toFixed(2)}% · ${Math.round(f.epss.percentile * 100)}th pct` : "—"}</dd>
          {f.kev && (<><dt>kev</dt><dd>added {f.kev.date_added}; CISA due {f.kev.due_date}{f.kev.ransomware && " · used by ransomware"}</dd></>)}
          <dt>discovered</dt><dd>{fmtTime(f.first_seen)}</dd>
          <dt>deadline</dt><dd>{fmtDate(f.sla.due_at)} <span className="sub">({f.sla.basis})</span></dd>
          {f.resolved_at && (<><dt>resolved</dt><dd>{fmtTime(f.resolved_at)} · {f.resolution}</dd></>)}
          <dt>ids</dt><dd className="sub">{f.ids.join(", ")}</dd>
        </dl>
        <div className="section-title">controls affected</div>
        <div className="chips">{Object.entries(f.controls).flatMap(([fw, ids]) => ids.map((id) => <span key={fw + id} className="badge">{FW[fw]} {id}</span>))}</div>
        {f.status !== "resolved" && cmd && (
          <>
            <div className="section-title">fix (run by the project owner)</div>
            <Copy text={cmd} />
            <p className="sub mt">The next scan verifies the fix and closes the finding automatically.</p>
          </>
        )}
        <div className="section-title">exception</div>
        {f.exception ? (
          <>
            <dl className="kv" style={{ marginTop: 0 }}>
              <dt>type</dt><dd>{f.exception.type.replace("_", " ")}{!f.exception_active && " (expired)"}</dd>
              <dt>why</dt><dd>{f.exception.justification}</dd>
              <dt>requested</dt><dd>{f.exception.requested_by}</dd>
              <dt>approved</dt><dd>{f.exception.approved_by} · {fmtDate(f.exception.approved_at)}</dd>
              <dt>expires</dt><dd>{fmtDate(f.exception.expires_at)}</dd>
            </dl>
            {isAdmin && !f.demo && <button className="btn" onClick={async () => { try { await del(`/fleets/${slug}/findings/${f.id}/exception`, { slug }); refresh(); } catch (e) { setActionErr(e.message); } }}>revoke exception</button>}
            {actionErr && <div className="err mt">{actionErr}</div>}
          </>
        ) : isAdmin && !f.demo && f.status !== "resolved" ? (
          <ExceptionForm f={f} slug={slug} refresh={refresh} />
        ) : (
          <p className="sub">None. {f.demo ? "Demo findings are read-only." : "Fleet admins can record one."}</p>
        )}
        <div className="section-title">references</div>
        <a href={f.url} target="_blank" rel="noreferrer">{f.url}</a>
        {f.references.map((r) => <div key={r} className="sub" style={{ overflowWrap: "anywhere" }}><a href={r} target="_blank" rel="noreferrer">{r}</a></div>)}
      </aside>
    </>
  );
}

export default function Findings({ state, slug, isAdmin, refresh }) {
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const status = params.get("status") || "open";
  const sev = params.get("severity") || "";
  const due = params.get("due") || "";
  const priority = params.get("priority") || "";
  const selected = state.findings.find((f) => f.id === params.get("id"));
  const set = (k, v) => {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return state.findings.filter(
      (f) =>
        (status === "all" || (status === "open" ? f.status !== "resolved" : f.status === status)) &&
        (!sev || f.severity === sev) &&
        (!due || f.sla.state === due) &&
        (!priority || f.priority === priority) &&
        (!s || [f.display_id, f.package.name, ...f.ids].some((x) => String(x).toLowerCase().includes(s))),
    );
  }, [state.findings, q, status, sev, due, priority]);

  return (
    <div>
      <div className="filters">
        <input className="input grow" placeholder="search cve / package…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" />
        <select value={status} onChange={(e) => set("status", e.target.value === "open" ? "" : e.target.value)} aria-label="Status"><option value="open">open</option><option value="resolved">resolved</option><option value="all">all</option></select>
        <select value={priority} onChange={(e) => set("priority", e.target.value)} aria-label="Priority"><option value="">any priority</option>{["P1", "P2", "P3", "P4"].map((p) => <option key={p}>{p}</option>)}</select>
        <select value={sev} onChange={(e) => set("severity", e.target.value)} aria-label="Severity"><option value="">any severity</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}</select>
        <select value={due} onChange={(e) => set("due", e.target.value)} aria-label="Deadline"><option value="">any deadline</option><option value="overdue">overdue</option><option value="due_soon">due soon</option><option value="on_track">on track</option><option value="excepted">excepted</option></select>
      </div>
      <p className="sub" style={{ marginBottom: 10 }}>{rows.length} findings</p>
      <div className="tw">
        <table>
          <thead><tr><th>prio</th><th>advisory</th><th>package → fix</th><th>where</th><th>sev</th><th>deadline</th></tr></thead>
          <tbody>
            {rows.slice(0, 400).map((f) => {
              const p = state.projects.find((x) => x.id === f.project_id);
              return (
                <tr key={f.id} className="click" tabIndex={0} onClick={() => set("id", f.id)} onKeyDown={(e) => e.key === "Enter" && set("id", f.id)}>
                  <td>{f.priority}</td>
                  <td className="strong">{f.display_id}<div className="chips">{f.kev && <span className="badge b-kev">kev</span>}{f.malicious && <span className="badge b-mal">malicious</span>}{f.exception && <span className="badge">exception</span>}</div></td>
                  <td>{f.package.name}@{f.package.version}<div className="sub">→ {f.fixed_version || "no fix"}</div></td>
                  <td>{p?.name}<div className="sub">{p?.machine_label}</div></td>
                  <td><Sev value={f.severity} /></td>
                  <td style={{ whiteSpace: "nowrap" }}><Due sla={f.sla} /><div className="sub">{fmtDate(f.sla.due_at)}</div></td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty">No findings match.</div>}
      </div>
      {selected && <Drawer f={selected} state={state} slug={slug} isAdmin={isAdmin} refresh={refresh} onClose={() => set("id", "")} />}
    </div>
  );
}
