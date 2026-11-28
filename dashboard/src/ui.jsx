import { useState } from "react";

export const SEV = ["critical", "high", "medium", "low"];
export const SEV_SHADE = { critical: "var(--s1)", high: "var(--s2)", medium: "var(--s3)", low: "var(--s4)" };
export const SLA = {
  overdue: { label: "Overdue", shade: "var(--alert)", cls: "b-overdue" },
  due_soon: { label: "Due soon", shade: "var(--s1)", cls: "b-warn" },
  on_track: { label: "On track", shade: "var(--s3)", cls: "b-pass" },
  excepted: { label: "Excepted", shade: "var(--s4)", cls: "b-unknown" },
  met: { label: "Met", shade: "var(--s3)", cls: "b-pass" },
  missed: { label: "Missed", shade: "var(--alert)", cls: "b-overdue" },
};
const STATUS = { pass: "✓ pass", fail: "✕ fail", warn: "! at risk", unknown: "? no data", manual: "· manual" };

export const Status = ({ value }) => <span className={`badge b-${value}`}>{STATUS[value] || value}</span>;
export const Sev = ({ value }) => <span className={`badge b-${value}`}>{value}</span>;
export function Due({ sla }) {
  const m = SLA[sla?.state];
  return m ? <span className={`badge ${m.cls}`}>{m.label}</span> : null;
}

export function Stat({ label, value, foot }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {foot && <div className="foot">{foot}</div>}
    </div>
  );
}

// Part-to-whole bar; every segment is also named with its count in the legend.
export function Parts({ parts, label }) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  return (
    <div>
      <div className="bar-chart" role="img" aria-label={`${label}: ${parts.map((p) => `${p.label} ${p.value}`).join(", ")}`}>
        {total > 0 && parts.filter((p) => p.value > 0).map((p) => <span key={p.label} style={{ width: `${(p.value / total) * 100}%`, background: p.shade }} title={`${p.label}: ${p.value}`} />)}
      </div>
      <div className="legend">
        {parts.map((p) => (
          <span key={p.label}>
            <i style={{ background: p.shade }} aria-hidden="true" />
            {p.label} <b>{p.value}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

export function Copy({ text }) {
  const [done, setDone] = useState("");
  return (
    <div className="copy">
      <pre className="code">{text}</pre>
      <button
        className="btn"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setDone("copied");
          } catch {
            setDone("copy blocked: select the text");
          }
          setTimeout(() => setDone(""), 2500);
        }}
        aria-live="polite"
      >
        {done || "copy"}
      </button>
    </div>
  );
}

export const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—");
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—");
export function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const online = (m) => Date.now() - new Date(m.last_heartbeat_at).getTime() < 24 * 3600000;
