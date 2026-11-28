import { useState } from "react";

export const SEV = ["critical", "high", "medium", "low"];
export const SEV_COLOR = { critical: "var(--critical)", high: "var(--serious)", medium: "var(--warning)", low: "var(--neutral)" };
export const SLA_META = {
  overdue: { label: "Overdue", color: "var(--critical)", cls: "b-fail" },
  due_soon: { label: "Due soon", color: "var(--warning)", cls: "b-warn" },
  on_track: { label: "On track", color: "var(--good)", cls: "b-pass" },
  excepted: { label: "Excepted", color: "var(--neutral)", cls: "b-unknown" },
  met: { label: "Met", color: "var(--good)", cls: "b-pass" },
  missed: { label: "Missed", color: "var(--critical)", cls: "b-fail" },
};
const STATUS_LABEL = { pass: "Pass", fail: "Fail", warn: "At risk", unknown: "No data", manual: "Manual" };
const STATUS_ICON = { pass: "✓", fail: "✕", warn: "!", unknown: "?", manual: "·" };

export function Status({ value }) {
  return (
    <span className={`badge b-${value}`}>
      <span aria-hidden="true">{STATUS_ICON[value]}</span>
      {STATUS_LABEL[value] || value}
    </span>
  );
}

export function Sev({ value }) {
  return <span className={`badge b-${value}`}>{value}</span>;
}

export function Sla({ sla }) {
  if (!sla) return null;
  const m = SLA_META[sla.state] || { label: sla.state, cls: "b-unknown" };
  return <span className={`badge ${m.cls}`}>{m.label}</span>;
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

/** Horizontal part-to-whole bar with a legend (identity is never color-alone). */
export function SegBar({ parts, label }) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  return (
    <div>
      <div className="bar" role="img" aria-label={`${label}: ${parts.map((p) => `${p.label} ${p.value}`).join(", ")}`}>
        {total === 0 ? null : parts.filter((p) => p.value > 0).map((p) => (
          <span key={p.label} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} title={`${p.label}: ${p.value} (${Math.round((p.value / total) * 100)}%)`} />
        ))}
      </div>
      <div className="legend">
        {parts.map((p) => (
          <span key={p.label}>
            <i style={{ background: p.color }} aria-hidden="true" />
            {p.label} <b>{p.value}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

export function fmtDate(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}
export function fmtDateTime(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
export function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function Copy({ text }) {
  const [done, setDone] = useState(false);
  return (
    <div className="copy-row">
      <pre className="code">{text}</pre>
      <button
        className="btn small"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          } catch {
            /* clipboard blocked */
          }
        }}
      >
        {done ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}
