// CVSS v3.x base score calculator (FIRST CVSS v3.1 specification, section 7).
// OSV advisories carry CVSS *vectors*, not scores, so the score is computed here.
// CVSS v4.0 vectors are detected and not scored (v4 needs the macro-vector lookup
// tables); callers fall back to the advisory database's own severity label.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

// Spec-defined Roundup that avoids floating point drift (CVSS v3.1 Appendix A).
export function roundUp(value) {
  const intInput = Math.round(value * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function parseVector(vector) {
  if (typeof vector !== "string") return null;
  const parts = vector.trim().split("/");
  const head = parts.shift() || "";
  const m = head.match(/^CVSS:(\d\.\d)$/);
  if (!m) return null;
  const metrics = {};
  for (const p of parts) {
    const [k, v] = p.split(":");
    if (k && v) metrics[k] = v;
  }
  return { version: m[1], metrics };
}

export function scoreCvss3(vector) {
  const parsed = parseVector(vector);
  if (!parsed || !parsed.version.startsWith("3")) return null;
  const { AV, AC, PR, UI, S, C, I, A } = parsed.metrics;
  if (![AV, AC, PR, UI, S, C, I, A].every(Boolean)) return null;
  const changed = S === "C";
  const prWeights = changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };
  const av = W.AV[AV];
  const ac = W.AC[AC];
  const pr = prWeights[PR];
  const ui = W.UI[UI];
  const c = W.CIA[C];
  const i = W.CIA[I];
  const a = W.CIA[A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const raw = changed ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
  return roundUp(raw);
}

export function severityFromScore(score) {
  if (score === null || score === undefined || Number.isNaN(score)) return null;
  if (score === 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  if (score < 9) return "high";
  return "critical";
}
