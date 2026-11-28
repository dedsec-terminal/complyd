// Ecosystem-aware version comparison.
//
// Covers the version shapes that appear in OSV advisories for the ecosystems
// complyd scans: SemVer (npm, crates.io, Go), PEP 440 (PyPI), Maven qualifiers,
// RubyGems and Packagist. It is not a full implementation of every spec, but it
// orders pre-releases, post-releases and qualifiers the way each ecosystem does
// for the cases that matter when evaluating "introduced / fixed" ranges.

// Qualifier ranks. Lower sorts earlier. A plain release sits at RELEASE.
const RANK = {
  dev: 0,
  snapshot: 0.5,
  alpha: 1,
  a: 1,
  beta: 2,
  b: 2,
  milestone: 3,
  m: 3,
  rc: 4,
  c: 4,
  cr: 4,
  pre: 4,
  preview: 4,
  release: 6,
  final: 6,
  ga: 6,
  post: 7,
  rev: 7,
  r: 7,
  sp: 7,
};
const RELEASE = 6;
const UNKNOWN_PRE = 1.5;

export function normalizeVersion(input) {
  if (input === undefined || input === null) return "";
  let v = String(input).trim();
  v = v.replace(/^[=\s]+/, "");
  v = v.replace(/^v(?=\d)/i, "");
  return v;
}

function splitIdentifiers(text) {
  // "beta.11" -> ["beta", 11]; "rc1" -> ["rc", 1]; "20210101-abc" -> [20210101, "abc"]
  const out = [];
  for (const part of text.split(/[.\-_+]+/).filter(Boolean)) {
    const pieces = part.match(/\d+|[a-z]+/gi) || [];
    for (const p of pieces) out.push(/^\d+$/.test(p) ? Number(p) : p.toLowerCase());
  }
  return out;
}

export function parseVersion(input) {
  let v = normalizeVersion(input).toLowerCase();
  let epoch = 0;
  const epochMatch = v.match(/^(\d+)!(.*)$/);
  if (epochMatch) {
    epoch = Number(epochMatch[1]);
    v = epochMatch[2];
  }
  // Drop SemVer build metadata and PEP 440 local versions: they never affect ordering
  // for advisory ranges.
  v = v.replace(/\+.*$/, "");
  const m = v.match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!m) return { epoch, release: [], qualifiers: splitIdentifiers(v), raw: input };
  const release = m[1].split(".").map(Number);
  const qualifiers = splitIdentifiers(m[2] || "");
  return { epoch, release, qualifiers, raw: input };
}

// Turn qualifier identifiers into comparable [rank, number] groups.
function qualifierGroups(qualifiers) {
  if (qualifiers.length === 0) return [[RELEASE, 0]];
  const groups = [];
  let i = 0;
  while (i < qualifiers.length) {
    const q = qualifiers[i];
    if (typeof q === "number") {
      // Bare number after the release, e.g. Go pseudo-version timestamp or Maven "1.0-1".
      groups.push([UNKNOWN_PRE, q]);
      i += 1;
      continue;
    }
    const rank = Object.prototype.hasOwnProperty.call(RANK, q) ? RANK[q] : UNKNOWN_PRE;
    const next = qualifiers[i + 1];
    if (typeof next === "number") {
      groups.push([rank, next, q]);
      i += 2;
    } else {
      groups.push([rank, 0, q]);
      i += 1;
    }
  }
  return groups;
}

export function compareVersions(a, b) {
  const pa = typeof a === "object" ? a : parseVersion(a);
  const pb = typeof b === "object" ? b : parseVersion(b);
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;
  const len = Math.max(pa.release.length, pb.release.length);
  for (let i = 0; i < len; i += 1) {
    const x = pa.release[i] ?? 0;
    const y = pb.release[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  const ga = qualifierGroups(pa.qualifiers);
  const gb = qualifierGroups(pb.qualifiers);
  const glen = Math.max(ga.length, gb.length);
  for (let i = 0; i < glen; i += 1) {
    const x = ga[i] ?? [RELEASE, 0];
    const y = gb[i] ?? [RELEASE, 0];
    if (x[0] !== y[0]) return x[0] < y[0] ? -1 : 1;
    if (x[0] === UNKNOWN_PRE && x[2] !== y[2] && x[2] && y[2]) return x[2] < y[2] ? -1 : 1;
    if (x[1] !== y[1]) return x[1] < y[1] ? -1 : 1;
  }
  return 0;
}

export function isValidVersion(input) {
  return parseVersion(input).release.length > 0;
}

export function majorOf(input) {
  return parseVersion(input).release[0] ?? 0;
}
