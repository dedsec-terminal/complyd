// Dependency manifest and lockfile parsers. Pure functions: text in, packages out.
// Each package: { ecosystem, name, version, resolved, direct, dev, manifest }
//   resolved = true when the version is an exact installed/locked version
//              (lockfile or "==" pin). Ranges are reported with resolved=false and
//              their lower bound, so findings on them are flagged as lower confidence.

import { normalizeVersion } from "./version.js";

export const SUPPORTED_MANIFESTS = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "package.json",
  "poetry.lock",
  "uv.lock",
  "Pipfile.lock",
  "requirements.txt",
  "pyproject.toml",
  "go.mod",
  "pom.xml",
];

function pkg(ecosystem, name, version, extra = {}) {
  return { ecosystem, name, version: normalizeVersion(version), resolved: true, direct: false, dev: false, ...extra };
}

function lowerBound(range) {
  const m = String(range).match(/\d+(?:\.\d+)*(?:[-.]?[0-9A-Za-z.]+)?/);
  return m ? m[0] : "";
}

// ---------- npm ----------

export function parsePackageJson(text, manifest = "package.json") {
  const json = JSON.parse(text);
  const out = [];
  const sections = [
    ["dependencies", false],
    ["optionalDependencies", false],
    ["devDependencies", true],
  ];
  for (const [section, dev] of sections) {
    for (const [name, spec] of Object.entries(json[section] || {})) {
      const s = String(spec).trim();
      if (/^(file:|link:|workspace:|git|github:|https?:|\.|\/)/.test(s) || s === "*" || s === "latest" || s === "") continue;
      const aliased = s.match(/^npm:(@?[^@]+)@(.+)$/);
      const realName = aliased ? aliased[1] : name;
      const range = aliased ? aliased[2] : s;
      const exact = /^=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(range);
      const version = exact ? range : lowerBound(range);
      if (!version) continue;
      out.push(pkg("npm", realName, version, { resolved: exact, direct: true, dev, manifest }));
    }
  }
  return dedupe(out);
}

export function parsePackageLock(text, manifest = "package-lock.json") {
  const json = JSON.parse(text);
  const out = [];
  if (json.packages && typeof json.packages === "object") {
    const root = json.packages[""] || {};
    const directNames = new Set([
      ...Object.keys(root.dependencies || {}),
      ...Object.keys(root.devDependencies || {}),
      ...Object.keys(root.optionalDependencies || {}),
    ]);
    for (const [path, meta] of Object.entries(json.packages)) {
      if (!path || !meta?.version || meta.link) continue;
      if (!path.includes("node_modules/")) continue; // workspace packages
      const name = meta.name || path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
      const topLevel = path === `node_modules/${name}`;
      out.push(pkg("npm", name, meta.version, { direct: topLevel && directNames.has(name), dev: Boolean(meta.dev), manifest }));
    }
    return dedupe(out);
  }
  // lockfileVersion 1
  const walk = (deps, depth) => {
    for (const [name, meta] of Object.entries(deps || {})) {
      if (meta?.version && !String(meta.version).startsWith("file:")) {
        out.push(pkg("npm", name, meta.version, { direct: depth === 0, dev: Boolean(meta.dev), manifest }));
      }
      walk(meta?.dependencies, depth + 1);
    }
  };
  walk(json.dependencies, 0);
  return dedupe(out);
}

// ---------- PyPI ----------

const PEP508 = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(\(?\s*(?:===|==|~=|!=|<=|>=|<|>)[^;]*)?/;

function parseRequirementSpec(line, manifest, dev = false) {
  const m = line.match(PEP508);
  if (!m) return null;
  const name = m[1];
  const spec = (m[2] || "").replace(/[()\s]/g, "");
  if (!spec) return null;
  const exact = spec.match(/^={2,3}([^,]+)$/);
  if (exact && !exact[1].includes("*")) return pkg("PyPI", name, exact[1], { resolved: true, direct: true, dev, manifest });
  const lower = spec.match(/(?:>=|~=|==)([^,]+)/);
  if (!lower) return null;
  return pkg("PyPI", name, lower[1].replace(/\.\*$/, ""), { resolved: false, direct: true, dev, manifest });
}

export function parseRequirements(text, manifest = "requirements.txt") {
  const out = [];
  const joined = text.replace(/\\\r?\n/g, " ");
  for (const raw of joined.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").replace(/^#.*$/, "").replace(/--hash=\S+/g, "").trim();
    if (!line || line.startsWith("-") || /^[a-z+]+:\/\//i.test(line)) continue;
    const noMarker = line.split(";")[0].trim();
    const p = parseRequirementSpec(noMarker, manifest);
    if (p) out.push(p);
  }
  return dedupe(out);
}

// poetry.lock and uv.lock share the [[package]] name/version layout.
export function parseTomlPackageLock(text, manifest) {
  const out = [];
  let name = "";
  let version = "";
  let category = "";
  let source = "";
  const flush = () => {
    if (name && version && !/^(directory|editable|virtual|path)/.test(source)) {
      out.push(pkg("PyPI", name, version, { dev: category === "dev", manifest }));
    }
    name = version = category = source = "";
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "[[package]]") {
      flush();
      continue;
    }
    if (line.startsWith("[") && line !== "[[package]]") {
      // sub-tables such as [package.dependencies] keep the current package
      if (!line.startsWith("[package.")) flush();
      continue;
    }
    let m;
    if ((m = line.match(/^name\s*=\s*"([^"]+)"/))) name = name || m[1];
    else if ((m = line.match(/^version\s*=\s*"([^"]+)"/))) version = version || m[1];
    else if ((m = line.match(/^category\s*=\s*"([^"]+)"/))) category = m[1];
    else if ((m = line.match(/^source\s*=\s*\{\s*(\w+)/))) source = m[1];
  }
  flush();
  return dedupe(out);
}

export function parsePipfileLock(text, manifest = "Pipfile.lock") {
  const json = JSON.parse(text);
  const out = [];
  for (const [section, dev] of [["default", false], ["develop", true]]) {
    for (const [name, meta] of Object.entries(json[section] || {})) {
      const v = typeof meta === "string" ? meta : meta?.version;
      const exact = String(v || "").match(/^==(.+)$/);
      if (exact) out.push(pkg("PyPI", name, exact[1], { dev, manifest }));
    }
  }
  return dedupe(out);
}

export function parsePyproject(text, manifest = "pyproject.toml") {
  const out = [];
  const block = text.match(/^\[project\][\s\S]*?^dependencies\s*=\s*\[([\s\S]*?)\]/m);
  if (block) {
    for (const m of block[1].matchAll(/["']([^"']+)["']/g)) {
      const p = parseRequirementSpec(m[1].split(";")[0].trim(), manifest);
      if (p) out.push(p);
    }
  }
  return dedupe(out);
}

// ---------- Go ----------

export function parseGoMod(text, manifest = "go.mod") {
  const out = [];
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ")") {
      inBlock = false;
      continue;
    }
    const body = inBlock ? line : line.startsWith("require ") ? line.slice(8).trim() : null;
    if (!body) continue;
    const m = body.match(/^(\S+)\s+(v\S+)(.*)$/);
    if (!m) continue;
    out.push(pkg("Go", m[1], m[2], { direct: !/\/\/\s*indirect/.test(m[3]), manifest }));
  }
  return dedupe(out);
}

// ---------- Maven ----------

export function parsePom(text, manifest = "pom.xml") {
  const out = [];
  const props = {};
  const propsBlock = text.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propsBlock) {
    for (const m of propsBlock[1].matchAll(/<([A-Za-z0-9_.-]+)>([^<]*)<\/\1>/g)) props[m[1]] = m[2].trim();
  }
  const projectVersion = (text.replace(/<parent>[\s\S]*?<\/parent>/, "").match(/<version>([^<]+)<\/version>/) || [])[1];
  if (projectVersion) props["project.version"] = projectVersion.trim();
  const resolve = (v) => String(v || "").replace(/\$\{([^}]+)\}/g, (_, k) => props[k] ?? `\${${k}}`).trim();
  const managed = /<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g;
  const body = text.replace(managed, "");
  for (const m of body.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const get = (tag) => (m[1].match(new RegExp(`<${tag}>([^<]*)</${tag}>`)) || [])[1];
    const group = resolve(get("groupId"));
    const artifact = resolve(get("artifactId"));
    const version = resolve(get("version"));
    const scope = (get("scope") || "compile").trim();
    if (!group || !artifact || !version || version.includes("${") || /[[(,]/.test(version)) continue;
    out.push(pkg("Maven", `${group}:${artifact}`, version, { direct: true, dev: scope === "test", manifest }));
  }
  return dedupe(out);
}

// ---------- project assembly ----------

const PARSERS = {
  "package-lock.json": parsePackageLock,
  "npm-shrinkwrap.json": parsePackageLock,
  "package.json": parsePackageJson,
  "poetry.lock": (t, m) => parseTomlPackageLock(t, m),
  "uv.lock": (t, m) => parseTomlPackageLock(t, m),
  "Pipfile.lock": parsePipfileLock,
  "requirements.txt": parseRequirements,
  "pyproject.toml": parsePyproject,
  "go.mod": parseGoMod,
  "pom.xml": parsePom,
};

const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json"];
const PY_LOCKS = ["poetry.lock", "uv.lock", "Pipfile.lock"];

/**
 * Parse the manifests found in one project directory.
 * files: { [fileName]: text }. Lockfiles take precedence over manifests for the same
 * ecosystem; package.json still contributes direct/dev flags when a lock exists.
 */
export function parseProject(files) {
  const names = Object.keys(files).filter((n) => PARSERS[n]);
  const errors = [];
  const run = (name) => {
    try {
      return PARSERS[name](files[name], name);
    } catch (e) {
      errors.push(`${name}: ${e.message}`);
      return [];
    }
  };
  let packages = [];
  const npmLock = NPM_LOCKS.find((n) => names.includes(n));
  if (npmLock) packages.push(...run(npmLock));
  else if (names.includes("package.json")) packages.push(...run("package.json"));

  const pyLock = PY_LOCKS.find((n) => names.includes(n));
  if (pyLock) packages.push(...run(pyLock));
  else {
    if (names.includes("requirements.txt")) packages.push(...run("requirements.txt"));
    if (names.includes("pyproject.toml")) packages.push(...run("pyproject.toml"));
  }
  if (names.includes("go.mod")) packages.push(...run("go.mod"));
  if (names.includes("pom.xml")) packages.push(...run("pom.xml"));

  packages = dedupe(packages);
  return {
    manifests: names,
    ecosystems: [...new Set(packages.map((p) => p.ecosystem))],
    packages,
    errors,
  };
}

function dedupe(list) {
  const seen = new Map();
  for (const p of list) {
    if (!p.name || !p.version) continue;
    const key = `${p.ecosystem}:${p.name}@${p.version}`;
    const prev = seen.get(key);
    // keep the "most important" flags if the same package appears twice
    if (!prev) seen.set(key, p);
    else seen.set(key, { ...prev, direct: prev.direct || p.direct, dev: prev.dev && p.dev, resolved: prev.resolved || p.resolved });
  }
  return [...seen.values()].sort((a, b) => `${a.ecosystem}:${a.name}`.localeCompare(`${b.ecosystem}:${b.name}`));
}
