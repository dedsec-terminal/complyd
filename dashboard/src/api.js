// API client. Fleet admin keys are kept per fleet in this browser only (localStorage),
// sent as a bearer header, never in URLs.
const KEYS = "complyd.fleets";

function readKeys() {
  try {
    return JSON.parse(localStorage.getItem(KEYS) || "{}");
  } catch {
    return {};
  }
}
export function myFleets() {
  return Object.entries(readKeys()).map(([slug, v]) => ({ slug, name: v.name, created_at: v.created_at }));
}
export function adminKey(slug) {
  return readKeys()[slug]?.key || "";
}
export function saveFleet(slug, info) {
  try {
    const all = readKeys();
    all[slug] = { ...(all[slug] || {}), ...info };
    localStorage.setItem(KEYS, JSON.stringify(all));
  } catch {
    /* storage unavailable: key must be copied manually */
  }
}
export function forgetFleet(slug) {
  try {
    const all = readKeys();
    delete all[slug];
    localStorage.setItem(KEYS, JSON.stringify(all));
  } catch {
    /* ignore */
  }
}

async function call(method, path, { body, slug } = {}) {
  const key = slug ? adminKey(slug) : "";
  const res = await fetch(`/api${path}`, {
    method,
    headers: { accept: "application/json", ...(body ? { "content-type": "application/json" } : {}), ...(key ? { authorization: `Bearer ${key}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(json.error || `HTTP ${res.status}`), { body: json, status: res.status });
  return json;
}
export const get = (path, opts) => call("GET", path, opts);
export const post = (path, body, opts = {}) => call("POST", path, { ...opts, body: body || {} });
export const del = (path, opts) => call("DELETE", path, opts);

export async function download(path, filename) {
  const res = await fetch(`/api${path}`);
  if (!res.ok) {
    const j = await res.json().catch(() => ({}));
    throw new Error(j.error || `download failed (HTTP ${res.status})`);
  }
  const url = URL.createObjectURL(await res.blob());
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
