// Thin API client. The admin token (if any) lives in sessionStorage only for this tab.
const TOKEN_KEY = "complyd.admin";

export function getToken() {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}
export function setToken(t) {
  try {
    if (t) sessionStorage.setItem(TOKEN_KEY, t);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable */
  }
}

function headers(extra = {}) {
  const t = getToken();
  return { accept: "application/json", ...(t ? { authorization: `Bearer ${t}` } : {}), ...extra };
}

export async function getJson(path) {
  const res = await fetch(`/api${path}`, { headers: headers() });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { body });
  return body;
}

export async function send(method, path, data) {
  const res = await fetch(`/api${path}`, { method, headers: headers({ "content-type": "application/json" }), body: data === undefined ? undefined : JSON.stringify(data) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { body });
  return body;
}

// Authenticated download (keeps the token out of URLs).
export async function download(path, filename) {
  const res = await fetch(`/api${path}`, { headers: headers() });
  if (!res.ok) throw new Error(`download failed: HTTP ${res.status}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
