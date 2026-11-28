import { useCallback, useEffect, useState } from "react";
import { BrowserRouter, NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { getJson, getToken, setToken } from "./api.js";
import Overview from "./pages/Overview.jsx";
import Compliance from "./pages/Compliance.jsx";
import Findings from "./pages/Findings.jsx";
import Assets from "./pages/Assets.jsx";
import Inventory from "./pages/Inventory.jsx";
import Pipeline from "./pages/Pipeline.jsx";
import Reports from "./pages/Reports.jsx";
import Audit from "./pages/Audit.jsx";
import Policy from "./pages/Policy.jsx";
import Enroll from "./pages/Enroll.jsx";

const PAGES = [
  { group: "Posture" },
  { to: "/", label: "Overview", title: "Compliance overview", el: Overview },
  { to: "/compliance", label: "Controls", title: "Control coverage", el: Compliance },
  { to: "/findings", label: "Findings", title: "Findings & remediation", el: Findings, badge: (s) => s.findings.filter((f) => f.status !== "resolved" && f.sla.state === "overdue").length },
  { group: "Assets" },
  { to: "/assets", label: "Machines & projects", title: "Machines & projects", el: Assets },
  { to: "/inventory", label: "Inventory / SBOM", title: "Software inventory", el: Inventory },
  { group: "Shift left" },
  { to: "/pipeline", label: "CI gate & IaC", title: "Pre-deployment policy gates", el: Pipeline },
  { to: "/policy", label: "Policy", title: "Policy-as-code", el: Policy },
  { group: "Evidence" },
  { to: "/reports", label: "Reports & evidence", title: "Reports & evidence", el: Reports },
  { to: "/audit", label: "Audit trail", title: "Audit trail", el: Audit },
  { to: "/enroll", label: "Enroll a machine", title: "Enroll a machine", el: Enroll },
];

function useTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("complyd.theme") || "";
    } catch {
      return "";
    }
  });
  useEffect(() => {
    if (theme) document.documentElement.setAttribute("data-theme", theme);
    else document.documentElement.removeAttribute("data-theme");
    try {
      if (theme) localStorage.setItem("complyd.theme", theme);
      else localStorage.removeItem("complyd.theme");
    } catch {
      /* storage unavailable */
    }
  }, [theme]);
  const dark = theme ? theme === "dark" : !window.matchMedia("(prefers-color-scheme: light)").matches;
  return [dark, () => setTheme(dark ? "light" : "dark")];
}

function Shell() {
  const [state, setState] = useState(null);
  const [error, setError] = useState("");
  const [navOpen, setNavOpen] = useState(false);
  const [dark, toggleTheme] = useTheme();
  const location = useLocation();

  const refresh = useCallback(async () => {
    try {
      setState(await getJson("/state"));
      setError("");
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    refresh();
    const id = setInterval(() => document.visibilityState === "visible" && refresh(), 30000);
    return () => clearInterval(id);
  }, [refresh]);
  useEffect(() => setNavOpen(false), [location.pathname]);

  const page = PAGES.find((p) => p.to && (p.to === "/" ? location.pathname === "/" : location.pathname.startsWith(p.to))) || PAGES[1];
  const sys = state?.system;

  const signIn = async () => {
    const t = window.prompt("Admin token (kept only in this browser tab):");
    if (t === null) return;
    setToken(t.trim());
    const s = await getJson("/admin/session").catch(() => ({ admin: false }));
    if (!s.admin) {
      setToken("");
      window.alert("That token was not accepted.");
    }
    refresh();
  };

  return (
    <div className="layout">
      <aside className={`sidebar${navOpen ? " open" : ""}`}>
        <div className="brand">
          <img src="/logo.svg" alt="" />
          complyd
          <small>v{sys?.version || "1.0"}</small>
        </div>
        <nav className="nav" aria-label="Main">
          {PAGES.map((p, i) =>
            p.group ? (
              <div key={i} className="nav-group">{p.group}</div>
            ) : (
              <NavLink key={p.to} to={p.to} end={p.to === "/"}>
                {p.label}
                {p.badge && state && p.badge(state) > 0 && <span className="count bad">{p.badge(state)}</span>}
              </NavLink>
            ),
          )}
        </nav>
        <div className="side-foot">
          <div>
            Policy: <span className="mono">{sys?.policy?.id || "…"}</span>
          </div>
          <div>
            Storage: {sys ? `${sys.storage}${sys.durable ? "" : " (ephemeral)"}` : "…"}
          </div>
          {sys?.admin_configured &&
            (sys.admin ? (
              <button className="btn small" onClick={() => { setToken(""); refresh(); }}>Sign out (admin)</button>
            ) : (
              <button className="btn small" onClick={signIn}>Admin sign in</button>
            ))}
          <button className="btn small" onClick={toggleTheme}>{dark ? "Light theme" : "Dark theme"}</button>
          <a href="/">← Product site</a>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="btn small menu-btn" onClick={() => setNavOpen((o) => !o)} aria-label="Open navigation">☰</button>
          <div>
            <h1>{page.title}</h1>
            <div className="sub">
              {state ? `Updated ${new Date(state.generated_at).toLocaleTimeString()} · advisories synced ${new Date(state.advisories_synced_at).toLocaleString()}` : "Loading…"}
            </div>
          </div>
          <div className="spacer" />
          <button className="btn small" onClick={refresh}>Refresh</button>
        </header>
        {sys?.demo && state?.machines.some((m) => m.demo) && (
          <div className="banner" role="note">
            <span aria-hidden="true">ⓘ</span>
            <div>
              <strong>Demo data.</strong> Machines, projects and history are simulated; package versions are real and every finding comes from live OSV, CISA KEV and FIRST EPSS data.
              {sys.read_only && " This public deployment is read-only."}
            </div>
          </div>
        )}
        <main className="content">
          {error && !state && <div className="error-box">Could not load data: {error}</div>}
          {!state ? (
            <div className="loading">Loading compliance state…</div>
          ) : (
            <Routes>
              {PAGES.filter((p) => p.to).map((p) => (
                <Route key={p.to} path={p.to} element={<p.el state={state} refresh={refresh} />} />
              ))}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          )}
        </main>
      </div>
      {navOpen && <div className="drawer-bg" style={{ zIndex: 25 }} onClick={() => setNavOpen(false)} />}
    </div>
  );
}

export default function App() {
  // Touch the token so a stale one is cleared if the server rejects it later.
  getToken();
  return (
    <BrowserRouter basename="/dashboard">
      <Shell />
    </BrowserRouter>
  );
}
