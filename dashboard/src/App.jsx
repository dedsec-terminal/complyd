import { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Link, NavLink, Navigate, Route, Routes, useParams } from "react-router-dom";
import { get, adminKey } from "./api.js";
import Home from "./pages/Home.jsx";
import Overview from "./pages/Overview.jsx";
import Compliance from "./pages/Compliance.jsx";
import Findings from "./pages/Findings.jsx";
import Machines from "./pages/Machines.jsx";
import Reports from "./pages/Reports.jsx";
import Join from "./pages/Join.jsx";

const TABS = [
  { to: "", label: "Overview", el: Overview },
  { to: "controls", label: "Controls", el: Compliance },
  { to: "findings", label: "Findings", el: Findings, badge: (s) => s.findings.filter((f) => f.status !== "resolved" && f.sla.state === "overdue").length },
  { to: "machines", label: "Machines", el: Machines },
  { to: "reports", label: "Reports", el: Reports },
  { to: "join", label: "Join", el: Join },
];

function TopBar() {
  return (
    <div className="bar">
      <Link to="/" className="brand">
        <img src="/logo.svg" alt="" /> complyd <small>/ dashboard</small>
      </Link>
      <div className="bar-links">
        <Link to="/f/community">community</Link>
        <Link to="/new">new fleet</Link>
        <a href="/">site</a>
      </div>
    </div>
  );
}

function Fleet() {
  const { slug } = useParams();
  const [state, setState] = useState(null);
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    try {
      setState(await get(`/fleets/${slug}/state`));
      setError("");
    } catch (e) {
      setError(e.status === 404 ? "Fleet not found. Check the link, or it may have been deleted after 30 days of inactivity." : e.message);
    }
  }, [slug]);
  useEffect(() => {
    setState(null);
    refresh();
    const id = setInterval(() => document.visibilityState === "visible" && refresh(), 30000);
    return () => clearInterval(id);
  }, [refresh]);

  const isAdmin = Boolean(adminKey(slug));
  return (
    <>
      <header className="top">
        <TopBar />
        <nav className="tabs" aria-label="Fleet">
          {TABS.map((t) => (
            <NavLink key={t.to} to={`/f/${slug}${t.to ? `/${t.to}` : ""}`} end={!t.to}>
              {t.label}
              {t.badge && state && t.badge(state) > 0 && <span className="count">{t.badge(state)}</span>}
            </NavLink>
          ))}
        </nav>
      </header>
      <main className="page">
        {error && !state && <div className="err">{error}</div>}
        {!state && !error && <div className="loading">loading fleet…</div>}
        {state && (
          <>
            <h1 className="page-title">{state.fleet.name}</h1>
            <p className="page-sub">
              {state.fleet.community ? "public · open to join" : "private · anyone with this link can view"} · {isAdmin ? <b>you are admin</b> : "read-only"} · policy <b>{state.policy.id}</b> · updated {new Date(state.generated_at).toLocaleTimeString()}
            </p>
            {state.machines.some((m) => m.demo) && (
              <div className="notice">
                <b>demo/</b> machines are simulated (real package versions, real advisory data) so the fleet is never empty. Every other machine is a real agent that joined with one command.
              </div>
            )}
            <Routes>
              {TABS.map((t) => (
                <Route key={t.to} path={t.to || "/"} element={<t.el state={state} refresh={refresh} slug={slug} isAdmin={isAdmin} />} />
              ))}
              <Route path="*" element={<Navigate to={`/f/${slug}`} replace />} />
            </Routes>
          </>
        )}
      </main>
    </>
  );
}

function Shell({ children }) {
  return (
    <>
      <header className="top">
        <TopBar />
      </header>
      <main className="page">{children}</main>
    </>
  );
}

export default function App() {
  return (
    <BrowserRouter basename="/dashboard">
      <Routes>
        <Route path="/" element={<Shell><Home /></Shell>} />
        <Route path="/new" element={<Shell><Home create /></Shell>} />
        <Route path="/f/:slug/*" element={<Fleet />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
