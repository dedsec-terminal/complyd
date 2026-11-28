import { useEffect, useState } from "react";
import { getJson } from "../api.js";
import { Copy } from "../ui.jsx";

export default function Enroll({ state }) {
  const origin = window.location.origin;
  const sys = state.system;
  const [token, setToken] = useState(null);
  useEffect(() => {
    if (sys.admin) getJson("/admin/enrollment").then((r) => setToken(r.enrollment_token)).catch(() => {});
  }, [sys.admin]);
  const tokenArg = sys.enrollment_token_required ? ` --token ${token || "<ENROLLMENT_TOKEN>"}` : "";

  return (
    <div className="stack">
      {sys.read_only && (
        <div className="banner" style={{ margin: 0 }}>
          <span aria-hidden="true">ⓘ</span>
          <div>
            <strong>This public deployment is a read-only demo</strong>{" "}
            {sys.durable ? "(no admin token configured)." : "(no durable storage configured)."} Real enrollment needs <span className="mono">MONGODB_URI</span> and{" "}
            <span className="mono">ADMIN_TOKEN</span>. You can run the full stack locally with <span className="mono">npm start</span>, or use the CI scanner below, which needs no server.
          </div>
        </div>
      )}
      <div className="grid g2">
        <div className="card">
          <h2>1 · Install the agent</h2>
          <p className="hint">A single zero-dependency file (Node.js 20+). It reads dependency manifests only, opens no ports, and never executes commands from the server.</p>
          <div className="section-title">macOS / Linux</div>
          <Copy text={`curl -fsSL ${origin}/install/complyd.mjs -o complyd.mjs`} />
          <div className="section-title">Windows (PowerShell)</div>
          <Copy text={`Invoke-WebRequest ${origin}/install/complyd.mjs -OutFile complyd.mjs`} />
        </div>
        <div className="card">
          <h2>2 · Enroll and start</h2>
          <p className="hint">Enrollment returns a per-machine token; the server stores only its SHA-256 hash and binds it to this host.</p>
          <Copy text={`node complyd.mjs setup --cloud ${origin}${tokenArg}\nnode complyd.mjs start`} />
          {sys.enrollment_token_required && !sys.admin && <p className="note">This server requires an enrollment token. Admins see it here after signing in.</p>}
        </div>
      </div>
      <div className="card">
        <h2>Or: scan in CI with no server</h2>
        <p className="hint">The same binary is the pre-deployment gate. It exits 1 when the policy gate fails and 2 when the scan is incomplete.</p>
        <Copy text={`node complyd.mjs scan . --policy fedramp-legacy --sarif complyd.sarif --sbom sbom.cdx.json --poam poam.csv`} />
      </div>
    </div>
  );
}
