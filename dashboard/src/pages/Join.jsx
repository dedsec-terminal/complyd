import { useEffect, useState } from "react";
import { get, post, del, forgetFleet, saveFleet } from "../api.js";
import { Copy } from "../ui.jsx";

export default function Join({ state, slug, isAdmin }) {
  const [admin, setAdmin] = useState(null);
  const [msg, setMsg] = useState("");
  const community = state.fleet.community;
  useEffect(() => {
    if (isAdmin) get(`/fleets/${slug}/admin`, { slug }).then(setAdmin).catch(() => setAdmin(null));
  }, [isAdmin, slug]);
  const cloud = window.location.host === "complyd-ded.vercel.app" ? "" : ` --cloud ${window.location.origin}`;
  const command = community ? `npx github:dedsec-terminal/complyd-agent join community${cloud}` : admin?.join_command || null;

  const rotate = async () => {
    const r = await post(`/fleets/${slug}/join-code/rotate`, {}, { slug });
    setAdmin({ ...admin, join_code: r.join_code, join_command: r.join_command });
    setMsg("Join code rotated. The old code no longer works; enrolled machines keep working.");
  };
  const destroy = async () => {
    if (!window.confirm("Delete this fleet and all of its data? This cannot be undone.")) return;
    await del(`/fleets/${slug}`, { slug });
    forgetFleet(slug);
    window.location.assign("/dashboard/");
  };

  return (
    <div className="stack">
      <div className="card">
        <h2>Add a machine</h2>
        <p className="hint">Run inside the folder that holds your projects (Node 18+). It scans once and uploads only package names and versions, folder names and a hashed path.</p>
        {command ? <Copy text={command} /> : <div className="notice">This is a private fleet. Ask its admin for the join command, or open this dashboard in the browser that created the fleet.</div>}
        <div className="section-title">options</div>
        <pre className="code">{`--path ~/code          scan another folder (default: current folder)
--label my-laptop      name shown on the dashboard${community ? " (default: random name)" : ""}
--watch                keep running: rescan every 15 min
complyd sync           re-scan later using the saved config
complyd scan .         offline scan + policy gate for CI (no upload)`}</pre>
        {community && <p className="sub mt">Community fleet: hostnames are never stored, and anyone can view this fleet. For a private fleet, <a href="/dashboard/new">create your own</a>.</p>}
      </div>
      {isAdmin && admin && !community && (
        <div className="card">
          <h2>Admin</h2>
          <p className="hint">You hold this fleet's admin key in this browser.</p>
          {msg && <div className="ok">{msg}</div>}
          <div className="row mt">
            <button className="btn" onClick={rotate}>rotate join code</button>
            <button className="btn" onClick={destroy}>delete fleet</button>
          </div>
        </div>
      )}
      {!isAdmin && !community && (
        <div className="card">
          <h2>Are you the admin?</h2>
          <p className="hint">Paste your fleet admin key to manage this fleet from this browser.</p>
          <form className="row" onSubmit={(e) => { e.preventDefault(); const k = e.target.key.value.trim(); if (k) { saveFleet(slug, { key: k, name: state.fleet.name }); window.location.reload(); } }}>
            <input name="key" className="input" style={{ flex: 1, minWidth: 200 }} placeholder="cfk_…" aria-label="Admin key" />
            <button className="btn">save</button>
          </form>
        </div>
      )}
    </div>
  );
}
