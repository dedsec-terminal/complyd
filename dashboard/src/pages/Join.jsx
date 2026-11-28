import { useEffect, useState } from "react";
import { get, post, del, forgetFleet, saveFleet } from "../api.js";
import { Copy } from "../ui.jsx";

export default function Join({ state, slug, isAdmin, adminInfo, adminStatus, recheckAdmin }) {
  const [admin, setAdmin] = useState(adminInfo);
  const [msg, setMsg] = useState("");
  const [keyErr, setKeyErr] = useState("");
  const community = state.fleet.community;
  useEffect(() => setAdmin(adminInfo), [adminInfo]);
  const saveKey = async (k) => {
    setKeyErr("");
    try {
      const r = await fetch(`/api/fleets/${slug}/admin`, { headers: { authorization: `Bearer ${k}` } });
      if (!r.ok) throw new Error(r.status === 429 ? "too many attempts, try later" : "that key was not accepted");
      saveFleet(slug, { key: k, name: state.fleet.name });
      recheckAdmin();
    } catch (e) {
      setKeyErr(e.message);
    }
  };
  const cloud = window.location.host === "complyd-ded.vercel.app" ? "" : ` --cloud ${window.location.origin}`;
  const command = community ? `npx github:dedsec-terminal/complyd-agent join community${cloud}` : admin?.join_command || null;

  const rotate = async () => {
    try {
      const r = await post(`/fleets/${slug}/join-code/rotate`, {}, { slug });
      setAdmin({ ...admin, join_code: r.join_code, join_command: r.join_command });
      setMsg("Join code rotated. The old code no longer works; enrolled machines keep working.");
    } catch (e) {
      setMsg(`Could not rotate: ${e.message}`);
    }
  };
  const destroy = async () => {
    if (!window.confirm("Delete this fleet and all of its data? This cannot be undone.")) return;
    try {
      await del(`/fleets/${slug}`, { slug });
      forgetFleet(slug);
      window.location.assign("/dashboard/");
    } catch (e) {
      setMsg(`Could not delete: ${e.message}`);
    }
  };
  const npx = `npx github:dedsec-terminal/complyd-agent`;

  return (
    <div className="stack">
      <div className="card">
        <h2>Add a machine</h2>
        <p className="hint">Run inside the folder that holds your projects (Node 18+). It scans once and uploads only package names and versions, folder names and a hashed path.</p>
        {command ? <Copy text={command} /> : adminStatus === "checking" ? <p className="sub">loading join command…</p> : <div className="notice">This is a private fleet. Ask its admin for the join command, or enter the admin key below.</div>}
        <div className="section-title">options</div>
        <pre className="code">{`--path ~/code          scan another folder (default: current folder)
--label my-laptop      name shown on the dashboard${community ? " (default: random name)" : ""}
--watch                keep running: rescan every 15 min, full resync every 6h

${npx} sync            re-scan later using the saved config
${npx} scan .          offline scan + policy gate for CI (no upload)`}</pre>
        {community && <p className="sub mt">Community fleet: hostnames are never stored, and anyone can view this fleet. For a private fleet, <a href="/dashboard/new">create your own</a>.</p>}
      </div>
      {isAdmin && admin && (
        <div className="card">
          <h2>Admin</h2>
          <p className="hint">You hold this fleet's admin key in this browser.</p>
          {msg && <div className="ok">{msg}</div>}
          <div className="row mt">
            <button className="btn" onClick={rotate}>rotate join code</button>
            {!community && <button className="btn" onClick={destroy}>delete fleet</button>}
          </div>
        </div>
      )}
      {!isAdmin && adminStatus !== "checking" && (
        <div className="card">
          <h2>Are you the admin?</h2>
          <p className="hint">Paste your fleet admin key to manage this fleet from this browser.</p>
          {keyErr && <div className="err" style={{ marginBottom: 10 }}>{keyErr}</div>}
          <form className="row" onSubmit={(e) => { e.preventDefault(); const k = e.target.key.value.trim(); if (k) saveKey(k); }}>
            <input name="key" className="input" style={{ flex: 1, minWidth: 200 }} placeholder="cfk_…" aria-label="Admin key" />
            <button className="btn">save</button>
          </form>
        </div>
      )}
    </div>
  );
}
