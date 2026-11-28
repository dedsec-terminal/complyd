import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { myFleets, post, saveFleet } from "../api.js";
import { Copy } from "../ui.jsx";

export default function Home({ create = false }) {
  const nav = useNavigate();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [created, setCreated] = useState(null);
  const [open, setOpen] = useState("");
  const [mine, setMine] = useState([]);
  useEffect(() => setMine(myFleets()), [created]);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await post("/fleets", { name: name || "My fleet" });
      saveFleet(r.fleet.slug, { key: r.admin_key, name: r.fleet.name, created_at: r.fleet.created_at });
      setCreated(r);
    } catch (ex) {
      setError(ex.message);
    } finally {
      setBusy(false);
    }
  };
  const go = (e) => {
    e.preventDefault();
    const slug = open.trim().replace(/^.*\/f\//, "").replace(/[/?#].*$/, "").toLowerCase();
    if (slug) nav(`/f/${slug}`);
  };

  return (
    <div className="stack">
      <div>
        <h1 className="page-title">fleets</h1>
        <p className="page-sub">Join the public fleet with one command, or spin up your own in one click. No account needed.</p>
      </div>

      {created ? (
        <div className="card secret">
          <h2>{created.fleet.name} is live</h2>
          <p className="hint">Save the admin key now. It is shown once and stored only in this browser. You need it to manage the fleet: exceptions, removing machines, rotating the join code.</p>
          <div className="section-title">admin key (keep secret)</div>
          <Copy text={created.admin_key} />
          <div className="section-title">add a machine: run inside any project folder</div>
          <Copy text={created.join_command} />
          <p className="hint mt">Share the command with teammates to add their machines. Anyone with the dashboard link can view the fleet.</p>
          <div className="row mt">
            <Link className="btn solid" to={`/f/${created.fleet.slug}`}>open dashboard</Link>
          </div>
        </div>
      ) : (
        <div className="grid g2">
          <Link className="card" to="/f/community">
            <div className="label">public · live</div>
            <h2>Community fleet</h2>
            <p className="hint">Real machines that joined with one command, plus a few labelled demo machines. Join from any project folder:</p>
            <pre className="code">npx github:dedsec-terminal/complyd-agent join community</pre>
            <div className="row mt"><span className="btn solid">view fleet →</span></div>
          </Link>
          <div className="card" style={create ? { borderColor: "var(--hi)" } : undefined}>
            <div className="label">private · yours</div>
            <h2>Create a fleet</h2>
            <p className="hint">You get an admin key and a join code for your team. Fleets inactive for 30 days are deleted.</p>
            <form className="form" onSubmit={submit}>
              <label>
                fleet name
                <input className="input" maxLength={40} placeholder="e.g. platform-team" value={name} onChange={(e) => setName(e.target.value)} autoFocus={create} />
              </label>
              {error && <div className="err">{error}</div>}
              <button className="btn solid" disabled={busy}>{busy ? "creating…" : "create fleet"}</button>
            </form>
          </div>
        </div>
      )}

      <div className="grid g2">
        <div className="card">
          <h2>Open a fleet</h2>
          <p className="hint">Paste a dashboard link or fleet ID someone shared with you.</p>
          <form className="row" onSubmit={go}>
            <input className="input" style={{ flex: 1, minWidth: 180 }} placeholder="https://…/dashboard/f/…" value={open} onChange={(e) => setOpen(e.target.value)} aria-label="Fleet link" />
            <button className="btn">open</button>
          </form>
        </div>
        <div className="card">
          <h2>Your fleets</h2>
          <p className="hint">Fleets created in this browser (you hold their admin keys).</p>
          {mine.length === 0 ? <p className="sub">None yet.</p> : mine.map((f) => (
            <div key={f.slug} className="row" style={{ padding: "6px 0", borderBottom: "1px dashed #222" }}>
              <Link to={`/f/${f.slug}`}>{f.name}</Link>
              <span className="spacer" />
              <span className="sub">{f.slug}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
