import { useEffect, useState } from "react";
import { download, get, post } from "../api.js";

export default function Reports({ state, slug }) {
  const [key, setKey] = useState(null);
  const [verify, setVerify] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    get("/reports/public-key").then(setKey).catch(() => setKey({ error: true }));
  }, []);
  const day = state.generated_at.slice(0, 10);
  const grab = async (path, name) => {
    setErr("");
    try {
      await download(path, name);
    } catch (e) {
      setErr(e.message);
    }
  };
  const onFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setVerify(await post("/reports/verify", JSON.parse(await file.text())));
    } catch (ex) {
      setVerify({ valid: false, reason: ex.message });
    }
  };
  return (
    <div className="stack">
      {err && <div className="err">{err}</div>}
      <div className="grid g2">
        <div className="card">
          <h2>POA&amp;M</h2>
          <p className="hint">One row per open finding: controls, discovery date, scheduled completion, milestones, vendor dependency and deviation columns (legacy FedRAMP template names, subset). Spreadsheet-safe.</p>
          <button className="btn solid" onClick={() => grab(`/fleets/${slug}/reports/poam.csv`, `complyd-poam-${slug}-${day}.csv`)}>download csv</button>
        </div>
        <div className="card">
          <h2>Signed evidence</h2>
          <p className="hint">Check results, control status, findings with deadlines and fix-time metrics, signed with Ed25519 over canonical JSON. Hand it to an auditor and they can check nothing was edited.</p>
          <button className="btn solid" onClick={() => grab(`/fleets/${slug}/reports/evidence.json`, `complyd-evidence-${slug}-${day}.json`)}>download json</button>
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>Verify a pack</h2>
          <p className="hint">Upload an evidence pack to check its signature. Any edit breaks it.</p>
          <input type="file" accept=".json,application/json" onChange={onFile} aria-label="Evidence pack" />
          {verify && <div className={`${verify.valid ? "ok" : "err"} mt`}>{verify.valid ? `✓ valid · signed by ${verify.key_id}` : `✕ invalid · ${verify.reason}`}</div>}
        </div>
        <div className="card">
          <h2>Signing key</h2>
          <p className="hint">A valid signature proves the pack came from this server unmodified. The findings themselves are self-reported by agents.</p>
          {!key ? <p className="sub">loading…</p> : key.error ? <p className="sub">signing key unavailable right now; refresh to retry.</p> : <><div className="strong">{key.key_id}</div><pre className="code mt" style={{ fontSize: "0.7rem" }}>{key.pem}</pre></>}
        </div>
      </div>
    </div>
  );
}
