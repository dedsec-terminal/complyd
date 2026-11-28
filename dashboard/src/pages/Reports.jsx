import { useEffect, useState } from "react";
import { download, getJson, send } from "../api.js";

export default function Reports({ state }) {
  const [key, setKey] = useState(null);
  const [verify, setVerify] = useState(null);
  const [busy, setBusy] = useState("");
  useEffect(() => {
    getJson("/reports/public-key").then(setKey).catch(() => {});
  }, []);
  const day = state.generated_at.slice(0, 10);
  const get = async (path, name) => {
    setBusy(name);
    try {
      await download(path, name);
    } catch (e) {
      window.alert(e.message);
    } finally {
      setBusy("");
    }
  };
  const onFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const pack = JSON.parse(await file.text());
      setVerify(await send("POST", "/reports/verify", pack));
    } catch (err) {
      setVerify({ valid: false, reason: err.message });
    }
  };

  const open = state.findings.filter((f) => f.status !== "resolved").length;
  return (
    <div className="stack">
      <div className="grid g3">
        <div className="card">
          <h2>POA&M (CSV)</h2>
          <p className="hint">One row per open finding with controls, original detection date, scheduled completion, milestones, vendor dependency and deviation columns. Column names follow the legacy FedRAMP template (subset). Cells are protected against spreadsheet formula injection.</p>
          <button className="btn primary" disabled={busy} onClick={() => get("/reports/poam.csv", `complyd-poam-${day}.csv`)}>Download POA&M ({open} items)</button>
        </div>
        <div className="card">
          <h2>Signed evidence pack (JSON)</h2>
          <p className="hint">Check results, framework control status, findings with SLA state, remediation metrics and the audit-chain head, canonicalized (RFC 8785) and signed with Ed25519.</p>
          <button className="btn primary" disabled={busy} onClick={() => get("/reports/evidence.json", `complyd-evidence-${day}.json`)}>Download evidence pack</button>
        </div>
        <div className="card">
          <h2>SBOM (CycloneDX 1.5)</h2>
          <p className="hint">Fleet-wide component inventory with package URLs and embedded vulnerability data. Per-project SBOMs are on the Inventory page.</p>
          <button className="btn primary" disabled={busy} onClick={() => get("/reports/sbom.json", `sbom-fleet-${day}.cdx.json`)}>Download SBOM</button>
        </div>
      </div>
      <div className="grid g2">
        <div className="card">
          <h2>Verify an evidence pack</h2>
          <p className="hint">Upload a pack to check its signature against this deployment's key. Any edit to the file breaks the signature.</p>
          <input type="file" accept="application/json,.json" onChange={onFile} aria-label="Evidence pack file" />
          {verify && (
            <div className={verify.valid ? "ok-box mt" : "error-box mt"}>
              {verify.valid ? `✓ Valid: signed by ${verify.key_id}` : `✕ Invalid: ${verify.reason}`}
            </div>
          )}
          <p className="note mt">Offline: <span className="mono">complyd verify evidence.json --key public.pem</span>. Get the key out of band so a compromised server cannot vouch for itself.</p>
        </div>
        <div className="card">
          <h2>Signing key</h2>
          <p className="hint">A valid signature proves the pack came from this deployment unmodified. It does not prove the findings are true.</p>
          {key ? (
            <>
              <div className="mono" style={{ fontSize: 13 }}>{key.key_id}</div>
              {key.ephemeral && <div className="badge b-warn mt">ephemeral demo key: rotates on restart</div>}
              <pre className="code mt" style={{ fontSize: 11 }}>{key.pem}</pre>
            </>
          ) : (
            <p className="note">Loading…</p>
          )}
        </div>
      </div>
    </div>
  );
}
