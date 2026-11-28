import { useEffect, useMemo, useState } from "react";
import { download, getJson } from "../api.js";
import { Empty, Sev } from "../ui.jsx";

export default function Inventory({ state }) {
  const [pkgs, setPkgs] = useState(null);
  const [q, setQ] = useState("");
  const [eco, setEco] = useState("");
  const [vulnOnly, setVulnOnly] = useState(false);
  const [project, setProject] = useState("");
  useEffect(() => {
    getJson("/inventory").then((r) => setPkgs(r.packages)).catch(() => setPkgs([]));
  }, [state.generated_at]);

  const rows = useMemo(() => {
    if (!pkgs) return [];
    const n = q.trim().toLowerCase();
    return pkgs.filter((p) => (!eco || p.ecosystem === eco) && (!project || p.project_id === project) && (!vulnOnly || p.findings.length) && (!n || p.name.toLowerCase().includes(n)));
  }, [pkgs, q, eco, vulnOnly, project]);
  const ecos = [...new Set((pkgs || []).map((p) => p.ecosystem))];

  return (
    <div>
      <div className="filters">
        <input className="input grow" placeholder="Search packages…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search packages" />
        <select className="select" value={eco} onChange={(e) => setEco(e.target.value)} aria-label="Ecosystem"><option value="">All ecosystems</option>{ecos.map((e) => <option key={e}>{e}</option>)}</select>
        <select className="select" value={project} onChange={(e) => setProject(e.target.value)} aria-label="Project"><option value="">All projects</option>{state.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <label className="sub-text" style={{ display: "flex", gap: 6, alignItems: "center" }}><input type="checkbox" checked={vulnOnly} onChange={(e) => setVulnOnly(e.target.checked)} /> Vulnerable only</label>
        <button className="btn small" onClick={() => download(`/reports/sbom.json${project ? `?project_id=${project}` : ""}`, `sbom-${project ? state.projects.find((p) => p.id === project)?.name : "fleet"}.cdx.json`)}>Download CycloneDX SBOM</button>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Project</th><th>Flags</th><th>Open advisories</th></tr></thead>
          <tbody>
            {rows.slice(0, 500).map((p) => (
              <tr key={`${p.project_id}:${p.ecosystem}:${p.name}`}>
                <td className="mono">{p.name}</td>
                <td className="mono">{p.version}</td>
                <td>{p.ecosystem}</td>
                <td>{state.projects.find((x) => x.id === p.project_id)?.name}</td>
                <td className="sub-text">{[p.direct ? "direct" : "transitive", p.dev && "dev", p.resolved === false && "range"].filter(Boolean).join(" · ")}</td>
                <td>
                  {p.findings.length === 0 ? <span className="sub-text">none</span> : (
                    <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                      <Sev value={["critical", "high", "medium", "low"].find((s) => p.findings.some((f) => f.severity === s))} />
                      <span className="sub-text">{p.findings.length}</span>
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!pkgs ? <Empty>Loading inventory…</Empty> : rows.length === 0 && <Empty>No packages match.</Empty>}
      </div>
      <p className="note">{rows.length} of {pkgs?.length ?? 0} packages. Inventory evidences CM-8 / ISO A.5.9 for software dependencies; the SBOM embeds open vulnerabilities (CycloneDX 1.5 VEX-style).</p>
    </div>
  );
}
