<img src="assets/logo.svg" width="56" height="56" alt="">

# complyd

**Continuous dependency compliance.** complyd inventories the dependencies on developer machines and in CI. It matches them against [OSV](https://osv.dev), the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/), and turns the results into **control evidence** for NIST SP 800-53 Rev. 5, FedRAMP, SOC 2 and ISO/IEC 27001:2022. Remediation timelines are measured from discovery, and it generates POA&Ms, signed evidence packs, SBOMs and SARIF. The same policy is enforced with **OPA/Rego** from the design phase through Terraform plans to the CI gate.

> Live demo: **https://complyd-ded.vercel.app** · dashboard at [`/dashboard`](https://complyd-ded.vercel.app/dashboard/)
> The public demo uses a simulated fleet with real package versions. Every finding comes from live OSV, KEV and EPSS data.

---

## Why

Dependency scanners produce vulnerability lists. Auditors and authorizing officials ask different questions:

* Is vulnerability scanning operating? (RA-5)
* Are flaws fixed within the defined timelines? (SI-2, SI-2(3))
* Where is the POA&M? (CA-5)
* Who accepted this risk, and until when? (RA-7)
* Can you prove the evidence wasn't edited?

complyd answers those questions automatically and says plainly which part of each control it covers.

## What it does

| Capability | Details |
|---|---|
| **Inventory** | Zero-dependency agent and CLI. Parses `package-lock.json`, `package.json`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pyproject.toml`, `go.mod`, `pom.xml`. Lockfiles win over manifests; declared ranges are flagged as lower-confidence. Maven covers declared direct dependencies only. |
| **Matching** | OSV range semantics per the schema (`introduced`/`last_affected` inclusive, `fixed`/`limit` exclusive, events sorted in ecosystem order, explicit `versions` unioned, `GIT` ranges skipped). Ecosystem-aware version ordering (SemVer, PEP 440 epochs/pre/post/dev, Maven qualifiers, Go pseudo-versions). GHSA/PYSEC/CVE aliases are merged into one finding. Withdrawn advisories are ignored. |
| **Severity** | CVSS v3.1 base score computed from the vector with the spec's Roundup. CVSS v4 vectors are detected and fall back to the advisory's own label. The source of every score is recorded. |
| **Threat intel** | CISA KEV (with catalog due dates) and FIRST EPSS. EPSS orders work; it never changes a due date. |
| **Timelines** | Policy-as-code JSON. The default preset uses the **legacy FedRAMP ConMon** timeframes (High/Critical 30, Moderate 90, Low 180 days) counted from the *original discovery date*. Re-detection keeps the original date, and KEV findings get an organizational 14-day timeline. |
| **Lifecycle** | Finding identity is machine + project + package + canonical advisory (not version). Findings auto-resolve only after a *complete* rescan no longer detects them, which records closure evidence. Exceptions (risk acceptance, false positive, operational requirement) need a ≥20-character justification, a named approver who is not the requester, and an expiry within policy. KEV and malicious-package findings cannot be risk-accepted. |
| **Control checks** | 11 automated checks, mapped to controls (table below). Status is shown as pass / at risk / fail / no data with explicit denominators, never as a "compliance %". |
| **Evidence** | POA&M CSV (legacy FedRAMP column names, subset; CSV-injection safe), Ed25519-signed evidence pack (RFC 8785 canonical JSON, key id, public-key endpoint, offline `complyd verify`), CycloneDX 1.5 SBOM with vulnerabilities, SARIF 2.1.0 with manifest line locations. |
| **Audit trail** | Hash-chained, append-only event log with linear sequencing (unique `seq` + retry in MongoDB). Tamper-evident only. The chain head is signed into every evidence pack as an external checkpoint. |
| **Shift left** | `policy/rego/gate.rego` (dependency gate, reads the *same* JSON policy as `data.complyd.policy`), `terraform.rego` (Terraform plan checks), `design.rego` (design-phase checks on `architecture.json`). 18 `opa test` cases. CI fails if OPA and the scanner ever disagree. |

## Control mapping

Each mapping records the *slice* of the control that complyd evidences. The dashboard's Controls page also lists the manual evidence each control still needs.

| Automated check | NIST 800-53 r5 | FedRAMP Moderate | SOC 2 (TSC) | ISO 27001:2022 |
|---|---|---|---|---|
| Dependency inventory current | CM-8, CM-8(2) | CM-8 | – | A.5.9 |
| Advisory data up to date | RA-5(2), SI-5 (receipt only) | RA-5(2), SI-5 | CC7.1 | A.5.7 |
| Scans completed successfully | RA-5, CA-7 (SCA only) | RA-5, CA-7 | CC7.1, CC4.1 | A.8.8 |
| Monitoring agents reporting | CA-7 (tool health signal) | – | CC4.1 | – |
| No findings past due date | SI-2, SI-2(3) | SI-2 | CC7.1 | A.8.8 |
| No open findings at gate severity | RA-5 | RA-5 | CC7.1 | A.8.8 |
| No known-exploited (KEV) findings | SI-5, RA-5 | SI-5, RA-5 | CC3.2 | A.5.7, A.8.8 |
| No known-malicious packages | SI-3 (package screening only) | SI-3 | CC6.8 | A.8.7, A.5.21 |
| Exceptions justified, independently approved, unexpired | RA-7, CA-5 | RA-7, CA-5 | CC3.2 | – |
| Every open finding tracked in POA&M | CA-5 | CA-5 | CC4.2 | – |
| Audit chain verifies | AU-3, AU-12 | AU-12 | – | A.8.15 |

**Deliberately not claimed:**
* SR-11 (component authenticity needs provenance and signatures, not advisory matching).
* CM-3 / CC8.1 (change *control* needs approval and testing evidence).
* AU-9 (a hash chain in the same store is tamper-evident, not protected).
* SOC 2 CC9.2 (vendor management).

Design-phase and Terraform rules map to SC-7, SC-8, SC-28, IA-2, AU-2, AU-11, AC-3, AC-6 and CM-7 (see `policy/rego`).

## Architecture

```mermaid
flowchart LR
  subgraph Dev["Developer machines"]
    A["complyd agent<br/>(reads lockfiles only,<br/>no inbound ports)"]
  end
  subgraph CI["CI / pre-deployment"]
    S["complyd scan<br/>JSON · SARIF · SBOM · POA&M"] --> O["OPA: gate.rego<br/>terraform.rego · design.rego"]
  end
  A -- "enroll · heartbeat · inventory<br/>(per-agent bearer token)" --> API
  subgraph Cloud["Vercel"]
    API["Express API<br/>ingest · lifecycle · checks"] --> DB[("MongoDB<br/>or in-memory demo")]
    API --> UI["React dashboard"]
  end
  API -- "querybatch / vulns" --> OSV["OSV.dev"]
  API --> KEV["CISA KEV"]
  API --> EPSS["FIRST EPSS"]
  S --> OSV
  subgraph Core["core/ (shared, zero-dependency)"]
    C["version · cvss · osv · manifests · policy<br/>controls · compliance · reports · evidence"]
  end
  API -.-> Core
  S -.-> Core
  UI -.->|"policy what-if"| Core
```

* `core/` is pure ES modules with no dependencies, shared by the API, the CLI, and the dashboard's what-if simulator, so the engines can't drift.
* `server/` holds the Express 5 app, the store interface (`memory`, `mongo`), the ingestion and lifecycle code (`scanner.js`), the audit chain, and the demo fleet seeded by replaying history through the real pipeline.
* `agent/complyd.js` is the CLI and agent. The build also emits a single downloadable file, `/install/complyd.mjs`.
* `dashboard/` is React 19 + Vite. `landing/` is the static product page. `policy/` holds the policy-as-code (JSON + Rego with tests). `examples/` holds a sample design document and Terraform plan.

## Security model

* **No remote execution.** The server never sends commands to agents. Owners run fixes, and closure is verified by rescan.
* **Credentials.** Per-agent bearer tokens are stored as SHA-256 hashes and bound to a server-assigned machine ID, so an agent can't report for another host. Admin and enrollment tokens are compared in constant time, and failed attempts are rate-limited.
* **Fail closed.** On Vercel, writes require durable storage (`MONGODB_URI`) and mutations require `ADMIN_TOKEN`; otherwise the deployment is read-only. Real assets are hidden from unauthenticated viewers whenever `ADMIN_TOKEN` is set. Incomplete scans never close findings or pass the gate (exit code 2).
* **Input handling.** Ecosystem allowlist, field and size limits, a 2 MB body cap, and no stack traces in responses. The dashboard ships a strict CSP (`script-src 'self'`) and keeps the admin token only in `sessionStorage`.
* **Known limitation.** A single shared admin token can't attribute *who* clicked. Exceptions therefore record named requester and approver fields with a separation-of-duties check, but production use should put SSO/OIDC in front of the dashboard.

## Quick start

```bash
npm install
npm test                      # 12 unit tests (version ordering, CVSS, OSV ranges, parsers, policy, reports, signatures)
npm run build                 # landing + dashboard + agent bundle (+ refreshes the demo advisory snapshot)
npm start                     # http://127.0.0.1:8787 (API, landing, /dashboard) with the demo fleet
```

Enroll your own machine against the local server:

```bash
node agent/complyd.js setup --cloud http://127.0.0.1:8787 --roots "~/projects"
node agent/complyd.js start
```

Run the CI gate anywhere (no server needed):

```bash
node agent/complyd.js scan . --policy fedramp-legacy \
  --json out/report.json --opa-data out/opa-data.json \
  --sarif out/complyd.sarif --sbom out/sbom.cdx.json --poam out/poam.csv
opa test policy/rego
opa eval -d policy/rego -d out/opa-data.json -i out/report.json 'data.complyd.gate'
opa eval -d policy/rego -i examples/terraform/plan.json 'data.complyd.terraform.deny'
opa eval -d policy/rego -i examples/design/architecture.json 'data.complyd.design.deny'
```

Exit codes: `0` gate passed · `1` gate failed · `2` scan incomplete.

## Configuration

| Variable | Purpose |
|---|---|
| `MONGODB_URI`, `MONGODB_DB` | Durable storage (required for real ingestion on Vercel) |
| `ADMIN_TOKEN` | Enables mutations and real-asset visibility for admins |
| `ENROLLMENT_TOKEN` | Required by agents to enroll (shown to admins on the Enroll page) |
| `EVIDENCE_SIGNING_KEY` | Ed25519 private key (PKCS#8 PEM). Without it, an ephemeral key is generated per instance |
| `COMPLYD_POLICY` | `fedramp-legacy` (default), `soc2` or `strict` |
| `COMPLYD_DEMO` | `off` disables the simulated demo fleet |

## Limitations and next steps

* FedRAMP's newer Vulnerability Detection and Response rules (impact, reachability and exploitability-based windows) aren't implemented. The preset is labeled *legacy* on purpose.
* The POA&M export is a column subset, not a submission-ready template. Deviation requests still need authorizing-official approval outside complyd.
* There's no reachability analysis: a vulnerable function may not be called. That's what the false-positive exception type is for, with justification.
* Agent coverage is measured against enrolled agents, not an authoritative asset inventory.

## License

MIT
