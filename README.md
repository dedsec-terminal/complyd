<img src="assets/logo.svg" width="56" height="56" alt="">

# complyd

**Dependency compliance for real fleets.** Join a live fleet with one command. complyd scans your lockfiles, matches them against [OSV](https://osv.dev), the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/), and turns every finding into control evidence for **NIST SP 800-53 Rev. 5, FedRAMP, SOC 2 and ISO/IEC 27001:2022**, with discovery-dated remediation deadlines, a POA&M and Ed25519-signed evidence.

**Live:** https://complyd-ded.vercel.app · dashboard [`/dashboard`](https://complyd-ded.vercel.app/dashboard/) · agent [`complyd-agent`](https://github.com/dedsec-terminal/complyd-agent)

```bash
# inside any folder with your projects (Node 18+). No signup, no install.
npx github:dedsec-terminal/complyd-agent join community
```

Or create a private fleet in one click at [/dashboard/new](https://complyd-ded.vercel.app/dashboard/new) and share its join command with your team.

---

## How it works

1. **Join.** The agent finds lockfiles and manifests (`package-lock.json`, `package.json`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pyproject.toml`, `go.mod`, `pom.xml`). It uploads only package names and versions, the folder name, and a one-way hash of the path.
2. **Match.** OSV advisories are evaluated with the schema's range semantics:
   * `introduced`/`last_affected` are inclusive; `fixed`/`limit` are exclusive.
   * Events are sorted in ecosystem version order.
   * Explicit `versions` lists are unioned in, and `GIT` ranges are skipped.

   Versions are ordered per ecosystem (SemVer, PEP 440, Maven, Go pseudo-versions). GHSA, PYSEC and CVE aliases are merged into one finding. CVSS 3.1 base scores are computed from the vector; v4 vectors fall back to the advisory's own label. Each finding is then enriched with KEV and EPSS.
3. **Govern.** Each finding gets a deadline counted from its *original discovery* (legacy FedRAMP ConMon timeframes by default: 30/90/180 days, KEV 14 days). A finding auto-closes only after a complete rescan no longer sees it. Exceptions need a justification, an expiry and an approver who isn't the requester. KEV and malicious-package findings can't be risk-accepted.
4. **Prove.** 10 automated checks evaluate the mapped controls continuously, shown with explicit denominators rather than a "compliance %". From the dashboard you can export a POA&M CSV or download a signed evidence pack.

## Control mapping

| Automated check | NIST 800-53 r5 | FedRAMP Moderate | SOC 2 | ISO 27001:2022 |
|---|---|---|---|---|
| Dependency inventory current | CM-8, CM-8(2) | CM-8 | – | A.5.9 |
| Advisory data fresh | RA-5(2), SI-5 (receipt) | RA-5(2), SI-5 | CC7.1 | A.5.7 |
| Scans completed | RA-5, CA-7 (SCA only) | RA-5, CA-7 | CC7.1, CC4.1 | A.8.8 |
| Agents reporting | CA-7 (tool health) | – | CC4.1 | – |
| Nothing past deadline | SI-2, SI-2(3) | SI-2 | CC7.1 | A.8.8 |
| No open gate-severity findings | RA-5 | RA-5 | CC7.1 | A.8.8 |
| No known-exploited (KEV) findings | SI-5, RA-5 | SI-5, RA-5 | CC3.2 | A.5.7, A.8.8 |
| No known-malicious packages | SI-3 (package screening only) | SI-3 | CC6.8 | A.8.7, A.5.21 |
| Exceptions governed | RA-7, CA-5 | RA-7, CA-5 | CC3.2 | – |
| Findings tracked in POA&M | CA-5 | CA-5 | CC4.2 | – |

Each mapping states the slice of the control that is automated. The dashboard also lists the manual evidence each control still needs. These are deliberately not claimed: SR-11, CM-3, CC8.1 and CC9.2.

## Architecture

```mermaid
flowchart LR
  A["complyd agent<br/>npx · zero deps · read-only"] -- "join (join code) → machine token" --> API
  A -- "inventory: names + versions only" --> API
  subgraph Vercel
    API["Express API<br/>fleet-scoped"] --> DB[("Neon Postgres<br/>fleets · machines · projects · findings")]
    UI["React dashboard"] --> API
  end
  API --> OSV["OSV.dev"]
  API --> KEV["CISA KEV"]
  API --> EPSS["FIRST EPSS"]
```

* **`core/`** is a shared, zero-dependency library: version ordering, CVSS, OSV matching, manifest parsers, policy, the control catalog and checks, reports and signatures.
* **`server/`** holds the Express 5 app, the fleet-scoped store (`postgres.js`, plus `memory.js` for local development), the finding lifecycle (`scanner.js`), and the labelled demo machines in the community fleet.
* **`agent/`** is the CLI. It is bundled into the single-file [`complyd-agent`](https://github.com/dedsec-terminal/complyd-agent) package, whose SHA-256 is published with each release.
* **`dashboard/`** is React 19 + Vite. **`landing/`** is the static site.

## Security model

* **Tenant isolation.** Every query goes through `store.forFleet(id)`. The fleet comes from the verified credential, never from the request body, and tables are keyed by `(fleet_id, id)`.
* **Scoped credentials.**
  * A join code can only enroll.
  * A machine token can only upload for its own machine.
  * The fleet admin key manages the fleet (exceptions, removing machines, rotating codes, deleting the fleet).
  * All credentials are 256-bit random values stored as SHA-256 hashes and compared in constant time.
* **Abuse limits.** Rate limits live in the database so they work across serverless instances: fleet creation per IP and globally, joins per IP, and uploads per machine. There are also caps on machines, projects, packages and total fleets, a global kill switch (`COMPLYD_DISABLE_SIGNUPS=1`), and automatic deletion of fleets inactive for 30 days.
* **Privacy by design.** Package lists are never stored, only counts and the findings derived from them. On the community fleet, hostnames are never stored: machines get a random or self-chosen label.
* **No remote execution.** The server never sends commands to agents. Fixes are run by owners and verified by rescan.
* **Fail closed.** Incomplete scans (parse errors, failed advisory lookups, KEV unavailable) never close findings or pass the gate.
* **Hardening.** There's a strict CSP, a 1 MB body cap, an ecosystem allowlist and schema validation, and no stack traces in responses.

## Run it yourself

```bash
npm install
npm test          # unit tests: version ordering, CVSS, OSV ranges, parsers, policy, lifecycle, tenant isolation
npm run build     # landing + dashboard + agent bundle (+ refreshes the demo advisory snapshot)
npm start         # http://127.0.0.1:8787 with an in-memory store
node agent/complyd.js join community --cloud http://127.0.0.1:8787
```

Deploy on Vercel with a Postgres database (`DATABASE_URL`, e.g. Neon from the Vercel marketplace) and `EVIDENCE_SIGNING_KEY` (an Ed25519 PKCS#8 PEM). Optional settings: `COMPLYD_POLICY` (`fedramp-legacy` | `soc2` | `strict`), `COMPLYD_MAX_FLEETS`, `COMPLYD_DISABLE_SIGNUPS`, and `COMMUNITY_ADMIN_KEY`.

CI usage without a server: `npx github:dedsec-terminal/complyd-agent scan . --policy strict --json report.json`. The exit code is 0 if the scan passes, 1 if the gate fails, and 2 if the scan is incomplete.

## Limitations

* FedRAMP's newer Vulnerability Detection and Response rules aren't implemented, which is why the preset is labelled *legacy*. The POA&M is a column subset, not a submission-ready template.
* Data is self-reported by agents. There's no reachability analysis; the false-positive exception type covers unreachable code, with a justification.
* Fleet viewing is link-based: anyone with the link can view, and only the admin key can change things.

MIT licensed. Skull icon from [Tabler Icons](https://tabler.io/icons) (MIT).
