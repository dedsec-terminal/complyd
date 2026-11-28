// Learning pages: one per concept in the site ticker. Each page goes from
// "never heard of it" to the level expected of a GRC engineering intern.
// Body fields are trusted HTML authored here (no user input).

export const TOPICS = [
  {
    slug: "osv",
    title: "OSV",
    full: "Open Source Vulnerabilities",
    tagline: "The open database that tells you which versions of a package are vulnerable.",
    oneLiner: "OSV is a free, open database and data format that records, for open-source packages, exactly which versions are affected by a vulnerability and which version fixes it.",
    beginner: `<p>Almost every app is built on open-source packages: <code>lodash</code> in JavaScript, <code>requests</code> in Python, <code>log4j</code> in Java. When someone finds a security bug in one of them, the world needs to know three things: <em>which package</em>, <em>which versions</em> are broken, and <em>which version is safe</em>.</p>
<p>OSV (osv.dev) collects that information from many sources and stores it in one consistent format, so a tool can ask "is <code>lodash 4.17.20</code> vulnerable?" and get a precise answer.</p>`,
    why: `<ul><li>A CVE description alone is human text ("versions before 4.17.21 are affected"). Machines need structured version ranges to check thousands of packages automatically.</li><li>OSV aggregates the GitHub Advisory Database, PyPA, Go, RustSec, Maven, npm and more, so you query one API instead of a dozen.</li><li>It's open data under the OpenSSF umbrella, free to use, with a public API.</li></ul>`,
    deeper: `<p>An OSV record has an <code>id</code> (e.g. <code>GHSA-35jh-r3h4-6jhm</code>), <code>aliases</code> (the same issue under other IDs such as <code>CVE-2021-23337</code>), a summary, severity (often a CVSS vector), references, and an <code>affected</code> list. Each affected entry names a package and an ecosystem and gives version <em>ranges</em> as events:</p>
<pre>{ "introduced": "0" }, { "fixed": "4.17.21" }</pre>
<p>The rules matter: <code>introduced</code> and <code>last_affected</code> are inclusive, while <code>fixed</code> and <code>limit</code> are exclusive. Events are compared in that ecosystem's version order. That's why version ordering is hard: <code>1.0.0-beta.2 &lt; 1.0.0</code> in SemVer, and <code>1.0rc1 &lt; 1.0 &lt; 1.0.post1</code> in Python's PEP 440.</p>
<p>Because one bug can appear under several IDs (GHSA, PYSEC, CVE), tools must <strong>merge aliases</strong> or they'll double-count findings.</p>`,
    terms: [["CVE", "Common Vulnerabilities and Exposures: the global ID scheme (CVE-YYYY-NNNN), run by MITRE."], ["GHSA", "GitHub Security Advisory ID; GitHub reviews and publishes these into OSV."], ["Ecosystem", "The package world a name belongs to: npm, PyPI, Maven, Go, crates.io…"], ["SCA", "Software Composition Analysis: scanning your dependencies for known vulnerabilities."], ["Withdrawn", "An advisory that was retracted; it must be ignored."]],
    complyd: `<p>The agent reads your lockfiles and sends package names and versions. The cloud calls OSV's <code>/v1/querybatch</code>, fetches each advisory, and evaluates the ranges with the exact rules above. It merges GHSA/PYSEC/CVE aliases into one finding and picks the smallest fixed version on your current major line as the suggested upgrade.</p>`,
    intern: `<ul><li>Explain why lockfiles beat manifests: <code>^1.2.0</code> in <code>package.json</code> is a range, but the lockfile shows what's actually installed.</li><li>Be able to say what SCA does and doesn't cover. It finds <em>known</em> vulnerabilities in dependencies, not bugs in your own code (that's SAST) and not misconfigurations (that's IaC scanning).</li><li>In GRC terms, dependency scanning is evidence for vulnerability-scanning controls such as NIST RA-5 and ISO A.8.8.</li><li>Know the failure modes: unresolved ranges, alias double-counting, ecosystem-specific version ordering, and advisories with no fix yet.</li></ul>`,
    tryIt: `<pre>curl -s -X POST https://api.osv.dev/v1/query \\
  -d '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}'</pre>`,
    links: [["osv.dev", "https://osv.dev"], ["OSV schema specification", "https://ossf.github.io/osv-schema/"], ["OSV API docs", "https://google.github.io/osv.dev/api/"]],
  },
  {
    slug: "cisa-kev",
    title: "CISA KEV",
    full: "Known Exploited Vulnerabilities catalog",
    tagline: "The list of vulnerabilities attackers are actually using right now.",
    oneLiner: "The KEV catalog is a list kept by the US Cybersecurity and Infrastructure Security Agency (CISA) of vulnerabilities with reliable evidence of active exploitation in the wild, each with a required action and due date.",
    beginner: `<p>Tens of thousands of CVEs are published every year, and nobody can fix them all at once. Most are never exploited. KEV answers a simpler question: <em>which ones are attackers using today?</em></p>
<p>If a vulnerability is on KEV, it isn't theoretical. Treat it as "drop everything and patch".</p>`,
    why: `<ul><li>Prioritization: fixing a handful of KEV entries removes more real risk than fixing hundreds of high-CVSS bugs nobody exploits.</li><li>It's a directive. <strong>Binding Operational Directive (BOD) 22-01</strong> (November 2021) requires US federal civilian agencies to remediate KEV entries by their due date.</li><li>Cloud providers selling to government, and many private companies, adopt KEV deadlines as internal policy.</li></ul>`,
    deeper: `<p>A vulnerability is added to KEV only when it has an assigned CVE ID, reliable evidence of active exploitation, and clear remediation guidance (such as a patch). Each entry includes <code>dateAdded</code>, <code>dueDate</code>, <code>requiredAction</code> and whether it's known to be used in ransomware campaigns.</p>
<p>The catalog is published as JSON and CSV and updated frequently. Famous entries include Log4Shell (CVE-2021-44228), Spring4Shell (CVE-2022-22965) and HTTP/2 Rapid Reset (CVE-2023-44487).</p>
<p>One subtlety: catalog due dates are fixed calendar dates. If you discover an old KEV entry today, the federal due date may already be past, so organizations usually also set their own "N days from discovery" rule.</p>`,
    terms: [["BOD 22-01", "CISA's directive making KEV remediation mandatory for federal civilian agencies."], ["In the wild", "Exploitation observed against real systems, not just a proof of concept."], ["Due date", "The deadline set in the catalog for federal remediation."], ["Ransomware use", "A KEV field flagging use in ransomware campaigns."]],
    complyd: `<p>complyd downloads the KEV catalog and flags any finding whose CVE aliases appear in it. KEV findings jump to priority P1. The default policy gives them a 14-day deadline from discovery (an organizational rule, labelled as such), and the CISA catalog date is shown alongside. KEV findings <strong>cannot be risk-accepted</strong>, and they always fail the deploy gate.</p>`,
    intern: `<ul><li>Explain "risk-based vulnerability management": severity (CVSS) measures impact, while KEV and EPSS measure likelihood. Good programs use both.</li><li>Know that BOD 22-01 legally binds federal agencies, not companies. FedRAMP cloud providers still feel it, because their agency customers have to comply.</li><li>Map it to controls: receiving and acting on KEV is evidence for NIST SI-5 (security alerts, advisories, directives) and supports RA-5 and SI-2.</li><li>Expect questions like "a KEV vuln has no patch yet. What do you do?" The answer: mitigations or compensating controls, a documented risk decision, and tracking it in the POA&amp;M.</li></ul>`,
    tryIt: `<pre>curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \\
  | grep -c cveID</pre>`,
    links: [["KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"], ["BOD 22-01", "https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities"]],
  },
  {
    slug: "epss",
    title: "EPSS",
    full: "Exploit Prediction Scoring System",
    tagline: "A daily probability that a vulnerability will be exploited soon.",
    oneLiner: "EPSS, run by FIRST, publishes a daily score from 0 to 1 estimating the probability that a CVE will be exploited in the wild in the next 30 days.",
    beginner: `<p>CVSS says how bad a bug <em>would be</em> if exploited. EPSS says how <em>likely</em> exploitation is. A scary 9.8 that nobody targets can matter less than a 7.5 that attackers love.</p>
<p>EPSS is a machine-learning model trained on real exploitation data. It updates every day and is free to use.</p>`,
    why: `<ul><li>It helps teams order a huge backlog. Fixing the top few percent by EPSS covers most real-world exploitation.</li><li>It complements KEV. KEV is confirmed exploitation (binary); EPSS is a forecast (a probability), so it catches risky CVEs before they reach KEV.</li></ul>`,
    deeper: `<p>Each CVE gets two numbers:</p>
<ul><li><strong>Score</strong>: the probability (0–1) of exploitation activity in the next 30 days.</li><li><strong>Percentile</strong>: how that score ranks against all other CVEs.</li></ul>
<p>A score of 0.2 might sound low, but it can sit in the 98th percentile, because most CVEs score close to zero.</p>
<p>The model uses features such as vendor, CWE type, references, public exploit code and mentions, and observed exploitation telemetry. FIRST (the Forum of Incident Response and Security Teams) maintains it and versions the model.</p>
<p>Limitations: it scores CVEs, not your environment. It doesn't know whether the vulnerable code is reachable in your app, or whether the system is internet-facing.</p>`,
    terms: [["Probability", "A chance between 0 (never) and 1 (certain)."], ["Percentile", "Rank among all scored CVEs; 0.95 means higher than 95% of them."], ["FIRST", "Global forum of incident response teams; also maintains CVSS."], ["Reachability", "Whether your code actually calls the vulnerable function."]],
    complyd: `<p>complyd fetches EPSS for every CVE alias on a finding. EPSS is used <strong>only to rank work</strong>: a critical finding at or above the 90th percentile is promoted to P1. It never changes a remediation deadline. Deadlines come from policy, which keeps them predictable and auditable.</p>`,
    intern: `<ul><li>Be ready to compare CVSS, EPSS and KEV: impact versus forecast versus confirmed exploitation.</li><li>Know why you shouldn't let a model silently move compliance deadlines. Auditors want deterministic, policy-defined timelines; use EPSS to sequence work inside them.</li><li>Be able to read the score and percentile together.</li></ul>`,
    tryIt: `<pre>curl -s "https://api.first.org/data/v1/epss?cve=CVE-2021-44228"</pre>`,
    links: [["EPSS home (FIRST)", "https://www.first.org/epss/"], ["EPSS API", "https://www.first.org/epss/api"]],
  },
  {
    slug: "nist-800-53",
    title: "NIST 800-53",
    full: "NIST Special Publication 800-53 Rev. 5",
    tagline: "The master catalog of security and privacy controls.",
    oneLiner: "NIST SP 800-53 is a catalog of more than a thousand security and privacy controls and enhancements, grouped into 20 families. Organizations select controls from it to protect systems, and it's the foundation of FedRAMP.",
    beginner: `<p>A <strong>control</strong> is a safeguard, a "we will do X" statement. For example: "scan for vulnerabilities monthly", "require multi-factor authentication", "fix flaws within a defined time".</p>
<p>NIST (the US National Institute of Standards and Technology) wrote a huge, well-organized list of these controls. Agencies and companies pick the ones that fit the system's risk level and then prove they're doing them.</p>`,
    why: `<ul><li>It's the backbone of US federal security (FISMA) and of FedRAMP for cloud services.</li><li>Other frameworks map to it, so learning 800-53 makes the others easier.</li><li>Its controls are written to be technology-neutral, which makes them a good target for automated checks.</li></ul>`,
    deeper: `<p>Revision 5 (2020) has 20 families, each with a two-letter code: AC (Access Control), AU (Audit), CA (Assessment), CM (Configuration Management), IA (Identification &amp; Authentication), RA (Risk Assessment), SC (System &amp; Communications Protection), SI (System &amp; Information Integrity), SR (Supply Chain), and others.</p>
<p>A control like <strong>RA-5</strong> (Vulnerability Monitoring and Scanning) can have <em>enhancements</em> such as <strong>RA-5(2)</strong> (update the vulnerabilities to be scanned). Many controls have <em>parameters</em> the organization fills in, for example "within [30] days".</p>
<p>Which controls apply is decided by <strong>baselines</strong> in SP 800-53B (Low, Moderate, High), and the process is the Risk Management Framework (SP 800-37): categorize, select, implement, assess, authorize, monitor.</p>`,
    terms: [["Control family", "A group of related controls, e.g. SI = System and Information Integrity."], ["Enhancement", "An add-on that strengthens a base control, written RA-5(2)."], ["Baseline", "The starting set of controls for Low/Moderate/High impact systems."], ["RMF", "Risk Management Framework, the 6-step lifecycle around the catalog."], ["Assessment", "Testing whether a control is implemented and effective."]],
    complyd: `<p>Each automated check maps to specific controls and states which <em>slice</em> it evidences. Examples: scans running map to RA-5 and CA-7; findings fixed on time map to SI-2 and SI-2(3); KEV handling maps to SI-5; the POA&amp;M maps to CA-5. The Controls page lists what an owner must still prove manually, because no tool satisfies a whole control by itself.</p>`,
    intern: `<ul><li>Read a control ID fluently: family, number, enhancement.</li><li>Explain "control implementation" versus "control evidence", and what makes evidence good: dated, complete, reproducible, and tied to a scope.</li><li>Turn a control into an automatable check. "SI-2: remediate flaws in N days" becomes "no open finding older than its deadline".</li><li>Avoid overclaiming. A dependency scanner supports RA-5 but doesn't satisfy OS, network or web-app scanning.</li></ul>`,
    tryIt: `<p>Open the catalog, search for RA-5, SI-2 and CA-5, and read the "Discussion" sections. Then compare with what complyd's Controls page claims.</p>`,
    links: [["SP 800-53 Rev. 5", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"], ["SP 800-53B baselines", "https://csrc.nist.gov/pubs/sp/800/53/b/upd1/final"], ["Risk Management Framework", "https://csrc.nist.gov/projects/risk-management"]],
  },
  {
    slug: "fedramp",
    title: "FedRAMP",
    full: "Federal Risk and Authorization Management Program",
    tagline: "How cloud services get approved to be used by the US government.",
    oneLiner: "FedRAMP is the US government program that standardizes security assessment, authorization and continuous monitoring for cloud products used by federal agencies, built on NIST 800-53 controls.",
    beginner: `<p>A US agency can't just sign up for any cloud service. The provider first has to prove it meets a strict security standard and get <strong>authorized</strong>. FedRAMP is that standard and process, done once and reused across agencies ("do once, use many").</p>
<p>Security vendors whose customers include the US government, such as large cloud security platforms, invest heavily in FedRAMP authorizations.</p>`,
    why: `<ul><li>It's a gate to the federal market, and it's demanding: hundreds of controls, independent assessment, and monthly evidence.</li><li>It never really ends. After authorization comes <strong>continuous monitoring (ConMon)</strong>: monthly vulnerability scans, POA&amp;M updates and annual assessments.</li><li>GRC engineering teams exist largely to make that ongoing evidence automatic instead of manual.</li></ul>`,
    deeper: `<p>Impact levels are Low, Moderate and High (plus LI-SaaS for low-impact SaaS), selected from NIST 800-53 baselines with FedRAMP-specific parameters. An independent <strong>3PAO</strong> (Third Party Assessment Organization) tests the controls, and an agency (the Authorizing Official) grants the authorization.</p>
<p>The package includes the System Security Plan (SSP), the Security Assessment Plan and Report (SAP/SAR) and the <strong>POA&amp;M</strong>. During ConMon, the provider scans monthly and remediates within set timeframes. The long-standing (legacy) ConMon timeframes are 30 days for High, 90 for Moderate and 180 for Low.</p>
<p>FedRAMP is modernizing (FedRAMP 20x and newer vulnerability rules based on exploitability and reachability). Always check which version an organization follows.</p>`,
    terms: [["ATO", "Authority to Operate: the formal approval to use a system."], ["3PAO", "Accredited independent assessor."], ["SSP", "System Security Plan: describes how every control is implemented."], ["ConMon", "Continuous Monitoring: monthly scans, POA&amp;M and reporting."], ["Deviation request", "A formal ask to adjust a risk rating, mark a false positive, or accept an operational requirement."]],
    complyd: `<p>The FedRAMP tab shows the Moderate-baseline controls complyd evidences, with FedRAMP-flavoured "still needs" notes (monthly authenticated scans, the official POA&amp;M template, AO-approved deviations). The default policy uses the <strong>legacy</strong> 30/90/180-day timeframes, labelled honestly as legacy.</p>`,
    intern: `<ul><li>Know the lifecycle: categorize, implement, 3PAO assessment, ATO, then ConMon every month.</li><li>Understand why ConMon is where automation pays off: the same evidence, every month, forever.</li><li>Know the deliverables (SSP, SAR, POA&amp;M, monthly scans) and what a deviation request is.</li><li>Expect to automate things like "every scan finding has a POA&amp;M entry with a scheduled completion date".</li></ul>`,
    tryIt: `<p>Browse the FedRAMP Marketplace and look up a security vendor you know to see its authorization level and sponsoring agencies.</p>`,
    links: [["FedRAMP", "https://www.fedramp.gov/"], ["FedRAMP Marketplace", "https://marketplace.fedramp.gov/"]],
  },
  {
    slug: "soc-2",
    title: "SOC 2",
    full: "System and Organization Controls 2",
    tagline: "The security report most B2B SaaS customers ask for.",
    oneLiner: "SOC 2 is an attestation report, issued by an independent CPA firm under AICPA standards, on how well a service organization's controls meet the Trust Services Criteria: security, availability, processing integrity, confidentiality and privacy.",
    beginner: `<p>When a company buys a SaaS product, its security team asks, "how do we know you protect our data?" A SOC 2 report is the standard answer. An independent auditor has examined the vendor's controls and written an opinion.</p>
<p>It isn't a pass/fail certificate. It's a report the customer reads, including any exceptions the auditor found.</p>`,
    why: `<ul><li>It's often a sales requirement for B2B software.</li><li>Unlike FedRAMP, SOC 2 doesn't prescribe exact controls or timelines. The company defines its own controls, and the auditor tests them against the criteria.</li></ul>`,
    deeper: `<p>The Trust Services Criteria (2017, with points of focus revised in 2022) are organized around the COSO framework. <strong>Security</strong>, the "Common Criteria" CC1–CC9, is mandatory; the other four categories are optional.</p>
<p>Relevant criteria for vulnerability work:</p>
<ul><li><strong>CC7.1</strong>: detect configuration changes and new vulnerabilities.</li><li><strong>CC3.2</strong>: identify and analyze risk.</li><li><strong>CC4.1</strong> and <strong>CC4.2</strong>: monitor controls and communicate deficiencies.</li><li><strong>CC6.8</strong>: prevent or detect malicious software.</li></ul>
<p><strong>Type I</strong> reports on the design of controls at a point in time. <strong>Type II</strong> reports on whether they <em>operated effectively</em> over a period, typically 3–12 months. Type II is what customers usually want, and it's where continuous evidence matters most.</p>`,
    terms: [["Attestation", "An independent opinion, here by a licensed CPA firm."], ["TSC", "Trust Services Criteria, the yardstick for SOC 2."], ["Type I / Type II", "Design at a point in time vs operating effectiveness over a period."], ["Exception", "A test where a control didn't work as described."], ["Bridge letter", "Covers the gap between report periods."]],
    complyd: `<p>The checks map to CC7.1, CC3.2, CC4.1, CC4.2 and CC6.8. Because SOC 2 has no fixed deadlines, complyd offers a "SOC 2 typical" policy preset with common internal timelines. The point is to prove you follow <em>your own</em> policy every day of the audit period.</p>`,
    intern: `<ul><li>Explain how SOC 2 differs from ISO 27001 (a report vs a certification) and from FedRAMP (self-defined controls vs prescribed ones).</li><li>Understand "population and sample". Auditors sample, say, 25 vulnerabilities from the period and check each one was fixed per policy. Automation makes every item pass, not just the sample.</li><li>Know that an exception isn't a failure of the whole report, but it must be explained.</li></ul>`,
    tryIt: `<p>Ask: "if an auditor picked any finding from the last 6 months, could we show discovery date, deadline, fix date and who approved any exception?" That's what complyd's evidence pack answers.</p>`,
    links: [["AICPA SOC 2 overview", "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2"], ["2017 Trust Services Criteria (rev. 2022)", "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022"]],
  },
  {
    slug: "iso-27001",
    title: "ISO 27001",
    full: "ISO/IEC 27001:2022",
    tagline: "The international standard for running an information security management system.",
    oneLiner: "ISO/IEC 27001 specifies requirements for an Information Security Management System (ISMS). Organizations are certified against it by accredited bodies, and its Annex A lists 93 reference controls.",
    beginner: `<p>ISO 27001 is less about a single safeguard and more about running security as a <em>managed system</em>: know your risks, choose controls, check they work, and keep improving.</p>
<p>Companies get <strong>certified</strong> by an accredited auditor, and the certificate is recognized worldwide, which matters for global vendors.</p>`,
    why: `<ul><li>It's the most widely recognized security certification internationally, and is common in Europe and Asia.</li><li>It forces a risk-based approach: every control choice traces back to a risk assessment and treatment decision.</li></ul>`,
    deeper: `<p>The standard has <strong>clauses 4–10</strong> (the mandatory ISMS: context, leadership, planning, support, operation, performance evaluation, improvement) and <strong>Annex A</strong>. In the 2022 version, Annex A has 93 controls in four themes: Organizational (37), People (8), Physical (14) and Technological (34).</p>
<p>Relevant controls here:</p>
<ul><li><strong>A.8.8</strong>: management of technical vulnerabilities.</li><li><strong>A.5.7</strong>: threat intelligence.</li><li><strong>A.5.9</strong>: inventory of assets.</li><li><strong>A.8.7</strong>: protection against malware.</li><li><strong>A.5.21</strong>: ICT supply-chain security.</li></ul>
<p>The <strong>Statement of Applicability (SoA)</strong> lists every Annex A control, whether it applies, and why. Certification runs on a 3-year cycle with yearly surveillance audits. ISO 27002 gives implementation guidance for each control.</p>`,
    terms: [["ISMS", "Information Security Management System: policies, processes and people managing security risk."], ["Annex A", "The reference list of 93 controls."], ["SoA", "Statement of Applicability."], ["Risk treatment", "Deciding to mitigate, accept, transfer or avoid a risk."], ["Nonconformity", "An audit finding where a requirement isn't met."]],
    complyd: `<p>The ISO tab maps checks to A.8.8, A.5.7, A.5.9, A.8.7 and A.5.21, and notes that certification also needs the clause 4–10 management system, which no scanner provides.</p>`,
    intern: `<ul><li>Explain the difference between clauses (mandatory) and Annex A (reference controls selected by risk).</li><li>Explain what an SoA is and why every exclusion needs a justification.</li><li>Map ISO controls to NIST ones. A.8.8 roughly corresponds to RA-5 plus SI-2.</li><li>Know the 2013→2022 change: 114 controls consolidated to 93, with new ones like threat intelligence (A.5.7).</li></ul>`,
    tryIt: `<p>Pick A.8.8 and list three pieces of evidence an auditor would want: a vulnerability policy, scan results with dates, and remediation records. Then see which of these complyd produces.</p>`,
    links: [["ISO/IEC 27001 (ISO)", "https://www.iso.org/standard/27001"], ["ISO/IEC 27002 guidance", "https://www.iso.org/standard/75652.html"]],
  },
  {
    slug: "remediation-deadlines",
    title: "30/90/180-day deadlines",
    full: "Remediation timelines (SLAs)",
    tagline: "How long you're allowed to leave a vulnerability unfixed.",
    oneLiner: "Remediation timelines set how many days a vulnerability may stay open based on its risk. The legacy FedRAMP continuous-monitoring timeframes are 30 days for High, 90 for Moderate and 180 for Low, counted from discovery.",
    beginner: `<p>Saying "we fix vulnerabilities" isn't enough. Auditors ask, "how fast, and can you prove it?" A remediation policy answers with numbers: critical issues within days, low ones within months.</p>
<p>Every finding then gets a <strong>due date</strong>, and the security posture becomes measurable: how many findings are overdue right now?</p>`,
    why: `<ul><li>NIST SI-2 requires installing security-relevant updates within an organization-defined time period, and SI-2(3) asks you to measure the time to remediate.</li><li>FedRAMP reviews overdue items every month during continuous monitoring.</li><li>Deadlines turn a vague backlog into a clear, auditable commitment.</li></ul>`,
    deeper: `<p><strong>When does the clock start?</strong> At discovery (when your scan first saw the issue), not when the CVE was published. If a finding disappears and reappears, the original discovery date should stand. Otherwise the clock could be reset on purpose.</p>
<p><strong>Risk mapping.</strong> FedRAMP rates risk as High, Moderate or Low; CVSS "critical" is treated as High (30 days). Known-exploited (KEV) issues usually get a stricter rule, such as 14 days.</p>
<p><strong>Exceptions.</strong> Sometimes you can't meet a deadline: there's no patch, it's a false positive, or a business dependency gets in the way. Mature programs record a formal exception with a justification, an approver who isn't the requester, and an expiry. In FedRAMP these are deviation requests approved by the Authorizing Official.</p>
<p><strong>Metrics.</strong> Mean time to remediate (MTTR) per severity, and the percentage fixed on time.</p>`,
    terms: [["SLA", "Service-level agreement: here, the allowed days to fix."], ["Discovery date", "When the finding was first detected; the clock's start."], ["Overdue", "Open past its due date: a control failure."], ["MTTR", "Mean time to remediate."], ["Separation of duties", "The requester can't approve their own exception."]],
    complyd: `<p>Every finding gets <code>due_at = first_seen + timeline</code>. The clock survives version bumps and alias changes. Findings close only after a <em>complete</em> rescan stops seeing them, which records closure evidence. Exceptions are checked against policy (minimum 20-character justification, distinct approver, maximum 90 days, no risk acceptance for KEV or malicious packages).</p>`,
    intern: `<ul><li>Explain discovery date versus publish date, and why resetting the clock is a red flag.</li><li>Define overdue, due soon and on track, and explain how you'd report each to executives versus engineers.</li><li>Explain how you'd automate SI-2(3) evidence: per-finding timestamps plus MTTR trends.</li><li>Know that newer FedRAMP rules move toward exploitability- and reachability-based windows, so always cite the version.</li></ul>`,
    tryIt: `<p>On the dashboard, open Findings, filter by deadline "overdue", and open one to see its discovery date, deadline basis and controls.</p>`,
    links: [["NIST SI-2 (Flaw Remediation)", "https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=SI-2"], ["FedRAMP ConMon resources", "https://www.fedramp.gov/"]],
  },
  {
    slug: "poam",
    title: "POA&M",
    full: "Plan of Action and Milestones",
    tagline: "The to-do list of security weaknesses that auditors actually read.",
    oneLiner: "A POA&M is a formal record of every known security weakness in a system and the plan to fix it: who, how, and by when. It's required by NIST CA-5 and submitted monthly to FedRAMP.",
    beginner: `<p>No system is perfect. A POA&amp;M (pronounced "poe-am") is how you show you <em>know</em> about your weaknesses and have a credible plan for each. It's essentially a structured spreadsheet: one row per weakness.</p>`,
    why: `<ul><li>NIST <strong>CA-5</strong> requires one, and FedRAMP requires monthly updates using its template.</li><li>It turns scanner output into accountable work, with an owner, a plan, milestones and dates.</li><li>Leadership and authorizing officials use it to decide whether the remaining risk is acceptable.</li></ul>`,
    deeper: `<p>Typical columns (from the FedRAMP template):</p>
<ul><li>POA&amp;M ID</li><li>Controls</li><li>Weakness Name and Description</li><li>Detector Source and Source Identifier (e.g. the CVE)</li><li>Asset Identifier</li><li>Point of Contact</li><li>Overall Remediation Plan</li><li>Original Detection Date</li><li>Scheduled Completion Date</li><li>Planned Milestones</li><li>Vendor Dependency</li><li>Original and Adjusted Risk Rating</li><li>Risk Adjustment, False Positive, Operational Requirement and Deviation Rationale</li><li>BOD 22-01 tracking</li></ul>
<p>Items move to a "closed" list once remediation is verified. An item with a vendor dependency (no patch yet) stays open with regular vendor check-ins.</p>
<p>Spreadsheets bring their own risk: a cell starting with <code>=</code> can run as a formula (CSV injection). Generated POA&amp;Ms should neutralize such values.</p>`,
    terms: [["Weakness", "Any vulnerability or control deficiency being tracked."], ["Milestone", "An intermediate step with a date."], ["Vendor dependency", "The fix depends on a third party releasing a patch."], ["Operational requirement", "A risk that's accepted because fixing it would break the mission; it stays open."], ["CA-5", "The NIST control requiring a POA&amp;M."]],
    complyd: `<p>The Reports page exports a POA&amp;M-style CSV with one row per open finding, with the column names above (a documented subset, not the official template). Rows include controls, discovery date, scheduled completion (the deadline), milestones, vendor dependency when no fix exists, and exception details. Cells are formula-injection safe.</p>`,
    intern: `<ul><li>Know the core columns and why "Original Detection Date" must never change.</li><li>Explain the deviation types: risk adjustment, false positive and operational requirement.</li><li>Be ready to automate the dull parts: create rows from scans, close them on verified rescans, and flag items past their scheduled completion.</li><li>Keep the audience in mind. Executives read counts and aging; assessors read individual rows.</li></ul>`,
    tryIt: `<p>Download the POA&amp;M from the community fleet's Reports tab and open it in a spreadsheet. Sort by Scheduled Completion Date.</p>`,
    links: [["NIST CA-5", "https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=CA-5"], ["FedRAMP documents & templates", "https://www.fedramp.gov/"]],
  },
  {
    slug: "ed25519-evidence",
    title: "Ed25519 evidence",
    full: "Digitally signed evidence packs",
    tagline: "Proof that compliance evidence wasn't edited after it was generated.",
    oneLiner: "complyd signs each evidence pack with Ed25519, a modern digital-signature algorithm, so anyone with the public key can verify the file came from the system unmodified.",
    beginner: `<p>Compliance evidence is often a screenshot or a spreadsheet, and both are easy to edit. A <strong>digital signature</strong> fixes that. The system signs the file with a private key; anyone can check it with the matching public key. Change one character and the check fails.</p>
<p>Signing is not encryption. The file stays readable; the signature only proves <em>integrity</em> (unchanged) and <em>origin</em> (who signed it).</p>`,
    why: `<ul><li>Auditors care about evidence integrity. "Was this edited before you sent it?" A signature answers that mathematically.</li><li>Signed snapshots create a tamper-evident trail. A pack from last month can be re-verified a year later.</li></ul>`,
    deeper: `<p><strong>Ed25519</strong> is EdDSA over Curve25519, defined in RFC 8032. It has 32-byte keys and 64-byte signatures, and it's fast and deterministic (no random number needed at signing time, which removes a classic implementation bug). NIST approved EdDSA in FIPS 186-5 (2023), which matters for federal use.</p>
<p><strong>The canonicalization problem:</strong> JSON can be written with keys in any order and any whitespace, and every variant would produce a different signature. So the data is first converted to a single canonical form: sorted keys, no whitespace, following RFC 8785 (JSON Canonicalization Scheme). Then it's signed.</p>
<p><strong>Limits:</strong> a valid signature proves the server produced the file unchanged, not that its contents are <em>true</em>. Garbage in still means signed garbage out. Verifiers should also get the public key through a trusted channel, not from the same place as the file.</p>`,
    terms: [["Private key", "Secret; used to sign. Never leaves the server."], ["Public key", "Shared freely; used to verify."], ["Integrity", "Assurance data hasn't been altered."], ["Canonical JSON", "One agreed byte-for-byte form of a JSON document (RFC 8785)."], ["Key ID", "A short fingerprint identifying which key signed."]],
    complyd: `<p>Download an evidence pack from Reports. It contains check results, control status, findings with deadlines and fix-time metrics. A <code>signature</code> block holds the algorithm, key ID, payload SHA-256 and the signature. Upload it back on the Reports page, or run <code>POST /api/reports/verify</code>, to verify. Edit any value and verification fails.</p>`,
    intern: `<ul><li>Explain signing versus encryption versus hashing.</li><li>Explain why canonicalization is required before signing JSON.</li><li>State what a signature does and doesn't prove.</li><li>Know key-management basics: where the private key lives (a secrets store or KMS), rotation, and publishing the public key.</li><li>Connect it to GRC: integrity of evidence supports audit reliability and can feed controls like AU-9 and SI-7. Be careful not to overclaim.</li></ul>`,
    tryIt: `<pre>curl -s https://complyd-ded.vercel.app/api/reports/public-key</pre>`,
    links: [["RFC 8032 (EdDSA)", "https://www.rfc-editor.org/rfc/rfc8032"], ["RFC 8785 (JSON Canonicalization)", "https://www.rfc-editor.org/rfc/rfc8785"], ["FIPS 186-5", "https://csrc.nist.gov/pubs/fips/186-5/final"]],
  },
];
