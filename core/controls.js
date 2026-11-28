// Control catalog and the mapping from automated checks to framework controls.
//
// Honesty rules applied throughout:
//  * Each mapping states the slice of the control complyd evidences (`scope`).
//    Nothing here makes a system compliant; controls still need policy, process and
//    manual evidence (listed in `manual`).
//  * Coverage is reported as automated-check results with explicit denominators,
//    never as a framework "compliance %".
// NIST text is paraphrased from SP 800-53 Rev. 5 (public domain). SOC 2 and ISO
// descriptions are paraphrased, not quoted.

export const FRAMEWORKS = [
  {
    id: "nist-800-53",
    name: "NIST SP 800-53 Rev. 5",
    short: "NIST 800-53",
    note: "Catalog controls and enhancements; baseline selection is the system owner's decision.",
  },
  {
    id: "fedramp",
    name: "FedRAMP Rev. 5 Moderate",
    short: "FedRAMP",
    note: "Moderate baseline controls with legacy ConMon remediation parameters (30/90/180 days). FedRAMP's newer VDR rules are not implemented.",
  },
  {
    id: "soc2",
    name: "SOC 2 Trust Services Criteria (2017, rev. 2022)",
    short: "SOC 2",
    note: "Common Criteria only. SOC 2 is attested by a CPA firm; complyd supplies supporting evidence.",
  },
  {
    id: "iso27001",
    name: "ISO/IEC 27001:2022 Annex A",
    short: "ISO 27001",
    note: "Annex A controls; certification also requires the ISMS clauses 4-10.",
  },
];

export const CONTROLS = {
  "nist-800-53": {
    "RA-5": { title: "Vulnerability Monitoring and Scanning", manual: "OS, network, container and web-application scanning; scan-tool privileges; information sharing." },
    "RA-5(2)": { title: "Update Vulnerabilities to Be Scanned", manual: "Update cadence for other scanners in the boundary." },
    "SI-2": { title: "Flaw Remediation", manual: "Testing of updates before installation; firmware and OS patching." },
    "SI-2(3)": { title: "Time to Remediate Flaws and Benchmarks", manual: "Organization-defined benchmarks approved by leadership." },
    "SI-3": { title: "Malicious Code Protection", manual: "Endpoint/AV/EDR protection at entry and exit points; complyd only screens dependencies against known-malicious advisories." },
    "SI-5": { title: "Security Alerts, Advisories, and Directives", manual: "Dissemination of alerts to personnel; directives beyond KEV." },
    "CM-8": { title: "System Component Inventory", manual: "Hardware/OS inventory and reconciliation against an authoritative asset list." },
    "CM-8(2)": { title: "Automated Maintenance", manual: "Completeness against the authorization boundary." },
    "CA-5": { title: "Plan of Action and Milestones", manual: "AO review and monthly submission; milestone change history." },
    "CA-7": { title: "Continuous Monitoring", manual: "Monitoring strategy, metrics, frequencies and reporting to officials." },
    "RA-7": { title: "Risk Response", manual: "Organizational risk tolerance and governance of risk decisions." },
    "AU-3": { title: "Content of Audit Records", manual: "Audit records for the rest of the system boundary." },
    "AU-12": { title: "Audit Record Generation", manual: "Event selection across all system components." },
  },
  fedramp: {
    "RA-5": { title: "Vulnerability Monitoring and Scanning", manual: "Monthly authenticated OS/infrastructure, web-app and database scans; 3PAO assessment." },
    "RA-5(2)": { title: "Update Vulnerabilities to Be Scanned", manual: "Scanner signature updates prior to each scan." },
    "SI-2": { title: "Flaw Remediation", manual: "Remediation of non-dependency findings within ConMon timeframes." },
    "SI-3": { title: "Malicious Code Protection", manual: "Endpoint malicious code protection mechanisms." },
    "SI-5": { title: "Security Alerts, Advisories, and Directives", manual: "Receipt and dissemination of US-CERT/CISA alerts." },
    "CM-8": { title: "System Component Inventory", manual: "Integrated inventory workbook submitted monthly." },
    "CA-5": { title: "Plan of Action and Milestones", manual: "Monthly POA&M submission using the official template; deviation requests approved by the AO." },
    "CA-7": { title: "Continuous Monitoring", manual: "ConMon deliverables and annual assessment." },
    "RA-7": { title: "Risk Response", manual: "Deviation requests (risk adjustments, false positives, operational requirements) approved by the AO." },
    "AU-12": { title: "Audit Record Generation", manual: "Event logging across the boundary." },
  },
  soc2: {
    "CC3.2": { title: "Risk identification and analysis", manual: "Entity-level risk assessment covering fraud, change and vendors." },
    "CC4.1": { title: "Ongoing and separate evaluations", manual: "Internal audit or management evaluations of other controls." },
    "CC4.2": { title: "Communication of control deficiencies", manual: "Escalation to senior management and the board." },
    "CC6.8": { title: "Prevention of unauthorized or malicious software", manual: "Endpoint controls and software installation restrictions." },
    "CC7.1": { title: "Detection of configuration changes and new vulnerabilities", manual: "Infrastructure configuration monitoring and non-dependency scanning." },
  },
  iso27001: {
    "A.5.7": { title: "Threat intelligence", manual: "Strategic and tactical threat intelligence beyond vulnerability feeds." },
    "A.5.9": { title: "Inventory of information and other associated assets", manual: "Information assets, owners and non-software assets." },
    "A.5.21": { title: "Managing information security in the ICT supply chain", manual: "Supplier agreements and acquisition processes." },
    "A.8.7": { title: "Protection against malware", manual: "Endpoint anti-malware, user awareness." },
    "A.8.8": { title: "Management of technical vulnerabilities", manual: "Roles, asset coverage beyond dependencies, patch testing." },
    "A.8.15": { title: "Logging", manual: "Log protection and review across systems." },
  },
};

// Automated checks -> controls. `scope` describes what the check evidences for that control.
export const CHECKS = [
  {
    id: "inventory-current",
    title: "Dependency inventory is current",
    description: "Every reporting project delivered an inventory snapshot within the policy window.",
    maps: [
      { fw: "nist-800-53", controls: ["CM-8", "CM-8(2)"], scope: "Software-dependency inventory of enrolled hosts only." },
      { fw: "fedramp", controls: ["CM-8"], scope: "Software-dependency slice of the inventory workbook." },
      { fw: "iso27001", controls: ["A.5.9"], scope: "Software components of enrolled projects." },
    ],
  },
  {
    id: "advisory-feed-fresh",
    title: "Advisory data is up to date",
    description: "OSV and CISA KEV data used for matching is newer than the policy maximum age.",
    maps: [
      { fw: "nist-800-53", controls: ["RA-5(2)", "SI-5"], scope: "Receipt of OSV advisories and the KEV catalog (no dissemination)." },
      { fw: "fedramp", controls: ["RA-5(2)", "SI-5"], scope: "Advisory freshness for dependency scanning." },
      { fw: "soc2", controls: ["CC7.1"], scope: "Timely awareness of newly disclosed dependency vulnerabilities." },
      { fw: "iso27001", controls: ["A.5.7"], scope: "Vulnerability intelligence feeds." },
    ],
  },
  {
    id: "scan-complete",
    title: "Scans completed successfully",
    description: "Each project's latest scan finished without advisory lookup errors.",
    maps: [
      { fw: "nist-800-53", controls: ["RA-5", "CA-7"], scope: "Dependency (SCA) scanning only; not OS, network or web-app scanning." },
      { fw: "fedramp", controls: ["RA-5", "CA-7"], scope: "Dependency scanning only." },
      { fw: "soc2", controls: ["CC7.1", "CC4.1"], scope: "Ongoing automated evaluation of dependency risk." },
      { fw: "iso27001", controls: ["A.8.8"], scope: "Identification of dependency vulnerabilities." },
    ],
  },
  {
    id: "agents-reporting",
    title: "Monitoring agents are reporting",
    description: "Enrolled agents sent a heartbeat within the policy window. The denominator is enrolled agents, not the full asset population.",
    maps: [
      { fw: "nist-800-53", controls: ["CA-7"], scope: "Health signal for the monitoring tool itself." },
      { fw: "soc2", controls: ["CC4.1"], scope: "Evidence the automated monitoring is operating." },
    ],
  },
  {
    id: "remediation-timelines",
    title: "No findings past their remediation due date",
    description: "Open findings are remediated within the policy timelines measured from original discovery.",
    maps: [
      { fw: "nist-800-53", controls: ["SI-2", "SI-2(3)"], scope: "Per-finding discovery-to-remediation timing for dependencies." },
      { fw: "fedramp", controls: ["SI-2"], scope: "Legacy ConMon 30/90/180-day timeframes for dependency findings." },
      { fw: "soc2", controls: ["CC7.1"], scope: "Timely remediation of identified vulnerabilities." },
      { fw: "iso27001", controls: ["A.8.8"], scope: "Appropriate and timely measures for dependency vulnerabilities." },
    ],
  },
  {
    id: "gate-severity",
    title: "No open findings at gate severity",
    description: "No unexcepted findings at the severities the policy gate blocks.",
    maps: [
      { fw: "nist-800-53", controls: ["RA-5"], scope: "Remediation of high-impact dependency vulnerabilities (RA-5d)." },
      { fw: "fedramp", controls: ["RA-5"], scope: "High-risk dependency findings." },
      { fw: "soc2", controls: ["CC7.1"], scope: "Severity-based response to vulnerabilities." },
      { fw: "iso27001", controls: ["A.8.8"], scope: "Evaluation of exposure by severity." },
    ],
  },
  {
    id: "kev-exposure",
    title: "No known-exploited vulnerabilities open",
    description: "No open findings listed in the CISA Known Exploited Vulnerabilities catalog.",
    maps: [
      { fw: "nist-800-53", controls: ["SI-5", "RA-5"], scope: "Acting on the KEV directive feed for dependencies." },
      { fw: "fedramp", controls: ["SI-5", "RA-5"], scope: "KEV-listed dependency findings." },
      { fw: "soc2", controls: ["CC3.2"], scope: "Exploitation likelihood used in risk analysis." },
      { fw: "iso27001", controls: ["A.5.7", "A.8.8"], scope: "Threat-informed prioritization." },
    ],
  },
  {
    id: "malicious-packages",
    title: "No known-malicious packages",
    description: "No dependency matches a malicious-package advisory (OSV MAL- or malware advisories).",
    maps: [
      { fw: "nist-800-53", controls: ["SI-3"], scope: "Narrow: screening dependencies against known-malicious package advisories." },
      { fw: "fedramp", controls: ["SI-3"], scope: "Known-malicious dependency screening only." },
      { fw: "soc2", controls: ["CC6.8"], scope: "Detection of known-malicious third-party packages." },
      { fw: "iso27001", controls: ["A.8.7", "A.5.21"], scope: "Known-malicious open-source components." },
    ],
  },
  {
    id: "exceptions-governed",
    title: "Exceptions are justified, approved and unexpired",
    description: "Every active exception has a justification, a named approver distinct from the requester, and an expiry within policy limits.",
    maps: [
      { fw: "nist-800-53", controls: ["RA-7", "CA-5"], scope: "Recorded risk responses for dependency findings." },
      { fw: "fedramp", controls: ["RA-7", "CA-5"], scope: "Deviation-request records (AO approval still required)." },
      { fw: "soc2", controls: ["CC3.2"], scope: "Documented risk acceptance decisions." },
    ],
  },
  {
    id: "poam-complete",
    title: "Every open finding is tracked in the POA&M",
    description: "Open findings carry original detection date, scheduled completion date and milestones.",
    maps: [
      { fw: "nist-800-53", controls: ["CA-5"], scope: "POA&M-style records for dependency findings." },
      { fw: "fedramp", controls: ["CA-5"], scope: "POA&M-style export (subset of the legacy template columns)." },
      { fw: "soc2", controls: ["CC4.2"], scope: "Deficiencies communicated with owners and dates." },
    ],
  },
  {
    id: "audit-chain-intact",
    title: "Audit trail chain verifies",
    description: "Hash chain over audit events verifies end to end. Tamper-evident only; AU-9 protection is not claimed.",
    maps: [
      { fw: "nist-800-53", controls: ["AU-3", "AU-12"], scope: "Audit records for complyd's own security-relevant actions." },
      { fw: "fedramp", controls: ["AU-12"], scope: "complyd application events." },
      { fw: "iso27001", controls: ["A.8.15"], scope: "Application event logging with integrity verification." },
    ],
  },
];

/** Controls impacted by an individual finding (shown on the finding detail). */
export function controlsForFinding(f) {
  const out = {
    "nist-800-53": ["RA-5", "SI-2"],
    fedramp: ["RA-5", "SI-2"],
    soc2: ["CC7.1"],
    iso27001: ["A.8.8"],
  };
  if (f.kev) {
    out["nist-800-53"].push("SI-5");
    out.fedramp.push("SI-5");
    out.soc2.push("CC3.2");
    out.iso27001.push("A.5.7");
  }
  if (f.malicious) {
    out["nist-800-53"].push("SI-3");
    out.fedramp.push("SI-3");
    out.soc2.push("CC6.8");
    out.iso27001.push("A.8.7");
  }
  return out;
}
