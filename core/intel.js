// Threat-intelligence enrichment: CISA Known Exploited Vulnerabilities and FIRST EPSS.
// Both are best-effort: failures leave findings un-enriched and are reported.

const KEV_URLS = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
];
const EPSS_URL = "https://api.first.org/data/v1/epss";

export async function fetchKev({ fetchImpl = fetch } = {}) {
  let lastError;
  for (const url of KEV_URLS) {
    try {
      const res = await fetchImpl(url, { headers: { "user-agent": "complyd" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const map = {};
      for (const v of json.vulnerabilities || []) {
        map[v.cveID] = {
          date_added: v.dateAdded,
          due_date: v.dueDate,
          name: v.vulnerabilityName,
          ransomware: v.knownRansomwareCampaignUse === "Known",
          required_action: v.requiredAction,
        };
      }
      return { catalog_version: json.catalogVersion, released: json.dateReleased, count: Object.keys(map).length, entries: map };
    } catch (e) {
      lastError = e;
    }
  }
  throw new Error(`KEV catalog unavailable: ${lastError?.message}`);
}

export async function fetchEpss(cves, { fetchImpl = fetch } = {}) {
  const out = {};
  const list = [...new Set(cves)].filter((c) => /^CVE-\d{4}-\d+$/.test(c));
  for (let i = 0; i < list.length; i += 50) {
    const chunk = list.slice(i, i + 50);
    const res = await fetchImpl(`${EPSS_URL}?cve=${chunk.join(",")}`, { headers: { "user-agent": "complyd" } });
    if (!res.ok) throw new Error(`EPSS HTTP ${res.status}`);
    const json = await res.json();
    for (const row of json.data || []) out[row.cve] = { score: Number(row.epss), percentile: Number(row.percentile), date: row.date };
  }
  return out;
}

/** Attach KEV / EPSS data to findings (by CVE alias). */
export function applyIntel(findings, { kev = {}, epss = {} } = {}) {
  return findings.map((f) => {
    const cves = f.cves || [];
    const kevHit = cves.map((c) => kev[c] && { cve: c, ...kev[c] }).find(Boolean) || null;
    const epssBest = cves.map((c) => epss[c] && { cve: c, ...epss[c] }).filter(Boolean).sort((a, b) => b.score - a.score)[0] || null;
    return { ...f, kev: kevHit, epss: epssBest };
  });
}
