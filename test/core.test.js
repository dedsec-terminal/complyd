import { test } from "node:test";
import assert from "node:assert/strict";
import { compareVersions } from "../core/version.js";
import { scoreCvss3, roundUp, severityFromScore } from "../core/cvss.js";
import { rangeAffects, isAffected, fixedVersionFor, groupAliases, summarizeGroup, severityOf, isMalicious } from "../core/osv.js";
import { parsePackageLock, parsePackageJson, parseRequirements, parseTomlPackageLock, parseGoMod, parsePom, parseProject } from "../core/manifests.js";
import { resolvePolicy, dueDate, slaStatus, checkExceptionRequest, evaluateGate } from "../core/policy.js";
import { canonicalize, csvCell, toPoamCsv, purl, toSarif } from "../core/reports.js";
import { loadSigningKey, signPack, verifyPack, publicKeyPem } from "../core/evidence.js";

const lt = (a, b) => assert.equal(compareVersions(a, b), -1, `${a} < ${b}`);

test("version ordering: semver", () => {
  lt("1.2.3", "1.2.10");
  lt("1.0.0-beta.2", "1.0.0-beta.11");
  lt("1.0.0-rc.1", "1.0.0");
  lt("4.17.20", "4.17.21");
  assert.equal(compareVersions("v1.9.0", "1.9.0"), 0);
  assert.equal(compareVersions("1.0", "1.0.0"), 0);
});

test("version ordering: PEP 440", () => {
  lt("1.0.dev1", "1.0a1");
  lt("1.0a1", "1.0b2");
  lt("1.0b2", "1.0rc1");
  lt("1.0rc1", "1.0");
  lt("1.0", "1.0.post1");
  lt("2.0", "1!1.0");
  assert.equal(compareVersions("1.0+local.7", "1.0"), 0);
});

test("version ordering: Maven and Go pseudo-versions", () => {
  lt("2.0-beta9", "2.14.1");
  lt("2.14.1", "2.15.0");
  lt("1.0-SNAPSHOT", "1.0");
  assert.equal(compareVersions("5.3.18.RELEASE", "5.3.18"), 0);
  lt("0.0.0-20200101000000-abcdef", "0.0.0-20210101000000-abcdef");
  lt("0.0.0-20210101000000-abcdef", "0.1.0");
});

test("CVSS 3.1 base scores match the FIRST calculator", () => {
  assert.equal(scoreCvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(scoreCvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(scoreCvss3("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"), 7.2);
  assert.equal(scoreCvss3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"), 5.9);
  assert.equal(scoreCvss3("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N"), 0);
  assert.equal(scoreCvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"), 5.4);
  assert.equal(scoreCvss3("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), null);
  assert.equal(roundUp(4.02), 4.1);
  assert.equal(roundUp(4.00000000001), 4);
  assert.equal(severityFromScore(9.0), "critical");
  assert.equal(severityFromScore(6.9), "medium");
});

test("OSV range semantics", () => {
  const ev = [{ introduced: "0" }, { fixed: "4.17.21" }];
  assert.equal(rangeAffects("4.17.20", ev), true);
  assert.equal(rangeAffects("4.17.21", ev), false);
  const la = [{ introduced: "1.0.0" }, { last_affected: "1.2.0" }];
  assert.equal(rangeAffects("1.2.0", la), true);
  assert.equal(rangeAffects("1.2.1", la), false);
  assert.equal(rangeAffects("0.9.0", la), false);
  const multi = [{ fixed: "2.15.0" }, { introduced: "2.0-beta9" }, { introduced: "2.13.0" }, { fixed: "2.12.2" }];
  // unsorted input: introduced 2.0-beta9 -> fixed 2.12.2, introduced 2.13.0 -> fixed 2.15.0
  assert.equal(rangeAffects("2.12.1", multi), true);
  assert.equal(rangeAffects("2.12.5", multi), false);
  assert.equal(rangeAffects("2.14.1", multi), true);
});

const LOG4J = {
  id: "GHSA-jfh8-c2jp-5v3q",
  aliases: ["CVE-2021-44228"],
  summary: "Remote code injection in Log4j",
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
  affected: [
    {
      package: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core" },
      ranges: [
        { type: "ECOSYSTEM", events: [{ introduced: "2.13.0" }, { fixed: "2.15.0" }] },
        { type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.3.1" }] },
        { type: "ECOSYSTEM", events: [{ introduced: "2.4" }, { fixed: "2.12.2" }] },
      ],
    },
  ],
};

test("advisory matching, fix selection and severity", () => {
  const pkg = { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" };
  assert.equal(isAffected(LOG4J, pkg), true);
  assert.equal(isAffected(LOG4J, { ...pkg, version: "2.17.1" }), false);
  assert.equal(fixedVersionFor(LOG4J, pkg), "2.15.0");
  assert.equal(fixedVersionFor(LOG4J, { ...pkg, version: "2.10.0" }), "2.12.2");
  assert.deepEqual(severityOf(LOG4J, pkg), { level: "critical", score: 10, vector: LOG4J.severity[0].score, source: "cvss_v3" });
  const pypi = { id: "PYSEC-1", aliases: [], affected: [{ package: { ecosystem: "PyPI", name: "PyYAML" }, versions: ["5.3.1"] }] };
  assert.equal(isAffected(pypi, { ecosystem: "PyPI", name: "pyyaml", version: "5.3.1" }), true);
  assert.equal(severityOf({ id: "X", database_specific: { severity: "MODERATE" } }).level, "medium");
  assert.equal(isMalicious({ id: "MAL-2024-1" }), true);
  assert.equal(isMalicious({ id: "GHSA-x", summary: "Embedded malware in ua-parser-js" }), true);
});

test("alias groups collapse GHSA/PYSEC/CVE duplicates", () => {
  const recs = [
    { id: "GHSA-a", aliases: ["CVE-1"], database_specific: { severity: "HIGH" }, affected: [] },
    { id: "PYSEC-b", aliases: ["CVE-1", "GHSA-a"], affected: [] },
    { id: "GHSA-c", aliases: ["CVE-2"], affected: [] },
  ];
  const groups = groupAliases(recs);
  assert.equal(groups.length, 2);
  const s = summarizeGroup(groups.find((g) => g.length === 2), { ecosystem: "PyPI", name: "x", version: "1" });
  assert.equal(s.advisory_id, "GHSA-a");
  assert.equal(s.display_id, "CVE-1");
  assert.equal(s.severity, "high");
});

test("manifest parsers", () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { lodash: "^4.17.20" }, devDependencies: { jest: "^29" } },
      "node_modules/lodash": { version: "4.17.20" },
      "node_modules/jest": { version: "29.0.0", dev: true },
      "node_modules/a/node_modules/@scope/b": { version: "1.0.0" },
    },
  });
  const pkgs = parsePackageLock(lock);
  assert.deepEqual(pkgs.map((p) => `${p.name}@${p.version}:${p.direct}:${p.dev}`), ["@scope/b@1.0.0:false:false", "jest@29.0.0:true:true", "lodash@4.17.20:true:false"]);

  const pj = parsePackageJson(JSON.stringify({ dependencies: { axios: "0.21.1", x: "^1.2.0", y: "file:../y", z: "npm:real@2.0.0" } }));
  assert.deepEqual(pj.map((p) => `${p.name}@${p.version}:${p.resolved}`), ["axios@0.21.1:true", "real@2.0.0:true", "x@1.2.0:false"]);

  const req = parseRequirements("requests==2.27.0 \\\n  --hash=sha256:abc\nflask>=1.1 ; python_version>'3'\n# c\n-r base.txt\nurllib3[socks]===1.26.4\n");
  assert.deepEqual(req.map((p) => `${p.name}@${p.version}:${p.resolved}`), ["flask@1.1:false", "requests@2.27.0:true", "urllib3@1.26.4:true"]);

  const poetry = parseTomlPackageLock('[[package]]\nname = "jinja2"\nversion = "2.11.2"\n\n[package.dependencies]\nmarkupsafe = ">=0.23"\n\n[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n', "poetry.lock");
  assert.deepEqual(poetry.map((p) => `${p.name}@${p.version}:${p.dev}`), ["jinja2@2.11.2:false", "pytest@7.0.0:true"]);

  const gomod = parseGoMod("module x\n\ngo 1.21\n\nrequire golang.org/x/net v0.7.0\nrequire (\n\tgithub.com/gin-gonic/gin v1.7.0\n\tgolang.org/x/text v0.3.7 // indirect\n)\n");
  assert.deepEqual(gomod.map((p) => `${p.name}@${p.version}:${p.direct}`), ["github.com/gin-gonic/gin@1.7.0:true", "golang.org/x/net@0.7.0:true", "golang.org/x/text@0.3.7:false"]);

  const pom = `<project><version>1.0</version><properties><log4j.version>2.14.1</log4j.version></properties>
    <dependencyManagement><dependencies><dependency><groupId>m</groupId><artifactId>managed</artifactId><version>9</version></dependency></dependencies></dependencyManagement>
    <dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
    <dependency><groupId>x</groupId><artifactId>noversion</artifactId></dependency></dependencies></project>`;
  assert.deepEqual(parsePom(pom).map((p) => `${p.name}@${p.version}:${p.dev}`), ["junit:junit@4.12:true", "org.apache.logging.log4j:log4j-core@2.14.1:false"]);

  const proj = parseProject({ "package.json": JSON.stringify({ dependencies: { lodash: "^4" } }), "package-lock.json": lock });
  assert.equal(proj.packages.find((p) => p.name === "lodash").version, "4.17.20");
  assert.deepEqual(proj.ecosystems, ["npm"]);
});

test("policy timelines, KEV clock and exceptions", () => {
  const p = resolvePolicy("fedramp-legacy");
  const f = { severity: "medium", first_seen: "2026-01-01T00:00:00Z", status: "open" };
  assert.equal(dueDate(f, p).due_at.slice(0, 10), "2026-04-01");
  const kev = { ...f, severity: "critical", kev: { due_date: "2021-12-24" } };
  assert.equal(dueDate(kev, p).due_at.slice(0, 10), "2026-01-15");
  assert.equal(dueDate(kev, resolvePolicy({ kev: { use_catalog_due_date: true } })).basis, "CISA KEV catalog due date");
  assert.equal(slaStatus(f, p, Date.parse("2026-03-28T00:00:00Z")).state, "due_soon");
  assert.equal(slaStatus(f, p, Date.parse("2026-05-01T00:00:00Z")).state, "overdue");
  assert.equal(slaStatus({ ...f, status: "resolved", resolved_at: "2026-02-01T00:00:00Z" }, p).state, "met");

  const req = { type: "risk_acceptance", justification: "Not reachable: library only used in offline build tooling.", requested_by: "a", approved_by: "a", days: 120 };
  const reasons = checkExceptionRequest({ kev: {} }, req, p);
  assert.ok(reasons.some((r) => r.includes("separation of duties")));
  assert.ok(reasons.some((r) => r.includes("1-90")));
  assert.ok(reasons.some((r) => r.includes("KEV")));
  assert.deepEqual(checkExceptionRequest({}, { ...req, approved_by: "b", days: 30 }, p), []);
  assert.throws(() => resolvePolicy({ timelines: { low: -1 } }));
});

test("gate respects exceptions but not operational requirements", () => {
  const p = resolvePolicy("fedramp-legacy");
  const base = { id: "f1", display_id: "CVE-1", status: "open", severity: "critical", first_seen: new Date().toISOString(), package: { name: "x", version: "1" } };
  assert.equal(evaluateGate([base], p).pass, false);
  const accepted = { ...base, exception: { type: "risk_acceptance", approved_by: "b", expires_at: new Date(Date.now() + 86400000).toISOString() } };
  assert.equal(evaluateGate([accepted], p).pass, true);
  const op = { ...accepted, exception: { ...accepted.exception, type: "operational_requirement" } };
  assert.equal(evaluateGate([op], p).pass, false);
});

test("reports: canonical JSON, CSV injection, purl, SARIF", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, { d: "x", c: 2 }] }), '{"a":[true,null,{"c":2,"d":"x"}],"b":1}');
  assert.equal(csvCell("=HYPERLINK(1)"), `"'=HYPERLINK(1)"`);
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(purl({ ecosystem: "npm", name: "@babel/core", version: "7.0.0" }), "pkg:npm/%40babel/core@7.0.0");
  assert.equal(purl({ ecosystem: "PyPI", name: "PyYAML", version: "5.3.1" }), "pkg:pypi/pyyaml@5.3.1");
  assert.equal(purl({ ecosystem: "Maven", name: "org.a:b", version: "1" }), "pkg:maven/org.a/b@1");
  const f = { id: "1", status: "open", advisory_id: "GHSA-x", display_id: "CVE-1", ids: ["CVE-1", "GHSA-x"], cves: ["CVE-1"], severity: "high", cvss_score: 7.5, summary: "s", url: "u", fixed_version: "2.0.0", first_seen: "2026-01-01", package: { ecosystem: "npm", name: "a", version: "1.0.0", manifest: "package-lock.json" }, sla: { due_at: "2026-01-31" }, controls: { "nist-800-53": ["RA-5", "SI-2"] } };
  const sarif = toSarif([f], { manifestLines: { "package-lock.json#a": 12 } });
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 12);
  assert.equal(sarif.runs[0].tool.driver.rules[0].properties["security-severity"], "7.5");
  const csv = toPoamCsv([f]);
  assert.ok(csv.includes('"RA-5, SI-2"'));
  assert.ok(csv.split("\r\n")[0].startsWith('"POA&M ID"'));
});

test("evidence signatures detect tampering", () => {
  const key = loadSigningKey();
  const pack = signPack({ schema: "complyd.evidence/v1", findings: [{ id: 1 }] }, key);
  assert.equal(verifyPack(pack, publicKeyPem(key.publicKey)).valid, true);
  const tampered = { ...pack, findings: [{ id: 2 }] };
  assert.equal(verifyPack(tampered, publicKeyPem(key.publicKey)).valid, false);
  const other = loadSigningKey();
  assert.equal(verifyPack(pack, publicKeyPem(other.publicKey)).valid, false);
});
