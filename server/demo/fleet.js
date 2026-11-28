// Simulated demo fleet. Machines, projects and history are SIMULATED; package
// versions are real, and findings are computed from real OSV / CISA KEV / EPSS data.
// Each project lists inventory snapshots over time; replaying them through the real
// scan pipeline produces discovery dates, auto-resolutions and remediation metrics.

export const DEMO_MACHINES = [
  { id: "demo-ws-07", hostname: "dev-ws-07", os: "darwin", owner: "Payments team", heartbeat: "online" },
  { id: "demo-ml-02", hostname: "ml-research-02", os: "linux", owner: "Data science", heartbeat: "online" },
  { id: "demo-ci-01", hostname: "build-runner-01", os: "linux", owner: "Platform engineering", heartbeat: "online" },
  { id: "demo-lt-04", hostname: "laptop-intern-04", os: "win32", owner: "Docs team", heartbeat: "stale" },
];

const npm = (s) => s.map((x) => ({ ecosystem: "npm", spec: x }));
const py = (s) => s.map((x) => ({ ecosystem: "PyPI", spec: x }));
const go = (s) => s.map((x) => ({ ecosystem: "Go", spec: x }));
const mvn = (s) => s.map((x) => ({ ecosystem: "Maven", spec: x }));

export const DEMO_PROJECTS = [
  {
    id: "demo-payments-api",
    machine: "demo-ws-07",
    name: "payments-api",
    root: "/Users/dev/src/payments-api",
    manifests: ["package.json", "package-lock.json"],
    history: [
      {
        days_ago: 140,
        packages: npm(["express@4.17.1", "jsonwebtoken@8.5.1", "lodash@4.17.20", "axios@0.21.1", "minimist@1.2.5", "node-fetch@2.6.0", "moment@2.29.1", "qs@6.7.0", "ws@7.4.5", "semver@5.7.1", "dotenv@8.2.0"]),
      },
      {
        days_ago: 75,
        packages: npm(["express@4.17.1", "jsonwebtoken@8.5.1", "lodash@4.17.20", "axios@0.21.1", "minimist@1.2.8", "node-fetch@2.6.7", "moment@2.29.1", "qs@6.7.0", "ws@7.5.10", "semver@5.7.1", "dotenv@8.2.0"]),
      },
      {
        days_ago: 0.2,
        packages: npm(["express@4.17.1", "jsonwebtoken@9.0.0", "lodash@4.17.20", "axios@0.21.1", "minimist@1.2.8", "node-fetch@2.6.7", "moment@2.29.4", "qs@6.7.0", "ws@7.5.10", "semver@5.7.1", "dotenv@8.2.0"]),
      },
    ],
  },
  {
    id: "demo-web-portal",
    machine: "demo-ws-07",
    name: "web-portal",
    root: "/Users/dev/src/web-portal",
    manifests: ["package.json", "package-lock.json"],
    history: [
      { days_ago: 50, packages: npm(["next@12.1.0", "react@17.0.2", "postcss@8.3.0", "nanoid@3.1.20", "follow-redirects@1.14.7", "json5@1.0.1"]) },
      { days_ago: 0.2, packages: npm(["next@12.1.0", "react@17.0.2", "postcss@8.4.31", "nanoid@3.1.20", "follow-redirects@1.14.7", "json5@1.0.2"]) },
    ],
  },
  {
    id: "demo-fraud-model",
    machine: "demo-ml-02",
    name: "fraud-model",
    root: "/home/ds/fraud-model",
    manifests: ["requirements.txt"],
    history: [
      { days_ago: 120, packages: py(["requests@2.27.0", "urllib3@1.26.4", "PyYAML@5.3.1", "Jinja2@2.11.2", "numpy@1.21.0", "Flask@1.1.2", "Werkzeug@1.0.1"]) },
      { days_ago: 40, packages: py(["requests@2.27.0", "urllib3@1.26.4", "PyYAML@5.4", "Jinja2@2.11.2", "numpy@1.22.0", "Flask@1.1.2", "Werkzeug@1.0.1"]) },
      { days_ago: 0.2, packages: py(["requests@2.27.0", "urllib3@1.26.18", "PyYAML@5.4", "Jinja2@2.11.2", "numpy@1.22.0", "Flask@1.1.2", "Werkzeug@1.0.1"]) },
    ],
  },
  {
    id: "demo-data-pipeline",
    machine: "demo-ml-02",
    name: "data-pipeline",
    root: "/home/ds/data-pipeline",
    manifests: ["poetry.lock"],
    history: [{ days_ago: 12, packages: py(["sqlparse@0.4.3", "celery@5.2.1", "cryptography@41.0.0"]) }],
  },
  {
    id: "demo-ledger-service",
    machine: "demo-ci-01",
    name: "ledger-service",
    root: "/srv/ci/ledger-service",
    manifests: ["pom.xml"],
    history: [
      { days_ago: 25, packages: mvn(["org.apache.logging.log4j:log4j-core@2.14.1", "org.springframework:spring-beans@5.3.17", "org.apache.commons:commons-text@1.9"]) },
      { days_ago: 0.2, packages: mvn(["org.apache.logging.log4j:log4j-core@2.14.1", "org.springframework:spring-beans@5.3.17", "org.apache.commons:commons-text@1.9"]) },
    ],
  },
  {
    id: "demo-edge-proxy",
    machine: "demo-ci-01",
    name: "edge-proxy",
    root: "/srv/ci/edge-proxy",
    manifests: ["go.mod"],
    history: [{ days_ago: 18, packages: go(["golang.org/x/net@0.7.0", "github.com/gin-gonic/gin@1.7.0", "golang.org/x/crypto@0.30.0"]) }],
  },
  {
    id: "demo-internal-docs",
    machine: "demo-lt-04",
    name: "internal-docs",
    root: "C:\\Users\\intern\\docs-site",
    manifests: ["package.json", "package-lock.json"],
    history: [{ days_ago: 6, packages: npm(["ua-parser-js@0.7.29", "marked@4.0.9", "highlight.js@10.4.0"]) }],
  },
];

// A seeded exception lifecycle: requested by one person, approved by another, with expiry.
export const DEMO_EXCEPTIONS = [
  {
    project: "demo-web-portal",
    package: "nanoid",
    type: "risk_acceptance",
    justification: "nanoid is only used to generate client-side React keys; no security-sensitive IDs are derived from it. Upgrade scheduled with the Next.js 14 migration.",
    requested_by: "priya.n (web-portal owner)",
    approved_by: "m.chen (security lead)",
    days_ago: 20,
    days: 60,
  },
  {
    project: "demo-fraud-model",
    package: "Werkzeug",
    type: "false_positive",
    justification: "The affected Werkzeug debugger and multipart parser are not reachable: the service runs behind gunicorn with debug disabled and accepts only JSON bodies; confirmed by config review.",
    requested_by: "a.ruiz (data science)",
    approved_by: "m.chen (security lead)",
    days_ago: 30,
    days: 90,
  },
];

export function parseSpec(entry) {
  const at = entry.spec.lastIndexOf("@");
  return { ecosystem: entry.ecosystem, name: entry.spec.slice(0, at), version: entry.spec.slice(at + 1) };
}

export function allDemoPackages() {
  const out = new Map();
  for (const p of DEMO_PROJECTS) for (const h of p.history) for (const e of h.packages) {
    const pkg = parseSpec(e);
    out.set(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`, pkg);
  }
  return [...out.values()];
}
