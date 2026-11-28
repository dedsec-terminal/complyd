// Renders the concept and control guides into public/learn/.
import { mkdirSync, writeFileSync } from "node:fs";
import { CHECKS, CONTROLS, FRAMEWORKS, controlGuideUrl } from "../core/controls.js";
import { CONTROL_GUIDES } from "./control-guides.mjs";
import { TOPICS } from "./learn-content.mjs";

const esc = (s) => String(s).replace(/&(?!amp;|lt;|gt;|quot;)/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const CONTROL_INDEX = "/learn/controls/";
const CONTROL_SOURCES = {
  "nist-800-53": [
    ["NIST SP 800-53 Rev. 5 control catalog", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"],
    ["NIST SP 800-53A Rev. 5 assessment procedures", "https://csrc.nist.gov/pubs/sp/800/53/a/r5/final"],
  ],
  soc2: [["AICPA Trust Services Criteria and points of focus", "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022"]],
  iso27001: [
    ["ISO/IEC 27001:2022 requirements and Annex A", "https://www.iso.org/standard/27001"],
    ["ISO/IEC 27002:2022 implementation guidance", "https://www.iso.org/standard/75652.html"],
  ],
};
const controlFrameworks = FRAMEWORKS.filter((f) => f.id in CONTROL_GUIDES);

const head = (title, desc) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${esc(title)} · complyd learn</title>
  <meta name="description" content="${esc(desc)}">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=VT323&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="/styles.css">
</head>
<body>`;

const nav = (active) => `<header class="top">
  <nav class="bar">
    <a class="brand" href="/"><img src="/logo.svg" alt=""> complyd</a>
    <div class="links">
      <a href="/dashboard/">Dashboard</a>
      <a href="/learn/">Learn</a>
      <a href="https://github.com/dedsec-terminal/complyd" rel="noopener">GitHub</a>
    </div>
  </nav>
  <div class="ticker" aria-label="Topics">
    <a href="/learn/"${active === "" ? ' class="on"' : ""}>learn</a>
    <a href="${CONTROL_INDEX}"${active === "controls" ? ' class="on" aria-current="true"' : ""}>controls</a>
    ${TOPICS.map((t) => `<a href="/learn/${t.slug}/"${active === t.slug ? ' class="on"' : ""}>${esc(t.title)}</a>`).join("\n    ")}
  </div>
</header>`;

const foot = `<footer>
  <span>complyd learn · plain-language guides from beginner to GRC-intern level</span>
  <span><a href="/learn/">all topics</a> · <a href="/dashboard/f/community">live fleet</a></span>
</footer>
<script src="/fx.js" defer></script>
</body>
</html>
`;

function topicPage(t, i) {
  const prev = TOPICS[i - 1];
  const next = TOPICS[i + 1];
  return `${head(`${t.title}: ${t.full}`, t.oneLiner)}
${nav(t.slug)}
<main class="learn">
  <p class="crumb"><a href="/learn/">learn</a> / ${esc(t.title)}</p>
  <h1 class="title left">${esc(t.title)}</h1>
  <p class="full">${esc(t.full)}</p>
  <p class="lead">${esc(t.tagline)}</p>

  <div class="levels" aria-label="Reading path">
    <a href="#basics">01 · basics</a><a href="#why">02 · why it matters</a><a href="#deeper">03 · how it works</a><a href="#terms">04 · key terms</a><a href="#complyd">05 · in complyd</a><a href="#intern">06 · intern level</a>
  </div>

  <section class="block" id="basics">
    <div class="label">// level 1 · beginner</div>
    <h2>In one sentence</h2>
    <p class="one">${t.oneLiner}</p>
    ${t.beginner}
  </section>

  <section class="block" id="why">
    <div class="label">// level 1 · beginner</div>
    <h2>Why it matters</h2>
    ${t.why}
  </section>

  <section class="block" id="deeper">
    <div class="label">// level 2 · practitioner</div>
    <h2>How it works</h2>
    ${t.deeper}
  </section>

  <section class="block" id="terms">
    <div class="label">// vocabulary</div>
    <h2>Key terms</h2>
    <dl class="terms">${t.terms.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>
  </section>

  <section class="block" id="complyd">
    <div class="label">// see it live</div>
    <h2>How complyd uses it</h2>
    ${t.complyd}
    <p><a class="btn" href="/dashboard/f/community">open the live fleet</a></p>
  </section>

  <section class="block" id="intern">
    <div class="label">// level 3 · grc engineering intern</div>
    <h2>What you should be able to do</h2>
    ${t.intern}
    <h3>Try it</h3>
    ${t.tryIt}
  </section>

  <section class="block">
    <div class="label">// primary sources</div>
    <h2>Read the source</h2>
    <ul>${t.links.map(([label, href]) => `<li><a href="${href}" rel="noopener">${esc(label)}</a></li>`).join("")}</ul>
  </section>

  <nav class="pager" aria-label="More topics">
    ${prev ? `<a class="post" href="/learn/${prev.slug}/"><div><span class="label">← previous</span><h3>${esc(prev.title)}</h3></div></a>` : "<span></span>"}
    ${next ? `<a class="post" href="/learn/${next.slug}/"><div><span class="label">next →</span><h3>${esc(next.title)}</h3></div></a>` : "<span></span>"}
  </nav>
</main>
${foot}`;
}

function indexPage() {
  return `${head("Learn", "Plain-language guides to OSV, CISA KEV, EPSS, NIST 800-53, FedRAMP, SOC 2, ISO 27001, remediation deadlines, POA&M and signed evidence.")}
${nav("")}
<main class="learn">
  <h1 class="title left">learn</h1>
  <p class="lead">Ten concepts behind dependency compliance, each explained from zero to the level expected of a GRC engineering intern. Every page starts simple, goes deeper, then shows the concept live in complyd.</p>
  <p class="learn-action"><a class="btn" href="${CONTROL_INDEX}">Browse control guides</a></p>
  <div class="list">
    ${TOPICS.map((t, i) => `<a class="post" href="/learn/${t.slug}/">
      <div class="meta"><div><span>Topic</span><b>${String(i + 1).padStart(2, "0")}</b></div><div><span>Level</span><b>beginner → intern</b></div></div>
      <div><h3>${esc(t.title)}</h3><p>${esc(t.tagline)}</p><div class="tags">[${esc(t.full.toLowerCase())}]</div></div>
    </a>`).join("\n    ")}
  </div>
</main>
${foot}`;
}

function controlIndex() {
  return `${head("Control guides", "Understand the controls mapped to Complyd checks and practice collecting evidence for them.")}
${nav("controls")}
<main class="learn">
  <p class="crumb"><a href="/learn/">learn</a> / controls</p>
  <h1 class="title left">Control guides</h1>
  <p class="lead">Learn what each control requires, see the evidence Complyd can produce, and practice reviewing that evidence.</p>
  ${controlFrameworks.map(({ id, name }) => `
    <section class="block">
      <h2>${esc(name)}</h2>
      <ul class="control-links">${Object.entries(CONTROLS[id]).map(([code, control]) =>
        `<li><a href="${controlGuideUrl(id, code)}"><strong>${esc(code)}</strong> ${esc(control.title)}</a></li>`
      ).join("")}</ul>
    </section>`).join("")}
</main>
${foot}`;
}

function controlPage(framework, code, control, guide) {
  const { id, name } = framework;
  const mapping = CHECKS.flatMap((check) => check.maps
    .filter((map) => map.fw === id && map.controls.includes(code))
    .map((map) => [check.title, map.scope]));
  const sources = [...CONTROL_SOURCES[id]];
  const fedramp = id === "nist-800-53" && CONTROLS.fedramp[code];
  if (fedramp) sources.push(["FedRAMP Rev5 control guidance", "https://www.fedramp.gov/2026/reference/rev5-control-guidance/"]);
  return `${head(`${code}: ${control.title}`, guide.summary)}
${nav("controls")}
<main class="learn">
  <p class="crumb"><a href="/learn/">learn</a> / <a href="${CONTROL_INDEX}">controls</a> / ${esc(code)}</p>
  <h1 class="title left">${esc(code)}</h1>
  <p class="full">${esc(name)}</p>
  <p class="lead">${esc(control.title)}</p>
  <nav class="levels" aria-label="Reading path">
    <a href="#basics">Basics</a><a href="#practice">Implementation</a><a href="#evidence">Evidence</a><a href="#complyd">In Complyd</a><a href="#intern">Intern exercise</a>
  </nav>
  <section class="block" id="basics">
    <h2>What it asks for</h2>
    <p class="one">${esc(guide.summary)}</p>
  </section>
  <section class="block" id="practice">
    <h2>How teams implement it</h2>
    <p>${esc(guide.practice)}</p>
  </section>
  <section class="block" id="evidence">
    <h2>What an assessor would look for</h2>
    <p>${esc(guide.evidence)}</p>
  </section>
  <section class="block" id="complyd">
    <h2>What Complyd can show</h2>
    <dl class="terms">${mapping.map(([title, scope]) => `<dt>${esc(title)}</dt><dd>${esc(scope)}</dd>`).join("")}</dl>
    <h3>Additional evidence to collect</h3>
    <p>${esc(control.manual)}</p>
    ${fedramp ? `<p>For a FedRAMP Rev5 system, check the applicable FedRAMP rules and authorization requirements. See the <a href="/learn/fedramp/">FedRAMP guide</a>.</p>` : ""}
    <p><a class="btn" href="/dashboard/f/community/controls">Explore live controls</a></p>
  </section>
  <section class="block" id="intern">
    <h2>Practice as a GRC engineering intern</h2>
    <p>${esc(guide.exercise)}</p>
    <details><summary>Example answer</summary><p>${esc(guide.answer)}</p></details>
  </section>
  <section class="block">
    <h2>Read the source</h2>
    <ul>${sources.map(([label, href]) => `<li><a href="${href}">${esc(label)}</a></li>`).join("")}</ul>
  </section>
</main>
${foot}`;
}

export function buildLearn(outDir) {
  mkdirSync(`${outDir}/learn`, { recursive: true });
  writeFileSync(`${outDir}/learn/index.html`, indexPage());
  TOPICS.forEach((t, i) => {
    mkdirSync(`${outDir}/learn/${t.slug}`, { recursive: true });
    writeFileSync(`${outDir}/learn/${t.slug}/index.html`, topicPage(t, i));
  });
  const controlDir = `${outDir}${CONTROL_INDEX}`;
  mkdirSync(controlDir, { recursive: true });
  writeFileSync(`${controlDir}index.html`, controlIndex());
  let controlCount = 0;
  for (const framework of controlFrameworks) {
    for (const [code, control] of Object.entries(CONTROLS[framework.id])) {
      const guide = CONTROL_GUIDES[framework.id][code];
      if (!guide) throw new Error(`Missing guide for ${framework.id} ${code}`);
      const dir = `${outDir}${controlGuideUrl(framework.id, code)}`;
      mkdirSync(dir, { recursive: true });
      writeFileSync(`${dir}index.html`, controlPage(framework, code, control, guide));
      controlCount++;
    }
  }
  return `${TOPICS.length} concept guides, ${controlCount} control guides`;
}
