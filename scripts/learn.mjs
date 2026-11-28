// Renders the /learn pages (one per ticker concept) into public/learn/.
import { mkdirSync, writeFileSync } from "node:fs";
import { TOPICS } from "./learn-content.mjs";

const esc = (s) => String(s).replace(/&(?!amp;|lt;|gt;|quot;)/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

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
  <div class="list">
    ${TOPICS.map((t, i) => `<a class="post" href="/learn/${t.slug}/">
      <div class="meta"><div><span>Topic</span><b>${String(i + 1).padStart(2, "0")}</b></div><div><span>Level</span><b>beginner → intern</b></div></div>
      <div><h3>${esc(t.title)}</h3><p>${esc(t.tagline)}</p><div class="tags">[${esc(t.full.toLowerCase())}]</div></div>
    </a>`).join("\n    ")}
  </div>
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
  return TOPICS.length;
}
