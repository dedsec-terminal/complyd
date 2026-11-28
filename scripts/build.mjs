// Build: landing page + dashboard + single-file agent into public/, and refresh the
// demo advisory snapshot (skipped with COMPLYD_SKIP_SNAPSHOT=1 or when offline).
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { build as viteBuild } from "vite";
import { build as esbuild } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const pub = `${root}/public`;

rmSync(pub, { recursive: true, force: true });
mkdirSync(pub, { recursive: true });
cpSync(`${root}/landing`, pub, { recursive: true });
cpSync(`${root}/assets/logo.svg`, `${pub}/logo.svg`);
const { buildLearn } = await import("./learn.mjs");
console.log(`learn pages: ${buildLearn(pub)}`);

if (process.env.COMPLYD_SKIP_SNAPSHOT !== "1") {
  try {
    execFileSync(process.execPath, [`${root}/scripts/build-demo-cache.mjs`], { stdio: "inherit" });
  } catch {
    if (!existsSync(`${root}/server/demo/advisory-snapshot.json`)) console.warn("warning: no advisory snapshot; the demo will query OSV live on first request");
    else console.warn("warning: snapshot refresh failed; keeping the previous snapshot");
  }
}

await viteBuild({ configFile: `${root}/dashboard/vite.config.js`, logLevel: "warn" });

await esbuild({
  entryPoints: [`${root}/agent/complyd.js`],
  outfile: `${pub}/install/complyd.mjs`,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  banner: { js: "// complyd agent (single-file build). Source: agent/complyd.js" },
  legalComments: "none",
  define: { "process.env.COMPLYD_BUNDLE": "\"1\"" },
});
// npm package for github:dedsec-terminal/complyd-agent (same bundle + checksum)
const { createHash } = await import("node:crypto");
const { readFileSync, writeFileSync } = await import("node:fs");
const pkgDir = `${root}/dist/agent-package`;
rmSync(pkgDir, { recursive: true, force: true });
mkdirSync(pkgDir, { recursive: true });
const bundle = readFileSync(`${pub}/install/complyd.mjs`);
writeFileSync(`${pkgDir}/complyd.mjs`, bundle);
for (const f of ["package.json", "README.md", "LICENSE"]) cpSync(`${root}/agent/${f}`, `${pkgDir}/${f}`);
const digest = createHash("sha256").update(bundle).digest("hex");
writeFileSync(`${pkgDir}/SHA256SUMS`, `${digest}  complyd.mjs
`);
writeFileSync(`${pub}/install/SHA256SUMS`, `${digest}  complyd.mjs
`);
console.log(`build complete: public/ and dist/agent-package (complyd.mjs sha256 ${digest.slice(0, 16)}…)`);
