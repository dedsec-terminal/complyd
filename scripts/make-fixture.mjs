// Writes a deliberately vulnerable sample project used to prove the CI gate fails.
// Generated at CI time (not committed) so repository dependency alerts stay meaningful.
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const dir = path.resolve(process.argv[2] || "fixture-vulnerable");
mkdirSync(path.join(dir, "api"), { recursive: true });
mkdirSync(path.join(dir, "worker"), { recursive: true });
writeFileSync(path.join(dir, "api", "package-lock.json"), JSON.stringify({
  name: "fixture-api", lockfileVersion: 3,
  packages: {
    "": { name: "fixture-api", dependencies: { lodash: "4.17.20", axios: "0.21.1", "ua-parser-js": "0.7.29" } },
    "node_modules/lodash": { version: "4.17.20" },
    "node_modules/axios": { version: "0.21.1" },
    "node_modules/ua-parser-js": { version: "0.7.29" },
  },
}, null, 2));
writeFileSync(path.join(dir, "worker", "requirements.txt"), "requests==2.27.0\nPyYAML==5.3.1\n");
writeFileSync(path.join(dir, "worker", "pom.xml"), `<project><dependencies>
  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
</dependencies></project>\n`);
console.log(`fixture written to ${dir}`);
