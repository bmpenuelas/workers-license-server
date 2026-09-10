import { existsSync, readFileSync } from "node:fs";

const environment = process.argv[2];
if (!["development", "production"].includes(environment)) {
  console.error("Usage: node scripts/preflight.mjs <development|production>");
  process.exit(1);
}
const file = `.dev.vars.${environment}`;
const requiredLocal = [
  "ADMIN_API_TOKEN",
  "LICENSE_KEY_HMAC_SECRET",
  "DEVICE_HASH_HMAC_SECRET",
  "LICENSE_SIGNING_PRIVATE_KEY_PKCS8",
  "LICENSE_SIGNING_PUBLIC_KEY_SPKI",
];
let failed = false;
if (!existsSync(file)) {
  console.error(
    `Missing ${file}. Run npm run ${environment === "development" ? "dev" : "prod"}:setup first.`,
  );
  failed = true;
} else {
  const content = readFileSync(file, "utf8");
  for (const key of requiredLocal) {
    if (
      !new RegExp(`^${key}=.+$`, "m").test(content) ||
      new RegExp(`^${key}=change-me`, "m").test(content)
    ) {
      console.error(`${file} needs a real ${key} value.`);
      failed = true;
    }
  }
}
const config = readFileSync("wrangler.jsonc", "utf8");
if (config.includes(`replace-with-${environment}-d1-id`)) {
  console.error(`wrangler.jsonc still has the ${environment} D1 database_id placeholder.`);
  failed = true;
}
if (failed) process.exit(1);
console.log(
  `${environment} preflight passed. It checks only the matching private file and D1 identifier.`,
);
