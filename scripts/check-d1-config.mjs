import { readFileSync } from "node:fs";

// Run by `npm run <env>:preflight` and, for production, by rds before every production change.
// The private values are checked by `rds env check`; this checks the Wrangler configuration only.
const environment = process.argv[2];
if (!["development", "production"].includes(environment)) {
  console.error("Usage: node scripts/check-d1-config.mjs <development|production>");
  process.exit(1);
}
const config = readFileSync("wrangler.jsonc", "utf8");
if (config.includes(`replace-with-${environment}-d1-id`)) {
  console.error(`wrangler.jsonc still has the ${environment} D1 database_id placeholder.`);
  process.exit(1);
}
console.log(`${environment} D1 database_id is configured.`);
