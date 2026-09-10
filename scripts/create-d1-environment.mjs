import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { runWrangler } from "./wrangler-command.mjs";

const environment = process.argv[2];
if (!["development", "production"].includes(environment)) {
  console.error("Usage: node scripts/create-d1-environment.mjs <development|production>");
  process.exit(1);
}
const database = `workers-license-server-${environment}`;
const placeholder = `replace-with-${environment}-d1-id`;
const current = readFileSync("wrangler.jsonc", "utf8");
if (!current.includes(placeholder)) {
  console.log(`${environment} D1 ID is already configured; no database was created.`);
  process.exit(0);
}

console.log(`Creating remote D1 database ${database}. Wrangler may ask you to log in.`);
const created = runWrangler(["d1", "create", database], { stdio: "inherit" });
if (created.status !== 0) process.exit(created.status ?? 1);

const rl = createInterface({ input, output });
const id = (await rl.question(`Paste the database_id printed above for ${database}: `)).trim();
rl.close();
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
  console.error(
    "That is not a UUID database_id. No configuration was changed; rerun this command and paste the exact ID.",
  );
  process.exit(1);
}
writeFileSync("wrangler.jsonc", current.replaceAll(placeholder, id));
console.log(
  `Saved the ${environment} database_id in wrangler.jsonc. Next: npm run ${environment === "development" ? "dev" : "prod"}:db:migrate`,
);
