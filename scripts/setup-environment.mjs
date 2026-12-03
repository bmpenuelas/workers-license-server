import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { runSteps } from "reusable-dev-scripts";
import { secretGroups } from "./secret-groups.mjs";

const environment = process.argv[2];
if (!["development", "production"].includes(environment)) {
  console.error("Usage: node scripts/setup-environment.mjs <development|production>");
  process.exit(1);
}

const noun = environment === "development" ? "dev" : "prod";
console.log(`\n${environment.toUpperCase()} setup wizard`);
console.log(
  `This creates only .gitignored/environments/${environment}.json5 and .dev.vars.${environment}; it never changes the other environment or a value that already exists.`,
);
const generated = await runSteps([["env", "generate", "--env", environment]]);
if (generated !== 0) process.exit(generated);

const choices = Object.keys(secretGroups).filter((group) => group !== "core");
const rl = createInterface({ input, output });
const raw = (
  await rl.question(
    `Which provider groups will you configure (${choices.join(", ")}; comma-separated or Enter to skip)? `,
  )
).trim();
rl.close();
const providers = raw
  ? raw
      .split(",")
      .map((value) => value.trim().toLowerCase())
      .filter(Boolean)
  : [];
const invalid = providers.filter((provider) => !choices.includes(provider));
if (invalid.length) {
  console.error(
    `Unknown provider group(s): ${invalid.join(", ")}. Values were still generated; rerun the provider command below manually.`,
  );
}
console.log(`\nNext required steps:`);
console.log(`  npm run ${noun}:db:create`);
console.log(`  npm run ${noun}:db:migrate`);
if (environment === "development") console.log("  npm run dev:db:seed");
console.log(`  npm run ${noun}:secrets:push-core`);
for (const provider of providers.filter((provider) => choices.includes(provider))) {
  console.log(
    `  1) Fill that provider's blank values in .gitignored/environments/${environment}.json5, then npm run ${noun}:env:generate`,
  );
  console.log(
    `  2) npm exec -- rds cloudflare push-secrets --target api --group ${provider} --env ${environment}${environment === "production" ? " --allow-production" : ""}`,
  );
}
console.log(
  `Then run npm run ${noun}:preflight. See the ${environment} section of README.md for the exact provider dashboard steps.`,
);
