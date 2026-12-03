import { runSteps } from "reusable-dev-scripts";
import { secretGroups as groups } from "./secret-groups.mjs";

const [environment, group] = process.argv.slice(2);
if (!["development", "production"].includes(environment) || !(group in groups)) {
  console.error(
    `Usage: node scripts/put-secrets.mjs <development|production> <${Object.keys(groups).join("|")}>`,
  );
  process.exit(1);
}

for (const secret of groups[group]) {
  console.log(`\nSetting ${secret}; Wrangler will securely prompt for its value.`);
  const status = await runSteps([
    ["exec", "--", "wrangler", "secret", "put", secret, "--env", environment],
  ]);
  if (status !== 0) process.exit(status);
}
