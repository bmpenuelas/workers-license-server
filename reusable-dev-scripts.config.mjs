// Deployment, migration and secret-upload mechanics come from reusable-dev-scripts (rds).
// What may be uploaded, and the checks before production, stay in this repository (see scripts/).
import { defineConfig } from "reusable-dev-scripts";
import { environments, secretGroups } from "./scripts/secret-groups.mjs";

export default defineConfig({
  version: 1,
  // Deploying, migrating or uploading secrets to production needs --allow-production and a configured D1 database id.
  production: {
    environments: ["production"],
    verify: [["node", "scripts/check-d1-config.mjs", "production"]],
  },
  // The private .dev.vars.<environment> files: random core secrets and a signing key pair are generated once and kept.
  env: {
    module: "scripts/environments.mjs",
    environments,
    autoCreate: environments,
    hints: {
      template: "npm exec -- rds env template --env {env}",
      generate: "npm exec -- rds env generate --env {env}",
    },
  },
  cloudflare: {
    targets: {
      api: {
        kind: "worker",
        config: "wrangler.jsonc",
        d1Seed: "seed/dev.sql",
        typesFile: "worker-configuration.d.ts",
        // `push-secrets --group <name>` uploads one group, so a provider that is not configured never blocks the core secrets.
        secretGroups,
        secretsModule: "scripts/secrets-rules.mjs",
        // Each environment has its own D1 database and its own private file, which is never shared with the other one.
        environments: Object.fromEntries(
          environments.map((environment) => [
            environment,
            {
              d1Database: `workers-license-server-${environment}`,
              secretsFile: `.dev.vars.${environment}`,
            },
          ]),
        ),
      },
    },
  },
});
