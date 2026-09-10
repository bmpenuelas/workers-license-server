import { readFileSync } from "node:fs";
import { runWrangler } from "./wrangler-command.mjs";

const groups = {
  core: [
    "ADMIN_API_TOKEN",
    "LICENSE_KEY_HMAC_SECRET",
    "DEVICE_HASH_HMAC_SECRET",
    "LICENSE_SIGNING_PRIVATE_KEY_PKCS8",
    "LICENSE_SIGNING_PUBLIC_KEY_SPKI",
  ],
  stripe: ["STRIPE_WEBHOOK_SECRET"],
  paypal: ["PAYPAL_CLIENT_ID", "PAYPAL_CLIENT_SECRET", "PAYPAL_WEBHOOK_ID", "PAYPAL_MODE"],
  mollie: ["MOLLIE_API_KEY"],
  "mollie-nextgen": ["MOLLIE_WEBHOOK_SECRET"],
  adyen: ["ADYEN_HMAC_KEY"],
  gocardless: ["GOCARDLESS_ACCESS_TOKEN", "GOCARDLESS_WEBHOOK_SECRET"],
};
const [environment, group] = process.argv.slice(2);
if (!["development", "production"].includes(environment) || !(group in groups))
  throw new Error(
    `Usage: node scripts/push-local-secrets.mjs <development|production> <${Object.keys(groups).join(", ")}>`,
  );
const file = `.dev.vars.${environment}`;
const entries = Object.fromEntries(
  readFileSync(file, "utf8")
    .split(/\r?\n/)
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const cut = line.indexOf("=");
      return [line.slice(0, cut), line.slice(cut + 1)];
    }),
);
for (const name of groups[group]) {
  const value = entries[name];
  if (!value || value.startsWith("change-me"))
    throw new Error(`Set a real ${name} in ${file} first.`);
  const result = runWrangler(["secret", "put", name, "--env", environment], {
    input: value,
    encoding: "utf8",
    stdio: ["pipe", "inherit", "inherit"],
  });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
console.log(
  `Uploaded ${group} secrets from ${file} to ${environment} without printing their values.`,
);
