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
if (!["development", "production"].includes(environment) || !(group in groups)) {
  console.error(
    `Usage: node scripts/put-secrets.mjs <development|production> <${Object.keys(groups).join("|")}>`,
  );
  process.exit(1);
}

for (const secret of groups[group]) {
  console.log(`\nSetting ${secret}; Wrangler will securely prompt for its value.`);
  const result = runWrangler(["secret", "put", secret, "--env", environment], {
    stdio: "inherit",
  });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
