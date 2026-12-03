// The Worker secrets, grouped by what enables them. One list serves the secure-prompt script, the setup wizard,
// the rds upload targets and the rules that check local files before an upload.
export const secretGroups = {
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

export const environments = ["development", "production"];

