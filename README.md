# workers-license-server 🔐

✨ A completely Free and Open Source licensing API for your desktop and mobile apps that can run entirely on the free Cloudflare Workers tier ☁️

<br/>

💳 Supports lifetime licenses as well as subscriptions, device limits, refunds… and includes an admin web UI 🎛️ plus integrations with Stripe, PayPal and other popular payment processors 🔌

📱 Includes tested, copy-paste-ready [Android, iOS, and Capacitor integration examples](examples/README.md) for your app.

## Included

- 📦 Products, plans, entitlements, customers, licenses, activations, transactions, and audit records in D1.
- 🔑 Ed25519-signed activation tokens for offline client validation.
- 🛡️ Authenticated `/admin` UI/API for catalog and license management.
- 🪝 Webhooks for Stripe, PayPal, Mollie (classic and Next-gen), Adyen, and GoCardless.
- 🔀 Fully separate development and production Worker/D1/secrets configurations that coexist on one machine.

---

## License periods, offline grace, and device limits

Each license is created from a **plan**. Create/edit plans in `/admin` and set these fields before selling a product. The values are copied into the resulting license/token behavior; changing a plan later does not retroactively alter a license already issued.

| Plan field             | Allowed value                            | Effect                                                                                                                                                                                                                                                        |
| ---------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Duration days**      | Positive whole number, or empty (`null`) | The license expires this many calendar days after issuance. Leave it empty for a perpetual/lifetime license. Once `expiresAt` has passed, new activation and server revalidation fail.                                                                        |
| **Offline grace days** | `0`–`365`                                | On activation and each successful online revalidation, the server signs an `offlineValidUntil` date this many days ahead. The app may run offline only until that date **and** never beyond `expiresAt`. `0` requires connectivity every launch/revalidation. |
| **Revalidation days**  | `0`–`365`                                | The server returns this recommended maximum number of days before the app should call `/validate` again. It does not silently force a network call; the client must implement the schedule and atomically save the replacement token returned by `/validate`. |
| **Activation limit**   | Positive whole number, or empty (`null`) | Maximum concurrently active device activations. Leave empty for unlimited devices. A deactivated device frees a slot; a revoked device does not.                                                                                                              |
| **Entitlements**       | Zero or more codes                       | Features signed into every activation/revalidation token for this plan, such as `export_pdf` or `advanced_tools`.                                                                                                                                             |

See [client integration](docs/CLIENT-INTEGRATION.md) for the app-side activation and offline-token contract.

<br/>

### Example configurations

| Product model         | Duration    | Offline grace | Revalidate | Activation limit | Result                                                                        |
| --------------------- | ----------- | ------------- | ---------- | ---------------- | ----------------------------------------------------------------------------- |
| Perpetual desktop app | Empty       | 30 days       | 14 days    | 2                | Never expires; each device needs online confirmation roughly twice per month. |
| Annual plan           | 365         | 14 days       | 7 days     | 3                | Stops at the one-year expiry even if an old token has more grace remaining.   |
| Monthly subscription  | 30          | 7 days        | 3 days     | 2                | Limits offline use and catches cancellation/payment problems quickly.         |
| Always-online service | 30 or empty | 0             | 0          | As needed        | Client must validate online before allowing use.                              |

**Important:** `revalidateAfterDays` refreshes an activation token; it is not billing renewal. The app must verify each token's Ed25519 signature locally, then enforce both `offlineValidUntil` and non-null `expiresAt`. Subscription-payment handling needs an explicit renewal policy in your storefront/fulfillment layer: decide whether a successful recurring payment extends an existing entitlement or issues a new dated license, and test that policy before launch.

<br/>

## Environment model

| Concern                            | Development                          | Production                          |
| ---------------------------------- | ------------------------------------ | ----------------------------------- |
| Wrangler environment               | `development`                        | `production`                        |
| Worker                             | `workers-license-server-development` | `workers-license-server-production` |
| D1 database                        | `workers-license-server-development` | `workers-license-server-production` |
| Private local secrets file         | `.dev.vars.development`              | `.dev.vars.production`              |
| Command prefix                     | `dev:`                               | `prod:`                             |
| Database mode in standard commands | local D1 simulator                   | remote Cloudflare D1                |
| Payment credentials                | sandbox/test                         | live                                |

Both private files are ignored by Git and are generated with different admin tokens, HMAC secrets, and Ed25519 key pairs. The editable source of each is `.gitignored/environments/<environment>.json5` (also ignored); `npm run dev:env:generate` / `npm run prod:env:generate` write the `.dev.vars.<environment>` file from it, so change a value there and regenerate rather than editing the generated file. Existing values are never replaced. **Never copy values between them.** Wrangler treats `.dev.vars.<environment>` as a complete file rather than an overlay, so every core secret belongs in each matching file. `.dev.vars.production` is only a private provisioning/recovery source (and optional local smoke-test file); deployed production secrets must still be set with Wrangler.

`wrangler.jsonc` has both named environments. Keep their worker names, D1 names, and database IDs distinct.

<br/>

## Commands

| Job                                              | Development                     | Production                                                  |
| ------------------------------------------------ | ------------------------------- | ----------------------------------------------------------- |
| Guided private-file setup                        | `npm run dev:setup`             | `npm run prod:setup`                                        |
| Create matching remote D1 and save its ID        | `npm run dev:db:create`         | `npm run prod:db:create`                                    |
| Validate the matching private file/config        | `npm run dev:preflight`         | `npm run prod:preflight`                                    |
| Apply migrations                                 | `npm run dev:db:migrate`        | `npm run prod:db:migrate`                                   |
| Add sample catalog                               | `npm run dev:db:seed`           | Never seed production                                       |
| Run Worker locally                               | `npm run dev:run`               | Deploy instead                                              |
| Set core secrets with secure prompts             | `npm run dev:secrets:core`      | `npm run prod:secrets:core`                                 |
| Push reviewed local core secrets without echoing | `npm run dev:secrets:push-core` | `npm run prod:secrets:push-core`                            |
| Check/deploy                                     | `npm run check`                 | `npm run prod:deploy:check`, `npm run prod:deploy`          |
| Export data                                      | n/a                             | `npm run prod:backup`                                       |
| Inspect recent payment webhooks                  | `npm run dev:purchase:verify`   | `npm run prod:purchase:verify -- --url=https://YOUR-DOMAIN` |
| Activate/revalidate/deactivate as a client       | `npm run dev:client:*`          | `npm run prod:client:*`                                     |

Provider groups use the same form: `npm run dev:secrets:stripe`, `npm run prod:secrets:paypal`, and so on. Secure-prompt scripts are safest: Wrangler asks for each value but does not print it. `push` scripts read only the named local file and do not print the values.

Migrations, the local seed, type generation, deployment, the production export and the `push` scripts run through reusable-dev-scripts (`rds`), configured in `reusable-dev-scripts.config.mjs`. The `npm run` names above are unchanged. Production commands pass `--allow-production` in their script and first run `node scripts/check-d1-config.mjs production`, which refuses a production D1 `database_id` placeholder. `npm run <env>:preflight` also runs `rds env check`, which validates the private values (real core secrets, a matching signing key pair, a valid `PAYPAL_MODE`). `scripts/secrets-rules.mjs` makes a `push` script upload only from that environment's own `.dev.vars.<environment>` file. `npm run prod:backup` writes a new `backup.production.<timestamp>.sql` each time; these files are ignored by Git and contain production data. `npx rds <command> --help` lists every option.

<br/>

## Step-by-step development setup

### 1. Install and authenticate

Install Node.js 22+, npm, Git, and create a Cloudflare account. Then:

```sh
git clone YOUR_REPOSITORY_URL workers-license-server
cd workers-license-server
npm install
npx wrangler login
```

The login is needed to create a remote D1 resource and to use Cloudflare-protected provider webhooks. The Worker itself will run against a local database during normal development.
On Windows PowerShell installations that block `npm.ps1`, use `npm.cmd run dev:setup` (and the same `npm.cmd run ...` form for all commands) rather than weakening execution policy.

### 2. Create development secrets

```sh
npm run dev:setup
```

The wizard creates `.gitignored/environments/development.json5` and `.dev.vars.development` (running it again keeps every existing value), automatically generates `ADMIN_API_TOKEN`, two HMAC secrets, and an Ed25519 signing pair, then asks which provider groups you intend to configure. It leaves provider-issued values blank; those must come from each provider dashboard. Fill the provider values in the `.json5` file and run `npm run dev:env:generate`. If you generated the wrong files, remove only those ignored files yourself and rerun the wizard—never reuse them for production.

### 3. Create and migrate development D1

```sh
npm run dev:db:create
npm run dev:db:migrate
npm run dev:db:seed
```

The creation wizard calls `wrangler d1 create workers-license-server-development`, asks you to paste the returned `database_id`, and writes it only into the development configuration placeholders. Migrations/seeding use `--local`, creating the D1 state used by `wrangler dev`. The remote development database is not production and can be used later for integration testing.

### 4. Run and test locally

```sh
npm run dev:preflight
npm run types:wrangler
npm run dev:run
# In another terminal:
npm test
curl http://localhost:8787/health
```

On PowerShell use `Invoke-WebRequest http://localhost:8787/health` if `curl` is an alias. `worker-configuration.d.ts` is generated runtime/binding type information and is committed to the repository. Run `npm run types:wrangler` whenever `wrangler.jsonc` changes; `npm run check` verifies it is current with `npm run types:check`. Open `http://localhost:8787/admin` for the UI. Admin API requests need `Authorization: Bearer ADMIN_API_TOKEN`, with the token from `.dev.vars.development`. The seed contains products/plans but no license key; issue one from `/admin` before testing activation.

### 5. Stripe test purchase (development)

1. In the Stripe Dashboard, turn on **test mode**, create a Product and a one-time or recurring Price, and copy `prod_...` and `price_...`.
2. Install the Stripe CLI, authenticate it with `stripe login`, and start a local webhook forwarder **while `npm run dev:run` is running**:

   ```sh
   stripe listen --forward-to http://localhost:8787/webhooks/stripe
   ```

   Copy the printed `whsec_...` signing secret into `STRIPE_WEBHOOK_SECRET` in `.gitignored/environments/development.json5`, then run `npm run dev:env:generate`. This is enough for local `wrangler dev`; `npm run dev:secrets:stripe` additionally uploads it to the remote development Worker if you use one.

3. In `/admin`, create a development product/plan (or use the seeded `demo-app` product and select a plan). Copy the internal product and plan UUIDs. Map Stripe's Product and Price:

   ```sh
   npm run dev:provider:mapping -- --provider=stripe --product-ref=prod_TEST --plan-ref=price_TEST --product-id=PRODUCT_UUID --plan-id=PLAN_UUID
   ```

4. Your storefront creates a Stripe Checkout Session with **both** metadata values on the Checkout Session:

   ```text
   metadata[license_product_ref]=prod_TEST
   metadata[license_plan_ref]=price_TEST
   ```

   For a subscription, also set the same values in `subscription_data[metadata]`; Stripe copies subscription metadata to later invoice events. Subscribe/forward `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `invoice.paid`, `charge.refunded`, and `charge.dispute.created`. See [Stripe's metadata guidance](https://docs.stripe.com/metadata/use-cases).

5. Open the Checkout Session URL and complete it with Stripe's documented test payment method. Stripe forwards the signed event to the Worker, which creates a transaction and license. Confirm it:

   ```sh
   npm run dev:purchase:verify -- --provider=stripe
   ```

### 6. PayPal sandbox purchase (development)

1. Start a public tunnel in a second terminal because PayPal cannot call `localhost` directly. For example, after installing `cloudflared`, run `cloudflared tunnel --url http://localhost:8787` and copy its temporary HTTPS URL. In the PayPal Developer Dashboard, create a **Sandbox** REST app. Copy its client ID and secret; create a sandbox webhook for `https://YOUR-TUNNEL/webhooks/paypal`, select `PAYMENT.CAPTURE.COMPLETED`, `BILLING.SUBSCRIPTION.PAYMENT.SUCCEEDED`, `PAYMENT.CAPTURE.REFUNDED`, and `PAYMENT.CAPTURE.REVERSED`, then copy the webhook ID.
2. Put the values in `.gitignored/environments/development.json5` (then `npm run dev:env:generate`) as `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET`, `PAYPAL_WEBHOOK_ID`, and `PAYPAL_MODE=sandbox`. Use `npm run dev:secrets:paypal` only when also testing against a deployed development Worker.
3. Map the PayPal product/plan references to internal UUIDs:

   ```sh
   npm run dev:provider:mapping -- --provider=paypal --product-ref=PAYPAL_PRODUCT_ID --plan-ref=PAYPAL_PLAN_ID --product-id=PRODUCT_UUID --plan-id=PLAN_UUID
   ```

4. When your app creates a PayPal Order or Subscription, set its `custom_id` to `PAYPAL_PRODUCT_ID|PAYPAL_PLAN_ID`. Send the buyer through PayPal Sandbox approval/capture using a Sandbox buyer account. PayPal must be able to reach the public tunnel; it cannot call `localhost` directly.
5. Confirm the completed payment webhook and resulting transaction:

   ```sh
   npm run dev:purchase:verify -- --provider=paypal
   ```

### 7. Exercise the application licensing protocol

Payment providers never call the application client. After your storefront's fulfillment channel gives the buyer a license key, the **client app** stores the key only long enough to activate and stores the returned token in secure storage. These scripts simulate that app behavior; their ignored state file is `.license-flow.development.json`.

```sh
# Development-only fixture: create an admin-issued test license, activate it, and save its token.
npm run dev:client:issue-activate -- --product-id=PRODUCT_UUID --plan-id=PLAN_UUID --product=demo-app

# A real client activation: use a license key delivered after a test purchase.
npm run dev:client:activate -- --product=demo-app --license-key=XXXX-XXXX-XXXX-XXXX

# Server revalidation checks current status/device, then replaces the stored signed token.
npm run dev:client:revalidate

# Simulate uninstall/sign-out. The next activation uses the same key and a new device ID.
npm run dev:client:deactivate
```

`revalidate` is token refresh, not subscription billing renewal. Apps verify the current token locally at launch, then call revalidation no later than `revalidateAfterDays`. A paid-license key must be delivered by your storefront/email/customer portal; this Worker deliberately persists only its keyed hash, so an administrator cannot recover a lost purchase key from D1.

<br/>

## Production setup

Complete development first. Production must use a new database, new private file, new Ed25519 pair, new HMAC/admin secrets, and live provider credentials.

### 1. Create production private values

```sh
npm run prod:setup
```

This creates `.gitignored/environments/production.json5` and `.dev.vars.production` and never reads development values. Store it only in the team's approved secret manager as a restricted recovery/provisioning source. The public signing key can be distributed to clients after deployment; the private key never may.

### 2. Create production D1 and deploy schema

```sh
npm run prod:db:create
npm run prod:db:migrate
npm run prod:preflight
```

The wizard creates `workers-license-server-production`, asks for its returned UUID, and replaces only `replace-with-production-d1-id`. Do **not** run the development seed or import test data in production.

### 3. Set deployed Worker secrets

Choose one core-secret method:

```sh
# Best when entering from a password manager; values never appear in the command line.
npm run prod:secrets:core
# Or, after reviewing the ignored production private file:
npm run prod:secrets:push-core
```

Set only live provider groups you enable:

```sh
npm run prod:secrets:stripe
npm run prod:secrets:paypal
npm run prod:secrets:mollie
npm run prod:secrets:adyen
npm run prod:secrets:gocardless
```

Cloudflare environment secrets do not inherit: a secret set in development is absent from production until set there too.

### 4. Deploy and secure the domain

```sh
npm run check
npm run prod:deploy:check
npm run prod:deploy
```

Host your separate frontend at `https://yourdomain.com`, then manually attach `admin.yourdomain.com` as this Worker's custom HTTPS domain. The Worker serves the admin UI at `https://admin.yourdomain.com/admin` and the public licensing API at `https://admin.yourdomain.com/api/v1/licenses/*`.

In Cloudflare Zero Trust, create an Access application for `https://admin.yourdomain.com/admin*`, choose an identity policy limited to your administrators, and verify anonymous requests fail. Access is a defence-in-depth gate; retain the bearer `ADMIN_API_TOKEN` check. Record `/health`, `/admin`, and every webhook URL in your operations runbook.

### Free-tier edge protection

Before opening the custom domain to clients, configure the following in Cloudflare Dashboard for the zone:

1. Enable the [Cloudflare Free Managed Ruleset](https://developers.cloudflare.com/waf/managed-rules/).
2. Create the one available Free [rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) with this expression: `starts_with(http.request.uri.path, "/api/v1/licenses/")`. Count by IP, allow at most **10 requests per 10 seconds**, then block that IP for **10 seconds**. This applies before the Worker and reduces D1/Worker work from repeated requests.
3. If the Worker route configuration exposes a fail-mode setting, select **fail closed** so a Free-plan daily-limit event cannot bypass licensing enforcement.

The Worker deliberately keeps its own D1-backed limit of 20 activation or validation attempts per IP and action per minute as a second layer. The public API also returns `Access-Control-Allow-Origin: *` for browser and hybrid-client compatibility; CORS is not authentication or abuse protection. The request body for `/api/v1/licenses/*` is limited to 16 KiB before JSON parsing. Provider webhooks are exempt from that body limit because payment providers control their payload shape and size.

### 5. Build catalog, map live prices, and verify purchases

1. Through Access, create production products/plans at `https://admin.yourdomain.com/admin` and copy the UUIDs.
2. Create matching live provider products/prices/subscriptions.
3. Map each provider price to its plan:

```sh
npm run prod:provider:mapping -- --provider=stripe --product-ref=prod_live_123 --plan-ref=price_live_123 --product-id=PRODUCT_UUID --plan-id=PLAN_UUID --minimum-amount=1000 --currency=EUR
```

4. Configure the exact webhook address `https://admin.yourdomain.com/webhooks/PROVIDER` at the provider.
5. Make one provider-approved live test purchase. Confirm a transaction and license in `/admin`, activate it in a real client, then test webhook retry/replay. Do not cut over before this succeeds.

### 6. Stripe live configuration and purchase check

1. In Stripe **live mode**, create a Product and Price. Record its `prod_...` and `price_...` values. Do not use test-mode identifiers or a `whsec_` secret from the Stripe CLI.
2. In Stripe Workbench/Dashboard, create the HTTPS endpoint `https://YOUR-DOMAIN/webhooks/stripe`; select `checkout.session.completed`, `invoice.paid`, `charge.refunded`, and `charge.dispute.created`; copy the endpoint's live `whsec_...` value.
3. Enter/upload only that value to the production Worker:

   ```sh
   npm run prod:secrets:stripe
   npm run prod:provider:mapping -- --provider=stripe --product-ref=prod_LIVE --plan-ref=price_LIVE --product-id=PRODUCT_UUID --plan-id=PLAN_UUID --minimum-amount=1000 --currency=EUR
   ```

4. In the production storefront, create Checkout Sessions using the mapped references in `metadata[license_product_ref]` and `metadata[license_plan_ref]`. Subscription sessions must also put them in `subscription_data[metadata]` for future `invoice.paid` renewal events.
5. Make one controlled live purchase using your approved operational procedure. Check that the Worker received it, then fulfill/deliver the generated license key through your customer delivery channel:

   ```sh
   npm run prod:purchase:verify -- --url=https://YOUR-DOMAIN --provider=stripe
   ```

### 7. PayPal live configuration and purchase check

1. In the PayPal Developer Dashboard, create a **live** REST app and live webhook at `https://YOUR-DOMAIN/webhooks/paypal`. Subscribe to `PAYMENT.CAPTURE.COMPLETED`, `BILLING.SUBSCRIPTION.PAYMENT.SUCCEEDED`, `PAYMENT.CAPTURE.REFUNDED`, and `PAYMENT.CAPTURE.REVERSED`; record the client ID, client secret, and webhook ID.
2. Set `PAYPAL_MODE=live` with the other three values through the secure production prompt:

   ```sh
   npm run prod:secrets:paypal
   npm run prod:provider:mapping -- --provider=paypal --product-ref=PAYPAL_LIVE_PRODUCT_ID --plan-ref=PAYPAL_LIVE_PLAN_ID --product-id=PRODUCT_UUID --plan-id=PLAN_UUID --minimum-amount=1000 --currency=EUR
   ```

3. Your production Order/Subscription creation code must set `custom_id=PAYPAL_LIVE_PRODUCT_ID|PAYPAL_LIVE_PLAN_ID`; this lets the Worker select the correct internal product/plan without trusting a browser callback.
4. Complete one approved live transaction, confirm the webhook, and deliver its license through your fulfillment process:

   ```sh
   npm run prod:purchase:verify -- --url=https://YOUR-DOMAIN --provider=paypal
   ```

### 8. Application activation and token lifecycle (production)

After a customer receives a production license key from your fulfillment channel, run the same protocol the shipped app uses. These commands write an ignored local test state file; pass a full HTTPS production URL every time:

```sh
npm run prod:client:activate -- --url=https://YOUR-DOMAIN --product=your-product-slug --license-key=XXXX-XXXX-XXXX-XXXX
npm run prod:client:revalidate -- --url=https://YOUR-DOMAIN
npm run prod:client:deactivate -- --url=https://YOUR-DOMAIN
```

The server returns a replacement token at each revalidation. A production client must save that replacement atomically in platform secure storage, while retaining the previous good token if the network request fails. Verify signatures offline at startup, and perform online revalidation on the server-provided schedule. Do not use `dev:client:issue-activate` in production: it is intentionally blocked.

<br/>

## Payment-provider setup

The Worker verifies events before fulfilling a mapped purchase and records provider event IDs to avoid duplicate issuance. It does **not** host checkout: your storefront/client creates payment sessions using the payment provider's normal APIs. Fees, availability, taxes, payouts, and chargebacks are provider/commercial decisions; verify current terms directly.

### Required: customer key fulfillment

This repository intentionally stores only a keyed hash of a license key, so a leaked D1 export cannot be used to activate software. It does not include an email sender or customer portal, and a payment webhook response is not a safe delivery channel for a customer key. Before production launch, connect your storefront/fulfillment service to the purchase flow so it delivers the generated key once (for example, a transactional-email service or authenticated customer portal), then stores only its own delivery receipt. The client scripts below take the delivered key as input; they do not retrieve keys from D1.

| Provider        | Matching secrets                                                                                  | Webhook URL            | Configure successful payment events                                           |
| --------------- | ------------------------------------------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------- |
| Stripe          | `STRIPE_WEBHOOK_SECRET`                                                                           | `/webhooks/stripe`     | Checkout/payment and subscription payment success with product/price metadata |
| PayPal          | `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET`, `PAYPAL_WEBHOOK_ID`, `PAYPAL_MODE` (`sandbox`/`live`) | `/webhooks/paypal`     | Completed capture/sale and subscription payment                               |
| Mollie classic  | `MOLLIE_API_KEY`                                                                                  | `/webhooks/mollie`     | Paid payment notification; Worker fetches payment before issuing              |
| Mollie Next-gen | `MOLLIE_WEBHOOK_SECRET`                                                                           | `/webhooks/mollie`     | Verified envelopes only; use classic callbacks for payments                                                    |
| Adyen           | `ADYEN_HMAC_KEY`                                                                                  | `/webhooks/adyen`      | Successful CAPTURE; configure manual/delayed capture notifications                                |
| GoCardless      | `GOCARDLESS_ACCESS_TOKEN`, `GOCARDLESS_WEBHOOK_SECRET`                                            | `/webhooks/gocardless` | Confirmed and recurring payment events                                        |

For every provider: (1) create a test account/application, (2) add only that provider's dashboard-issued fields to the matching named file, (3) run the matching `dev:secrets:PROVIDER` command, (4) map a test price, (5) trigger a test event, and (6) inspect transactions/licenses. Use production commands and live credentials only after the sandbox flow passes. Official webhook references: [Stripe](https://docs.stripe.com/webhooks), [PayPal](https://developer.paypal.com/api/webhooks/v1/verify-webhook-signature-post/), [Mollie](https://docs.mollie.com/reference/webhooks), [Adyen](https://docs.adyen.com/development-resources/webhooks/secure-webhooks/verify-hmac-signatures), [GoCardless](https://developer.gocardless.com/getting-started/webhooks/).

<br/>

## Public API and client rules

Public endpoints are `POST /api/v1/licenses/activate`, `POST /api/v1/licenses/validate`, `POST /api/v1/licenses/deactivate`, `POST /webhooks/:provider`, and `GET /health`. Admin API endpoints are under `/admin/api/*` and require `Authorization: Bearer ADMIN_API_TOKEN`.

Clients must verify Ed25519 signatures before trusting token claims, validate issuer/audience/product/device/expiry, and honor `offlineValidUntil`. Store activation tokens (not entered license keys) in platform secure storage. Detailed rules are in [client integration](docs/CLIENT-INTEGRATION.md); copyable, tested [Android, iOS, and Capacitor clients](examples/README.md) are included.

<br/>

## Operations, free tier, and safety

Before each release, use `npm run check`, `npm run prod:deploy:check`, then `npm run prod:deploy`; smoke-test `/health`, an admin call, and one provider event. Run `npm run prod:db:migrate` when a new migration ships. `npm run prod:backup` exports a SQL file that may include personal data—encrypt it and keep it outside the repository.

The project can run on Cloudflare's free Workers and D1 tiers for small traffic, but payment fees and custom domains are separate costs. D1 Free currently includes 5 million reads/day, 100,000 writes/day, and 5 GB storage; exceeding a daily D1 allowance makes requests fail until reset. Monitor usage and move to paid capacity before availability matters. [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/), [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/).

- Never commit `.dev.vars.*`, database exports, or private signing keys.
- Use distinct secret sets/key pairs in every environment.
- Require Cloudflare Access for `/admin*` and keep bearer authentication enabled.
- Register exact HTTPS webhook URLs and test provider retries/idempotency.
- Plan signing-key rotation around the maximum offline-token window.
- Review refunds, chargebacks, and subscription renewal policy before automatic fulfillment: supported refund/reversal events now conservatively revoke the linked license; subscription renewal and reversal-recovery policies still require storefront integration.
