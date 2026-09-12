import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";

const [environment, action, ...argv] = process.argv.slice(2);
if (
  !["development", "production"].includes(environment) ||
  !["issue-activate", "activate", "revalidate", "deactivate"].includes(action)
) {
  console.error(
    "Usage: node scripts/license-client.mjs <development|production> <issue-activate|activate|revalidate|deactivate> [--url=...] [--product=...] [--device-id=...] [--license-key=...]",
  );
  process.exit(1);
}

const args = Object.fromEntries(
  argv
    .filter((value) => value.startsWith("--"))
    .map((value) => {
      const [key, raw = "true"] = value.slice(2).split("=", 2);
      return [key, raw];
    }),
);
const stateFile = `.license-flow.${environment}.json`;
const state = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, "utf8")) : {};
const localSecrets = `.dev.vars.${environment}`;
const entries = existsSync(localSecrets)
  ? Object.fromEntries(
      readFileSync(localSecrets, "utf8")
        .split(/\r?\n/)
        .filter((line) => line && !line.startsWith("#"))
        .map((line) => {
          const index = line.indexOf("=");
          return [line.slice(0, index), line.slice(index + 1)];
        }),
    )
  : {};
const rl = createInterface({ input, output });
async function value(name, fallback, required = true) {
  const supplied = args[name] ?? fallback;
  if (supplied) return String(supplied);
  if (!required) return "";
  return (await rl.question(`${name}: `)).trim();
}
function save(next) {
  delete next.licenseKey; // Never retain the activation key in the diagnostic state file.
  writeFileSync(stateFile, `${JSON.stringify(next, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
}
async function post(url, path, body, admin = false) {
  const headers = { "Content-Type": "application/json" };
  if (admin) headers.Authorization = `Bearer ${entries.ADMIN_API_TOKEN ?? ""}`;
  const response = await fetch(new URL(path, url), {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
    headers,
    body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(payload)}`);
  return payload;
}

try {
  const defaultUrl = environment === "development" ? "http://localhost:8787" : state.serverUrl;
  const serverUrl = await value("url", defaultUrl);
  if (new URL(serverUrl).username || new URL(serverUrl).password || (new URL(serverUrl).protocol !== "https:" && !(environment === "development" && ["localhost", "127.0.0.1", "[::1]"].includes(new URL(serverUrl).hostname))))
    throw new Error("Production requires an explicit HTTPS --url=https://YOUR-DOMAIN.");
  const deviceId = await value("device-id", state.deviceId ?? crypto.randomUUID());
  if (action === "issue-activate") {
    if (environment !== "development")
      throw new Error(
        "Manual issue-activate is development-only. Activate a license key obtained from the real production fulfillment flow.",
      );
    const productId = await value("product-id", "");
    const planId = await value("plan-id", "");
    const product = await value("product", state.product ?? "demo-app");
    const email = await value("email", "", false);
    if (!entries.ADMIN_API_TOKEN)
      throw new Error(`ADMIN_API_TOKEN is missing from ${localSecrets}.`);
    const issued = await post(
      serverUrl,
      "/admin/api/licenses",
      { productId, planId, ...(email ? { email } : {}) },
      true,
    );
    const activated = await post(serverUrl, "/api/v1/licenses/activate", {
      licenseKey: issued.licenseKey,
      product,
      deviceId,
      deviceName: "license-client-script",
      platform: process.platform,
      appVersion: "dev-script",
    });
    save({ serverUrl, deviceId, product, licenseKey: issued.licenseKey, token: activated.token });
    console.log(`Issued and activated a development license. State is stored in ${stateFile}.`);
    console.log(
      JSON.stringify(
        {
          activationId: activated.activationId,
          expiresAt: activated.expiresAt,
          entitlements: activated.entitlements,
        },
        null,
        2,
      ),
    );
  } else if (action === "activate") {
    const product = await value("product", state.product);
    const licenseKey = await value("license-key", state.licenseKey);
    const activated = await post(serverUrl, "/api/v1/licenses/activate", {
      licenseKey,
      product,
      deviceId,
      deviceName: "license-client-script",
      platform: process.platform,
      appVersion: "dev-script",
    });
    save({ ...state, serverUrl, deviceId, product, licenseKey, token: activated.token });
    console.log(
      JSON.stringify(
        {
          activationId: activated.activationId,
          expiresAt: activated.expiresAt,
          entitlements: activated.entitlements,
        },
        null,
        2,
      ),
    );
  } else if (action === "revalidate") {
    const token = await value("token", state.token);
    const validated = await post(serverUrl, "/api/v1/licenses/validate", {
      activationToken: token,
      deviceId,
    });
    save({ ...state, serverUrl, deviceId, token: validated.token });
    console.log(
      JSON.stringify(
        {
          valid: validated.valid,
          expiresAt: validated.expiresAt,
          entitlements: validated.entitlements,
          revalidateAfterDays: validated.revalidateAfterDays,
        },
        null,
        2,
      ),
    );
  } else {
    const token = await value("token", state.token);
    const deactivated = await post(serverUrl, "/api/v1/licenses/deactivate", {
      activationToken: token,
      deviceId,
    });
    save({ ...state, serverUrl, deviceId, token: undefined });
    console.log(JSON.stringify(deactivated, null, 2));
  }
} finally {
  rl.close();
}
