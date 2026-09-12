import { existsSync, readFileSync } from "node:fs";

const [environment, ...argv] = process.argv.slice(2);
if (!["development", "production"].includes(environment)) {
  console.error(
    "Usage: node scripts/verify-purchase.mjs <development|production> --url=https://YOUR-SERVER [--provider=stripe|paypal]",
  );
  process.exit(1);
}
const args = Object.fromEntries(
  argv
    .filter((value) => value.startsWith("--"))
    .map((value) => {
      const [key, raw = ""] = value.slice(2).split("=", 2);
      return [key, raw];
    }),
);
const file = `.dev.vars.${environment}`;
if (!existsSync(file)) throw new Error(`Missing ${file}.`);
const values = Object.fromEntries(
  readFileSync(file, "utf8")
    .split(/\r?\n/)
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const cut = line.indexOf("=");
      return [line.slice(0, cut), line.slice(cut + 1)];
    }),
);
const url = args.url ?? (environment === "development" ? "http://localhost:8787" : "");
if (!url) throw new Error("Production requires --url=https://YOUR-DOMAIN.");
const target = new URL(url);
if (target.username || target.password || (target.protocol !== "https:" && !(environment === "development" && ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname)))) throw new Error("Use HTTPS (HTTP is permitted only for loopback development).");
const response = await fetch(new URL("/admin/api/transactions", url), {
  redirect: "error",
  signal: AbortSignal.timeout(15_000),
  headers: { Authorization: `Bearer ${values.ADMIN_API_TOKEN}` },
});
const result = await response.json();
if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(result)}`);
const transactions = (result.results ?? result)
  .filter((row) => !args.provider || row.provider === args.provider)
  .slice(0, 10)
  .map((row) => ({
    id: row.id,
    provider: row.provider,
    event: row.provider_event_id,
    status: row.status,
    amount: row.amount,
    currency: row.currency,
    createdAt: row.created_at,
  }));
console.log(JSON.stringify(transactions, null, 2));
