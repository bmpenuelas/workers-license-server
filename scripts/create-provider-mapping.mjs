import { runWrangler } from "./wrangler-command.mjs";

const [environment, ...rawArguments] = process.argv.slice(2);
if (!["development", "production"].includes(environment)) {
  console.error(
    "Usage: node scripts/create-provider-mapping.mjs <development|production> --provider=... --product-ref=... --plan-ref=... --product-id=... --plan-id=...",
  );
  process.exit(1);
}
const args = Object.fromEntries(
  rawArguments
    .filter((value) => value.startsWith("--"))
    .map((value) => {
      const [key, raw = ""] = value.slice(2).split("=", 2);
      return [key, raw];
    }),
);
const required = ["provider", "product-ref", "plan-ref", "product-id", "plan-id"];
if (required.some((key) => !args[key])) {
  console.error(
    "Usage: npm run dev:provider:mapping -- --provider=stripe --product-ref=my-app --plan-ref=pro --product-id=<uuid> --plan-id=<uuid>",
  );
  process.exit(1);
}
for (const key of required) {
  if (!/^[A-Za-z0-9_.:-]{1,160}$/.test(args[key]))
    throw new Error(`Unsafe or invalid --${key} value.`);
}
const id = crypto.randomUUID();
const minimum = args["minimum-amount"];
const currency = args.currency;
if ((minimum || currency || environment === "production") && (!/^[1-9]\d{0,11}$/.test(minimum ?? "") || !/^[A-Z]{3}$/.test(currency ?? ""))) throw new Error("Provide --minimum-amount=<positive minor units> and --currency=<uppercase ISO currency> (required in production).");
const sql = `INSERT INTO provider_mappings (id, provider, external_product_ref, external_plan_ref, product_id, plan_id, minimum_amount, currency, created_at) VALUES ('${id}', '${args.provider}', '${args["product-ref"]}', '${args["plan-ref"]}', '${args["product-id"]}', '${args["plan-id"]}', ${minimum ?? "NULL"}, ${currency ? `'${currency}'` : "NULL"}, '${new Date().toISOString()}');`;
const mode = environment === "production" ? "--remote" : "--local";
const database = `workers-license-server-${environment}`;
const result = runWrangler(
  ["d1", "execute", database, mode, "--env", environment, "--command", sql],
  { stdio: "inherit" },
);
process.exit(result.status ?? 1);
