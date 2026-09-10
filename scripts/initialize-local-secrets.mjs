import { copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";

const environment = process.argv[2];
if (!["development", "production"].includes(environment)) {
  console.error("Usage: node scripts/initialize-local-secrets.mjs <development|production>");
  process.exit(1);
}
const file = `.dev.vars.${environment}`;
if (existsSync(file)) {
  console.error(`${file} already exists; refusing to overwrite secrets.`);
  process.exit(1);
}
copyFileSync(".dev.vars.example", file);
const bytes = (length = 32) =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(length))).toString("base64url");
const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const privateKey = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString(
  "base64",
);
const publicKey = Buffer.from(await crypto.subtle.exportKey("spki", pair.publicKey)).toString(
  "base64",
);
let content = readFileSync(file, "utf8");
content = content
  .replace("change-me-to-a-long-random-value", bytes())
  .replace("change-me-to-a-long-random-value", bytes())
  .replace("change-me-to-a-different-long-random-value", bytes())
  .replace("LICENSE_SIGNING_PRIVATE_KEY_PKCS8=", `LICENSE_SIGNING_PRIVATE_KEY_PKCS8=${privateKey}`)
  .replace("LICENSE_SIGNING_PUBLIC_KEY_SPKI=", `LICENSE_SIGNING_PUBLIC_KEY_SPKI=${publicKey}`);
writeFileSync(file, content, { encoding: "utf8", mode: 0o600 });
console.log(`Created ${file} with randomized core secrets and a new Ed25519 key pair.`);
console.log(
  `Provider values remain blank: get them from the provider dashboard, then set them in ${file}.`,
);
console.log("This file is ignored by Git. Never copy values between development and production.");
