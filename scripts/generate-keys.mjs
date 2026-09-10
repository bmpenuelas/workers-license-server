import { writeFileSync } from "node:fs";

const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const privateKey = Buffer.from(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)).toString(
  "base64",
);
const publicKey = Buffer.from(await crypto.subtle.exportKey("spki", keyPair.publicKey)).toString(
  "base64",
);
const target = process.argv[2];
const output = `LICENSE_SIGNING_PRIVATE_KEY_PKCS8=${privateKey}\nLICENSE_SIGNING_PUBLIC_KEY_SPKI=${publicKey}\n`;

if (target) {
  writeFileSync(target, output, { encoding: "utf8", flag: "wx", mode: 0o600 });
  console.log(
    `Wrote a new key pair to ${target}. Keep this file private and delete it after setting Worker secrets.`,
  );
} else {
  console.log(output);
  console.log(
    "Copy these values only into your uncommitted .dev.vars or enter them interactively with npm run secrets:core.",
  );
}
