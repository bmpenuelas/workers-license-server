// Project rule for `rds cloudflare push-secrets`. rds parses the private file strictly and uploads only the
// names of the selected group; which file may be uploaded to which environment is decided here.
import { basename } from "node:path";

/** Throws, never printing a value, when the file does not belong to the environment being uploaded to. */
export function secrets({ environment, file, values }) {
  const expected = `.dev.vars.${environment}`;
  if (basename(file) !== expected) {
    throw new Error(
      `Secrets for ${environment} must come from ${expected}; never copy values between development and production.`,
    );
  }
  return values;
}
