import { spawnSync } from "node:child_process";

// Invoking the local JavaScript entry point avoids Windows/Git Bash failures when
// Node tries to spawn the wrangler.cmd shim directly.
export function runWrangler(args, options = {}) {
  const result = spawnSync(
    process.execPath,
    ["node_modules/wrangler/bin/wrangler.js", ...args],
    options,
  );
  if (result.error) console.error(`Could not start Wrangler: ${result.error.message}`);
  return result;
}
