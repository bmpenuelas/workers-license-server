import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: { maxWorkers: 1, fileParallelism: false },
  plugins: [cloudflareTest(async () => ({
    wrangler: { configPath: "./wrangler.jsonc" },
    miniflare: { bindings: {
      ADMIN_API_TOKEN: "test-admin-token",
      LICENSE_KEY_HMAC_SECRET: "test-license-hmac-secret-not-for-production",
      DEVICE_HASH_HMAC_SECRET: "test-device-hmac-secret-not-for-production",
      LICENSE_SIGNING_PRIVATE_KEY_PKCS8: "MC4CAQAwBQYDK2VwBCIEIB/4WFRUv0vQ+s9sMEXBvwRsKAuh5ib+5MMEgITGbnXL",
      LICENSE_SIGNING_PUBLIC_KEY_SPKI: "MCowBQYDK2VwAyEAK6x7aR+yWs7P2NBGSm36kSJouk9iZwSkAsfEC8cUNcw=",
      TEST_MIGRATIONS: await readD1Migrations(path.join(process.cwd(), "migrations")),
    } },
  }))],
});
