import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import worker from "../src/index";

const adminToken = "test-admin-token";

async function request(path: string, method = "GET", body?: unknown, authorization = `Bearer ${adminToken}`) {
  return worker.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: { "Content-Type": "application/json", ...(authorization ? { Authorization: authorization } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }), env);
}

async function createCatalog() {
  const productResponse = await request("/admin/api/products", "POST", { name: "Example App", slug: "example-app" });
  const product = await productResponse.json<{ id: string }>();
  const planResponse = await request("/admin/api/plans", "POST", { productId: product.id, name: "Pro", slug: "pro", durationDays: 30, activationLimit: 2, offlineGraceDays: 14, revalidationDays: 7, entitlementCodes: ["export_pdf", "priority_support"] });
  const plan = await planResponse.json<{ id: string }>();
  return { productId: product.id, planId: plan.id };
}

describe("admin API", () => {
  beforeAll(async () => { await applyD1Migrations(env.DB, env.TEST_MIGRATIONS); });
  beforeEach(async () => {
    await env.DB.exec("DELETE FROM audit_events; DELETE FROM plan_entitlements; DELETE FROM activations; DELETE FROM licenses; DELETE FROM transactions; DELETE FROM provider_mappings; DELETE FROM entitlements; DELETE FROM plans; DELETE FROM products; DELETE FROM customers; DELETE FROM rate_limits;");
  });

  it("requires a valid bearer token on every admin API route and rejects invalid input", async () => {
    expect((await request("/admin/api/dashboard", "GET", undefined, "")).status).toBe(401);
    expect((await request("/admin/api/products", "GET", undefined, "Bearer wrong-token")).status).toBe(401);
    const invalid = await request("/admin/api/products", "POST", { name: "", slug: "Not a slug" });
    expect(invalid.status).toBe(400);
    expect((await invalid.json<{ error: { code: string } }>()).error.code).toBe("INVALID_REQUEST");
    expect((await request("/admin/api/licenses/not-an-id/unknown-action", "POST")).status).toBe(404);
  });

  it("blocks cross-site admin access, requires Bearer syntax, and protects the page", async () => {
    expect((await request("/admin/api/products", "GET", undefined, adminToken)).status).toBe(401);
    const cross = await worker.fetch(new Request("https://example.test/admin/api/products", { headers: { Authorization: `Bearer ${adminToken}`, Origin: "https://attacker.test" } }), env);
    expect(cross.status).toBe(403);
    const page = await worker.fetch(new Request("https://example.test/admin"), env);
    expect(page.headers.get("Content-Security-Policy")).toContain("script-src-attr 'none'");
    expect(page.headers.get("Content-Security-Policy")).not.toContain("unsafe-inline");
    expect(page.headers.get("X-Frame-Options")).toBe("DENY");
    expect(page.headers.get("Cache-Control")).toBe("no-store");
    expect(await page.text()).toContain('<script nonce="');
  });

  it("creates, lists, edits, and safely clears optional catalog limits", async () => {
    const { productId, planId } = await createCatalog();
    const products = await (await request("/admin/api/products")).json<{ results: { id: string; slug: string; status: string }[] }>();
    expect(products.results).toContainEqual(expect.objectContaining({ id: productId, slug: "example-app", status: "active" }));
    const entitlements = await env.DB.prepare("SELECT code FROM entitlements ORDER BY code").all<{ code: string }>();
    expect(entitlements.results.map((row) => row.code)).toEqual(["export_pdf", "priority_support"]);

    expect((await request(`/admin/api/plans/${planId}`, "PATCH", { name: "Unlimited Pro", durationDays: null, activationLimit: null, offlineGraceDays: 0, revalidationDays: 0 })).status).toBe(204);
    const plan = await env.DB.prepare("SELECT name,duration_days,activation_limit,offline_grace_days,revalidation_days FROM plans WHERE id=?").bind(planId).first<{ name: string; duration_days: number | null; activation_limit: number | null; offline_grace_days: number; revalidation_days: number }>();
    expect(plan).toEqual({ name: "Unlimited Pro", duration_days: null, activation_limit: null, offline_grace_days: 0, revalidation_days: 0 });

    expect((await request(`/admin/api/products/${productId}`, "PATCH", { status: "archived" })).status).toBe(204);
    const archived = await env.DB.prepare("SELECT status FROM products WHERE id=?").bind(productId).first<{ status: string }>();
    expect(archived?.status).toBe("archived");
  });

  it("issues and administers licenses without exposing stored license keys", async () => {
    const { productId, planId } = await createCatalog();
    const issued = await request("/admin/api/licenses", "POST", { productId, planId, email: "owner@example.test", metadata: { source: "test" } });
    expect(issued.status).toBe(201);
    const license = await issued.json<{ id: string; licenseKey: string }>();
    expect(license.licenseKey).toMatch(/^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/);

    const listed = await (await request("/admin/api/licenses?q=" + license.licenseKey.slice(0, 4))).json<{ results: { id: string; key_prefix: string }[] }>();
    expect(listed.results).toContainEqual(expect.objectContaining({ id: license.id, key_prefix: license.licenseKey.slice(0, 4) }));
    expect(JSON.stringify(listed)).not.toContain(license.licenseKey);

    const activation = await request("/api/v1/licenses/activate", "POST", { licenseKey: license.licenseKey, product: "example-app", deviceId: "device-12345678" }, "");
    const activationPayload = await activation.json<{ token: string }>();
    expect(activation.status).toBe(200);
    expect((await request(`/admin/api/licenses/${license.id}/suspend`, "POST")).status).toBe(204);
    expect((await request("/api/v1/licenses/validate", "POST", { activationToken: activationPayload.token, deviceId: "device-12345678" }, "")).status).toBe(403);
    expect((await request(`/admin/api/licenses/${license.id}/reactivate`, "POST")).status).toBe(204);
    expect((await request(`/admin/api/licenses/${license.id}/reset-activations`, "POST")).status).toBe(204);
    expect((await request("/api/v1/licenses/validate", "POST", { activationToken: activationPayload.token, deviceId: "device-12345678" }, "")).status).toBe(403);

    const audits = await (await request("/admin/api/audit-events")).json<{ results: { type: string; actor_type: string }[] }>();
    expect(audits.results).toEqual(expect.arrayContaining([expect.objectContaining({ type: "license_created", actor_type: "admin" }), expect.objectContaining({ type: "license_suspend", actor_type: "admin" }), expect.objectContaining({ type: "license_reset_activations", actor_type: "admin" })]));
  });

  it("anonymizes customer data while preserving the administrative audit trail", async () => {
    const { productId, planId } = await createCatalog();
    await request("/admin/api/licenses", "POST", { productId, planId, email: "privacy@example.test" });
    const customers = await (await request("/admin/api/customers")).json<{ results: { id: string; email: string }[] }>();
    const customer = customers.results[0]!;
    expect((await request(`/admin/api/customers/${customer.id}/anonymize`, "POST")).status).toBe(204);
    const updated = await (await request("/admin/api/customers")).json<{ results: { id: string; email: string | null; anonymized_at: string | null }[] }>();
    expect(updated.results).toContainEqual(expect.objectContaining({ id: customer.id, email: null }));
    const audit = await env.DB.prepare("SELECT type,actor_type FROM audit_events WHERE type='customer_anonymized'").first<{ type: string; actor_type: string }>();
    expect(audit).toEqual({ type: "customer_anonymized", actor_type: "admin" });
  });

  it("lets an administrator revoke one device without exposing its device identifier", async () => {
    const { productId, planId } = await createCatalog();
    const issued = await (await request("/admin/api/licenses", "POST", { productId, planId })).json<{ id: string; licenseKey: string }>();
    const activated = await (await request("/api/v1/licenses/activate", "POST", { licenseKey: issued.licenseKey, product: "example-app", deviceId: "device-12345678", deviceName: "Example phone" }, "")).json<{ token: string }>();
    const activations = await (await request(`/admin/api/licenses/${issued.id}/activations`)).json<{ results: { id: string; device_hash?: string }[] }>();
    expect(activations.results).toHaveLength(1);
    expect(activations.results[0]).not.toHaveProperty("device_hash");
    expect((await request(`/admin/api/activations/${activations.results[0]!.id}/revoke`, "POST")).status).toBe(204);
    expect((await request("/api/v1/licenses/validate", "POST", { activationToken: activated.token, deviceId: "device-12345678" }, "")).status).toBe(403);
  });
});
