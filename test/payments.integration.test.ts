import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { adyenProvider, goCardlessProvider, paypalProvider, processPurchase, stripeProvider } from "../src/payments";
import type { NormalizedPurchaseEvent } from "../src/types";

const purchase = (overrides: Partial<NormalizedPurchaseEvent> = {}): NormalizedPurchaseEvent => ({ provider: "stripe", eventId: "evt_one", externalTransactionId: "pi_one", eventType: "purchase", productReference: "app", planReference: "pro", email: "owner@example.test", metadata: {}, ...overrides });

async function stripeEvent(type: string, object: Record<string, unknown>) {
  const body = JSON.stringify({ id: "evt_test", type, data: { object } });
  const timestamp = Math.floor(Date.now() / 1000);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("test-stripe"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const tag = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${body}`)));
  const signature = Array.from(tag, byte => byte.toString(16).padStart(2, "0")).join("");
  return new Request("https://example.test/webhooks/stripe", { method: "POST", body, headers: { "Stripe-Signature": `t=${timestamp},v1=${signature}` } });
}

describe("payment security", () => {
  beforeAll(async () => { await applyD1Migrations(env.DB, env.TEST_MIGRATIONS); });
  beforeEach(async () => {
    await env.DB.exec("DELETE FROM payment_settlements; DELETE FROM audit_events; DELETE FROM activations; DELETE FROM licenses; DELETE FROM transactions; DELETE FROM provider_mappings; DELETE FROM plan_entitlements; DELETE FROM entitlements; DELETE FROM plans; DELETE FROM customers; DELETE FROM products; DELETE FROM rate_limits;");
    const product = crypto.randomUUID(), plan = crypto.randomUUID(), stamp = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare("INSERT INTO products (id,slug,name,created_at,updated_at) VALUES (?,'app','App',?,?)").bind(product, stamp, stamp),
      env.DB.prepare("INSERT INTO plans (id,product_id,slug,name,created_at,updated_at) VALUES (?,?,'pro','Pro',?,?)").bind(plan, product, stamp, stamp),
      env.DB.prepare("INSERT INTO provider_mappings (id,provider,external_product_ref,external_plan_ref,product_id,plan_id,created_at) VALUES (?,'stripe','app','pro',?,?,?)").bind(crypto.randomUUID(), product, plan, stamp),
    ]);
  });

  it("fails production fulfillment closed until amount and currency are configured", async () => {
    const production = { ...env, ENVIRONMENT: "production" };
    await expect(processPurchase(production, purchase({ amount: 1000, currency: "EUR" }))).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await env.DB.exec("UPDATE provider_mappings SET minimum_amount=1000,currency='EUR';");
    await expect(processPurchase(production, purchase({ amount: 999, currency: "EUR" }))).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await expect(processPurchase(production, purchase({ amount: 1000, currency: "USD" }))).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    expect((await processPurchase(production, purchase({ amount: 1000, currency: "EUR" }))).licenseKey).toBeTruthy();
  });

  it("atomically issues once for simultaneous deliveries and different event IDs for one payment", async () => {
    const results = await Promise.all([processPurchase(env, purchase()), processPurchase(env, purchase()), processPurchase(env, purchase({ eventId: "evt_two" }))]);
    expect(results.filter(result => result.licenseKey)).toHaveLength(1);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM licenses").first()).toEqual({ n: 1 });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM payment_settlements").first()).toEqual({ n: 1 });
  });

  it("revokes only the refunded payment and never issues a license for cancellation", async () => {
    await processPurchase(env, purchase());
    await processPurchase(env, purchase({ eventId: "evt_other", externalTransactionId: "pi_other" }));
    await processPurchase(env, purchase({ eventId: "evt_refund", eventType: "refund", productReference: "", planReference: "" }));
    const rows = await env.DB.prepare("SELECT status FROM licenses ORDER BY status").all();
    expect(rows.results).toEqual([{ status: "active" }, { status: "revoked" }]);
    await processPurchase(env, purchase({ eventId: "evt_cancel", eventType: "cancellation", externalTransactionId: "pi_other" }));
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM licenses WHERE status='active'").first()).toEqual({ n: 0 });
  });

  it("keeps an out-of-order refund tombstone and will not resurrect the payment", async () => {
    await processPurchase(env, purchase({ eventId: "evt_refund", eventType: "refund" }));
    expect(await processPurchase(env, purchase())).toEqual({ duplicate: true });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM licenses").first()).toEqual({ n: 0 });
  });

  it("rolls back the event receipt when issuance fails, permitting a real retry", async () => {
    await env.DB.exec("CREATE TRIGGER test_fail_license BEFORE INSERT ON licenses BEGIN SELECT RAISE(ABORT, 'test_failure'); END;");
    try { await expect(processPurchase(env, purchase())).rejects.toThrow(); }
    finally { await env.DB.exec("DROP TRIGGER test_fail_license;"); }
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM transactions").first()).toEqual({ n: 0 });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM customers").first()).toEqual({ n: 0 });
    expect((await processPurchase(env, purchase())).licenseKey).toBeTruthy();
  });

  it("does not fulfill unpaid Stripe Checkout and handles delayed settlement", async () => {
    const object = { id: "cs_one", payment_intent: "pi_one", mode: "payment", payment_status: "unpaid", metadata: { license_product_ref: "app", license_plan_ref: "pro" } };
    const configured = { ...env, STRIPE_WEBHOOK_SECRET: "test-stripe" };
    expect(await stripeProvider.verifyAndNormalize(await stripeEvent("checkout.session.completed", object), configured)).toBeNull();
    expect(await stripeProvider.verifyAndNormalize(await stripeEvent("checkout.session.async_payment_succeeded", { ...object, payment_status: "paid" }), configured)).toMatchObject({ externalTransactionId: "pi_one", eventType: "purchase" });
    expect(await stripeProvider.verifyAndNormalize(await stripeEvent("checkout.session.completed", { ...object, payment_status: "paid", mode: "subscription" }), configured)).toBeNull();
  });

  it("links Stripe refunds without requiring metadata on the charge", async () => {
    const event = await stripeProvider.verifyAndNormalize(await stripeEvent("charge.refunded", { id: "ch_one", payment_intent: "pi_one" }), { ...env, STRIPE_WEBHOOK_SECRET: "test-stripe" });
    expect(event).toMatchObject({ externalTransactionId: "pi_one", eventType: "refund" });
  });

  it("handles a signed batch of GoCardless paid refunds and chargebacks without minting", async () => {
    const body = JSON.stringify({ events: [
      { id: "ev_refund", resource_type: "refunds", action: "paid", links: { payment: "PM_one" } },
      { id: "ev_chargeback", resource_type: "payments", action: "charged_back", links: { payment: "PM_two" } },
    ] });
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("gc-secret"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const tag = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
    const signature = Array.from(tag, byte => byte.toString(16).padStart(2, "0")).join("");
    const events = await goCardlessProvider.verifyAndNormalize(new Request("https://example.test", { method: "POST", body, headers: { "Webhook-Signature": signature } }), { ...env, GOCARDLESS_WEBHOOK_SECRET: "gc-secret", GOCARDLESS_ACCESS_TOKEN: "unused-for-signed-reversals" });
    expect(events).toEqual([
      expect.objectContaining({ externalTransactionId: "PM_one", eventType: "refund" }),
      expect.objectContaining({ externalTransactionId: "PM_two", eventType: "refund" }),
    ]);
  });

  it("rejects a fake PayPal notification before making an OAuth request", async () => {
    await expect(paypalProvider.verifyAndNormalize(new Request("https://example.test", { method: "POST", body: "{}" }), { ...env, PAYPAL_CLIENT_ID: "test", PAYPAL_CLIENT_SECRET: "test", PAYPAL_WEBHOOK_ID: "test" })).rejects.toMatchObject({ code: "WEBHOOK_SIGNATURE_INVALID" });
  });

  it("verifies every Adyen batch item, and does not treat authorization as settlement", async () => {
    const rawKey = new Uint8Array(32).fill(1);
    const key = await crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    async function item(code: string, ref: string) {
      const fields = [ref, "original-payment", "merchant", "app|pro", "100", "EUR", code, "true"];
      const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(fields.join(":"))));
      return { NotificationRequestItem: { pspReference: ref, originalReference: "original-payment", merchantAccountCode: "merchant", merchantReference: "app|pro", amount: { value: 100, currency: "EUR" }, eventCode: code, success: "true", additionalData: { hmacSignature: btoa(String.fromCharCode(...signature)) } } };
    }
    const configured = { ...env, ADYEN_HMAC_KEY: "01".repeat(32) };
    const request = (notificationItems: unknown[]) => new Request("https://example.test", { method: "POST", body: JSON.stringify({ notificationItems }) });
    expect(await adyenProvider.verifyAndNormalize(request([await item("AUTHORISATION", "one")]), configured)).toEqual([]);
    expect(await adyenProvider.verifyAndNormalize(request([await item("CAPTURE", "one"), await item("REFUND", "two")]), configured)).toHaveLength(2);
    await expect(adyenProvider.verifyAndNormalize(request([await item("CAPTURE", "one"), { NotificationRequestItem: {} }]), configured)).rejects.toMatchObject({ code: "WEBHOOK_SIGNATURE_INVALID" });
  });
});
