import { describe, expect, it } from "vitest";
import { LicenseClient, type LicenseClaims, type SecureStore, verifyToken } from "../src/index";

const encoder = new TextEncoder();
const base64Url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
const store = (): SecureStore & { values: Map<string, string> } => {
  const values = new Map<string, string>();
  return { values, get: async (key) => values.get(key) ?? null, set: async (key, value) => { values.set(key, value); }, remove: async (key) => { values.delete(key); } };
};

async function signedToken(deviceId: string, claims: Partial<LicenseClaims> = {}) {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const header = base64Url(encoder.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "default" })));
  const payload = base64Url(encoder.encode(JSON.stringify({ version: 1, iss: "https://licenses.example.test", aud: "example-clients", licenseId: "license", productId: "product-uuid", planId: "pro", activationId: "activation", deviceId, issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2030-01-01T00:00:00.000Z", offlineValidUntil: "2030-01-01T00:00:00.000Z", entitlements: ["pro"], ...claims })));
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, encoder.encode(`${header}.${payload}`)));
  return { token: `${header}.${payload}.${base64Url(signature)}`, publicKey: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)))) };
}

describe("Capacitor LicenseClient", () => {
  it("verifies before saving and never persists the entered license key", async () => {
    const secureStore = store();
    const deviceId = "device-under-test";
    await secureStore.set("workers-license.device-id", deviceId);
    const signed = await signedToken(deviceId);
    const client = new LicenseClient({ serverUrl: "https://licenses.example.test", product: "example", productId: "product-uuid", issuer: "https://licenses.example.test", audience: "example-clients", publicKeySpkiBase64: signed.publicKey }, secureStore, async () => new Response(JSON.stringify({ token: signed.token, revalidateAfterDays: 7 }), { status: 200 }));
    const result = await client.activate("ABCD-EFGH-JKLM-NPQR");
    expect(result.claims.entitlements).toEqual(["pro"]);
    expect(secureStore.values.get("workers-license.activation-token")).toBe(signed.token);
    expect([...secureStore.values.values()]).not.toContain("ABCD-EFGH-JKLM-NPQR");
  });

  it("rejects a validly signed token for another installation", async () => {
    const signed = await signedToken("another-device");
    await expect(verifyToken(signed.token, { serverUrl: "https://licenses.example.test", product: "example", productId: "product-uuid", issuer: "https://licenses.example.test", audience: "example-clients", publicKeySpkiBase64: signed.publicKey }, "this-device")).rejects.toMatchObject({ message: "Activation token is not for this app installation." });
  });
  it("pins the product UUID independently of the activation slug", async () => {
    const signed = await signedToken("device-under-test");
    const config = { serverUrl: "https://licenses.example.test", product: "example", productId: "different-product", issuer: "https://licenses.example.test", audience: "example-clients", publicKeySpkiBase64: signed.publicKey };
    await expect(verifyToken(signed.token, config, "device-under-test")).rejects.toThrow("not for this app");
  });

  it.each([{ expiresAt: "not-a-date" }, { offlineValidUntil: "2020-01-01T00:00:00.000Z" }, { issuedAt: "2099-01-01T00:00:00.000Z" }])("fails closed on invalid token dates: %j", async claims => {
    const signed = await signedToken("device-under-test", claims);
    await expect(verifyToken(signed.token, { serverUrl: "https://licenses.example.test", product: "example", productId: "product-uuid", issuer: "https://licenses.example.test", audience: "example-clients", publicKeySpkiBase64: signed.publicKey }, "device-under-test")).rejects.toThrow();
  });

  it("drops cached access on an authoritative revocation but retains it on network failure", async () => {
    const secureStore = store(); await secureStore.set("workers-license.activation-token", "old-token");
    const config = { serverUrl: "https://licenses.example.test", product: "example", productId: "product-uuid", issuer: "issuer", audience: "audience", publicKeySpkiBase64: "unused" };
    const offline = new LicenseClient(config, secureStore, async () => { throw new Error("offline"); });
    await expect(offline.revalidate()).rejects.toMatchObject({ code: "NETWORK_ERROR" });
    expect(secureStore.values.has("workers-license.activation-token")).toBe(true);
    const revoked = new LicenseClient(config, secureStore, async (_url, init) => {
      expect(init.redirect).toBe("error"); expect(init.credentials).toBe("omit");
      return new Response(JSON.stringify({ error: { code: "LICENSE_REVOKED" } }), { status: 403 });
    });
    await expect(revoked.revalidate()).rejects.toMatchObject({ code: "LICENSE_REVOKED" });
    expect(secureStore.values.has("workers-license.activation-token")).toBe(false);
  });

  it("serializes concurrent initialization of the install identity", async () => {
    const client = new LicenseClient({ serverUrl: "https://licenses.example.test", product: "example", productId: "product-uuid", issuer: "issuer", audience: "audience", publicKeySpkiBase64: "unused" }, store());
    expect(new Set(await Promise.all(Array.from({ length: 10 }, () => client.deviceId()))).size).toBe(1);
  });

});
