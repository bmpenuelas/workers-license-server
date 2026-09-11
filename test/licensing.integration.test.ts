import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { generateLicenseKey, keyedHash, verifyActivationToken } from "../src/crypto";
import worker from "../src/index";

async function request(path: string, body?: unknown, headers: HeadersInit = {}) { return worker.fetch(new Request(`https://example.test${path}`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }), env); }
async function createFixture(limit = 1, status = "active", expiresAt: string | null = null) {
  const time = new Date().toISOString(); const product = crypto.randomUUID(); const plan = crypto.randomUUID(); const license = crypto.randomUUID(); const key = generateLicenseKey();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO products (id,slug,name,status,created_at,updated_at) VALUES (?,?,?,?,?,?)").bind(product, `app-${product.slice(0,8)}`, "App", "active", time,time),
    env.DB.prepare("INSERT INTO plans (id,product_id,slug,name,duration_days,activation_limit,offline_grace_days,revalidation_days,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)").bind(plan,product,"standard","Standard",null,limit,30,14,"active",time,time),
    env.DB.prepare("INSERT INTO entitlements (id,product_id,code,name,created_at) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),product,"export_pdf","Export PDF",time),
    env.DB.prepare("INSERT INTO licenses (id,product_id,plan_id,license_key_hash,key_prefix,status,issued_at,expires_at,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)").bind(license,product,plan,await keyedHash(key.replaceAll("-",""),env.LICENSE_KEY_HMAC_SECRET),key.slice(0,4),status,time,expiresAt,"{}",time,time),
  ]);
  const entitlement = await env.DB.prepare("SELECT id FROM entitlements WHERE product_id=?").bind(product).first<{id:string}>(); await env.DB.prepare("INSERT INTO plan_entitlements (plan_id,entitlement_id) VALUES (?,?)").bind(plan,entitlement?.id).run();
  return { key, product: `app-${product.slice(0,8)}`, license };
}
describe("public licensing API", () => {
  beforeAll(async () => { await applyD1Migrations(env.DB, env.TEST_MIGRATIONS); });
  beforeEach(async () => { await env.DB.exec("DELETE FROM audit_events; DELETE FROM plan_entitlements; DELETE FROM activations; DELETE FROM licenses; DELETE FROM transactions; DELETE FROM entitlements; DELETE FROM plans; DELETE FROM customers; DELETE FROM products; DELETE FROM rate_limits;"); });
  it("generates friendly keys and activates once, idempotently", async () => { const key=generateLicenseKey();expect(key).toMatch(/^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/); const f=await createFixture(1); const body={licenseKey:f.key,product:f.product,deviceId:"device-12345678"}; const one=await request("/api/v1/licenses/activate",body);expect(one.status).toBe(200);const first=await one.json<{activationId:string;token:string;entitlements:string[];revalidateAfterDays:number}>();expect(first.entitlements).toEqual(["export_pdf"]);expect(first.revalidateAfterDays).toBe(14);const two=await request("/api/v1/licenses/activate",body);expect((await two.json<{activationId:string}>()).activationId).toBe(first.activationId); });
  it("keeps wildcard CORS for native and arbitrary browser origins", async () => {
    const native = await worker.fetch(new Request("https://example.test/api/v1/licenses/activate", { method: "OPTIONS", headers: { "Access-Control-Request-Method": "POST" } }), env);
    const browser = await worker.fetch(new Request("https://example.test/api/v1/licenses/activate", { method: "OPTIONS", headers: { Origin: "https://untrusted.example", "Access-Control-Request-Method": "POST" } }), env);
    expect(native.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(browser.headers.get("Access-Control-Allow-Origin")).toBe("*");
  });
  it("rejects oversized licensing bodies before they can consume a rate-limit attempt", async () => {
    const response = await worker.fetch(new Request("https://example.test/api/v1/licenses/activate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ padding: "a".repeat(16 * 1024) }) }), env);
    const limits = await env.DB.prepare("SELECT COUNT(*) AS count FROM rate_limits").first<{ count: number }>();
    expect(response.status).toBe(413);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect((await response.json<{ error: { code: string } }>()).error.code).toBe("PAYLOAD_TOO_LARGE");
    expect(limits?.count).toBe(0);
  });
  it("retains the D1 rate limit for activation attempts", async () => {
    const f = await createFixture(); const body = { licenseKey: f.key, product: f.product, deviceId: "device-12345678" };
    for (let attempt = 0; attempt < 20; attempt += 1) expect((await request("/api/v1/licenses/activate", body)).status).toBe(200);
    const limited = await request("/api/v1/licenses/activate", body);
    expect(limited.status).toBe(429);
    expect((await limited.json<{ error: { code: string } }>()).error.code).toBe("RATE_LIMITED");
  });
  it("retains the D1 rate limit for validation attempts", async () => {
    const f = await createFixture(); const activation = await request("/api/v1/licenses/activate", { licenseKey: f.key, product: f.product, deviceId: "device-12345678" });
    const body = { activationToken: (await activation.json<{ token: string }>()).token, deviceId: "device-12345678" };
    for (let attempt = 0; attempt < 20; attempt += 1) expect((await request("/api/v1/licenses/validate", body)).status).toBe(200);
    const limited = await request("/api/v1/licenses/validate", body);
    expect(limited.status).toBe(429);
    expect((await limited.json<{ error: { code: string } }>()).error.code).toBe("RATE_LIMITED");
  });
  it("enforces device limits, supports deactivation and reactivation", async () => { const f=await createFixture(1);const a={licenseKey:f.key,product:f.product,deviceId:"device-12345678"};const r=await request("/api/v1/licenses/activate",a);const token=(await r.json<{token:string}>()).token;const denied=await request("/api/v1/licenses/activate",{...a,deviceId:"device-abcdefgh"});expect(denied.status).toBe(409);expect((await denied.json<{error:{code:string}}>()).error.code).toBe("ACTIVATION_LIMIT_REACHED");expect((await request("/api/v1/licenses/deactivate",{activationToken:token,deviceId:a.deviceId})).status).toBe(200);expect((await request("/api/v1/licenses/activate",{...a,deviceId:"device-abcdefgh"})).status).toBe(200); });
  it.each([["revoked","LICENSE_REVOKED"],["suspended","LICENSE_SUSPENDED"]] as const)("rejects %s licenses",async(status,code)=>{const f=await createFixture(1,status);const r=await request("/api/v1/licenses/activate",{licenseKey:f.key,product:f.product,deviceId:"device-12345678"});expect((await r.json<{error:{code:string}}>()).error.code).toBe(code);});
  it("rejects expired licenses and product mismatches",async()=>{const f=await createFixture(1,"active","2020-01-01T00:00:00.000Z");expect((await request("/api/v1/licenses/activate",{licenseKey:f.key,product:f.product,deviceId:"device-12345678"})).status).toBe(403);const r=await request("/api/v1/licenses/activate",{licenseKey:f.key,product:"other-product",deviceId:"device-12345678"});expect((await r.json<{error:{code:string}}>()).error.code).toBe("PRODUCT_MISMATCH");});
  it("verifies signed tokens and detects tampering",async()=>{const f=await createFixture();const r=await request("/api/v1/licenses/activate",{licenseKey:f.key,product:f.product,deviceId:"device-12345678"});const token=(await r.json<{token:string}>()).token;await expect(verifyActivationToken(env,token)).resolves.toMatchObject({licenseId:f.license});const parts=token.split(".");const signature=parts[2]!;parts[2]=(signature.startsWith("a")?"b":"a")+signature.slice(1);const tampered=parts.join(".");await expect(verifyActivationToken(env,tampered)).rejects.toMatchObject({code:"INVALID_ACTIVATION_TOKEN"});expect((await request("/api/v1/licenses/validate",{activationToken:tampered,deviceId:"device-12345678"})).status).toBe(401);});
  it("requires admin authorization",async()=>{expect((await worker.fetch(new Request("https://example.test/admin/api/dashboard"),env)).status).toBe(401);expect((await worker.fetch(new Request("https://example.test/admin/api/dashboard",{headers:{Authorization:"Bearer test-admin-token"}}),env)).status).toBe(200);});
});
