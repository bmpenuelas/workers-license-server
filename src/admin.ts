import { Hono } from "hono";
import { z } from "zod";
import { generateLicenseKey, keyedHash, timingSafeEqual } from "./crypto";
import { ApiError } from "./errors";
import { allowAttempt, audit, id, now, redactCustomer } from "./repository";
import type { Env } from "./types";

type Bindings = { Bindings: Env };
const json = <T extends z.ZodType>(schema: T, value: unknown): z.infer<T> => {
  const result = schema.safeParse(value);
  if (!result.success) throw new ApiError("INVALID_REQUEST", 400, result.error.issues[0]?.message);
  return result.data;
};

async function requireAdmin(c: { req: { header(name: string): string | undefined }; env: Env }) {
  const bearer = c.req.header("Authorization")?.match(/^Bearer ([^\s]+)$/i)?.[1];
  if (!c.env.ADMIN_API_TOKEN || !bearer || bearer.length > 1024 || !(await timingSafeEqual(bearer, c.env.ADMIN_API_TOKEN))) throw new ApiError("UNAUTHORIZED", 401);
}

const productSchema = z.object({ slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/), name: z.string().min(1).max(120), status: z.enum(["active", "archived"]).default("active") });
const planSchema = z.object({ productId: z.string().uuid(), slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/), name: z.string().min(1).max(120), durationDays: z.number().int().positive().max(36500).nullable().default(null), activationLimit: z.number().int().positive().nullable().default(null), offlineGraceDays: z.number().int().min(0).max(365).default(30), revalidationDays: z.number().int().min(0).max(365).default(14), status: z.enum(["active", "archived"]).default("active"), entitlementCodes: z.array(z.string().regex(/^[a-z][a-z0-9_]{1,63}$/)).max(16).transform((codes) => [...new Set(codes)]).default([]) });
const licenseSchema = z.object({ productId: z.string().uuid(), planId: z.string().uuid(), email: z.string().email().optional(), metadata: z.record(z.string(), z.unknown()).default({}) });

export const admin = new Hono<Bindings>();
admin.use("*", async (c, next) => {
  // Admin browser requests are same-origin. This restriction deliberately does
  // not apply to native/cross-origin licensing clients or bearer-auth CLI calls.
  const origin = c.req.header("Origin");
  if ((origin && origin !== new URL(c.req.url).origin) || c.req.header("Sec-Fetch-Site") === "cross-site") throw new ApiError("UNAUTHORIZED", 403);
  await allowAttempt(c.env, c.req.raw, "admin", 120);
  await requireAdmin(c); await next();
});

admin.get("/dashboard", async (c) => {
  const [licenses, activeLicenses, activeDevices, customers] = await Promise.all([
    c.env.DB.prepare("SELECT COUNT(*) AS count FROM licenses").first<{ count: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) AS count FROM licenses WHERE status = 'active' AND (expires_at IS NULL OR expires_at > ?) ").bind(now()).first<{ count: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) AS count FROM activations WHERE deactivated_at IS NULL AND revoked_at IS NULL").first<{ count: number }>(),
    c.env.DB.prepare("SELECT COUNT(*) AS count FROM customers WHERE anonymized_at IS NULL").first<{ count: number }>(),
  ]);
  return c.json({ licenses: licenses?.count ?? 0, activeLicenses: activeLicenses?.count ?? 0, activeDevices: activeDevices?.count ?? 0, customers: customers?.count ?? 0 });
});

admin.get("/products", async (c) => c.json(await c.env.DB.prepare("SELECT * FROM products ORDER BY name").all()));
admin.post("/products", async (c) => {
  const input = json(productSchema, await c.req.json()); const timestamp = now(); const product = { id: id(), ...input, createdAt: timestamp, updatedAt: timestamp };
  await c.env.DB.prepare("INSERT INTO products (id, slug, name, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(product.id, product.slug, product.name, product.status, timestamp, timestamp).run();
  await audit(c.env, "product_created", "admin", { productId: product.id }); return c.json(product, 201);
});
admin.patch("/products/:id", async (c) => {
  const input = json(productSchema.partial(), await c.req.json());
  if (!Object.keys(input).length) throw new ApiError("INVALID_REQUEST");
  const old = await c.env.DB.prepare("SELECT * FROM products WHERE id = ?").bind(c.req.param("id")).first(); if (!old) throw new ApiError("NOT_FOUND", 404);
  await c.env.DB.prepare("UPDATE products SET slug = ?, name = ?, status = ?, updated_at = ? WHERE id = ?").bind(input.slug ?? old.slug, input.name ?? old.name, input.status ?? old.status, now(), c.req.param("id")).run();
  await audit(c.env, "product_updated", "admin", { productId: c.req.param("id") }); return c.body(null, 204);
});

admin.get("/plans", async (c) => c.json(await c.env.DB.prepare("SELECT p.*, pr.slug AS product_slug FROM plans p JOIN products pr ON pr.id = p.product_id ORDER BY pr.name, p.name").all()));
admin.post("/plans", async (c) => {
  const input = json(planSchema, await c.req.json()); const timestamp = now(); const planId = id();
  await c.env.DB.batch([
    c.env.DB.prepare("INSERT INTO plans (id, product_id, slug, name, duration_days, activation_limit, offline_grace_days, revalidation_days, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(planId, input.productId, input.slug, input.name, input.durationDays, input.activationLimit, input.offlineGraceDays, input.revalidationDays, input.status, timestamp, timestamp),
    ...input.entitlementCodes.map((code) => c.env.DB.prepare("INSERT OR IGNORE INTO entitlements (id, product_id, code, name, created_at) VALUES (?, ?, ?, ?, ?)").bind(id(), input.productId, code, code.replaceAll("_", " "), timestamp)),
  ]);
  if (input.entitlementCodes.length) { const rights = await c.env.DB.prepare("SELECT id FROM entitlements WHERE product_id = ? AND code IN (" + input.entitlementCodes.map(() => "?").join(",") + ")").bind(input.productId, ...input.entitlementCodes).all<{ id: string }>(); if (rights.results.length) await c.env.DB.batch(rights.results.map((row) => c.env.DB.prepare("INSERT INTO plan_entitlements (plan_id, entitlement_id) VALUES (?, ?)").bind(planId, row.id))); }
  await audit(c.env, "plan_created", "admin", { planId }); return c.json({ id: planId }, 201);
});
admin.patch("/plans/:id", async (c) => {
  const input = json(planSchema.partial(), await c.req.json()); const current = await c.env.DB.prepare("SELECT * FROM plans WHERE id = ?").bind(c.req.param("id")).first<Record<string, unknown>>(); if (!current) throw new ApiError("NOT_FOUND", 404);
  await c.env.DB.prepare("UPDATE plans SET name=?, activation_limit=?, duration_days=?, offline_grace_days=?, revalidation_days=?, status=?, updated_at=? WHERE id=?").bind(input.name ?? current.name, input.activationLimit === undefined ? current.activation_limit : input.activationLimit, input.durationDays === undefined ? current.duration_days : input.durationDays, input.offlineGraceDays ?? current.offline_grace_days, input.revalidationDays ?? current.revalidation_days, input.status ?? current.status, now(), c.req.param("id")).run();
  if (input.entitlementCodes) { await c.env.DB.prepare("DELETE FROM plan_entitlements WHERE plan_id = ?").bind(c.req.param("id")).run(); if (input.entitlementCodes.length) { const rights = await c.env.DB.prepare("SELECT id FROM entitlements WHERE product_id = ? AND code IN (" + input.entitlementCodes.map(() => "?").join(",") + ")").bind(current.product_id, ...input.entitlementCodes).all<{ id: string }>(); if (rights.results.length) await c.env.DB.batch(rights.results.map((r) => c.env.DB.prepare("INSERT INTO plan_entitlements (plan_id, entitlement_id) VALUES (?, ?)").bind(c.req.param("id"), r.id))); } }
  await audit(c.env, "plan_updated", "admin", { planId: c.req.param("id") }); return c.body(null, 204);
});

admin.get("/licenses", async (c) => { const q = c.req.query("q")?.slice(0, 100) ?? ""; return c.json(await c.env.DB.prepare("SELECT l.id, l.key_prefix, l.status, l.issued_at, l.expires_at, p.name AS plan_name, pr.name AS product_name, cu.email FROM licenses l JOIN plans p ON p.id=l.plan_id JOIN products pr ON pr.id=l.product_id LEFT JOIN customers cu ON cu.id=l.customer_id WHERE l.key_prefix LIKE ? OR cu.email LIKE ? ORDER BY l.created_at DESC LIMIT 100").bind(`%${q}%`, `%${q}%`).all()); });
admin.post("/licenses", async (c) => {
  const input = json(licenseSchema, await c.req.json()); const plan = await c.env.DB.prepare("SELECT p.* FROM plans p JOIN products pr ON pr.id=p.product_id WHERE p.id=? AND p.product_id=? AND p.status='active' AND pr.status='active'").bind(input.planId, input.productId).first<{ duration_days: number | null }>(); if (!plan) throw new ApiError("INVALID_REQUEST", 400, "Plan does not belong to an active product.");
  const timestamp = now(); let customerId: string | null = null;
  if (input.email) { const existing = await c.env.DB.prepare("SELECT id FROM customers WHERE email=?").bind(input.email.toLowerCase()).first<{ id: string }>(); customerId = existing?.id ?? id(); if (!existing) await c.env.DB.prepare("INSERT INTO customers (id,email,created_at,updated_at) VALUES (?,?,?,?)").bind(customerId, input.email.toLowerCase(), timestamp, timestamp).run(); }
  const key = generateLicenseKey(); const licenseId = id(); const expiresAt = plan.duration_days ? new Date(Date.now() + plan.duration_days * 86_400_000).toISOString() : null;
  await c.env.DB.prepare("INSERT INTO licenses (id,product_id,plan_id,customer_id,license_key_hash,key_prefix,status,issued_at,expires_at,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").bind(licenseId,input.productId,input.planId,customerId,await keyedHash(key.replaceAll("-", ""),c.env.LICENSE_KEY_HMAC_SECRET),key.slice(0,4),"active",timestamp,expiresAt,JSON.stringify(input.metadata),timestamp,timestamp).run();
  await audit(c.env,"license_created","admin",{manual:true},licenseId); return c.json({ id:licenseId, licenseKey:key, expiresAt },201);
});
admin.post("/licenses/:id/:action", async (c) => { const action=c.req.param("action"); if (!["revoke","suspend","reactivate","reset-activations"].includes(action)) throw new ApiError("NOT_FOUND",404); const license=await c.env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(c.req.param("id")).first(); if(!license) throw new ApiError("NOT_FOUND",404); const stamp=now(); if(action === "reset-activations") await c.env.DB.prepare("UPDATE activations SET deactivated_at=? WHERE license_id=? AND deactivated_at IS NULL AND revoked_at IS NULL").bind(stamp,c.req.param("id")).run(); else { const status=action === "reactivate" ? "active" : action === "revoke" ? "revoked" : "suspended"; await c.env.DB.prepare("UPDATE licenses SET status=?, revoked_at=?, suspended_at=?, updated_at=? WHERE id=?").bind(status,status === "revoked" ? stamp : null,status === "suspended" ? stamp : null,stamp,c.req.param("id")).run(); } await audit(c.env,`license_${action.replaceAll("-","_")}`,"admin",{},c.req.param("id")); return c.body(null,204); });
admin.get("/licenses/:id/activations", async (c) => c.json(await c.env.DB.prepare("SELECT id,device_name,platform,app_version,activated_at,last_validated_at,deactivated_at,revoked_at FROM activations WHERE license_id=? ORDER BY activated_at DESC").bind(c.req.param("id")).all()));
admin.post("/activations/:id/revoke", async (c) => { const activation=await c.env.DB.prepare("SELECT license_id FROM activations WHERE id=?").bind(c.req.param("id")).first<{license_id:string}>(); if(!activation)throw new ApiError("NOT_FOUND",404); await c.env.DB.prepare("UPDATE activations SET revoked_at=? WHERE id=?").bind(now(),c.req.param("id")).run(); await audit(c.env,"activation_revoked","admin",{},activation.license_id,c.req.param("id")); return c.body(null,204); });
admin.get("/customers", async (c) => c.json(await c.env.DB.prepare("SELECT id,email,display_name,created_at,anonymized_at FROM customers ORDER BY created_at DESC LIMIT 100").all()));
admin.post("/customers/:id/anonymize", async (c) => { await redactCustomer(c.env,c.req.param("id")); return c.body(null,204); });
admin.get("/transactions", async (c) => c.json(await c.env.DB.prepare("SELECT * FROM transactions ORDER BY created_at DESC LIMIT 100").all()));
admin.get("/audit-events", async (c) => c.json(await c.env.DB.prepare("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 200").all()));
