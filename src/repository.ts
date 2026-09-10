import { keyedHash, normalizeLicenseKey } from "./crypto";
import { ApiError } from "./errors";
import type { Env, LicenseRecord } from "./types";

export const now = () => new Date().toISOString();
export const id = () => crypto.randomUUID();

export async function audit(
  env: Env,
  type: string,
  actorType: "admin" | "client" | "provider" | "system",
  detail: Record<string, unknown> = {},
  licenseId?: string,
  activationId?: string,
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO audit_events (id, type, license_id, activation_id, actor_type, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(id(), type, licenseId ?? null, activationId ?? null, actorType, JSON.stringify(detail), now())
    .run();
}

export async function findLicense(env: Env, key: string, productSlug: string): Promise<LicenseRecord> {
  const normalized = normalizeLicenseKey(key);
  if (normalized.length < 16) throw new ApiError("LICENSE_NOT_FOUND", 404);
  const hash = await keyedHash(normalized, env.LICENSE_KEY_HMAC_SECRET);
  const result = await env.DB.prepare(
    `SELECT l.id, l.product_id, l.plan_id, l.status, l.issued_at, l.expires_at,
            p.offline_grace_days, p.revalidation_days, p.name
       FROM licenses l JOIN products pr ON pr.id = l.product_id JOIN plans p ON p.id = l.plan_id
      WHERE l.license_key_hash = ? AND pr.slug = ?`,
  )
    .bind(hash, productSlug)
    .first<LicenseRecord>();
  if (result) return result;

  // Determine mismatch only after HMAC lookup, avoiding an oracle based on unhashed user input.
  const exists = await env.DB.prepare("SELECT id FROM licenses WHERE license_key_hash = ?").bind(hash).first();
  if (exists) throw new ApiError("PRODUCT_MISMATCH", 409);
  throw new ApiError("LICENSE_NOT_FOUND", 404);
}

export function assertLicenseUsable(license: LicenseRecord): void {
  if (license.status === "revoked") throw new ApiError("LICENSE_REVOKED", 403);
  if (license.status === "suspended") throw new ApiError("LICENSE_SUSPENDED", 403);
  if (license.expires_at && Date.parse(license.expires_at) <= Date.now()) throw new ApiError("LICENSE_EXPIRED", 403);
}

export async function entitlements(env: Env, planId: string): Promise<string[]> {
  const results = await env.DB.prepare(
    "SELECT e.code FROM entitlements e JOIN plan_entitlements pe ON pe.entitlement_id = e.id WHERE pe.plan_id = ? ORDER BY e.code",
  )
    .bind(planId)
    .all<{ code: string }>();
  return results.results.map((row) => row.code);
}

export async function allowAttempt(env: Env, request: Request, action: string): Promise<void> {
  const ip = request.headers.get("CF-Connecting-IP") ?? "local";
  const started = Math.floor(Date.now() / 60_000);
  const bucket = await keyedHash(`${action}:${ip}:${started}`, env.DEVICE_HASH_HMAC_SECRET);
  const existing = await env.DB.prepare("SELECT attempts FROM rate_limits WHERE bucket = ?").bind(bucket).first<{ attempts: number }>();
  if (existing && existing.attempts >= 20) throw new ApiError("RATE_LIMITED", 429);
  if (existing) {
    await env.DB.prepare("UPDATE rate_limits SET attempts = attempts + 1 WHERE bucket = ?").bind(bucket).run();
  } else {
    await env.DB.prepare("INSERT INTO rate_limits (bucket, window_started_at, attempts) VALUES (?, ?, 1)").bind(bucket, started).run();
  }
}

export async function redactCustomer(env: Env, customerId: string): Promise<void> {
  const timestamp = now();
  await env.DB.prepare(
    "UPDATE customers SET email = NULL, display_name = NULL, anonymized_at = ?, updated_at = ? WHERE id = ?",
  )
    .bind(timestamp, timestamp, customerId)
    .run();
  await audit(env, "customer_anonymized", "admin", {}, undefined, undefined);
}
