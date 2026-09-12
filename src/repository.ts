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

export async function allowAttempt(env: Env, request: Request, action: "activate" | "validate" | "deactivate" | "admin" | "webhook", limit = 20): Promise<void> {
  // Only Cloudflare's edge-set client address is trusted, never X-Forwarded-For
  // or Origin. IPv6 /64 grouping prevents trivial per-address rotation.
  const rawIp = request.headers.get("CF-Connecting-IP") ?? "unknown";
  let ip = rawIp;
  if (rawIp.includes(":")) {
    const canonical = new URL(`http://[${rawIp}]/`).hostname.slice(1, -1);
    const [left = "", right] = canonical.split("::");
    const head = left ? left.split(":") : [];
    const tail = right ? right.split(":") : [];
    const groups = right === undefined ? head : [...head, ...Array<string>(8 - head.length - tail.length).fill("0"), ...tail];
    ip = groups.slice(0, 4).join(":");
  }
  await allowBucket(env, ip, action, limit, 60_000);
}

/** Bound distributed churn by a valid license, including unlimited-device plans. */
export async function allowLicenseMutation(env: Env, licenseId: string): Promise<void> {
  await allowBucket(env, licenseId, "license-day", 100, 86_400_000);
}

async function allowBucket(env: Env, identity: string, action: string, limit: number, period: number): Promise<void> {
  const started = Math.floor(Date.now() / period);
  const denied = () => new ApiError("RATE_LIMITED", 429, undefined, Math.ceil(((started + 1) * period - Date.now()) / 1000));
  const hash = await keyedHash(`${action}:${identity}`, env.DEVICE_HASH_HMAC_SECRET);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const slot = (alphabet.indexOf(hash[0]!) << 10) | (alphabet.indexOf(hash[1]!) << 4) | (alphabet.indexOf(hash[2]!) >> 2);
  // 65,536 slots/scope bound storage without cron jobs or per-minute inserts.
  // Hash collisions only combine limits; they never grant extra attempts.
  const bucket = `${action}:${slot}`;
  const existing = await env.DB.prepare("SELECT attempts, window_started_at FROM rate_limits WHERE bucket = ?").bind(bucket).first<{ attempts: number; window_started_at: number }>();
  if (existing?.window_started_at === started && existing.attempts >= limit) throw denied();
  const allowed = await env.DB.prepare(`INSERT INTO rate_limits (bucket, window_started_at, attempts) VALUES (?, ?, 1)
    ON CONFLICT(bucket) DO UPDATE SET
      attempts = CASE WHEN window_started_at = excluded.window_started_at THEN attempts + 1 ELSE 1 END,
      window_started_at = excluded.window_started_at
    WHERE window_started_at != excluded.window_started_at OR attempts < ?
    RETURNING attempts`).bind(bucket, started, limit).first();
  if (!allowed) throw denied();
}

export async function redactCustomer(env: Env, customerId: string): Promise<void> {
  const timestamp = now();
  await env.DB.batch([env.DB.prepare(
    "UPDATE customers SET email = NULL, display_name = NULL, anonymized_at = ?, updated_at = ? WHERE id = ?",
  )
    .bind(timestamp, timestamp, customerId),
    env.DB.prepare("UPDATE transactions SET raw_metadata='{}' WHERE customer_id=?").bind(customerId),
    env.DB.prepare("UPDATE licenses SET metadata='{}' WHERE customer_id=?").bind(customerId),
  ]);
  await audit(env, "customer_anonymized", "admin", {}, undefined, undefined);
}
