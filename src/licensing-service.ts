import { keyedHash, signActivationToken, verifyActivationToken } from "./crypto";
import { ApiError } from "./errors";
import { allowLicenseMutation, assertLicenseUsable, audit, entitlements, findLicense, id, now } from "./repository";
import type { ActivationTokenPayload, Env, LicenseRecord } from "./types";

type ActivationRow = { id: string; device_hash: string; deactivated_at: string | null; revoked_at: string | null; token_version: number };

function tokenPayload(license: LicenseRecord, activationId: string, deviceId: string, rights: string[], activationVersion: number): ActivationTokenPayload {
  const issuedAt = now();
  const offlineValidUntil = new Date(Date.now() + license.offline_grace_days * 86_400_000).toISOString();
  return {
    version: 1,
    iss: "", // Filled by the signer boundary to prevent a client-provided issuer.
    aud: "",
    licenseId: license.id,
    productId: license.product_id,
    planId: license.plan_id,
    activationId,
    activationVersion,
    deviceId,
    issuedAt,
    expiresAt: license.expires_at,
    offlineValidUntil,
    entitlements: rights,
  };
}

async function issue(env: Env, license: LicenseRecord, activationId: string, deviceId: string, activationVersion: number) {
  const payload = tokenPayload(license, activationId, deviceId, await entitlements(env, license.plan_id), activationVersion);
  payload.iss = env.PUBLIC_TOKEN_ISSUER;
  payload.aud = env.PUBLIC_TOKEN_AUDIENCE;
  return { payload, token: await signActivationToken(env, payload) };
}

export async function activate(
  env: Env,
  input: { licenseKey: string; product: string; deviceId: string; deviceName?: string | undefined; platform?: string | undefined; appVersion?: string | undefined },
) {
  const license = await findLicense(env, input.licenseKey, input.product);
  assertLicenseUsable(license);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  let activation = await env.DB.prepare(
    "SELECT id, device_hash, deactivated_at, revoked_at, token_version FROM activations WHERE license_id = ? AND device_hash = ?",
  )
    .bind(license.id, deviceHash)
    .first<ActivationRow>();
  if (activation?.revoked_at) throw new ApiError("DEVICE_NOT_ACTIVATED", 403, "This device activation was revoked.");
  const changed = !activation || !!activation.deactivated_at;
  if (changed) await allowLicenseMutation(env, license.id);
  try {
    if (activation?.deactivated_at) {
      const updated = await env.DB.prepare(
        "UPDATE activations SET deactivated_at = NULL, token_version = token_version + 1, activated_at = ?, last_validated_at = ?, device_name = ?, platform = ?, app_version = ? WHERE id = ? AND deactivated_at IS NOT NULL AND revoked_at IS NULL RETURNING token_version",
      ).bind(now(), now(), input.deviceName ?? null, input.platform ?? null, input.appVersion ?? null, activation.id).first<{ token_version: number }>();
      if (!updated) throw new ApiError("CONFLICT", 409, "Activation changed; retry the request.");
      activation.token_version = updated.token_version;
    } else if (!activation) {
      const activationId = id();
      await env.DB.prepare(
        "INSERT INTO activations (id, license_id, device_hash, device_name, platform, app_version, activated_at, last_validated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(activationId, license.id, deviceHash, input.deviceName ?? null, input.platform ?? null, input.appVersion ?? null, now(), now()).run();
      activation = { id: activationId, device_hash: deviceHash, deactivated_at: null, revoked_at: null, token_version: 1 };
    }
  } catch (error) {
    if (String(error).includes("activation_limit_reached")) throw new ApiError("ACTIVATION_LIMIT_REACHED", 409);
    if (String(error).includes("UNIQUE constraint failed")) throw new ApiError("CONFLICT", 409, "Activation changed; retry the request.");
    throw error;
  }
  // Idempotent calls and denials must not amplify audit storage writes.
  if (changed) await audit(env, "license_activated", "client", {}, license.id, activation!.id);
  const signed = await issue(env, license, activation!.id, input.deviceId, activation!.token_version);
  return { activationId: activation!.id, status: "active", expiresAt: license.expires_at, entitlements: signed.payload.entitlements, token: signed.token, revalidateAfterDays: license.revalidation_days };
}

export async function validate(env: Env, input: { activationToken: string; deviceId: string }) {
  const payload = await verifyActivationToken(env, input.activationToken);
  if (payload.deviceId !== input.deviceId) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  const license = await env.DB.prepare(
    `SELECT l.id, l.product_id, l.plan_id, l.status, l.issued_at, l.expires_at, p.offline_grace_days, p.revalidation_days, p.name
       FROM licenses l JOIN plans p ON p.id = l.plan_id JOIN activations a ON a.license_id = l.id
      WHERE l.id = ? AND a.id = ? AND a.device_hash = ? AND a.deactivated_at IS NULL AND a.revoked_at IS NULL AND a.token_version = ?`,
  )
    .bind(payload.licenseId, payload.activationId, deviceHash, payload.activationVersion ?? 1)
    .first<LicenseRecord>();
  if (!license) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  assertLicenseUsable(license);
  await env.DB.prepare("UPDATE activations SET last_validated_at = ? WHERE id = ? AND last_validated_at < ?").bind(now(), payload.activationId, new Date(Date.now() - 3_600_000).toISOString()).run();
  const signed = await issue(env, license, payload.activationId, input.deviceId, payload.activationVersion ?? 1);
  return { valid: true, status: license.status, expiresAt: license.expires_at, entitlements: signed.payload.entitlements, token: signed.token, revalidateAfterDays: license.revalidation_days };
}

export async function deactivate(env: Env, input: { activationToken: string; deviceId: string }) {
  const payload = await verifyActivationToken(env, input.activationToken);
  if (payload.deviceId !== input.deviceId) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  const result = await env.DB.prepare(
    "UPDATE activations SET deactivated_at = ? WHERE id = ? AND license_id = ? AND device_hash = ? AND deactivated_at IS NULL AND revoked_at IS NULL AND token_version = ?",
  )
    .bind(now(), payload.activationId, payload.licenseId, deviceHash, payload.activationVersion ?? 1)
    .run();
  if (!result.meta.changes) throw new ApiError("DEVICE_NOT_ACTIVATED", 404);
  await audit(env, "license_deactivated", "client", {}, payload.licenseId, payload.activationId);
  return { deactivated: true };
}
