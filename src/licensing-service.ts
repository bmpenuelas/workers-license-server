import { keyedHash, signActivationToken, verifyActivationToken } from "./crypto";
import { ApiError } from "./errors";
import { allowAttempt, assertLicenseUsable, audit, entitlements, findLicense, id, now } from "./repository";
import type { ActivationTokenPayload, Env, LicenseRecord } from "./types";

type ActivationRow = { id: string; device_hash: string; deactivated_at: string | null; revoked_at: string | null };

function tokenPayload(license: LicenseRecord, activationId: string, deviceId: string, rights: string[]): ActivationTokenPayload {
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
    deviceId,
    issuedAt,
    expiresAt: license.expires_at,
    offlineValidUntil,
    entitlements: rights,
  };
}

async function issue(env: Env, license: LicenseRecord, activationId: string, deviceId: string) {
  const payload = tokenPayload(license, activationId, deviceId, await entitlements(env, license.plan_id));
  payload.iss = env.PUBLIC_TOKEN_ISSUER;
  payload.aud = env.PUBLIC_TOKEN_AUDIENCE;
  return { payload, token: await signActivationToken(env, payload) };
}

export async function activate(
  env: Env,
  request: Request,
  input: { licenseKey: string; product: string; deviceId: string; deviceName?: string | undefined; platform?: string | undefined; appVersion?: string | undefined },
) {
  await allowAttempt(env, request, "activate");
  const license = await findLicense(env, input.licenseKey, input.product);
  assertLicenseUsable(license);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  let activation = await env.DB.prepare(
    "SELECT id, device_hash, deactivated_at, revoked_at FROM activations WHERE license_id = ? AND device_hash = ?",
  )
    .bind(license.id, deviceHash)
    .first<ActivationRow>();
  if (activation?.revoked_at) throw new ApiError("DEVICE_NOT_ACTIVATED", 403, "This device activation was revoked.");
  if (activation?.deactivated_at) {
    await env.DB.prepare(
      "UPDATE activations SET deactivated_at = NULL, last_validated_at = ?, device_name = ?, platform = ?, app_version = ? WHERE id = ?",
    )
      .bind(now(), input.deviceName ?? null, input.platform ?? null, input.appVersion ?? null, activation.id)
      .run();
  } else if (!activation) {
    const activationId = id();
    try {
      await env.DB.prepare(
        "INSERT INTO activations (id, license_id, device_hash, device_name, platform, app_version, activated_at, last_validated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      )
        .bind(activationId, license.id, deviceHash, input.deviceName ?? null, input.platform ?? null, input.appVersion ?? null, now(), now())
        .run();
    } catch (error) {
      if (String(error).includes("activation_limit_reached")) {
        await audit(env, "activation_denied", "client", { reason: "activation_limit" }, license.id);
        throw new ApiError("ACTIVATION_LIMIT_REACHED", 409);
      }
      throw error;
    }
    activation = { id: activationId, device_hash: deviceHash, deactivated_at: null, revoked_at: null };
  }
  await audit(env, "license_activated", "client", {}, license.id, activation.id);
  const signed = await issue(env, license, activation.id, input.deviceId);
  return { activationId: activation.id, status: "active", expiresAt: license.expires_at, entitlements: signed.payload.entitlements, token: signed.token, revalidateAfterDays: license.revalidation_days };
}

export async function validate(env: Env, request: Request, input: { activationToken: string; deviceId: string }) {
  await allowAttempt(env, request, "validate");
  const payload = await verifyActivationToken(env, input.activationToken);
  if (payload.deviceId !== input.deviceId) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  const license = await env.DB.prepare(
    `SELECT l.id, l.product_id, l.plan_id, l.status, l.issued_at, l.expires_at, p.offline_grace_days, p.revalidation_days, p.name
       FROM licenses l JOIN plans p ON p.id = l.plan_id JOIN activations a ON a.license_id = l.id
      WHERE l.id = ? AND a.id = ? AND a.device_hash = ? AND a.deactivated_at IS NULL AND a.revoked_at IS NULL`,
  )
    .bind(payload.licenseId, payload.activationId, deviceHash)
    .first<LicenseRecord>();
  if (!license) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  assertLicenseUsable(license);
  await env.DB.prepare("UPDATE activations SET last_validated_at = ? WHERE id = ?").bind(now(), payload.activationId).run();
  const signed = await issue(env, license, payload.activationId, input.deviceId);
  return { valid: true, status: license.status, expiresAt: license.expires_at, entitlements: signed.payload.entitlements, token: signed.token, revalidateAfterDays: license.revalidation_days };
}

export async function deactivate(env: Env, input: { activationToken: string; deviceId: string }) {
  const payload = await verifyActivationToken(env, input.activationToken);
  if (payload.deviceId !== input.deviceId) throw new ApiError("DEVICE_NOT_ACTIVATED", 403);
  const deviceHash = await keyedHash(input.deviceId, env.DEVICE_HASH_HMAC_SECRET);
  const result = await env.DB.prepare(
    "UPDATE activations SET deactivated_at = ? WHERE id = ? AND license_id = ? AND device_hash = ? AND deactivated_at IS NULL AND revoked_at IS NULL",
  )
    .bind(now(), payload.activationId, payload.licenseId, deviceHash)
    .run();
  if (!result.meta.changes) throw new ApiError("DEVICE_NOT_ACTIVATED", 404);
  await audit(env, "license_deactivated", "client", {}, payload.licenseId, payload.activationId);
  return { deactivated: true };
}
