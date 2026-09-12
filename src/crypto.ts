import { ApiError } from "./errors";
import { z } from "zod";
import type { ActivationTokenPayload, Env } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
function arrayBuffer(bytes: Uint8Array): ArrayBuffer { const copy = new Uint8Array(bytes.byteLength); copy.set(bytes); return copy.buffer; }

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function fromBase64Url(value: string): Uint8Array {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export async function keyedHash(value: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return base64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value))));
}

export function normalizeLicenseKey(key: string): string {
  return key.toUpperCase().replaceAll(/[^A-Z0-9]/g, "");
}

export function generateLicenseKey(): string {
  // 80 bits from the Crockford Base32 alphabet; I/L/O/U excluded for entry clarity.
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let result = "";
  for (let index = 0; index < 16; index += 1) result += alphabet[bytes[index]! % alphabet.length];
  return result.match(/.{1,4}/g)?.join("-") ?? result;
}

async function signingKey(env: Env): Promise<CryptoKey> {
  if (!env.LICENSE_SIGNING_PRIVATE_KEY_PKCS8) throw new Error("LICENSE_SIGNING_PRIVATE_KEY_PKCS8 is required");
  const raw = Uint8Array.from(atob(env.LICENSE_SIGNING_PRIVATE_KEY_PKCS8), (char) => char.charCodeAt(0));
  return crypto.subtle.importKey("pkcs8", arrayBuffer(raw), { name: "Ed25519" }, false, ["sign"]);
}

export async function signActivationToken(env: Env, payload: ActivationTokenPayload): Promise<string> {
  const header = base64Url(encoder.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "default" })));
  const body = base64Url(encoder.encode(JSON.stringify(payload)));
  const signed = `${header}.${body}`;
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", await signingKey(env), encoder.encode(signed)));
  return `${signed}.${base64Url(signature)}`;
}

export function decodeActivationToken(token: string): ActivationTokenPayload {
  const parts = token.split(".");
  if (parts.length !== 3) throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
  try {
  return JSON.parse(decoder.decode(fromBase64Url(parts[1]!))) as ActivationTokenPayload;
  } catch {
    throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
  }
}

export async function verifyActivationToken(env: Env, token: string): Promise<ActivationTokenPayload> {
  if (token.length > 10_000 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
  const parts = token.split(".");
  const parsed = z.object({ version: z.literal(1), iss: z.string(), aud: z.string(), licenseId: z.string().uuid(), productId: z.string().uuid(), planId: z.string().uuid(), activationId: z.string().uuid(), activationVersion: z.number().int().positive().optional(), deviceId: z.string().min(8).max(256), issuedAt: z.iso.datetime(), expiresAt: z.iso.datetime().nullable(), offlineValidUntil: z.iso.datetime(), entitlements: z.array(z.string()).max(32) }).safeParse(decodeActivationToken(token));
  let header: { alg?: string; typ?: string; kid?: string } | null;
  try { header = JSON.parse(decoder.decode(fromBase64Url(parts[0] ?? ""))) as typeof header; } catch { throw new ApiError("INVALID_ACTIVATION_TOKEN", 401); }
  if (!parsed.success || header?.alg !== "EdDSA" || header?.typ !== "JWT" || header?.kid !== "default" || parsed.data.iss !== env.PUBLIC_TOKEN_ISSUER || parsed.data.aud !== env.PUBLIC_TOKEN_AUDIENCE) {
    throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
  }
  if (!env.LICENSE_SIGNING_PUBLIC_KEY_SPKI) throw new Error("LICENSE_SIGNING_PUBLIC_KEY_SPKI is required");
  try {
    const publicDer = Uint8Array.from(atob(env.LICENSE_SIGNING_PUBLIC_KEY_SPKI), (char) => char.charCodeAt(0));
    const key = await crypto.subtle.importKey("spki", arrayBuffer(publicDer), { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", key, arrayBuffer(fromBase64Url(parts[2]!)), encoder.encode(`${parts[0]!}.${parts[1]!}`));
    if (!ok) throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
    // Offline expiry is intentionally not a refresh-token expiry. D1 checks the
    // current license, device state and activation generation on every use.
    return parsed.data;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError("INVALID_ACTIVATION_TOKEN", 401);
  }
}

export async function timingSafeEqual(left: string, right: string): Promise<boolean> {
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  if (a.byteLength !== b.byteLength) return false;
  const key = await crypto.subtle.importKey("raw", a, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const leftTag = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode("compare")));
  const rightKey = await crypto.subtle.importKey("raw", b, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const rightTag = new Uint8Array(await crypto.subtle.sign("HMAC", rightKey, encoder.encode("compare")));
  let difference = 0;
  for (let i = 0; i < leftTag.length; i += 1) difference |= leftTag[i]! ^ rightTag[i]!;
  return difference === 0;
}
