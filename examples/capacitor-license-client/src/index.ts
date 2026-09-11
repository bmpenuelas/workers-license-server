/**
 * A small, dependency-free client for a workers-license-server deployment.
 *
 * The caller supplies a native-backed SecureStore. Do not use Capacitor
 * Preferences/localStorage for activation tokens: they are not secure storage.
 */
export interface SecureStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface LicenseConfiguration {
  serverUrl: string;
  product: string;
  issuer: string;
  audience: string;
  /** Base64-encoded Ed25519 SPKI DER public key. This is safe to ship. */
  publicKeySpkiBase64: string;
}

export interface LicenseClaims {
  version: 1;
  iss: string;
  aud: string;
  licenseId: string;
  productId: string;
  planId: string;
  activationId: string;
  deviceId: string;
  issuedAt: string;
  expiresAt: string | null;
  offlineValidUntil: string;
  entitlements: string[];
}

export interface ActivationResult {
  token: string;
  claims: LicenseClaims;
  revalidateAfterDays?: number;
}

export class LicenseError extends Error {
  constructor(message: string, readonly code = "LICENSE_ERROR") { super(message); }
}

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

const DEVICE_ID_KEY = "workers-license.device-id";
const TOKEN_KEY = "workers-license.activation-token";

function base64UrlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new LicenseError("Malformed activation token.");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(base64);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

// Copy into an ArrayBuffer: TypeScript's newer Uint8Array generic can otherwise
// be backed by SharedArrayBuffer, which WebCrypto does not accept.
function cryptoBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function parseJson<T>(bytes: Uint8Array): T {
  try { return JSON.parse(new TextDecoder().decode(bytes)) as T; } catch { throw new LicenseError("Malformed activation token."); }
}

function dateIsBefore(value: string, now: Date): boolean {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && now.getTime() < timestamp;
}

/** Verifies the original JWT signing bytes; never re-serializes the JSON first. */
export async function verifyToken(token: string, config: LicenseConfiguration, deviceId: string, now = new Date()): Promise<LicenseClaims> {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new LicenseError("Malformed activation token.");
  const header = parseJson<{ alg?: string; typ?: string; kid?: string }>(base64UrlToBytes(parts[0]));
  if (header.alg !== "EdDSA" || header.typ !== "JWT" || header.kid !== "default") throw new LicenseError("Unsupported activation token.");
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("spki", cryptoBuffer(base64ToBytes(config.publicKeySpkiBase64)), { name: "Ed25519" }, false, ["verify"]);
  } catch { throw new LicenseError("Invalid configured public key."); }
  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const valid = await crypto.subtle.verify("Ed25519", key, cryptoBuffer(base64UrlToBytes(parts[2])), cryptoBuffer(signingInput));
  if (!valid) throw new LicenseError("Activation token signature is invalid.");
  const claims = parseJson<LicenseClaims>(base64UrlToBytes(parts[1]));
  if (claims.version !== 1 || claims.iss !== config.issuer || claims.aud !== config.audience || claims.productId !== config.product || claims.deviceId !== deviceId || !Array.isArray(claims.entitlements)) {
    throw new LicenseError("Activation token is not for this app installation.");
  }
  if ((claims.expiresAt !== null && !dateIsBefore(claims.expiresAt, now)) || !dateIsBefore(claims.offlineValidUntil, now)) {
    throw new LicenseError("Activation token is no longer usable offline.", "OFFLINE_VALIDITY_EXPIRED");
  }
  return claims;
}

export class LicenseClient {
  constructor(
    private readonly configuration: LicenseConfiguration,
    private readonly store: SecureStore,
    private readonly request: FetchLike = fetch,
  ) {
    if (new URL(configuration.serverUrl).protocol !== "https:") throw new LicenseError("License server URL must use HTTPS.");
  }

  async deviceId(): Promise<string> {
    const existing = await this.store.get(DEVICE_ID_KEY);
    if (existing) return existing;
    const created = crypto.randomUUID();
    await this.store.set(DEVICE_ID_KEY, created);
    return created;
  }

  async activate(licenseKey: string, details: { deviceName?: string; platform?: string; appVersion?: string } = {}): Promise<ActivationResult> {
    const deviceId = await this.deviceId();
    const response = await this.post("/api/v1/licenses/activate", { licenseKey, product: this.configuration.product, deviceId, ...details });
    const token = this.tokenFrom(response);
    const claims = await verifyToken(token, this.configuration, deviceId);
    await this.store.set(TOKEN_KEY, token); // Deliberately never persist licenseKey.
    return { token, claims, ...(typeof response.revalidateAfterDays === "number" ? { revalidateAfterDays: response.revalidateAfterDays } : {}) };
  }

  async currentClaims(now = new Date()): Promise<LicenseClaims | null> {
    const [token, deviceId] = await Promise.all([this.store.get(TOKEN_KEY), this.deviceId()]);
    return token ? verifyToken(token, this.configuration, deviceId, now) : null;
  }

  async revalidate(): Promise<ActivationResult> {
    const [token, deviceId] = await Promise.all([this.requiredToken(), this.deviceId()]);
    const response = await this.post("/api/v1/licenses/validate", { activationToken: token, deviceId });
    const nextToken = this.tokenFrom(response);
    const claims = await verifyToken(nextToken, this.configuration, deviceId);
    await this.store.set(TOKEN_KEY, nextToken);
    return { token: nextToken, claims, ...(typeof response.revalidateAfterDays === "number" ? { revalidateAfterDays: response.revalidateAfterDays } : {}) };
  }

  async deactivate(): Promise<void> {
    const [token, deviceId] = await Promise.all([this.requiredToken(), this.deviceId()]);
    await this.post("/api/v1/licenses/deactivate", { activationToken: token, deviceId });
    await this.store.remove(TOKEN_KEY);
  }

  private async requiredToken(): Promise<string> {
    const token = await this.store.get(TOKEN_KEY);
    if (!token) throw new LicenseError("This installation has not been activated.", "NOT_ACTIVATED");
    return token;
  }

  private tokenFrom(response: Record<string, unknown>): string {
    if (typeof response.token !== "string") throw new LicenseError("License server did not return an activation token.");
    return response.token;
  }

  private async post(path: string, body: unknown): Promise<Record<string, unknown>> {
    let response: Response;
    try { response = await this.request(new URL(path, this.configuration.serverUrl).toString(), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); } catch { throw new LicenseError("Could not reach the license server.", "NETWORK_ERROR"); }
    const payload = await response.json().catch(() => ({})) as Record<string, unknown>;
    if (!response.ok) {
      const error = payload.error as { code?: string; message?: string } | undefined;
      throw new LicenseError(error?.message ?? "License server rejected the request.", error?.code ?? "SERVER_ERROR");
    }
    return payload;
  }
}
