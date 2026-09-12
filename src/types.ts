export interface Env {
  DB: D1Database;
  ENVIRONMENT: string;
  PUBLIC_TOKEN_ISSUER: string;
  PUBLIC_TOKEN_AUDIENCE: string;
  ADMIN_API_TOKEN: string;
  LICENSE_KEY_HMAC_SECRET: string;
  DEVICE_HASH_HMAC_SECRET: string;
  LICENSE_SIGNING_PRIVATE_KEY_PKCS8: string;
  LICENSE_SIGNING_PUBLIC_KEY_SPKI: string;
  STRIPE_WEBHOOK_SECRET?: string;
  PAYPAL_CLIENT_ID?: string;
  PAYPAL_CLIENT_SECRET?: string;
  PAYPAL_WEBHOOK_ID?: string;
  PAYPAL_MODE?: "sandbox" | "live";
  MOLLIE_API_KEY?: string;
  MOLLIE_WEBHOOK_SECRET?: string;
  ADYEN_HMAC_KEY?: string;
  GOCARDLESS_ACCESS_TOKEN?: string;
  GOCARDLESS_WEBHOOK_SECRET?: string;
}

export interface LicenseRecord {
  id: string;
  product_id: string;
  plan_id: string;
  status: "active" | "suspended" | "revoked";
  issued_at: string;
  expires_at: string | null;
  offline_grace_days: number;
  revalidation_days: number;
  name: string;
}

export interface ActivationTokenPayload {
  version: 1;
  iss: string;
  aud: string;
  licenseId: string;
  productId: string;
  planId: string;
  activationId: string;
  activationVersion?: number | undefined;
  deviceId: string;
  issuedAt: string;
  expiresAt: string | null;
  offlineValidUntil: string;
  entitlements: string[];
}

export interface NormalizedPurchaseEvent {
  provider: string;
  eventId: string;
  externalTransactionId?: string;
  eventType: "purchase" | "renewal" | "refund" | "cancellation";
  email?: string;
  productReference: string;
  planReference: string;
  amount?: number;
  currency?: string;
  metadata: Record<string, unknown>;
}
