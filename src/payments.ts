import { keyedHash, generateLicenseKey, timingSafeEqual } from "./crypto";
import { ApiError } from "./errors";
import { audit, id, now } from "./repository";
import type { Env, NormalizedPurchaseEvent } from "./types";

export interface PaymentProvider {
  verifyAndNormalize(request: Request, env: Env): Promise<NormalizedPurchaseEvent | null>;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(secret: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hex(
    new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))),
  );
}
async function hmacBase64(rawKey: Uint8Array, value: string): Promise<string> {
  const copy = new Uint8Array(rawKey.byteLength);
  copy.set(rawKey);
  const key = await crypto.subtle.importKey(
    "raw",
    copy.buffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const bytes = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)),
  );
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function hexBytes(value: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(value))
    throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 500, "Invalid configured HMAC key.");
  return Uint8Array.from(value.match(/../g)!, (part) => Number.parseInt(part, 16));
}
function metadata(value: unknown): Record<string, unknown> {
  if (typeof value === "string") {
    try {
      return JSON.parse(value) as Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}
function stringMetadata(value: unknown): Record<string, string> {
  return Object.fromEntries(
    Object.entries(metadata(value)).filter(
      (entry): entry is [string, string] => typeof entry[1] === "string",
    ),
  );
}
function references(data: Record<string, unknown>): {
  productReference: string;
  planReference: string;
} {
  const productReference = data.license_product_ref;
  const planReference = data.license_plan_ref;
  if (typeof productReference === "string" && typeof planReference === "string")
    return { productReference, planReference };
  const packed = data.license_reference ?? data.custom_id ?? data.merchantReference;
  if (typeof packed === "string") {
    const [product, plan] = packed.split("|");
    if (product && plan) return { productReference: product, planReference: plan };
  }
  throw new ApiError(
    "INVALID_REQUEST",
    400,
    "Payment metadata must carry license_product_ref and license_plan_ref (or product|plan).",
  );
}

export const stripeProvider: PaymentProvider = {
  async verifyAndNormalize(request, env) {
    if (!env.STRIPE_WEBHOOK_SECRET) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const body = await request.text();
    const header = request.headers.get("Stripe-Signature") ?? "";
    const timestamp = header.match(/(?:^|,)t=(\d+)/)?.[1];
    const signatures = [...header.matchAll(/(?:^|,)v1=([a-f0-9]+)/g)].map((match) => match[1]);
    if (!timestamp || !signatures.length || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300)
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const expected = await hmacHex(env.STRIPE_WEBHOOK_SECRET, `${timestamp}.${body}`);
    let valid = false;
    for (const signature of signatures) {
      if (signature && (await timingSafeHex(signature, expected))) valid = true;
    }
    if (!valid) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const event = JSON.parse(body) as {
      id: string;
      type: string;
      data: { object: Record<string, unknown> };
    };
    if (
      event.type !== "checkout.session.completed" &&
      event.type !== "invoice.paid" &&
      event.type !== "charge.refunded"
    )
      return null;
    const object = event.data.object;
    // Checkout metadata is on the session. Subscription invoice events inherit
    // metadata under subscription_details, not the invoice's top-level metadata.
    const subscriptionDetails = metadata(object.subscription_details);
    const parent = metadata(object.parent);
    const parentSubscriptionDetails = metadata(parent.subscription_details);
    const eventMetadata = {
      ...stringMetadata(object.metadata),
      ...stringMetadata(subscriptionDetails.metadata),
      ...stringMetadata(parentSubscriptionDetails.metadata),
    };
    const productReference = eventMetadata.license_product_ref;
    const planReference = eventMetadata.license_plan_ref;
    if (!productReference || !planReference)
      throw new ApiError(
        "INVALID_REQUEST",
        400,
        "Stripe metadata must include license_product_ref and license_plan_ref.",
      );
    const email =
      typeof object.customer_details === "object" && object.customer_details
        ? String((object.customer_details as Record<string, unknown>).email ?? "")
        : "";
    const amount = typeof object.amount_total === "number" ? object.amount_total : undefined;
    const currency =
      typeof object.currency === "string" ? object.currency.toUpperCase() : undefined;
    return {
      provider: "stripe",
      eventId: event.id,
      externalTransactionId: String(object.payment_intent ?? object.id),
      eventType:
        event.type === "charge.refunded"
          ? "refund"
          : event.type === "invoice.paid"
            ? "renewal"
            : "purchase",
      productReference,
      planReference,
      metadata: eventMetadata,
      ...(email ? { email } : {}),
      ...(amount === undefined ? {} : { amount }),
      ...(currency === undefined ? {} : { currency }),
    };
  },
};

async function timingSafeHex(a: string, b: string): Promise<boolean> {
  if (a.length !== b.length) return false;
  const left = await keyedHash(a, "stripe-signature-compare");
  const right = await keyedHash(b, "stripe-signature-compare");
  let x = 0;
  for (let index = 0; index < left.length; index += 1)
    x |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return x === 0;
}

export const paypalProvider: PaymentProvider = {
  async verifyAndNormalize(request, env) {
    if (!env.PAYPAL_CLIENT_ID || !env.PAYPAL_CLIENT_SECRET || !env.PAYPAL_WEBHOOK_ID)
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 500, "PayPal secrets are not configured.");
    const body = await request.json<Record<string, unknown>>();
    const base =
      env.PAYPAL_MODE === "live" ? "https://api-m.paypal.com" : "https://api-m.sandbox.paypal.com";
    const basic = btoa(`${env.PAYPAL_CLIENT_ID}:${env.PAYPAL_CLIENT_SECRET}`);
    const tokenResponse = await fetch(`${base}/v1/oauth2/token`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "grant_type=client_credentials",
    });
    const accessToken = (await tokenResponse.json<{ access_token?: string }>()).access_token;
    if (!tokenResponse.ok || !accessToken)
      throw new ApiError(
        "WEBHOOK_SIGNATURE_INVALID",
        503,
        "PayPal signature verification is unavailable.",
      );
    const verify = await fetch(`${base}/v1/notifications/verify-webhook-signature`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        auth_algo: request.headers.get("paypal-auth-algo"),
        cert_url: request.headers.get("paypal-cert-url"),
        transmission_id: request.headers.get("paypal-transmission-id"),
        transmission_sig: request.headers.get("paypal-transmission-sig"),
        transmission_time: request.headers.get("paypal-transmission-time"),
        webhook_id: env.PAYPAL_WEBHOOK_ID,
        webhook_event: body,
      }),
    });
    if (
      !verify.ok ||
      (await verify.json<{ verification_status?: string }>()).verification_status !== "SUCCESS"
    )
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const type = String(body.event_type ?? "");
    if (
      ![
        "PAYMENT.CAPTURE.COMPLETED",
        "BILLING.SUBSCRIPTION.PAYMENT.SUCCEEDED",
        "PAYMENT.CAPTURE.REFUNDED",
      ].includes(type)
    )
      return null;
    const resource = metadata(body.resource);
    const refs = references({ ...resource, custom_id: resource.custom_id });
    const amount = metadata(resource.amount);
    const payer = metadata(resource.payer);
    return {
      provider: "paypal",
      eventId: String(body.id),
      externalTransactionId: String(resource.id ?? body.id),
      eventType:
        type === "PAYMENT.CAPTURE.REFUNDED"
          ? "refund"
          : type.includes("SUBSCRIPTION")
            ? "renewal"
            : "purchase",
      ...refs,
      ...(typeof payer.email_address === "string" ? { email: payer.email_address } : {}),
      ...(typeof amount.value === "string"
        ? { amount: Math.round(Number(amount.value) * 100) }
        : {}),
      ...(typeof amount.currency_code === "string" ? { currency: amount.currency_code } : {}),
      metadata: resource,
    };
  },
};

export const mollieProvider: PaymentProvider = {
  async verifyAndNormalize(request, env) {
    if (!env.MOLLIE_API_KEY)
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 500, "Mollie API key is not configured.");
    const raw = await request.text();
    const signature = request.headers.get("X-Mollie-Signature");
    let payment: Record<string, unknown>;
    if (signature) {
      if (
        !env.MOLLIE_WEBHOOK_SECRET ||
        !(await timingSafeEqual(
          signature.replace(/^sha256=/, ""),
          await hmacHex(env.MOLLIE_WEBHOOK_SECRET, raw),
        ))
      )
        throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
      payment = JSON.parse(raw) as Record<string, unknown>;
    } else {
      const paymentId = new URLSearchParams(raw).get("id");
      if (!paymentId) throw new ApiError("INVALID_REQUEST", 400);
      const response = await fetch(
        `https://api.mollie.com/v2/payments/${encodeURIComponent(paymentId)}`,
        { headers: { Authorization: `Bearer ${env.MOLLIE_API_KEY}` } },
      );
      if (!response.ok) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
      payment = await response.json<Record<string, unknown>>();
    }
    const status = String(payment.status ?? "");
    if (status !== "paid" && status !== "refunded") return null;
    const refs = references(metadata(payment.metadata));
    const amount = metadata(payment.amount);
    return {
      provider: "mollie",
      eventId: `${payment.id}:${status}`,
      externalTransactionId: String(payment.id),
      eventType: status === "refunded" ? "refund" : "purchase",
      ...refs,
      ...(typeof amount.value === "string"
        ? { amount: Math.round(Number(amount.value) * 100) }
        : {}),
      ...(typeof amount.currency === "string" ? { currency: amount.currency } : {}),
      metadata: metadata(payment.metadata),
    };
  },
};

export const adyenProvider: PaymentProvider = {
  async verifyAndNormalize(request, env) {
    if (!env.ADYEN_HMAC_KEY)
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 500, "Adyen HMAC key is not configured.");
    const body = await request.json<{
      notificationItems?: Array<{ NotificationRequestItem?: Record<string, unknown> }>;
    }>();
    const item = body.notificationItems?.[0]?.NotificationRequestItem;
    if (!item) throw new ApiError("INVALID_REQUEST", 400);
    const additional = metadata(item.additionalData);
    const amount = metadata(item.amount);
    const message = [
      item.pspReference,
      item.originalReference,
      item.merchantAccountCode,
      item.merchantReference,
      amount.value,
      amount.currency,
      item.eventCode,
      item.success,
    ]
      .map((x) => String(x ?? ""))
      .join(":");
    const signature = additional.hmacSignature;
    if (
      typeof signature !== "string" ||
      !(await timingSafeEqual(signature, await hmacBase64(hexBytes(env.ADYEN_HMAC_KEY), message)))
    )
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    if (item.success !== "true" && item.success !== true) return null;
    const code = String(item.eventCode);
    if (code !== "AUTHORISATION" && code !== "CAPTURED" && code !== "REFUND") return null;
    const refs = references({ merchantReference: item.merchantReference });
    const minorAmount = typeof amount.value === "number" ? amount.value : undefined;
    const currency = typeof amount.currency === "string" ? amount.currency : undefined;
    return {
      provider: "adyen",
      eventId: `${item.pspReference}:${code}`,
      externalTransactionId: String(item.pspReference),
      eventType: code === "REFUND" ? "refund" : "purchase",
      ...refs,
      ...(minorAmount === undefined ? {} : { amount: minorAmount }),
      ...(currency === undefined ? {} : { currency }),
      metadata: item,
    };
  },
};

export const goCardlessProvider: PaymentProvider = {
  async verifyAndNormalize(request, env) {
    if (!env.GOCARDLESS_ACCESS_TOKEN || !env.GOCARDLESS_WEBHOOK_SECRET)
      throw new ApiError(
        "WEBHOOK_SIGNATURE_INVALID",
        500,
        "GoCardless secrets are not configured.",
      );
    const raw = await request.text();
    const signature = request.headers.get("Webhook-Signature") ?? "";
    if (!(await timingSafeEqual(signature, await hmacHex(env.GOCARDLESS_WEBHOOK_SECRET, raw))))
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const body = JSON.parse(raw) as { events?: Array<Record<string, unknown>> };
    const event = body.events?.[0];
    if (!event || String(event.resource_type) !== "payments") return null;
    const action = String(event.action);
    if (action !== "confirmed" && action !== "paid_out" && action !== "refunded") return null;
    const links = metadata(event.links);
    const paymentId = links.payment;
    if (typeof paymentId !== "string") throw new ApiError("INVALID_REQUEST", 400);
    const result = await fetch(
      `https://api.gocardless.com/payments/${encodeURIComponent(paymentId)}`,
      {
        headers: {
          Authorization: `Bearer ${env.GOCARDLESS_ACCESS_TOKEN}`,
          "GoCardless-Version": "2015-07-06",
        },
      },
    );
    if (!result.ok) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    const payment = metadata((await result.json<Record<string, unknown>>()).payments);
    const refs = references(metadata(payment.metadata));
    const minorAmount = typeof payment.amount === "number" ? payment.amount : undefined;
    const currency = typeof payment.currency === "string" ? payment.currency : undefined;
    return {
      provider: "gocardless",
      eventId: String(event.id),
      externalTransactionId: paymentId,
      eventType: action === "refunded" ? "refund" : "purchase",
      ...refs,
      ...(minorAmount === undefined ? {} : { amount: minorAmount }),
      ...(currency === undefined ? {} : { currency }),
      metadata: metadata(payment.metadata),
    };
  },
};

export async function processPurchase(
  env: Env,
  event: NormalizedPurchaseEvent,
): Promise<{ duplicate: boolean; licenseKey?: string }> {
  const exists = await env.DB.prepare(
    "SELECT id FROM transactions WHERE provider=? AND provider_event_id=?",
  )
    .bind(event.provider, event.eventId)
    .first();
  if (exists) return { duplicate: true };
  const mapping = await env.DB.prepare(
    "SELECT product_id,plan_id FROM provider_mappings WHERE provider=? AND external_product_ref=? AND external_plan_ref=?",
  )
    .bind(event.provider, event.productReference, event.planReference)
    .first<{ product_id: string; plan_id: string }>();
  if (!mapping)
    throw new ApiError("INVALID_REQUEST", 400, "No provider mapping matches this event.");
  const stamp = now();
  let customerId: string | null = null;
  if (event.email) {
    const existing = await env.DB.prepare("SELECT id FROM customers WHERE email=?")
      .bind(event.email.toLowerCase())
      .first<{ id: string }>();
    customerId = existing?.id ?? id();
    if (!existing)
      await env.DB.prepare(
        "INSERT INTO customers (id,email,created_at,updated_at) VALUES (?,?,?,?)",
      )
        .bind(customerId, event.email.toLowerCase(), stamp, stamp)
        .run();
  }
  await env.DB.prepare(
    "INSERT INTO transactions (id,provider,provider_event_id,provider_transaction_id,customer_id,product_id,plan_id,amount,currency,status,raw_metadata,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
  )
    .bind(
      id(),
      event.provider,
      event.eventId,
      event.externalTransactionId ?? null,
      customerId,
      mapping.product_id,
      mapping.plan_id,
      event.amount ?? null,
      event.currency ?? null,
      event.eventType,
      JSON.stringify(event.metadata),
      stamp,
    )
    .run();
  if (event.eventType === "refund") {
    await audit(env, "payment_refunded", "provider", { provider: event.provider });
    return { duplicate: false };
  }
  const plan = await env.DB.prepare("SELECT duration_days FROM plans WHERE id=?")
    .bind(mapping.plan_id)
    .first<{ duration_days: number | null }>();
  if (!plan) throw new ApiError("INVALID_REQUEST");
  const key = generateLicenseKey();
  const licenseId = id();
  const expiresAt = plan.duration_days
    ? new Date(Date.now() + plan.duration_days * 86400000).toISOString()
    : null;
  await env.DB.prepare(
    "INSERT INTO licenses (id,product_id,plan_id,customer_id,license_key_hash,key_prefix,status,issued_at,expires_at,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
  )
    .bind(
      licenseId,
      mapping.product_id,
      mapping.plan_id,
      customerId,
      await keyedHash(key.replaceAll("-", ""), env.LICENSE_KEY_HMAC_SECRET),
      key.slice(0, 4),
      "active",
      stamp,
      expiresAt,
      JSON.stringify({ provider: event.provider, transactionId: event.externalTransactionId }),
      stamp,
      stamp,
    )
    .run();
  await audit(env, "payment_received", "provider", { provider: event.provider }, licenseId);
  return { duplicate: false, licenseKey: key };
}
