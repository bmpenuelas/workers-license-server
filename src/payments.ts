import { keyedHash, generateLicenseKey, timingSafeEqual } from "./crypto";
import { ApiError } from "./errors";
import { id, now } from "./repository";
import type { Env, NormalizedPurchaseEvent } from "./types";

export interface PaymentProvider {
  verifyAndNormalize(request: Request, env: Env): Promise<NormalizedPurchaseEvent | NormalizedPurchaseEvent[] | null>;
}

async function providerFetch(url: string, init: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(10_000) });
  if (!response.body) return response;
  const reader = response.body.getReader();
  let size = 0;
  const chunks: Uint8Array[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 512 * 1024) { await reader.cancel(); throw new ApiError("INVALID_REQUEST", 502, "Provider response is too large."); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return new Response(bytes, { status: response.status, headers: response.headers });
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
      return metadata(JSON.parse(value));
    } catch {
      return {};
    }
  }
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

// Decimal amount providers use ISO currency units (JPY has no decimals, KWD
// has three). Never multiply every currency by 100 or parse a partial number.
function minorUnits(value: unknown, currency: unknown): number | undefined {
  if (typeof value !== "string" || typeof currency !== "string" || !/^[A-Z]{3}$/.test(currency) || !/^\d+(\.\d+)?$/.test(value)) return undefined;
  const digits = new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits!;
  const [whole, fraction = ""] = value.split(".");
  if (fraction.length > digits) return undefined;
  const amount = Number(whole) * 10 ** digits + Number(fraction.padEnd(digits, "0"));
  return Number.isSafeInteger(amount) ? amount : undefined;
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
      event.type !== "checkout.session.async_payment_succeeded" &&
      event.type !== "invoice.paid" &&
      event.type !== "charge.refunded" &&
      event.type !== "charge.dispute.created"
    )
      return null;
    const object = event.data.object;
    if (event.type.startsWith("checkout.session.") && (object.payment_status !== "paid" || object.mode === "subscription")) return null;
    if (event.type === "invoice.paid" && object.paid !== true) return null;
    if (env.ENVIRONMENT === "production" && (event as unknown as Record<string, unknown>).livemode !== true) throw new ApiError("INVALID_REQUEST", 400, "Live payments are required.");
    if (event.type === "charge.refunded" || event.type === "charge.dispute.created") return {
      provider: "stripe", eventId: event.id, externalTransactionId: String(object.payment_intent ?? object.id), eventType: "refund", productReference: "", planReference: "", metadata: {},
    };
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
    const invoicePayments = metadata(object.payments).data;
    const paidIntents = Array.isArray(invoicePayments) ? invoicePayments.map(metadata).filter((payment) => payment.status === "paid").map((payment) => metadata(payment.payment).payment_intent).filter((value): value is string => typeof value === "string") : [];
    const paymentIntent = typeof object.payment_intent === "string" ? object.payment_intent : paidIntents.length === 1 ? paidIntents[0]! : "";
    const email =
      typeof object.customer_details === "object" && object.customer_details
        ? String((object.customer_details as Record<string, unknown>).email ?? "")
        : "";
    const amount = typeof object.amount_total === "number" ? object.amount_total : typeof object.amount_paid === "number" ? object.amount_paid : undefined;
    const currency =
      typeof object.currency === "string" ? object.currency.toUpperCase() : undefined;
    return {
      provider: "stripe",
      eventId: event.id,
      externalTransactionId: paymentIntent,
      eventType:
        event.type === "invoice.paid"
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
    for (const name of ["paypal-auth-algo", "paypal-cert-url", "paypal-transmission-id", "paypal-transmission-sig", "paypal-transmission-time"]) {
      if (!request.headers.get(name)) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    }
    const cert = new URL(request.headers.get("paypal-cert-url")!);
    const certHost = env.PAYPAL_MODE === "live" ? "api.paypal.com" : "api.sandbox.paypal.com";
    if (cert.protocol !== "https:" || cert.hostname !== certHost || cert.port || cert.username || cert.password || !cert.pathname.startsWith("/v1/notifications/certs/")) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    if (env.ENVIRONMENT === "production" && env.PAYPAL_MODE !== "live") throw new ApiError("INVALID_REQUEST", 500, "Production PayPal must use live mode.");
    const body = await request.json<Record<string, unknown>>();
    const base =
      env.PAYPAL_MODE === "live" ? "https://api-m.paypal.com" : "https://api-m.sandbox.paypal.com";
    const basic = btoa(`${env.PAYPAL_CLIENT_ID}:${env.PAYPAL_CLIENT_SECRET}`);
    const tokenResponse = await providerFetch(`${base}/v1/oauth2/token`, {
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
    const verify = await providerFetch(`${base}/v1/notifications/verify-webhook-signature`, {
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
        "PAYMENT.CAPTURE.REVERSED",
      ].includes(type)
    )
      return null;
    const resource = metadata(body.resource);
    const refund = type === "PAYMENT.CAPTURE.REFUNDED" || type === "PAYMENT.CAPTURE.REVERSED";
    const related = metadata(metadata(resource.supplementary_data).related_ids);
    const captureLink = Array.isArray(resource.links) ? resource.links.map(metadata).find((link) => link.rel === "up") : undefined;
    const captureId = type === "PAYMENT.CAPTURE.REVERSED" && typeof resource.id === "string" ? resource.id : typeof related.capture_id === "string" ? related.capture_id : typeof captureLink?.href === "string" ? new URL(captureLink.href).pathname.match(/\/captures\/([^/]+)$/)?.[1] : undefined;
    if (refund && !captureId) throw new ApiError("INVALID_REQUEST", 400, "Refund is missing the original capture ID.");
    const refs = refund ? { productReference: "", planReference: "" } : references({ ...resource, custom_id: resource.custom_id });
    const amount = metadata(resource.amount);
    const payer = metadata(resource.payer);
    return {
      provider: "paypal",
      eventId: String(body.id),
      externalTransactionId: refund ? captureId! : String(resource.id ?? ""),
      eventType:
        refund
          ? "refund"
          : type.includes("SUBSCRIPTION")
            ? "renewal"
            : "purchase",
      ...refs,
      ...(typeof payer.email_address === "string" ? { email: payer.email_address } : {}),
      ...(minorUnits(amount.value, amount.currency_code) === undefined ? {} : { amount: minorUnits(amount.value, amount.currency_code)! }),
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
      // Next-gen sends event envelopes, not a classic Payment resource.
      // Verify authenticity, but never trust an embedded snapshot to fulfill.
      const event = metadata(JSON.parse(raw));
      if (event.resource === "event") return null;
      throw new ApiError("INVALID_REQUEST", 400, "Use classic Mollie payment webhooks for fulfillment.");
    } else {
      const paymentId = new URLSearchParams(raw).get("id");
      if (!paymentId || !/^tr_[A-Za-z0-9]{1,100}$/.test(paymentId)) throw new ApiError("INVALID_REQUEST", 400);
      const response = await providerFetch(
        `https://api.mollie.com/v2/payments/${encodeURIComponent(paymentId)}`,
        { headers: { Authorization: `Bearer ${env.MOLLIE_API_KEY}` } },
      );
      if (!response.ok) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
      payment = await response.json<Record<string, unknown>>();
    }
    if (env.ENVIRONMENT === "production" && payment.mode !== "live") throw new ApiError("INVALID_REQUEST", 400, "Live payments are required.");
    const refundedAmount = metadata(payment.amountRefunded);
    const status = Number(refundedAmount.value ?? 0) > 0 ? "refunded" : String(payment.status ?? "");
    if (status !== "paid" && status !== "refunded") return null;
    const refs = status === "refunded" ? { productReference: "", planReference: "" } : references(metadata(payment.metadata));
    const amount = metadata(payment.amount);
    return {
      provider: "mollie",
      eventId: `${payment.id}:${status}`,
      externalTransactionId: String(payment.id),
      eventType: status === "refunded" ? "refund" : "purchase",
      ...refs,
      ...(minorUnits(amount.value, amount.currency) === undefined ? {} : { amount: minorUnits(amount.value, amount.currency)! }),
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
    if (!body.notificationItems?.length || body.notificationItems.length > 4) throw new ApiError("INVALID_REQUEST", 400, "Expected 1-4 notification items; larger batches require a queue-backed adapter.");
    const events: NormalizedPurchaseEvent[] = [];
    for (const wrapper of body.notificationItems) {
      const item = wrapper.NotificationRequestItem;
      if (!item) throw new ApiError("INVALID_REQUEST", 400);
      const normalized = await normalizeAdyen(item, env);
      if (normalized) events.push(normalized);
    }
    return events;
  },
};

async function normalizeAdyen(item: Record<string, unknown>, env: Env): Promise<NormalizedPurchaseEvent | null> {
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
      !(await timingSafeEqual(signature, await hmacBase64(hexBytes(env.ADYEN_HMAC_KEY!), message)))
    )
      throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
    if (item.eventCode !== "CAPTURE_FAILED" && item.success !== "true" && item.success !== true) return null;
    const code = String(item.eventCode);
    if (!["CAPTURE", "REFUND", "CHARGEBACK", "CAPTURE_FAILED", "CANCEL_OR_REFUND", "CANCELLATION"].includes(code)) return null;
    const refs = code !== "CAPTURE" ? { productReference: "", planReference: "" } : references({ merchantReference: item.merchantReference });
    const minorAmount = typeof amount.value === "number" ? amount.value : undefined;
    const currency = typeof amount.currency === "string" ? amount.currency : undefined;
    return {
      provider: "adyen",
      eventId: `${item.pspReference}:${code}`,
      externalTransactionId: String(item.originalReference ?? ""),
      eventType: code === "CAPTURE" ? "purchase" : "refund",
      ...refs,
      ...(minorAmount === undefined ? {} : { amount: minorAmount }),
      ...(currency === undefined ? {} : { currency }),
      metadata: item,
    };
}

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
    if (!body.events?.length || body.events.length > 4) throw new ApiError("INVALID_REQUEST", 400, "Expected 1-4 events; larger batches require a queue-backed adapter.");
    const events: NormalizedPurchaseEvent[] = [];
    for (const event of body.events) {
      const normalized = await normalizeGoCardless(event, env);
      if (normalized) events.push(normalized);
    }
    return events;
  },
};

async function normalizeGoCardless(event: Record<string, unknown>, env: Env): Promise<NormalizedPurchaseEvent | null> {
    const resource = String(event.resource_type);
    const action = String(event.action);
    let links = metadata(event.links);
    const refund = resource === "refunds" && action === "paid";
    const reversal = refund || (resource === "payments" && ["refunded", "charged_back", "late_failure_settled", "chargeback_settled", "cancelled", "failed"].includes(action));
    if (!reversal && (resource !== "payments" || !["confirmed", "paid_out"].includes(action))) return null;
    if (refund && typeof links.payment !== "string") {
      if (typeof links.refund !== "string" || !/^[A-Za-z0-9_-]{1,100}$/.test(links.refund)) throw new ApiError("INVALID_REQUEST", 400);
      const response = await providerFetch(`https://api.gocardless.com/refunds/${encodeURIComponent(links.refund)}`, { headers: { Authorization: `Bearer ${env.GOCARDLESS_ACCESS_TOKEN}`, "GoCardless-Version": "2015-07-06" } });
      if (!response.ok) throw new ApiError("WEBHOOK_SIGNATURE_INVALID", 400);
      links = metadata(metadata((await response.json<Record<string, unknown>>()).refunds).links);
    }
    const paymentId = links.payment;
    if (typeof paymentId !== "string" || !/^[A-Za-z0-9_-]{1,100}$/.test(paymentId)) throw new ApiError("INVALID_REQUEST", 400);
    if (reversal) return { provider: "gocardless", eventId: String(event.id), externalTransactionId: paymentId, eventType: "refund", productReference: "", planReference: "", metadata: {} };
    const result = await providerFetch(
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
    if (payment.status !== "confirmed" && payment.status !== "paid_out") return null;
    const refs = references(metadata(payment.metadata));
    const minorAmount = typeof payment.amount === "number" ? payment.amount : undefined;
    const currency = typeof payment.currency === "string" ? payment.currency : undefined;
    return {
      provider: "gocardless",
      eventId: String(event.id),
      externalTransactionId: paymentId,
      eventType: "purchase",
      ...refs,
      ...(minorAmount === undefined ? {} : { amount: minorAmount }),
      ...(currency === undefined ? {} : { currency }),
      metadata: metadata(payment.metadata),
    };
}

export async function processPurchase(
  env: Env,
  event: NormalizedPurchaseEvent,
): Promise<{ duplicate: boolean; licenseKey?: string }> {
  if (!event.eventId || event.eventId === "undefined" || event.eventId.length > 256 || !event.externalTransactionId || event.externalTransactionId === "undefined" || event.externalTransactionId.length > 256) throw new ApiError("INVALID_REQUEST", 400, "A stable provider event and payment ID are required.");
  const paymentId = event.externalTransactionId;
  const reversing = event.eventType === "refund" || event.eventType === "cancellation";
  const settlement = await env.DB.prepare("SELECT status FROM payment_settlements WHERE provider=? AND payment_id=?").bind(event.provider, paymentId).first<{ status: string }>();
  if (settlement && (!reversing || settlement.status === "revoked")) return { duplicate: true };
  const exists = await env.DB.prepare("SELECT id FROM transactions WHERE provider=? AND provider_event_id=?").bind(event.provider, event.eventId).first();
  if (exists) return { duplicate: true };
  const mapping = reversing ? null : await env.DB.prepare(
    "SELECT m.product_id,m.plan_id,m.minimum_amount,m.currency,p.duration_days FROM provider_mappings m JOIN plans p ON p.id=m.plan_id AND p.product_id=m.product_id JOIN products pr ON pr.id=m.product_id WHERE m.provider=? AND m.external_product_ref=? AND m.external_plan_ref=? AND p.status='active' AND pr.status='active'",
  ).bind(event.provider, event.productReference, event.planReference).first<{ product_id: string; plan_id: string; duration_days: number | null; minimum_amount: number | null; currency: string | null }>();
  if (!reversing && !mapping) throw new ApiError("INVALID_REQUEST", 400, "No active provider mapping matches this event.");
  if (mapping) {
    if (env.ENVIRONMENT === "production" && (mapping.minimum_amount === null || mapping.currency === null)) throw new ApiError("INVALID_REQUEST", 400, "Configure a price floor and currency for production fulfillment.");
    if ((mapping.minimum_amount !== null || mapping.currency !== null) && (!Number.isSafeInteger(event.amount) || (event.amount ?? 0) < (mapping.minimum_amount ?? 1) || event.currency?.toUpperCase() !== mapping.currency)) throw new ApiError("INVALID_REQUEST", 400, "Payment does not meet the configured price and currency.");
  }
  const stamp = now();
  const key = generateLicenseKey();
  const licenseId = id();
  const email = event.email?.trim().toLowerCase() ?? null;
  if (email && email.length > 254) throw new ApiError("INVALID_REQUEST", 400);
  const batch: D1PreparedStatement[] = [];
  if (email && !reversing) batch.push(env.DB.prepare("INSERT OR IGNORE INTO customers (id,email,created_at,updated_at) VALUES (?,?,?,?)").bind(id(), email, stamp, stamp));
  batch.push(env.DB.prepare(
    "INSERT INTO transactions (id,provider,provider_event_id,provider_transaction_id,customer_id,product_id,plan_id,amount,currency,status,raw_metadata,created_at) VALUES (?,?,?,?,(SELECT id FROM customers WHERE email=?),?,?,?,?,?,?,?)",
  ).bind(id(), event.provider, event.eventId, paymentId, email, mapping?.product_id ?? null, mapping?.plan_id ?? null, event.amount ?? null, event.currency ?? null, event.eventType, JSON.stringify({ productReference: event.productReference, planReference: event.planReference }), stamp));
  if (reversing) {
    batch.push(env.DB.prepare("UPDATE licenses SET status='revoked', revoked_at=?, updated_at=? WHERE id=(SELECT license_id FROM payment_settlements WHERE provider=? AND payment_id=?)").bind(stamp, stamp, event.provider, paymentId));
    // Keep tombstones for out-of-order events: a late paid event must not mint.
    batch.push(env.DB.prepare("INSERT INTO payment_settlements (provider,payment_id,status) VALUES (?,?,'revoked') ON CONFLICT(provider,payment_id) DO UPDATE SET status='revoked'").bind(event.provider, paymentId));
    batch.push(env.DB.prepare("INSERT INTO audit_events (id,type,license_id,actor_type,detail,created_at) VALUES (?,?,(SELECT license_id FROM payment_settlements WHERE provider=? AND payment_id=?),'provider',?,?)").bind(id(), `payment_${event.eventType}`, event.provider, paymentId, JSON.stringify({ provider: event.provider }), stamp));
  } else {
    const expiresAt = mapping!.duration_days ? new Date(Date.now() + mapping!.duration_days * 86400000).toISOString() : null;
    batch.push(env.DB.prepare(
      "INSERT INTO licenses (id,product_id,plan_id,customer_id,license_key_hash,key_prefix,status,issued_at,expires_at,metadata,created_at,updated_at) SELECT ?,?,?,(SELECT id FROM customers WHERE email=?),?,?,'active',?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM payment_settlements WHERE provider=? AND payment_id=?)",
    ).bind(licenseId, mapping!.product_id, mapping!.plan_id, email, await keyedHash(key.replaceAll("-", ""), env.LICENSE_KEY_HMAC_SECRET), key.slice(0, 4), stamp, expiresAt, JSON.stringify({ provider: event.provider, transactionId: paymentId }), stamp, stamp, event.provider, paymentId));
    batch.push(env.DB.prepare("INSERT OR IGNORE INTO payment_settlements (provider,payment_id,license_id,status) SELECT ?,?,?,'paid' WHERE EXISTS (SELECT 1 FROM licenses WHERE id=?)").bind(event.provider, paymentId, licenseId, licenseId));
    batch.push(env.DB.prepare("INSERT INTO audit_events (id,type,license_id,actor_type,detail,created_at) SELECT ?,'payment_received',?,'provider',?,? WHERE EXISTS (SELECT 1 FROM licenses WHERE id=?)").bind(id(), licenseId, JSON.stringify({ provider: event.provider }), stamp, licenseId));
  }
  try { await env.DB.batch(batch); } catch (error) {
    // D1 batch is atomic. A racing duplicate rolls back all effects, including
    // customer creation; unrelated errors still fail and allow provider retries.
    if (String(error).includes("UNIQUE constraint failed: transactions.provider, transactions.provider_event_id")) return { duplicate: true };
    throw error;
  }
  if (reversing) return { duplicate: false };
  const created = await env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(licenseId).first();
  return created ? { duplicate: false, licenseKey: key } : { duplicate: true };
}
