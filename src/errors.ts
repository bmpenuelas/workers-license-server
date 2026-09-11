import type { Context } from "hono";

export type ErrorCode =
  | "INVALID_REQUEST"
  | "PAYLOAD_TOO_LARGE"
  | "LICENSE_NOT_FOUND"
  | "LICENSE_EXPIRED"
  | "LICENSE_REVOKED"
  | "LICENSE_SUSPENDED"
  | "PRODUCT_MISMATCH"
  | "ACTIVATION_LIMIT_REACHED"
  | "DEVICE_NOT_ACTIVATED"
  | "INVALID_ACTIVATION_TOKEN"
  | "RATE_LIMITED"
  | "UNAUTHORIZED"
  | "NOT_FOUND"
  | "WEBHOOK_SIGNATURE_INVALID"
  | "CONFLICT";

export class ApiError extends Error {
  constructor(
    public readonly code: ErrorCode,
    public readonly status = 400,
    message?: string,
  ) {
    super(message ?? code);
  }
}

export function errorResponse(c: Context, error: unknown) {
  if (error instanceof ApiError) {
    return new Response(JSON.stringify({ error: { code: error.code, message: error.message } }), { status: error.status, headers: { "Content-Type": "application/json" } });
  }
  console.error(JSON.stringify({ event: "unhandled_error", message: String(error) }));
  return c.json({ error: { code: "INVALID_REQUEST", message: "Request could not be processed." } }, 500);
}
