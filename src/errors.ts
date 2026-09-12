import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";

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
    public readonly retryAfterSeconds?: number,
  ) {
    super(message ?? code);
  }
}

export function errorResponse(c: Context, error: unknown) {
  if (error instanceof ApiError) {
    if (error.code === "RATE_LIMITED") c.header("Retry-After", String(error.retryAfterSeconds ?? 60));
    return c.json({ error: { code: error.code, message: error.message } }, error.status as ContentfulStatusCode);
  }
  if (error instanceof SyntaxError) return c.json({ error: { code: "INVALID_REQUEST", message: "Malformed JSON." } }, 400);
  // Database/JSON exceptions can include private input. Do not log raw errors.
  console.error(JSON.stringify({ event: "unhandled_error" }));
  return c.json({ error: { code: "INVALID_REQUEST", message: "Request could not be processed." } }, 500);
}
