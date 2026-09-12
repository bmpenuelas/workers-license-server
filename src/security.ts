import type { MiddlewareHandler } from "hono";
import { ApiError } from "./errors";
import type { Env } from "./types";

/** Bound bytes actually read, including chunked bodies and dishonest lengths. */
export function boundedBody(maxSize: number): MiddlewareHandler<{ Bindings: Env }> {
  return async (c, next) => {
    const request = c.req.raw;
    const length = request.headers.get("Content-Length");
    if (length && (!/^\d+$/.test(length) || Number(length) > maxSize)) throw new ApiError("PAYLOAD_TOO_LARGE", 413);
    if (request.body) {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > maxSize) {
            await reader.cancel();
            throw new ApiError("PAYLOAD_TOO_LARGE", 413);
          }
          chunks.push(value);
        }
      } finally { reader.releaseLock(); }
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
      c.req.raw = new Request(request, { body: bytes });
    }
    await next();
  };
}

export const securityHeaders: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  c.header("Cache-Control", "no-store");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "no-referrer");
  c.header("X-Frame-Options", "DENY");
  c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (new URL(c.req.url).protocol === "https:") c.header("Strict-Transport-Security", "max-age=31536000");
  if (c.env.ENVIRONMENT === "production" && new URL(c.req.url).protocol !== "https:") throw new ApiError("INVALID_REQUEST", 400, "HTTPS is required.");
  await next();
};
