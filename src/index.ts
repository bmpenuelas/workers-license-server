import { Hono } from "hono";
import { cors } from "hono/cors";
import { z } from "zod";
import { admin } from "./admin";
import { adminHtml } from "./admin-ui";
import { errorResponse, ApiError } from "./errors";
import { activate, deactivate, validate } from "./licensing-service";
import { adyenProvider, goCardlessProvider, mollieProvider, paypalProvider, processPurchase, stripeProvider } from "./payments";
import type { Env } from "./types";
import { allowAttempt } from "./repository";
import { boundedBody, securityHeaders } from "./security";

const app = new Hono<{ Bindings: Env }>();
app.use("*", securityHeaders);
app.use("/api/*", cors({ origin: "*", allowMethods: ["POST"], allowHeaders: ["Content-Type"], maxAge: 86400 }));
app.use("/api/v1/licenses/*", boundedBody(16 * 1024));
app.use("/admin/api/*", boundedBody(32 * 1024));
app.use("/webhooks/*", boundedBody(256 * 1024));
app.onError((error, c) => errorResponse(c, error));
const activation = z.object({ licenseKey: z.string().min(16).max(128), product: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/), deviceId: z.string().min(8).max(256), deviceName: z.string().max(120).optional(), platform: z.string().max(64).optional(), appVersion: z.string().max(64).optional() });
const tokenRequest = z.object({ activationToken: z.string().min(40).max(10_000), deviceId: z.string().min(8).max(256) });
function parse<T extends z.ZodType>(schema: T, body: unknown): z.infer<T> { const result=schema.safeParse(body); if(!result.success) throw new ApiError("INVALID_REQUEST",400,result.error.issues[0]?.message); return result.data; }

app.get("/health", (c) => c.json({ ok: true }));
app.get("/admin", (c) => {
  const nonce = crypto.randomUUID();
  c.header("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; script-src-attr 'none'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`);
  return c.html(adminHtml.replace("<script>", `<script nonce="${nonce}">`).replace("<style>", `<style nonce="${nonce}">`));
});
app.route("/admin/api", admin);
app.post("/api/v1/licenses/activate", async (c) => { await allowAttempt(c.env, c.req.raw, "activate"); return c.json(await activate(c.env, parse(activation, await c.req.json()))); });
app.post("/api/v1/licenses/validate", async (c) => { await allowAttempt(c.env, c.req.raw, "validate"); return c.json(await validate(c.env, parse(tokenRequest, await c.req.json()))); });
app.post("/api/v1/licenses/deactivate", async (c) => { await allowAttempt(c.env, c.req.raw, "deactivate"); return c.json(await deactivate(c.env, parse(tokenRequest, await c.req.json()))); });
const providers = { stripe: stripeProvider, paypal: paypalProvider, mollie: mollieProvider, adyen: adyenProvider, gocardless: goCardlessProvider };
app.post("/webhooks/:provider", async (c) => { const name = c.req.param("provider"); if (!Object.hasOwn(providers, name)) throw new ApiError("NOT_FOUND", 404); const provider = providers[name as keyof typeof providers]; await allowAttempt(c.env, c.req.raw, "webhook", 60); const events=await provider.verifyAndNormalize(c.req.raw,c.env); if(!events)return c.json({received:true,ignored:true}); const results=[]; for (const event of Array.isArray(events) ? events : [events]) results.push(await processPurchase(c.env,event)); return c.json({received:true,duplicate:results.every(result=>result.duplicate)}); });
app.notFound((c) => c.json({ error: { code: "NOT_FOUND", message: "Not found." } }, 404));

export default app;
