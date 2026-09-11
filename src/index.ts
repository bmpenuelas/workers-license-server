import { Hono } from "hono";
import { cors } from "hono/cors";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { admin } from "./admin";
import { adminHtml } from "./admin-ui";
import { errorResponse, ApiError } from "./errors";
import { activate, deactivate, validate } from "./licensing-service";
import { adyenProvider, goCardlessProvider, mollieProvider, paypalProvider, processPurchase, stripeProvider } from "./payments";
import type { Env } from "./types";

const app = new Hono<{ Bindings: Env }>();
app.use("/api/*", cors({ origin: "*", allowMethods: ["POST"], allowHeaders: ["Content-Type"], maxAge: 86400 }));
// Licensing requests are small JSON documents. Limit them before parsing so a
// public endpoint cannot be used to make the Worker buffer large request bodies.
// Provider webhooks intentionally do not use this middleware because their
// payload sizes are controlled by their respective providers.
app.use(
  "/api/v1/licenses/*",
  bodyLimit({
    maxSize: 16 * 1024,
    onError: (c) => c.json({ error: { code: "PAYLOAD_TOO_LARGE", message: "Request body exceeds the 16 KiB limit." } }, 413),
  }),
);
app.onError((error, c) => errorResponse(c, error));
const activation = z.object({ licenseKey: z.string().min(16).max(128), product: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/), deviceId: z.string().min(8).max(256), deviceName: z.string().max(120).optional(), platform: z.string().max(64).optional(), appVersion: z.string().max(64).optional() });
const tokenRequest = z.object({ activationToken: z.string().min(40).max(10_000), deviceId: z.string().min(8).max(256) });
function parse<T extends z.ZodType>(schema: T, body: unknown): z.infer<T> { const result=schema.safeParse(body); if(!result.success) throw new ApiError("INVALID_REQUEST",400,result.error.issues[0]?.message); return result.data; }

app.get("/health", (c) => c.json({ ok: true }));
app.get("/admin", (c) => c.html(adminHtml));
app.route("/admin/api", admin);
app.post("/api/v1/licenses/activate", async (c) => c.json(await activate(c.env, c.req.raw, parse(activation, await c.req.json()))));
app.post("/api/v1/licenses/validate", async (c) => c.json(await validate(c.env, c.req.raw, parse(tokenRequest, await c.req.json()))));
app.post("/api/v1/licenses/deactivate", async (c) => c.json(await deactivate(c.env, parse(tokenRequest, await c.req.json()))));
const providers = { stripe: stripeProvider, paypal: paypalProvider, mollie: mollieProvider, adyen: adyenProvider, gocardless: goCardlessProvider };
app.post("/webhooks/:provider", async (c) => { const provider = providers[c.req.param("provider") as keyof typeof providers]; if (!provider) throw new ApiError("NOT_FOUND", 404); const event=await provider.verifyAndNormalize(c.req.raw,c.env); if(!event)return c.json({received:true,ignored:true}); const result=await processPurchase(c.env,event); return c.json({received:true,duplicate:result.duplicate}); });
app.notFound((c) => c.json({ error: { code: "NOT_FOUND", message: "Not found." } }, 404));

export default app;
