import { describe, expect, it } from "vitest";
import { adminHtml } from "../src/admin-ui";

type FakeElement = {
  value: string;
  innerHTML: string;
  textContent: string;
  className: string;
  options: unknown[];
  classList: { add(value: string): void; remove(value: string): void; has(value: string): boolean };
};
type FakeDocument = { getElementById(id: string): FakeElement | null; querySelectorAll(): never[]; addEventListener(): undefined };
type FakeSessionStorage = { token: string; removeItem(key: string): void };

function element(): FakeElement {
  const classes = new Set<string>();
  return { value: "", innerHTML: "", textContent: "", className: "", options: [], classList: { add: (value) => classes.add(value), remove: (value) => classes.delete(value), has: (value) => classes.has(value) } };
}

function inlineScript() {
  const start = adminHtml.indexOf("<script>") + "<script>".length;
  const end = adminHtml.indexOf("</script>", start);
  return { start, end, source: adminHtml.slice(start, end) };
}

function adminPage(fetchResponse: (path: string) => { ok: boolean; status: number; json(): Promise<unknown> }) {
  const elements: Record<string, FakeElement> = Object.fromEntries(["login", "app", "token", "metrics", "products", "plans", "customers", "transactions", "audit", "license-product", "license-plan", "search", "toast", "mobile-nav", "licenses"].map((id) => [id, element()]));
  const session = new Map<string, string>();
  const requests: { path: string; authorization: string }[] = [];
  const document: FakeDocument = { getElementById: (id) => elements[id] ?? null, querySelectorAll: () => [], addEventListener: () => undefined };
  const sessionStorage: FakeSessionStorage = { get token() { return session.get("token") ?? ""; }, set token(value) { session.set("token", value); }, removeItem: (key) => session.delete(key) };
  const fetch = async (path: string, init: { headers: { Authorization: string } }) => { requests.push({ path, authorization: init.headers.Authorization }); return fetchResponse(path); };
  const run = new Function("document", "sessionStorage", "fetch", "setTimeout", "clearTimeout", `${inlineScript().source}; return { login };`) as (pageDocument: FakeDocument, storage: FakeSessionStorage, request: typeof fetch, setTimer: () => number, clearTimer: () => void) => { login(event: { preventDefault(): void }): void };
  return { elements, session, requests, login: run(document, sessionStorage, fetch, () => 0, () => undefined).login };
}

async function flushPromises() { for (let index = 0; index < 8; index += 1) await Promise.resolve(); }

describe("admin UI", () => {
  it("uses the License Manager brand throughout the rendered shell", () => {
    expect(adminHtml).toContain("<title>License Manager</title>");
    expect(adminHtml).toContain("<h1>License Manager</h1>");
    expect(adminHtml).not.toContain("License control");
  });

  it("has no executable inline event handlers or persisted administrator token", () => {
    expect(adminHtml).not.toMatch(/\son(?:click|submit|change|input)=/);
    expect(adminHtml).not.toContain("sessionStorage");
    expect(adminHtml).not.toContain("eval(");
    expect(adminHtml).toContain('data-action="login"');
    expect(adminHtml).toContain("Object.hasOwn(actions,b.dataset.action)");
  });

  it("emits syntactically valid inline JavaScript", () => {
    const { start, end, source } = inlineScript();
    expect(start).toBeGreaterThan("<script>".length - 1);
    expect(end).toBeGreaterThan(start);
    expect(() => new Function(source)).not.toThrow();
  });

  it("signs in with the entered token and loads the administration data", async () => {
    const page = adminPage((path) => ({ ok: true, status: 200, json: async () => path === "/admin/api/dashboard" ? { licenses: 0, activeLicenses: 0, activeDevices: 0, customers: 0 } : { results: [] } }));
    page.elements.token!.value = "admin-token";
    page.login({ preventDefault: () => undefined });
    await flushPromises();

    expect(page.session.has("token")).toBe(false);
    expect(page.elements.token!.value).toBe("");
    expect(page.requests).toHaveLength(7);
    expect(page.requests.every((request) => request.authorization === "Bearer admin-token")).toBe(true);
    expect(page.elements.login!.classList.has("hidden")).toBe(true);
    expect(page.elements.app!.classList.has("hidden")).toBe(false);
  });

  it("renders audit-event types from the database type column", async () => {
    const page = adminPage((path) => ({ ok: true, status: 200, json: async () => path === "/admin/api/dashboard" ? { licenses: 0, activeLicenses: 0, activeDevices: 0, customers: 0 } : path === "/admin/api/audit-events" ? { results: [{ type: "license_activated", license_id: "license-1", created_at: "2026-01-01T00:00:00.000Z" }] } : { results: [] } }));
    page.elements.token!.value = "admin-token";
    page.login({ preventDefault: () => undefined });
    await flushPromises();

    expect(page.elements.audit!.innerHTML).toContain("license_activated");
  });

  it("returns to sign-in and clears the token when initial authorization fails", async () => {
    const page = adminPage(() => ({ ok: false, status: 401, json: async () => ({ error: { message: "Unauthorized" } }) }));
    page.elements.token!.value = "wrong-token";
    page.login({ preventDefault: () => undefined });
    await flushPromises();

    expect(page.session.has("token")).toBe(false);
    expect(page.elements.login!.classList.has("hidden")).toBe(false);
    expect(page.elements.app!.classList.has("hidden")).toBe(true);
  });
});
