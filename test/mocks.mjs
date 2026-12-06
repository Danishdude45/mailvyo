// Fake Resend, Shopify and Stripe for tests and local preview.
import crypto from "node:crypto";
export const iso = (msAgo) => new Date(Date.now() - msAgo).toISOString();
/* ---------------- mocks ---------------- */
export const shop = { scopes: ["read_customers", "read_orders"], orders: [], customers: [], checkouts: [], tokenCalls: 0 };
export const cust = (id, email, first, state, n, spent, lastOrderAgo) => ({ id: "gid://shopify/Customer/" + id, createdAt: iso(864e5 * 400), updatedAt: iso(1000), firstName: first, lastName: "Test", numberOfOrders: String(n), amountSpent: { amount: String(spent) }, lastOrder: lastOrderAgo ? { createdAt: iso(lastOrderAgo) } : null, defaultEmailAddress: { emailAddress: email, marketingState: state, marketingUpdatedAt: iso(864e5 * 300) } });
export const mail = [], batches = [], hooks = [], domains = {};
export const resendKeys = { re_goodkey_1234567890: "full", re_sendonly_1234567890: "send", re_otherteam_123456789: "full" };
export const stripeCalls = [];
export async function outbound(req) {
  const u = new URL(req.url);
  if (u.hostname === "resend.mock") {
    const key = (req.headers.get("authorization") || "").replace("Bearer ", "");
    const kind = resendKeys[key];
    if (!kind) return Response.json({ name: "validation_error", message: "API key is invalid" }, { status: 401 });
    if (kind === "send" && !u.pathname.startsWith("/emails")) return Response.json({ name: "restricted_api_key", message: "This API key is restricted to only send emails" }, { status: 401 });
    if (u.pathname === "/domains" && req.method === "GET") return Response.json({ data: Object.values(domains) });
    if (u.pathname === "/domains" && req.method === "POST") { const b = await req.json(); const d = { id: "d" + (Object.keys(domains).length + 1), name: b.name, status: "not_started", records: [{ record: "DKIM", type: "TXT", name: "resend._domainkey", value: "p=MIGf", status: "not_started" }] }; domains[d.id] = d; return Response.json(d); }
    if (/\/domains\/d\d+\/verify/.test(u.pathname)) return Response.json({ ok: true });
    if (/^\/domains\/d\d+$/.test(u.pathname)) return Response.json(domains[u.pathname.split("/")[2]]);
    if (u.pathname === "/webhooks" && req.method === "POST") { const b = await req.json(); const secret = "whsec_" + crypto.randomBytes(24).toString("base64"); hooks.push({ ...b, secret }); return Response.json({ object: "webhook", id: "wh_" + hooks.length, signing_secret: secret }); }
    if (u.pathname.startsWith("/webhooks/") && req.method === "DELETE") return Response.json({ deleted: true });
    const idem = req.headers.get("idempotency-key");
    if (u.pathname === "/emails" && req.method === "POST") {
      const b = await req.json();
      if (mail.find((m) => m.idem === idem)) return Response.json({ name: "invalid_idempotent_request" }, { status: 409 });
      mail.push({ ...b, idem, key });
      return Response.json({ id: "re_m" + mail.length });
    }
    if (u.pathname === "/emails/batch" && req.method === "POST") {
      const b = await req.json();
      if (b.some((m) => /bad@/.test(m.to[0]))) return Response.json({ name: "validation_error", message: "Invalid `to` field" }, { status: 422 });
      batches.push({ idem, n: b.length, msgs: b });
      return Response.json({ data: b.map((m, i) => ({ id: "re_b" + batches.length + "_" + i })) });
    }
    return Response.json({ message: "not mocked " + u.pathname }, { status: 404 });
  }
  if (u.hostname.endsWith(".myshopify.com")) {
    if (u.pathname === "/admin/oauth/access_token") { shop.tokenCalls++; const b = await req.json(); return b.client_secret === "shpss_good" ? Response.json({ access_token: "shpat_tmp", expires_in: 86399 }) : Response.json({ error: "invalid_client" }, { status: 400 }); }
    if (u.pathname.endsWith("/graphql.json")) {
      const b = await req.json(), q = b.query;
      if (/currentAppInstallation/.test(q)) return Response.json({ data: { shop: { name: "Test Shop", contactEmail: "owner@shop.test", primaryDomain: { url: "https://shop.test" }, billingAddress: { address1: "1 Main St", city: "Orlando", provinceCode: "FL", zip: "32801" } }, currentAppInstallation: { accessScopes: shop.scopes.map((h) => ({ handle: h })) } } });
      if (/shop \{/.test(q)) return Response.json({ data: { shop: { contactEmail: "owner@shop.test", billingAddress: { address1: "1 Main St", city: "Orlando", provinceCode: "FL", zip: "32801" } } } });
      const since = (b.variables.q || "").match(/'(.+)'/);
      if (/orders\(/.test(q)) return Response.json({ data: { orders: { nodes: shop.orders.filter((o) => !since || o.updatedAt > since[1]) } } });
      if (/customers\(/.test(q)) return Response.json({ data: { customers: { nodes: shop.customers.filter((c) => !since || c.updatedAt > since[1]) } } });
      if (/abandonedCheckouts\(/.test(q)) return Response.json({ data: { abandonedCheckouts: { nodes: shop.checkouts } } });
      return Response.json({ errors: [{ message: "unknown query" }] });
    }
  }
  if (u.hostname === "api.stripe.com") {
    const body = await req.text();
    stripeCalls.push({ path: u.pathname, body });
    if (u.pathname === "/v1/customers") return Response.json({ id: "cus_1" });
    if (u.pathname === "/v1/checkout/sessions") return Response.json({ id: "cs_1", url: "https://checkout.stripe.com/c/pay/cs_1" });
    if (u.pathname === "/v1/billing_portal/sessions") return Response.json({ url: "https://billing.stripe.com/p/1" });
    return Response.json({ error: { message: "not mocked" } }, { status: 400 });
  }
  return new Response("blocked " + u.hostname, { status: 599 });
}

