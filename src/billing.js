/* $9 a month per store through Stripe (X Social Media LLC's account). Plus ($29) above 10,000 contacts.
 * Not used when SELF_HOSTED=1: the free GitHub version has no billing. */
import { json, now, hex, safeEqual, base, log } from "./util.js";
import { selfHosted } from "./db.js";

async function stripe(env, method, path, params) {
  const body = params ? new URLSearchParams(params).toString() : undefined;
  const r = await fetch("https://api.stripe.com/v1" + path, {
    method, body,
    headers: { authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "content-type": "application/x-www-form-urlencoded", "stripe-version": "2025-03-31.basil" },
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((d.error && d.error.message) || "Stripe answered " + r.status);
  return d;
}
const priceFor = (env, tier) => (tier === "plus" ? env.STRIPE_PRICE_PLUS : env.STRIPE_PRICE_BASE);
const tierOf = (env, priceId) => (priceId && priceId === env.STRIPE_PRICE_PLUS ? "plus" : "base");
const ready = (env) => !!(env.STRIPE_SECRET_KEY && env.STRIPE_PRICE_BASE);

export async function apiCheckout(env, ws, session, body) {
  if (selfHosted(env)) return json({ error: "This Mailvyo is self-hosted. There is nothing to pay." }, 400);
  if (!ready(env)) return json({ error: "Payments are not switched on yet. You can keep using your free trial." }, 503);
  const tier = body.tier === "plus" ? "plus" : "base";
  try {
    if (ws.stripe_sub && ["active", "past_due"].includes(ws.plan)) return apiPortal(env, ws);
    let customer = ws.stripe_customer;
    if (!customer) {
      const c = await stripe(env, "POST", "/customers", { email: session.email, name: ws.company || ws.name, "metadata[ws]": ws.id });
      customer = c.id;
      await env.DB.prepare("UPDATE workspaces SET stripe_customer = ? WHERE id = ?").bind(customer, ws.id).run();
    }
    const s = await stripe(env, "POST", "/checkout/sessions", {
      mode: "subscription", customer, client_reference_id: ws.id,
      "line_items[0][price]": priceFor(env, tier), "line_items[0][quantity]": "1",
      "subscription_data[metadata][ws]": ws.id, allow_promotion_codes: "true",
      success_url: `${base(env)}/app/settings?billing=done`, cancel_url: `${base(env)}/app/settings?billing=canceled`,
    });
    return json({ url: s.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
export async function apiPortal(env, ws) {
  if (!ready(env) || !ws.stripe_customer) return json({ error: "There is no subscription to manage yet." }, 400);
  try {
    const p = await stripe(env, "POST", "/billing_portal/sessions", { customer: ws.stripe_customer, return_url: `${base(env)}/app/settings` });
    return json({ url: p.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
/** Switch between $9 and Plus on an existing subscription. */
export async function apiTier(env, ws, body) {
  if (!ready(env) || !ws.stripe_sub) return json({ error: "Subscribe first." }, 400);
  const tier = body.tier === "plus" ? "plus" : "base";
  try {
    const sub = await stripe(env, "GET", `/subscriptions/${ws.stripe_sub}`);
    const item = sub.items.data[0];
    await stripe(env, "POST", `/subscriptions/${ws.stripe_sub}`, { "items[0][id]": item.id, "items[0][price]": priceFor(env, tier), proration_behavior: "create_prorations" });
    await env.DB.prepare("UPDATE workspaces SET tier = ? WHERE id = ?").bind(tier, ws.id).run();
    return json({ ok: true, tier });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}

async function verifyStripe(env, request, body) {
  const h = request.headers.get("stripe-signature") || "";
  const parts = Object.fromEntries(h.split(",").map((p) => p.split("=")).filter((p) => p.length === 2).map(([k, v]) => [k, v]));
  const sigs = h.split(",").filter((p) => p.startsWith("v1=")).map((p) => p.slice(3));
  if (!parts.t || !sigs.length || !env.STRIPE_WEBHOOK_SECRET) return false;
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 600) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.STRIPE_WEBHOOK_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${parts.t}.${body}`)));
  return sigs.some((s) => safeEqual(s, mac));
}
function planOf(status) {
  if (status === "active" || status === "trialing") return "active";
  if (status === "past_due" || status === "unpaid") return "past_due";
  return "canceled";
}
export async function stripeHook(request, env) {
  const body = await request.text();
  if (!(await verifyStripe(env, request, body))) return json({ error: "bad signature" }, 400);
  const ev = JSON.parse(body);
  const o = ev.data && ev.data.object;
  if (!o) return json({ ok: true });
  if (ev.type === "checkout.session.completed" && o.mode === "subscription" && o.client_reference_id) {
    await env.DB.prepare("UPDATE workspaces SET stripe_customer = ?, stripe_sub = ?, plan = 'active', paused = CASE WHEN paused LIKE 'Billing%' THEN NULL ELSE paused END WHERE id = ?").bind(o.customer, o.subscription, o.client_reference_id).run();
    await log(env, o.client_reference_id, "subscribed", null, null);
  } else if (ev.type.startsWith("customer.subscription.")) {
    const wsId = (o.metadata && o.metadata.ws) || (await env.DB.prepare("SELECT id FROM workspaces WHERE stripe_sub = ? OR stripe_customer = ?").bind(o.id, o.customer).first() || {}).id;
    if (!wsId) return json({ ok: true, unknown: true });
    const item = o.items && o.items.data && o.items.data[0];
    const end = (item && item.current_period_end) || o.current_period_end;
    const plan = ev.type === "customer.subscription.deleted" ? "canceled" : planOf(o.status);
    await env.DB.prepare("UPDATE workspaces SET stripe_sub = ?, stripe_customer = ?, plan = ?, tier = ?, period_end = ? WHERE id = ?")
      .bind(o.id, o.customer, plan, tierOf(env, item && item.price && item.price.id), end ? new Date(end * 1000).toISOString() : null, wsId).run();
    await log(env, wsId, "billing_" + plan, null, o.status);
  }
  return json({ ok: true });
}
