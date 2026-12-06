/* Reading a workspace's Shopify store: orders, customers (with email consent) and abandoned checkouts.
 * Shopify shows apps only the last 60 days of orders; each customer's lastOrder date covers older buyers. */
import { EMAIL_RE, now } from "./util.js";
import { shopGql, checkDomain } from "./workspace.js";
import { enroll, exitFlows, flowOf, WINBACK_DAYS, ATTR_MS } from "./flows.js";

export const POLL_MS = 5 * 60000;
const CUST = "id firstName lastName numberOfOrders amountSpent { amount } lastOrder { createdAt } defaultEmailAddress { emailAddress marketingState marketingUpdatedAt }";

export function consentOf(state) {
  const s = String(state || "").toUpperCase();
  return s === "SUBSCRIBED" ? "subscribed" : s === "UNSUBSCRIBED" ? "unsubscribed" : "not_subscribed";
}

/** The statement that adds or updates one person. A person who unsubscribed, bounced or complained here is never re-activated. */
export function contactStmt(env, ws, p, email, ts) {
  return env.DB.prepare(`INSERT INTO contacts (ws, email, first_name, last_name, shopify_id, source, consent, consent_at, orders_count, total_spent, last_order_at, created_at, updated_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?12, COALESCE(?6, 'not_subscribed'), ?7, COALESCE(?8, 0), COALESCE(?9, 0), ?10, ?11, ?11)
    ON CONFLICT(ws, email) DO UPDATE SET first_name = COALESCE(excluded.first_name, first_name), last_name = COALESCE(excluded.last_name, last_name),
      shopify_id = COALESCE(excluded.shopify_id, shopify_id),
      consent = CASE WHEN ?6 IS NULL THEN consent WHEN consent = 'unsubscribed' AND ?12 = 'import' THEN consent WHEN consent = 'subscribed' AND ?6 = 'not_subscribed' AND source != 'shopify' THEN consent ELSE ?6 END,
      consent_at = COALESCE(?7, consent_at),
      orders_count = MAX(orders_count, COALESCE(?8, 0)), total_spent = MAX(total_spent, COALESCE(?9, 0)),
      last_order_at = CASE WHEN ?10 IS NOT NULL AND (last_order_at IS NULL OR ?10 > last_order_at) THEN ?10 ELSE last_order_at END, updated_at = ?11`)
    .bind(ws.id, email, p.first_name || null, p.last_name || null, p.shopify_id || null, p.consent || null, p.consent_at || null,
      p.orders_count == null ? null : +p.orders_count, p.total_spent == null ? null : +p.total_spent, p.last_order_at || null, ts, p.source || "shopify");
}
export async function upsertContact(env, ws, p) {
  const email = String(p.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) return null;
  const ts = now();
  await contactStmt(env, ws, p, email, ts).run();
  if (p.consent === "unsubscribed") {
    await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed in Shopify', updated_at = ?1 WHERE status = 'active' AND contact_id = (SELECT id FROM contacts WHERE ws = ?2 AND email = ?3) AND flow_id IN (SELECT id FROM flows WHERE needs_consent = 1)").bind(ts, ws.id, email).run();
  }
  return env.DB.prepare("SELECT * FROM contacts WHERE ws = ? AND email = ?").bind(ws.id, email).first();
}

export async function addEvent(env, ws, contactId, type, extId, at, amount, data) {
  const r = await env.DB.prepare("INSERT OR IGNORE INTO events (ws, contact_id, type, ext_id, at, amount, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(ws.id, contactId, type, String(extId), at, amount == null ? null : +amount, data ? JSON.stringify(data) : null, now()).run();
  const ev = await env.DB.prepare("SELECT * FROM events WHERE ws = ? AND type = ? AND ext_id = ?").bind(ws.id, type, String(extId)).first();
  return { ev, fresh: !!(r.meta && r.meta.changes) };
}

async function ingestOrder(env, ws, o) {
  const c = o.customer || {};
  const de = c.defaultEmailAddress || {};
  const contact = await upsertContact(env, ws, {
    email: o.email || de.emailAddress, first_name: c.firstName, last_name: c.lastName, shopify_id: c.id,
    consent: de.marketingState ? consentOf(de.marketingState) : null, consent_at: de.marketingUpdatedAt || null,
    orders_count: c.numberOfOrders != null ? +c.numberOfOrders : null, total_spent: c.amountSpent ? +c.amountSpent.amount : null,
    last_order_at: o.cancelledAt ? null : o.createdAt,
  });
  if (!contact) return;
  const money = o.totalPriceSet && o.totalPriceSet.shopMoney;
  const items = ((o.lineItems && o.lineItems.nodes) || []).map((x) => ({ title: x.title, quantity: x.quantity }));
  const { ev, fresh } = await addEvent(env, ws, contact.id, "order", o.id, o.createdAt, money ? +money.amount : 0, { name: o.name, items, currency: money && money.currencyCode });
  if (o.cancelledAt && !ev.cancelled) {
    await env.DB.batch([
      env.DB.prepare("UPDATE events SET cancelled = 1 WHERE id = ?").bind(ev.id),
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'order cancelled', updated_at = ? WHERE event_id = ? AND status = 'active'").bind(now(), ev.id),
    ]);
  }
  if (!fresh || o.cancelledAt) return;
  await exitFlows(env, ws.id, contact.id, ["abandoned", "winback"], "placed an order");
  // revenue: the latest email (flow or campaign) this person really clicked, else opened, in the 5 days before the order
  const lo = new Date(Date.parse(o.createdAt) - ATTR_MS).toISOString();
  const hit = await env.DB.prepare("SELECT id, flow_id, campaign_id FROM sends WHERE contact_id = ?1 AND test = 0 AND ((h_click_at BETWEEN ?2 AND ?3) OR (h_open_at BETWEEN ?2 AND ?3)) ORDER BY (h_click_at IS NOT NULL) DESC, sent_at DESC LIMIT 1").bind(contact.id, lo, o.createdAt).first();
  if (hit) await env.DB.prepare("UPDATE events SET attr_send_id = ?, attr_flow_id = ?, attr_campaign_id = ? WHERE id = ?").bind(hit.id, hit.flow_id, hit.campaign_id, ev.id).run();
  const pp = await flowOf(env, ws.id, "post_purchase");
  if (pp && pp.enabled && pp.enabled_at && o.createdAt >= pp.enabled_at) await enroll(env, pp, contact, ev, o.createdAt);
}

async function ingestCustomer(env, ws, c) {
  const de = c.defaultEmailAddress || {};
  const consent = consentOf(de.marketingState);
  const contact = await upsertContact(env, ws, {
    email: de.emailAddress, first_name: c.firstName, last_name: c.lastName, shopify_id: c.id, consent, consent_at: de.marketingUpdatedAt || null,
    orders_count: c.numberOfOrders != null ? +c.numberOfOrders : null, total_spent: c.amountSpent ? +c.amountSpent.amount : null,
    last_order_at: (c.lastOrder && c.lastOrder.createdAt) || null,
  });
  if (!contact || consent !== "subscribed") return;
  const since = de.marketingUpdatedAt || c.createdAt;
  const { ev, fresh } = await addEvent(env, ws, contact.id, "signup", c.id + ":" + (since || ""), since || now(), null, null);
  if (!fresh) return;
  const wf = await flowOf(env, ws.id, "welcome");
  // welcome only people who subscribed after the flow was turned on and have not bought yet
  if (wf && wf.enabled && wf.enabled_at && since && since >= wf.enabled_at && !(+c.numberOfOrders > 0)) await enroll(env, wf, contact, ev, since);
}

async function ingestCheckout(env, ws, k) {
  if (k.completedAt) return;
  const c = k.customer || {};
  const de = c.defaultEmailAddress || {};
  const contact = await upsertContact(env, ws, { email: de.emailAddress, first_name: c.firstName, last_name: c.lastName, shopify_id: c.id, consent: de.marketingState ? consentOf(de.marketingState) : null });
  if (!contact || !k.abandonedCheckoutUrl) return;
  const items = ((k.lineItems && k.lineItems.nodes) || []).map((x) => ({ title: x.title, quantity: x.quantity }));
  const tp = k.totalPriceSet && k.totalPriceSet.shopMoney;
  const { ev, fresh } = await addEvent(env, ws, contact.id, "checkout", k.id, k.createdAt, tp ? +tp.amount : null, { url: k.abandonedCheckoutUrl, items, currency: tp && tp.currencyCode });
  if (!fresh) return;
  const af = await flowOf(env, ws.id, "abandoned");
  if (!af || !af.enabled || !af.enabled_at || (k.updatedAt || k.createdAt) < af.enabled_at) return;
  const ordered = await env.DB.prepare("SELECT 1 AS x FROM events WHERE contact_id = ? AND type = 'order' AND at >= ? LIMIT 1").bind(contact.id, k.createdAt).first();
  if (ordered) return;
  const recent = await env.DB.prepare("SELECT 1 AS x FROM enrollments WHERE flow_id = ? AND contact_id = ? AND created_at > ? LIMIT 1").bind(af.id, contact.id, new Date(Date.now() - 7 * 864e5).toISOString()).first();
  if (recent) return;
  await enroll(env, af, contact, ev, k.updatedAt || k.createdAt);
}

async function winback(env, ws) {
  const wf = await flowOf(env, ws.id, "winback");
  if (!wf || !wf.enabled) return 0;
  const cutoff = new Date(Date.now() - WINBACK_DAYS * 864e5).toISOString();
  const list = (await env.DB.prepare(`SELECT * FROM contacts c WHERE ws = ?1 AND status = 'active' AND consent = 'subscribed' AND orders_count > 0 AND last_order_at IS NOT NULL AND last_order_at < ?2
      AND NOT EXISTS (SELECT 1 FROM enrollments e WHERE e.flow_id = ?3 AND e.contact_id = c.id AND e.created_at > c.last_order_at)
      ORDER BY orders_count DESC, total_spent DESC LIMIT 200`).bind(ws.id, cutoff, wf.id).all()).results || [];
  let n = 0;
  for (const c of list) {
    const { ev } = await addEvent(env, ws, c.id, "winback", c.id + ":" + c.last_order_at, now(), null, null);
    if (await enroll(env, wf, c, ev, now())) n++;
  }
  return n;
}

/** One read of the store. 25 per page; a full page means more is waiting, so the next pass comes a minute later. */
export async function poll(env, ws, force) {
  if (!ws.shop_domain || !(ws.shop_secret || ws.shop_token)) return { skipped: "not connected" };
  if (!force && ws.last_poll && Date.now() - Date.parse(ws.last_poll) < POLL_MS) return { skipped: true };
  await env.DB.prepare("UPDATE workspaces SET last_poll = ? WHERE id = ?").bind(now(), ws.id).run();
  const report = { orders: 0, customers: 0, checkouts: 0, winback: 0, notes: [] };
  const setNote = (ok, note) => env.DB.prepare("UPDATE workspaces SET shopify_ok = ?, shopify_note = ? WHERE id = ?").bind(ok ? 1 : 0, note || null, ws.id).run();
  try {
    if (!ws.shop_info_at || Date.now() - Date.parse(ws.shop_info_at) > 864e5) {
      const d = await shopGql(env, ws, "{ shop { contactEmail billingAddress { address1 address2 city provinceCode zip } } }");
      const a = d.shop.billingAddress || {};
      const addr = [a.address1, a.address2, a.city, [a.provinceCode, a.zip].filter(Boolean).join(" ")].filter(Boolean).join(", ");
      await env.DB.prepare("UPDATE workspaces SET address = COALESCE(address, ?), reply_to = COALESCE(reply_to, ?), shop_info_at = ? WHERE id = ?").bind(addr || null, d.shop.contactEmail || null, now(), ws.id).run();
    }
    const problems = [];
    let more = false;
    try {
      let cur = ws.orders_cursor || new Date(Date.now() - 400 * 864e5).toISOString();
      const d = await shopGql(env, ws, `query($q: String!) { orders(first: 25, sortKey: UPDATED_AT, query: $q) { nodes { id name createdAt updatedAt cancelledAt email totalPriceSet { shopMoney { amount currencyCode } } customer { ${CUST} } lineItems(first: 10) { nodes { title quantity } } } } }`, { q: `updated_at:>'${cur}'` });
      const nodes = d.orders.nodes || [];
      for (const o of nodes) { await ingestOrder(env, ws, o); report.orders++; if (o.updatedAt > cur) cur = o.updatedAt; }
      await env.DB.prepare("UPDATE workspaces SET orders_cursor = ? WHERE id = ?").bind(cur, ws.id).run();
      if (nodes.length >= 25) more = true;
    } catch (e) { problems.push("orders: " + e.message); if (!e.access) throw e; }
    try {
      let cur = ws.customers_cursor || "2000-01-01T00:00:00Z";
      const d = await shopGql(env, ws, `query($q: String!) { customers(first: 25, sortKey: UPDATED_AT, query: $q) { nodes { createdAt updatedAt ${CUST} } } }`, { q: `updated_at:>'${cur}'` });
      const nodes = d.customers.nodes || [];
      for (const c of nodes) { await ingestCustomer(env, ws, c); report.customers++; if (c.updatedAt > cur) cur = c.updatedAt; }
      await env.DB.prepare("UPDATE workspaces SET customers_cursor = ? WHERE id = ?").bind(cur, ws.id).run();
      if (nodes.length >= 25) more = true;
    } catch (e) { problems.push("customers: " + e.message); if (!e.access) throw e; }
    try {
      const since = new Date(Date.now() - 3 * 864e5).toISOString();
      const d = await shopGql(env, ws, `query($q: String!) { abandonedCheckouts(first: 30, sortKey: CREATED_AT, reverse: true, query: $q) { nodes { id createdAt updatedAt completedAt abandonedCheckoutUrl totalPriceSet { shopMoney { amount currencyCode } } customer { ${CUST} } lineItems(first: 10) { nodes { title quantity } } } } }`, { q: `created_at:>'${since}'` });
      for (const k of d.abandonedCheckouts.nodes || []) { await ingestCheckout(env, ws, k); report.checkouts++; }
    } catch (e) { problems.push("abandoned checkouts: " + e.message); if (!e.access) throw e; }
    if (!ws.winback_at || Date.now() - Date.parse(ws.winback_at) > 3600e3) {
      report.winback = await winback(env, ws);
      await env.DB.prepare("UPDATE workspaces SET winback_at = ? WHERE id = ?").bind(now(), ws.id).run();
    }
    if (ws.resend_key && ws.from_email && ws.domain_status !== "verified" && (!ws.domain_checked || Date.now() - Date.parse(ws.domain_checked) > 3600e3)) {
      try { report.domain = await checkDomain(env, ws); } catch (e) { report.domain = { error: String(e.message || e) }; }
    }
    report.notes = problems;
    report.more = more;
    if (more) await env.DB.prepare("UPDATE workspaces SET last_poll = NULL WHERE id = ?").bind(ws.id).run();
    await setNote(!problems.length, problems.length ? "Shopify is missing access: " + problems.join(" | ") : null);
  } catch (e) {
    report.error = e.message;
    await setNote(false, String(e.message).slice(0, 500));
  }
  return report;
}
