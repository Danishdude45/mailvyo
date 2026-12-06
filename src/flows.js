/* Automations: welcome, abandoned checkout, post-purchase, winback. Each flow is a list of steps (wait, then send).
 * Before every send the person is checked again: still active, consent if the flow needs it, didn't already buy,
 * no other flow email in the last 16 hours, and the store's daily warm-up limit isn't reached. */
import { json, now, rows, dayStart, EMAIL_RE, log } from "./util.js";
import { varsFor, fill, plainSubject, linkIndex, render, message, previewHtml, readiness } from "./mail.js";
import { makeToken, resend, resendErr } from "./util.js";
import { wsKey } from "./workspace.js";
import { billing } from "./db.js";
import { FLOW_ORDER } from "./templates.js";

export const GAP_MS = 16 * 3600e3;
export const ATTR_MS = 5 * 864e5;
export const WINBACK_DAYS = 90;

export const flowOf = (env, ws, kind) => env.DB.prepare("SELECT * FROM flows WHERE ws = ? AND kind = ?").bind(ws, kind).first();

export async function enroll(env, flow, contact, ev, triggerAt) {
  if (!flow || !flow.enabled || !contact) return false;
  const first = await env.DB.prepare("SELECT delay_hours FROM steps WHERE flow_id = ? AND pos = 0").bind(flow.id).first();
  const at = new Date(Date.parse(triggerAt || now()) + ((first && first.delay_hours) || 0) * 3600e3).toISOString();
  const ts = now();
  const r = await env.DB.prepare("INSERT OR IGNORE INTO enrollments (flow_id, ws, contact_id, event_id, status, next_pos, next_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'active', 0, ?, ?, ?)")
    .bind(flow.id, flow.ws, contact.id, ev.id, at, ts, ts).run();
  return !!(r.meta && r.meta.changes);
}
export async function exitFlows(env, ws, contactId, kinds, reason) {
  await env.DB.prepare(`UPDATE enrollments SET status = 'exited', exit_reason = ?1, updated_at = ?2 WHERE status = 'active' AND contact_id = ?3 AND flow_id IN (SELECT id FROM flows WHERE ws = ?4 AND kind IN (${kinds.map((k) => `'${k}'`).join(",")}))`)
    .bind(reason, now(), contactId, ws).run();
}

export function warmupCap(ws) {
  const max = Math.max(10, ws.daily_max || 500);
  if (!ws.warmup_start) return Math.min(50, max);
  const days = Math.max(0, Math.floor((Date.now() - Date.parse(ws.warmup_start)) / 864e5));
  return Math.min(max, 50 * Math.pow(2, Math.floor(days / 3)));
}

async function endCheck(env, flow, contact, ev) {
  if (contact.status !== "active") return "not active: " + contact.status;
  if (contact.consent === "unsubscribed") return "unsubscribed in Shopify";
  if (flow.needs_consent && contact.consent !== "subscribed") return "no email marketing consent";
  if (flow.kind === "abandoned") {
    const o = await env.DB.prepare("SELECT 1 AS x FROM events WHERE contact_id = ? AND type = 'order' AND at >= ? LIMIT 1").bind(contact.id, ev.at).first();
    if (o) return "placed an order";
  }
  if (flow.kind === "post_purchase" && ev.cancelled) return "order cancelled";
  if (flow.kind === "winback" && contact.last_order_at && contact.last_order_at > new Date(Date.now() - WINBACK_DAYS * 864e5).toISOString()) return "ordered again";
  return null;
}

/** Build and send one step to one person (or to a test address). */
export async function sendStep(env, key, ws, flow, step, contact, ev, enr, testTo) {
  const vars = varsFor(ws, contact, ev);
  const body = fill(step.html, vars);
  const subject = plainSubject(fill(step.subject, vars));
  const to = testTo || contact.email;
  const ins = await env.DB.prepare("INSERT INTO sends (ws, kind, flow_id, step_id, enrollment_id, contact_id, email, status, test) VALUES (?, 'flow', ?, ?, ?, ?, ?, 'sending', ?)")
    .bind(ws.id, flow.id, step.id, enr ? enr.id : null, testTo ? null : (contact && contact.id) || null, to, testTo ? 1 : 0).run();
  const sendId = ins.meta.last_row_id;
  const token = await makeToken(env, sendId);
  const index = await linkIndex(env, "s" + step.id, body);
  const htmlOut = render(env, ws, { subject, preheader: fill(step.preheader, vars), body, kind: "flow" }, index).split("%%T%%").join(token);
  const msg = message(env, ws, to, subject, htmlOut, token, [{ name: "mailvyo", value: "flow" }, { name: "flow", value: flow.kind }], !!testTo);
  const r = await resend(env, key, "POST", "/emails", msg, { "Idempotency-Key": testTo ? `mvt-${sendId}` : `mvf-${enr.id}-${step.pos}` });
  if (r.ok && r.data && r.data.id) {
    await env.DB.prepare("UPDATE sends SET status = 'sent', resend_id = ?, sent_at = ? WHERE id = ?").bind(r.data.id, now(), sendId).run();
    return { ok: true, sendId };
  }
  if (r.status === 409) {
    await env.DB.prepare("UPDATE sends SET status = 'sent', sent_at = ?, error = 'accepted earlier' WHERE id = ?").bind(now(), sendId).run();
    return { ok: true, sendId };
  }
  await env.DB.prepare("UPDATE sends SET status = 'failed', error = ? WHERE id = ?").bind(resendErr(r).slice(0, 300), sendId).run();
  return { ok: false, status: r.status, error: resendErr(r) };
}

/** Sends this workspace's due flow emails. */
export async function runFlows(env, ws, budgetMs, maxSends) {
  const t0 = Date.now();
  if (ws.paused || !billing(env, ws).can_send || readiness(ws).length) return { sent: 0, idle: true };
  const key = await wsKey(env, ws);
  if (!key) return { sent: 0, idle: true };
  const today = (await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE ws = ? AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, dayStart()).first()).n;
  let left = warmupCap(ws) - today;
  if (left <= 0) return { sent: 0, capped: true };
  const due = await rows(env.DB.prepare(`SELECT e.* FROM enrollments e JOIN flows f ON f.id = e.flow_id JOIN contacts c ON c.id = e.contact_id
      WHERE e.ws = ?1 AND e.status = 'active' AND e.next_at <= ?2 AND f.enabled = 1
      ORDER BY CASE f.kind WHEN 'abandoned' THEN 1 WHEN 'post_purchase' THEN 2 WHEN 'welcome' THEN 3 ELSE 4 END, c.orders_count DESC, c.total_spent DESC, e.next_at LIMIT ?3`)
    .bind(ws.id, now(), Math.min(left, maxSends || 40)));
  let sent = 0;
  for (const enr of due) {
    if (Date.now() - t0 > budgetMs || left <= 0) break;
    const flow = await env.DB.prepare("SELECT * FROM flows WHERE id = ?").bind(enr.flow_id).first();
    const contact = await env.DB.prepare("SELECT * FROM contacts WHERE id = ?").bind(enr.contact_id).first();
    const ev = await env.DB.prepare("SELECT * FROM events WHERE id = ?").bind(enr.event_id).first();
    const steps = await rows(env.DB.prepare("SELECT * FROM steps WHERE flow_id = ? AND pos >= ? ORDER BY pos").bind(flow.id, enr.next_pos));
    const step = steps.find((s) => s.enabled && s.subject && s.html);
    if (!step) { await env.DB.prepare("UPDATE enrollments SET status = 'done', updated_at = ? WHERE id = ?").bind(now(), enr.id).run(); continue; }
    const end = contact && ev ? await endCheck(env, flow, contact, ev) : "person or event missing";
    if (end) { await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = ?, updated_at = ? WHERE id = ?").bind(end, now(), enr.id).run(); continue; }
    const last = await env.DB.prepare("SELECT MAX(sent_at) AS t FROM sends WHERE contact_id = ? AND kind = 'flow' AND test = 0 AND status = 'sent'").bind(contact.id).first();
    if (last && last.t && Date.now() - Date.parse(last.t) < GAP_MS) {
      await env.DB.prepare("UPDATE enrollments SET next_at = ?, updated_at = ? WHERE id = ?").bind(new Date(Date.parse(last.t) + GAP_MS).toISOString(), now(), enr.id).run();
      continue;
    }
    const res = await sendStep(env, key, ws, flow, step, contact, ev, enr, null);
    if (!res.ok) {
      if (res.status === 429 || res.status >= 500 || !res.status) { await log(env, ws.id, "flow_send_retry", contact.email, `${flow.name}: ${res.error}`); return { sent, retry: true }; }
      if (res.status === 401 || res.status === 403) { await env.DB.prepare("UPDATE workspaces SET resend_ok = 0, resend_note = ? WHERE id = ?").bind("Resend refused the key: " + res.error, ws.id).run(); return { sent, stopped: res.error }; }
      await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = ?, updated_at = ? WHERE id = ?").bind("send failed: " + String(res.error).slice(0, 200), now(), enr.id).run();
      continue;
    }
    sent++; left--;
    const next = steps.find((s) => s.pos > step.pos);
    await env.DB.prepare("UPDATE enrollments SET next_pos = ?, next_at = ?, status = ?, updated_at = ? WHERE id = ?")
      .bind(step.pos + 1, next ? new Date(Date.now() + (next.delay_hours || 0) * 3600e3).toISOString() : now(), next ? "active" : "done", now(), enr.id).run();
  }
  return { sent };
}

/* ---------------------------------- API ---------------------------------- */
const STEP_STATS = `SELECT step_id, COUNT(*) AS sent, SUM(delivered_at IS NOT NULL) AS delivered, SUM(h_open_at IS NOT NULL) AS opened, SUM(h_click_at IS NOT NULL) AS clicked,
  SUM(bounced_at IS NOT NULL) AS bounced, SUM(unsub_at IS NOT NULL) AS unsubscribed FROM sends WHERE ws = ?1 AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?2 GROUP BY step_id`;

export async function apiFlows(env, ws, url) {
  const days = Math.max(1, Math.min(365, parseInt(url.searchParams.get("days") || "30", 10) || 30));
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const flows = await rows(env.DB.prepare("SELECT * FROM flows WHERE ws = ?").bind(ws.id));
  flows.sort((a, b) => FLOW_ORDER.indexOf(a.kind) - FLOW_ORDER.indexOf(b.kind));
  const steps = await rows(env.DB.prepare("SELECT id, flow_id, pos, delay_hours, subject, preheader, enabled, updated_at FROM steps WHERE flow_id IN (SELECT id FROM flows WHERE ws = ?) ORDER BY flow_id, pos").bind(ws.id));
  const stats = {};
  for (const r of await rows(env.DB.prepare(STEP_STATS).bind(ws.id, since))) stats[r.step_id] = r;
  const rev = {};
  for (const r of await rows(env.DB.prepare("SELECT attr_flow_id AS f, COUNT(*) AS orders, ROUND(SUM(amount), 2) AS revenue FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND attr_flow_id IS NOT NULL AND at >= ? GROUP BY attr_flow_id").bind(ws.id, since))) rev[r.f] = r;
  const active = {};
  for (const r of await rows(env.DB.prepare("SELECT flow_id, COUNT(*) AS n FROM enrollments WHERE ws = ? AND status = 'active' GROUP BY flow_id").bind(ws.id))) active[r.flow_id] = r.n;
  const today = (await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE ws = ? AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, dayStart()).first()).n;
  return json({
    days, sent_today: today, warmup_cap: warmupCap(ws),
    flows: flows.map((f) => ({ ...f, active: active[f.id] || 0, orders: (rev[f.id] || {}).orders || 0, revenue: (rev[f.id] || {}).revenue || 0,
      steps: steps.filter((s) => s.flow_id === f.id).map((s) => ({ ...s, stats: stats[s.id] || null })) })),
  });
}

async function ownStep(env, ws, id) {
  return env.DB.prepare("SELECT s.*, f.kind, f.name AS flow_name FROM steps s JOIN flows f ON f.id = s.flow_id WHERE s.id = ? AND f.ws = ?").bind(id, ws.id).first();
}
export async function apiStep(env, ws, id) {
  const s = await ownStep(env, ws, id);
  return s ? json({ step: s }) : json({ error: "Unknown email" }, 404);
}
export async function apiSaveStep(env, ws, id, body) {
  const s = await ownStep(env, ws, id);
  if (!s) return json({ error: "Unknown email" }, 404);
  const delay = Math.max(0, Math.min(24 * 120, Number(body.delay_hours)));
  if (Number.isNaN(delay)) return json({ error: "The wait must be a number of hours." }, 400);
  const h = String(body.html || "");
  if (h.length > 200000) return json({ error: "That email is too large." }, 400);
  if (!String(body.subject || "").trim()) return json({ error: "Write a subject line." }, 400);
  await env.DB.prepare("UPDATE steps SET subject = ?, preheader = ?, html = ?, delay_hours = ?, enabled = ?, updated_at = ? WHERE id = ?")
    .bind(String(body.subject).slice(0, 300), String(body.preheader || "").slice(0, 300) || null, h, delay, body.enabled === false ? 0 : 1, now(), id).run();
  return json({ ok: true });
}
async function sample(env, ws, kind) {
  const type = kind === "abandoned" ? "checkout" : kind === "post_purchase" ? "order" : null;
  if (type) {
    const ev = await env.DB.prepare("SELECT * FROM events WHERE ws = ? AND type = ? ORDER BY id DESC LIMIT 1").bind(ws.id, type).first();
    if (ev) return { ev, contact: { first_name: "Alex" } };
  }
  const items = [{ title: "Sample product, large", quantity: 2 }, { title: "Sample accessory", quantity: 1 }];
  return { contact: { first_name: "Alex" }, ev: { type: type || "order", amount: 84.5, cancelled: 0, data: JSON.stringify({ name: "#1042", items, url: (ws.site || "https://example.com") + "/cart", currency: "USD" }) } };
}
export async function apiPreviewStep(env, ws, id, body) {
  const s = await ownStep(env, ws, id);
  if (!s) return json({ error: "Unknown email" }, 404);
  const step = { subject: body.subject != null ? body.subject : s.subject, preheader: body.preheader != null ? body.preheader : s.preheader, html: body.html != null ? body.html : s.html };
  const { ev, contact } = await sample(env, ws, s.kind);
  const vars = varsFor(ws, contact, ev);
  const subject = plainSubject(fill(step.subject, vars));
  return json({ subject, html: previewHtml(render(env, ws, { subject, preheader: fill(step.preheader, vars), body: fill(step.html, vars), kind: "flow" }, new Map())) });
}
export async function apiTestStep(env, ws, id, body) {
  const to = String(body.to || "").trim().toLowerCase();
  if (!EMAIL_RE.test(to)) return json({ error: "Enter the address to send the test to." }, 400);
  const s = await ownStep(env, ws, id);
  if (!s) return json({ error: "Unknown email" }, 404);
  const miss = readiness(ws);
  if (miss.length) return json({ error: miss[0] }, 400);
  const key = await wsKey(env, ws);
  const flow = await env.DB.prepare("SELECT * FROM flows WHERE id = ?").bind(s.flow_id).first();
  const { ev, contact } = await sample(env, ws, s.kind);
  const r = await sendStep(env, key, ws, flow, s, contact, ev, null, to);
  return r.ok ? json({ ok: true, to }) : json({ error: "Resend would not send it: " + r.error }, 502);
}
export async function apiToggleFlow(env, ws, id, body) {
  const flow = await env.DB.prepare("SELECT * FROM flows WHERE id = ? AND ws = ?").bind(id, ws.id).first();
  if (!flow) return json({ error: "Unknown flow" }, 404);
  const on = !!body.enabled;
  if (on) {
    if (!ws.shopify_ok) return json({ error: "Connect your Shopify store first: " + (ws.shopify_note || "it is not connected yet.") }, 400);
    const miss = readiness(ws);
    if (miss.length) return json({ error: miss[0] }, 400);
    const ts = now();
    await env.DB.batch([
      env.DB.prepare("UPDATE flows SET enabled = 1, enabled_at = COALESCE(enabled_at, ?) WHERE id = ?").bind(ts, id),
      env.DB.prepare(`UPDATE workspaces SET warmup_start = COALESCE(warmup_start, ?)${flow.kind === "winback" ? ", winback_at = NULL, last_poll = NULL" : ""} WHERE id = ?`).bind(ts, ws.id),
    ]);
  } else {
    await env.DB.prepare("UPDATE flows SET enabled = 0 WHERE id = ?").bind(id).run();
  }
  await log(env, ws.id, on ? "flow_on" : "flow_off", null, flow.name);
  const b = billing(env, ws);
  return json({ ok: true, note: on && !b.can_send ? b.note : null });
}
