/* Campaigns: one email to everyone who said yes to email (or only the engaged ones), now or at a set time.
 * Sent in batches of 100 through the workspace's own Resend account, each person with their own tracking token. */
import { json, now, rows, EMAIL_RE, log, makeToken, resend, resendErr, esc, firstName } from "./util.js";
import { varsFor, fill, plainSubject, linkIndex, render, message, previewHtml, readiness } from "./mail.js";
import { wsKey } from "./workspace.js";
import { billing, TIER_LIMIT } from "./db.js";
import { starterCampaign } from "./templates.js";

const BATCH = 100;
const ENGAGED_DAYS = 90;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function audienceWhere(audience) {
  const base = "ws = ?1 AND status = 'active' AND consent = 'subscribed'";
  if (audience !== "engaged") return base;
  const open = new Date(Date.now() - ENGAGED_DAYS * 864e5).toISOString();
  const fresh = new Date(Date.now() - 30 * 864e5).toISOString();
  return `${base} AND (last_open_at > '${open}' OR created_at > '${fresh}')`;
}
export async function audienceCount(env, ws, audience) {
  return (await env.DB.prepare(`SELECT COUNT(*) AS n FROM contacts WHERE ${audienceWhere(audience)}`).bind(ws.id).first()).n;
}
export async function activeContacts(env, ws) {
  return (await env.DB.prepare("SELECT COUNT(*) AS n FROM contacts WHERE ws = ? AND status = 'active'").bind(ws.id).first()).n;
}

const STATS = `SELECT campaign_id, COUNT(*) AS sent, SUM(delivered_at IS NOT NULL) AS delivered, SUM(h_open_at IS NOT NULL) AS opened, SUM(h_click_at IS NOT NULL) AS clicked,
  SUM(bounced_at IS NOT NULL) AS bounced, SUM(complained_at IS NOT NULL) AS complained, SUM(unsub_at IS NOT NULL) AS unsubscribed
  FROM sends WHERE ws = ?1 AND kind = 'campaign' AND test = 0 AND status = 'sent' GROUP BY campaign_id`;

export async function apiCampaigns(env, ws) {
  const list = await rows(env.DB.prepare("SELECT id, name, subject, audience, status, scheduled_at, started_at, finished_at, total, note, created_at, updated_at FROM campaigns WHERE ws = ? ORDER BY COALESCE(scheduled_at, updated_at) DESC LIMIT 200").bind(ws.id));
  const stats = {};
  for (const r of await rows(env.DB.prepare(STATS).bind(ws.id))) stats[r.campaign_id] = r;
  const rev = {};
  for (const r of await rows(env.DB.prepare("SELECT attr_campaign_id AS c, COUNT(*) AS orders, ROUND(SUM(amount), 2) AS revenue FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND attr_campaign_id IS NOT NULL GROUP BY attr_campaign_id").bind(ws.id))) rev[r.c] = r;
  return json({
    campaigns: list.map((c) => ({ ...c, stats: stats[c.id] || null, orders: (rev[c.id] || {}).orders || 0, revenue: (rev[c.id] || {}).revenue || 0 })),
    audience: { subscribed: await audienceCount(env, ws, "subscribed"), engaged: await audienceCount(env, ws, "engaged") },
  });
}
const own = (env, ws, id) => env.DB.prepare("SELECT * FROM campaigns WHERE id = ? AND ws = ?").bind(id, ws.id).first();

export async function apiCreateCampaign(env, ws, body) {
  const ts = now();
  let src = null;
  if (body.copy_of) src = await own(env, ws, +body.copy_of);
  const name = String(body.name || (src ? src.name + " (copy)" : "Untitled campaign")).slice(0, 200);
  const r = await env.DB.prepare("INSERT INTO campaigns (ws, name, subject, preheader, html, audience, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, ?)")
    .bind(ws.id, name, src ? src.subject : "", src ? src.preheader : "", src ? src.html : starterCampaign(), src ? src.audience : "subscribed", ts, ts).run();
  return json({ ok: true, id: r.meta.last_row_id });
}
export async function apiCampaign(env, ws, id) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  const stats = await env.DB.prepare(STATS.replace("GROUP BY campaign_id", "AND campaign_id = ?2")).bind(ws.id, id).first();
  const links = await rows(env.DB.prepare(`SELECT l.idx, l.url FROM links l WHERE l.owner = ?`).bind("c" + id));
  return json({ campaign: c, stats, links, audience: { subscribed: await audienceCount(env, ws, "subscribed"), engaged: await audienceCount(env, ws, "engaged") } });
}
export async function apiSaveCampaign(env, ws, id, body) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (!["draft", "scheduled"].includes(c.status)) return json({ error: "This campaign has started sending and can't be changed." }, 400);
  const h = String(body.html != null ? body.html : c.html || "");
  if (h.length > 400000) return json({ error: "That email is too large (over 400 KB)." }, 400);
  const audience = body.audience === "engaged" ? "engaged" : "subscribed";
  await env.DB.prepare("UPDATE campaigns SET name = ?, subject = ?, preheader = ?, html = ?, audience = ?, updated_at = ? WHERE id = ?")
    .bind(String(body.name != null ? body.name : c.name).slice(0, 200) || "Untitled campaign", String(body.subject != null ? body.subject : c.subject || "").slice(0, 300),
      String(body.preheader != null ? body.preheader : c.preheader || "").slice(0, 300), h, audience, now(), id).run();
  return json({ ok: true });
}
export async function apiDeleteCampaign(env, ws, id) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (c.status !== "draft") return json({ error: "Only drafts can be deleted." }, 400);
  await env.DB.batch([env.DB.prepare("DELETE FROM campaigns WHERE id = ?").bind(id), env.DB.prepare("DELETE FROM links WHERE owner = ?").bind("c" + id)]);
  return json({ ok: true });
}
export async function apiPreviewCampaign(env, ws, id, body) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  const vars = varsFor(ws, { first_name: "Alex" }, null);
  const subject = plainSubject(fill(body.subject != null ? body.subject : c.subject, vars));
  const h = render(env, ws, { subject, preheader: fill(body.preheader != null ? body.preheader : c.preheader, vars), body: fill(body.html != null ? body.html : c.html, vars), kind: "campaign" }, new Map());
  return json({ subject, html: previewHtml(h) });
}

/** One campaign email to one address (tests). */
export async function apiTestCampaign(env, ws, id, body) {
  const to = String(body.to || "").trim().toLowerCase();
  if (!EMAIL_RE.test(to)) return json({ error: "Enter the address to send the test to." }, 400);
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (!String(c.subject || "").trim()) return json({ error: "Write a subject line and save first." }, 400);
  const miss = readiness(ws);
  if (miss.length) return json({ error: miss[0] }, 400);
  const key = await wsKey(env, ws);
  const ins = await env.DB.prepare("INSERT INTO sends (ws, kind, campaign_id, email, status, test) VALUES (?, 'campaign', ?, ?, 'sending', 1)").bind(ws.id, id, to).run();
  const sendId = ins.meta.last_row_id;
  const token = await makeToken(env, sendId);
  const vars = varsFor(ws, { first_name: "" }, null);
  const filled = fill(c.html, vars);
  const subject = plainSubject(fill(c.subject, vars));
  const index = await linkIndex(env, "c" + id, filled);
  const out = render(env, ws, { subject, preheader: fill(c.preheader, vars), body: filled, kind: "campaign" }, index).split("%%T%%").join(token);
  const r = await resend(env, key, "POST", "/emails", message(env, ws, to, subject, out, token, [{ name: "mailvyo", value: "campaign" }], true), { "Idempotency-Key": `mvt-${sendId}` });
  if (r.ok && r.data && r.data.id) {
    await env.DB.prepare("UPDATE sends SET status = 'sent', resend_id = ?, sent_at = ? WHERE id = ?").bind(r.data.id, now(), sendId).run();
    return json({ ok: true, to });
  }
  await env.DB.prepare("UPDATE sends SET status = 'failed', error = ? WHERE id = ?").bind(resendErr(r).slice(0, 300), sendId).run();
  return json({ error: "Resend would not send it: " + resendErr(r) }, 502);
}

export async function apiScheduleCampaign(env, ws, id, body) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (!["draft", "scheduled"].includes(c.status)) return json({ error: "This campaign has already been sent." }, 400);
  if (!String(c.subject || "").trim()) return json({ error: "Write a subject line first." }, 400);
  if (String(c.html || "").replace(/<[^>]+>/g, "").trim().length < 5) return json({ error: "The email is empty." }, 400);
  const miss = readiness(ws);
  if (miss.length) return json({ error: miss[0] }, 400);
  if (ws.paused) return json({ error: "Sending is paused for this store: " + ws.paused }, 400);
  const b = billing(env, ws);
  if (!b.can_send) return json({ error: b.note }, 402);
  const active = await activeContacts(env, ws);
  if (active > TIER_LIMIT[ws.tier || "base"]) return json({ error: `You have ${active.toLocaleString("en-US")} contacts. The $9 plan covers up to 10,000. Switch to Plus in Billing to send campaigns.` }, 402);
  let at = now();
  if (body.at) {
    const t = Date.parse(body.at);
    if (Number.isNaN(t)) return json({ error: "That send time isn't a valid date." }, 400);
    if (t > Date.now() + 90 * 864e5) return json({ error: "Schedule it within the next 90 days." }, 400);
    at = new Date(Math.max(t, Date.now())).toISOString();
  }
  const total = await audienceCount(env, ws, c.audience);
  if (!total) return json({ error: "Nobody in this audience has said yes to email yet." }, 400);
  await env.DB.prepare("UPDATE campaigns SET status = 'scheduled', scheduled_at = ?, total = ?, note = NULL, updated_at = ? WHERE id = ?").bind(at, total, now(), id).run();
  await log(env, ws.id, "campaign_scheduled", null, `${c.name} · ${total} people · ${at}`);
  return json({ ok: true, at, total });
}
export async function apiCampaignAction(env, ws, id, action) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  const set = (status, note) => env.DB.prepare("UPDATE campaigns SET status = ?, note = ?, updated_at = ? WHERE id = ?").bind(status, note || null, now(), id).run();
  if (action === "unschedule" && c.status === "scheduled") await set("draft");
  else if (action === "pause" && c.status === "sending") await set("paused", "Paused by you.");
  else if (action === "resume" && c.status === "paused") {
    if (ws.paused) return json({ error: "Sending is paused for this store: " + ws.paused }, 400);
    await set("sending");
  } else if (action === "cancel" && ["sending", "paused"].includes(c.status)) {
    await env.DB.prepare("UPDATE campaigns SET status = 'canceled', finished_at = ?, note = 'Stopped by you.', updated_at = ? WHERE id = ?").bind(now(), now(), id).run();
  } else return json({ error: "That can't be done to a campaign that is " + c.status + "." }, 400);
  await log(env, ws.id, "campaign_" + action, null, c.name);
  return json({ ok: true });
}

/** Moves due campaigns forward. Returns how many emails went out. */
export async function runCampaigns(env, ws, budgetMs) {
  const t0 = Date.now();
  await env.DB.prepare("UPDATE campaigns SET status = 'sending', started_at = COALESCE(started_at, ?1), updated_at = ?1 WHERE ws = ?2 AND status = 'scheduled' AND scheduled_at <= ?1").bind(now(), ws.id).run();
  const live = await rows(env.DB.prepare("SELECT * FROM campaigns WHERE ws = ? AND status = 'sending' ORDER BY started_at").bind(ws.id));
  if (!live.length) return { sent: 0 };
  const b = billing(env, ws);
  const stop = ws.paused || !b.can_send ? (ws.paused ? "Store sending is paused: " + ws.paused : b.note) : readiness(ws)[0];
  if (stop) {
    for (const c of live) await env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE id = ?").bind(stop, now(), c.id).run();
    return { sent: 0, paused: stop };
  }
  const key = await wsKey(env, ws);
  let sent = 0;
  for (const c of live) {
    const vars = varsFor(ws, { first_name: "" }, null);
    vars.first_name = "%%N%%";
    const filled = fill(c.html, vars);
    const subjectT = plainSubject(fill(c.subject, vars));
    const preT = fill(c.preheader, vars);
    const index = await linkIndex(env, "c" + c.id, filled);
    const tmpl = render(env, ws, { subject: subjectT, preheader: preT, body: filled, kind: "campaign" }, index);
    let cursor = c.cursor_id;
    while (Date.now() - t0 < budgetMs) {
      const people = await rows(env.DB.prepare(`SELECT id, email, first_name FROM contacts WHERE ${audienceWhere(c.audience)} AND id > ?2 ORDER BY id LIMIT ${BATCH}`).bind(ws.id, cursor));
      if (!people.length) {
        await env.DB.prepare("UPDATE campaigns SET status = 'sent', finished_at = ?, cursor_id = ?, updated_at = ? WHERE id = ?").bind(now(), cursor, now(), c.id).run();
        await log(env, ws.id, "campaign_sent", null, c.name);
        break;
      }
      // a row per person first: the unique (campaign, contact) index makes a retry never send twice
      await env.DB.batch(people.map((p) => env.DB.prepare("INSERT OR IGNORE INTO sends (ws, kind, campaign_id, contact_id, email, status) VALUES (?, 'campaign', ?, ?, ?, 'sending')").bind(ws.id, c.id, p.id, p.email)));
      const ids = await rows(env.DB.prepare("SELECT id, contact_id, status FROM sends WHERE campaign_id = ? AND test = 0 AND contact_id > ? AND contact_id <= ?").bind(c.id, cursor, people[people.length - 1].id));
      const byContact = new Map(ids.map((r) => [r.contact_id, r]));
      const todo = [];
      for (const p of people) {
        const s = byContact.get(p.id);
        if (!s || s.status !== "sending") continue;
        const token = await makeToken(env, s.id);
        const nm = esc(firstName(p.first_name));
        const out = tmpl.split("%%T%%").join(token).split("%%N%%").join(nm || "there");
        const subj = subjectT.split("%%N%%").join(nm || "there");
        todo.push({ s, p, msg: message(env, ws, p.email, subj, out, token, [{ name: "mailvyo", value: "campaign" }, { name: "campaign", value: String(c.id) }], false) });
      }
      const lastId = people[people.length - 1].id;
      if (todo.length) {
        const r = await resend(env, key, "POST", "/emails/batch", todo.map((t) => t.msg), { "Idempotency-Key": `mvc-${c.id}-${cursor}-${lastId}` });
        if (r.ok && r.data && Array.isArray(r.data.data)) {
          const ts = now();
          await env.DB.batch(todo.map((t, i) => env.DB.prepare("UPDATE sends SET status = 'sent', resend_id = ?, sent_at = ? WHERE id = ?").bind((r.data.data[i] || {}).id || null, ts, t.s.id)));
          sent += todo.length;
        } else if (r.status === 429 || r.status >= 500 || !r.status) {
          await log(env, ws.id, "campaign_retry", null, `${c.name}: ${resendErr(r)}`);
          return { sent, retry: true };
        } else if (r.status === 401 || r.status === 403) {
          await env.DB.batch([
            env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE id = ?").bind("Resend refused the key: " + resendErr(r), now(), c.id),
            env.DB.prepare("UPDATE workspaces SET resend_ok = 0, resend_note = ? WHERE id = ?").bind("Resend refused the key: " + resendErr(r), ws.id),
          ]);
          return { sent, stopped: true };
        } else {
          // one bad address can fail a whole batch: send this batch one by one so the rest still go
          for (const t of todo) {
            const one = await resend(env, key, "POST", "/emails", t.msg, { "Idempotency-Key": `mvc1-${t.s.id}` });
            if (one.ok && one.data) { await env.DB.prepare("UPDATE sends SET status = 'sent', resend_id = ?, sent_at = ? WHERE id = ?").bind(one.data.id, now(), t.s.id).run(); sent++; }
            else await env.DB.prepare("UPDATE sends SET status = 'failed', error = ? WHERE id = ?").bind(resendErr(one).slice(0, 300), t.s.id).run();
            await sleep(500);
          }
        }
      }
      cursor = lastId;
      await env.DB.prepare("UPDATE campaigns SET cursor_id = ?, updated_at = ? WHERE id = ?").bind(cursor, now(), c.id).run();
      // brake: a campaign with many bounces stops itself before it hurts the domain
      const st = await env.DB.prepare("SELECT COUNT(*) AS n, SUM(bounced_at IS NOT NULL) AS b, SUM(complained_at IS NOT NULL) AS k FROM sends WHERE campaign_id = ? AND test = 0 AND status = 'sent'").bind(c.id).first();
      if (st.n >= 300 && (st.b / st.n > 0.08 || st.k / st.n > 0.003)) {
        await env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE id = ?").bind(`Stopped by Mailvyo: ${Math.round((st.b / st.n) * 1000) / 10}% bounced and ${st.k} spam complaints so far. Check the list before you resume.`, now(), c.id).run();
        await log(env, ws.id, "campaign_braked", null, c.name);
        break;
      }
      await sleep(env.BATCH_PAUSE_MS ? +env.BATCH_PAUSE_MS : 550); // Resend's default limit is 2 calls a second
    }
  }
  return { sent };
}
