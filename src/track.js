/* Opens, clicks, unsubscribes, and Resend's delivery webhooks. */
import { GIF, now, esc, readToken, isHuman, json, log, unseal, b64ToBytes, bytesToB64, safeEqual } from "./util.js";

export async function open(token, env, ctx, request) {
  const id = await readToken(env, token);
  if (id && request.method === "GET") {
    const ts = now();
    ctx.waitUntil((async () => {
      const s = await env.DB.prepare("SELECT sent_at, contact_id FROM sends WHERE id = ?").bind(id).first();
      if (!s) return;
      const human = isHuman("open", request, s.sent_at, Date.parse(ts));
      await env.DB.prepare(`UPDATE sends SET opened_at = COALESCE(opened_at, ?1)${human ? ", h_open_at = COALESCE(h_open_at, ?1)" : ""} WHERE id = ?2`).bind(ts, id).run();
      if (human && s.contact_id) await env.DB.prepare("UPDATE contacts SET last_open_at = ?1 WHERE id = ?2").bind(ts, s.contact_id).run();
    })().catch((e) => console.error("open failed", e)));
  }
  return new Response(GIF, { headers: { "content-type": "image/gif", "cache-control": "no-store, max-age=0" } });
}

export async function click(token, idxRaw, env, ctx, request) {
  const id = await readToken(env, token);
  if (!id) return new Response("This link is not valid.", { status: 404 });
  const s = await env.DB.prepare("SELECT s.id, s.kind, s.step_id, s.campaign_id, s.contact_id, s.sent_at, f.kind AS flow_kind, w.site FROM sends s JOIN workspaces w ON w.id = s.ws LEFT JOIN flows f ON f.id = s.flow_id WHERE s.id = ?").bind(id).first();
  if (!s) return new Response("This link is not valid.", { status: 404 });
  let url = s.site;
  if (idxRaw !== "h") {
    const owner = s.kind === "campaign" ? "c" + s.campaign_id : "s" + s.step_id;
    const link = await env.DB.prepare("SELECT url FROM links WHERE owner = ? AND idx = ?").bind(owner, parseInt(idxRaw, 10)).first();
    if (!link) return new Response("This link is not valid.", { status: 404 });
    url = link.url;
  }
  if (!url) return new Response("This link is not valid.", { status: 404 });
  if (request.method === "GET") {
    const ts = now();
    const human = isHuman("click", request, s.sent_at, Date.parse(ts));
    ctx.waitUntil((async () => {
      await env.DB.prepare(`UPDATE sends SET clicked_at = COALESCE(clicked_at, ?1), opened_at = COALESCE(opened_at, ?1)${human ? ", h_click_at = COALESCE(h_click_at, ?1), h_open_at = COALESCE(h_open_at, ?1)" : ""} WHERE id = ?2`).bind(ts, id).run();
      if (human && s.contact_id) await env.DB.prepare("UPDATE contacts SET last_open_at = ?1 WHERE id = ?2").bind(ts, s.contact_id).run();
    })().catch((e) => console.error("click failed", e)));
  }
  try {
    const u = new URL(url);
    const siteHost = s.site ? new URL(s.site).hostname.replace(/^www\./, "") : null;
    if (siteHost && u.hostname.replace(/^www\./, "") === siteHost && !u.searchParams.has("utm_source") && !/checkouts?\//.test(u.pathname)) {
      u.searchParams.set("utm_source", "mailvyo"); u.searchParams.set("utm_medium", "email");
      u.searchParams.set("utm_campaign", s.kind === "campaign" ? "campaign-" + s.campaign_id : "flow-" + s.flow_kind);
      url = u.toString();
    }
  } catch {}
  return new Response(null, { status: 302, headers: { location: url, "cache-control": "no-store" } });
}

export async function unsubscribe(token, request, env) {
  const id = await readToken(env, token);
  const s = id ? await env.DB.prepare("SELECT s.id, s.contact_id, s.test, s.ws, c.email, c.status, w.name FROM sends s LEFT JOIN contacts c ON c.id = s.contact_id JOIN workspaces w ON w.id = s.ws WHERE s.id = ?").bind(id).first() : null;
  if (!s) return page("", "Link not valid", "<h1>This link is not valid</h1><p>Reply to any of our emails and we will take you off the list by hand.</p>");
  const store = esc(s.name);
  if (s.test || !s.contact_id) return page(s.name, "Test email", `<h1>This was a test email</h1><p>Unsubscribe links in test emails do nothing.</p>`);
  if (request.method === "POST") {
    const ts = now();
    await env.DB.batch([
      env.DB.prepare("UPDATE contacts SET status = 'unsubscribed', consent = 'unsubscribed', reason = 'unsubscribe link', updated_at = ?1 WHERE id = ?2 AND status = 'active'").bind(ts, s.contact_id),
      env.DB.prepare("UPDATE sends SET unsub_at = COALESCE(unsub_at, ?1) WHERE id = ?2").bind(ts, id),
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed', updated_at = ?1 WHERE contact_id = ?2 AND status = 'active'").bind(ts, s.contact_id),
    ]);
    if (s.status === "active") await log(env, s.ws, "unsubscribed", s.email, null);
    // a one-click unsubscribe from the inbox (RFC 8058) only needs a 200
    if ((request.headers.get("content-type") || "").includes("x-www-form-urlencoded") && !(request.headers.get("accept") || "").includes("text/html")) return new Response("Unsubscribed", { status: 200 });
    return page(s.name, "Unsubscribed", `<h1>You are unsubscribed</h1><p><b>${esc(s.email)}</b> will not get any more emails from ${store}.</p>`);
  }
  if (s.status !== "active") return page(s.name, "Unsubscribed", `<h1>You are already off the list</h1><p><b>${esc(s.email)}</b> is not getting emails from ${store}.</p>`);
  return page(s.name, "Unsubscribe", `<h1>Stop these emails?</h1><p>We will stop sending emails from ${store} to <b>${esc(s.email)}</b>.</p><form method="post"><button type="submit">Unsubscribe</button></form>`);
}
function page(storeName, title, bodyHtml) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f1e7;color:#14233a;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;padding:24px}main{max-width:420px;width:100%;background:#fbf8f2;border:1px solid #d6cdbd;border-radius:10px;padding:32px 28px}h1{font-family:Georgia,serif;font-size:24px;margin:0 0 12px}p{font-size:15px;line-height:1.6;margin:0 0 20px;color:#4c5566}b{color:#14233a}button{background:#14233a;color:#fff;border:0;border-radius:6px;padding:13px 20px;font-size:15px;font-weight:600;cursor:pointer;width:100%}small{display:block;margin-top:20px;color:#8a8590;font-size:12px}</style></head>
<body><main>${bodyHtml}<small>${esc(storeName)}</small></main></body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

/** Svix signature check, as Resend signs its webhooks. */
async function verifySvix(secret, request, body) {
  const id = request.headers.get("svix-id"), ts = request.headers.get("svix-timestamp"), sigs = request.headers.get("svix-signature") || "";
  if (!id || !ts) return false;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 600) return false;
  const key = await crypto.subtle.importKey("raw", b64ToBytes(secret.replace(/^whsec_/, "")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = bytesToB64(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${ts}.${body}`))));
  return sigs.split(" ").some((p) => { const [v, s] = p.split(","); return v === "v1" && safeEqual(s, mac); });
}

export async function hook(wsId, request, env) {
  const ws = await env.DB.prepare("SELECT id, hook_secret FROM workspaces WHERE id = ?").bind(wsId).first();
  if (!ws || !ws.hook_secret) return json({ error: "unknown" }, 404);
  const body = await request.text();
  const secret = await unseal(env, ws.hook_secret);
  if (!secret || !(await verifySvix(secret, request, body))) return json({ error: "bad signature" }, 401);
  let ev;
  try { ev = JSON.parse(body); } catch { return json({ error: "bad json" }, 400); }
  const type = ev.type, d = ev.data || {};
  const ts = now();
  await env.DB.prepare("UPDATE workspaces SET hook_seen_at = ? WHERE id = ?").bind(ts, ws.id).run();
  if (!d.email_id) return json({ ok: true });
  const s = await env.DB.prepare("SELECT id, contact_id, test, campaign_id FROM sends WHERE resend_id = ? AND ws = ?").bind(d.email_id, ws.id).first();
  if (!s) return json({ ok: true, unknown: true });
  const hard = type === "email.bounced" && !/transient|temporary|soft/i.test((d.bounce || {}).type || "");
  const stmts = [];
  if (type === "email.delivered") stmts.push(env.DB.prepare("UPDATE sends SET delivered_at = COALESCE(delivered_at, ?) WHERE id = ?").bind(ts, s.id));
  else if (type === "email.bounced") {
    stmts.push(env.DB.prepare("UPDATE sends SET bounced_at = COALESCE(bounced_at, ?) WHERE id = ?").bind(ts, s.id));
    if (hard && s.contact_id) stmts.push(env.DB.prepare("UPDATE contacts SET status = 'bounced', reason = ?, updated_at = ? WHERE id = ? AND status = 'active'").bind(String((d.bounce || {}).message || "hard bounce").slice(0, 300), ts, s.contact_id));
  } else if (type === "email.complained") {
    stmts.push(env.DB.prepare("UPDATE sends SET complained_at = COALESCE(complained_at, ?) WHERE id = ?").bind(ts, s.id));
    if (s.contact_id) stmts.push(env.DB.prepare("UPDATE contacts SET status = 'complained', consent = 'unsubscribed', reason = 'marked as spam', updated_at = ? WHERE id = ?").bind(ts, s.contact_id));
  } else if (type === "email.failed" || type === "email.suppressed") {
    stmts.push(env.DB.prepare("UPDATE sends SET status = 'failed', error = ? WHERE id = ?").bind(type, s.id));
    if (type === "email.suppressed" && s.contact_id) stmts.push(env.DB.prepare("UPDATE contacts SET status = 'bounced', reason = 'suppressed by Resend', updated_at = ? WHERE id = ? AND status = 'active'").bind(ts, s.contact_id));
  }
  if (s.contact_id && (type === "email.complained" || hard || type === "email.suppressed")) {
    stmts.push(env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = ?, updated_at = ? WHERE contact_id = ? AND status = 'active'").bind(type.slice(6), ts, s.contact_id));
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ ok: true });
}
