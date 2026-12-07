/* Mailvyo: campaigns and Shopify automations, sent through each customer's own Resend account.
 * One Worker, one D1 database, a cron every minute. MIT licensed. */
import { json, html, now, rows, readBody, sha256, randomId, EMAIL_RE, log, dayStart } from "./util.js";
import { ensure, billing, selfHosted, TIER_LIMIT } from "./db.js";
import { prepEnv } from "./setup.js";
import * as auth from "./auth.js";
import { loadWs, publicWs, saveBrand, connectResend, saveHookSecret, checkDomain, connectShopify, disconnectShopify, createWorkspace, listLog } from "./workspace.js";
import { poll } from "./shopify.js";
import { runFlows, apiFlows, apiStep, apiSaveStep, apiPreviewStep, apiTestStep, apiToggleFlow, warmupCap } from "./flows.js";
import { runCampaigns, apiCampaigns, apiCreateCampaign, apiCampaign, apiSaveCampaign, apiDeleteCampaign, apiPreviewCampaign, apiTestCampaign, apiScheduleCampaign, apiCampaignAction, activeContacts } from "./campaigns.js";
import { apiContacts, apiImport, apiContactAction, apiExport } from "./contacts.js";
import { open, click, unsubscribe, hook } from "./track.js";
import { apiCheckout, apiPortal, apiTier, stripeHook } from "./billing.js";
import { readiness } from "./mail.js";
import SITE from "./pages/site.html";
import AUTH from "./pages/auth.html";
import APP from "./pages/app.html";
import HERO from "./pages/hero.webp";
import ICON from "./pages/icon-180.png";

const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><path d="M2 2h28v20H2z" fill="#e2401c"/><path d="M2 2l14 11L30 2" fill="none" stroke="#fff" stroke-width="3"/></svg>`;
const MANIFEST = JSON.stringify({ name: "Mailvyo", short_name: "Mailvyo", start_url: "/app", display: "standalone", background_color: "#f6f1e7", theme_color: "#14233a", icons: [{ src: "/icon-180.png", sizes: "180x180", type: "image/png" }, { src: "/icon.svg", sizes: "any", type: "image/svg+xml" }] });

function pageWith(tpl, env, extra) {
  const cfg = { selfHosted: selfHosted(env), inviteOnly: env.INVITE_ONLY === "1", github: env.GITHUB_URL || null, ...(extra || {}) };
  return tpl.replace("/*CONFIG*/", "window.MV=" + JSON.stringify(cfg).replace(/</g, "\\u003c") + ";");
}

/* ------------------------------- home screen ------------------------------- */
async function apiHome(env, ws) {
  const since = new Date(Date.now() - 30 * 864e5).toISOString();
  const s = await env.DB.prepare("SELECT COUNT(*) AS sent, SUM(h_open_at IS NOT NULL) AS opened, SUM(h_click_at IS NOT NULL) AS clicked, SUM(bounced_at IS NOT NULL) AS bounced, SUM(complained_at IS NOT NULL) AS complained FROM sends WHERE ws = ? AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, since).first();
  const rev = await env.DB.prepare("SELECT COUNT(*) AS orders, ROUND(SUM(amount), 2) AS revenue FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND attr_send_id IS NOT NULL AND at >= ?").bind(ws.id, since).first();
  const people = await env.DB.prepare("SELECT COUNT(*) AS total, SUM(status = 'active') AS active, SUM(status = 'active' AND consent = 'subscribed') AS subscribed, SUM(orders_count > 0) AS customers FROM contacts WHERE ws = ?").bind(ws.id).first();
  const flowsOn = (await env.DB.prepare("SELECT COUNT(*) AS n FROM flows WHERE ws = ? AND enabled = 1").bind(ws.id).first()).n;
  const today = (await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE ws = ? AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, dayStart()).first()).n;
  const steps = [
    { id: "resend", done: !!ws.resend_key, label: "Connect your Resend account" },
    { id: "sender", done: !!ws.from_email && !!(ws.address && ws.address.length >= 10), label: "Set your From address and postal address" },
    { id: "domain", done: ws.domain_status === "verified", label: "Verify your sending domain" },
    { id: "shopify", done: !!ws.shopify_ok, label: "Connect your Shopify store", optional: true },
    { id: "flows", done: flowsOn > 0, label: "Turn on your first automation", optional: true },
  ];
  return json({
    ws: publicWs(ws), billing: billing(env, ws), missing: readiness(ws), steps,
    people: { total: people.total || 0, active: people.active || 0, subscribed: people.subscribed || 0, customers: people.customers || 0 },
    month: { sent: s.sent || 0, opened: s.opened || 0, clicked: s.clicked || 0, bounced: s.bounced || 0, complained: s.complained || 0, orders: rev.orders || 0, revenue: rev.revenue || 0 },
    flows_on: flowsOn, flow_sent_today: today, warmup_cap: warmupCap(ws), tier_limit: TIER_LIMIT[ws.tier || "base"] === Infinity ? null : TIER_LIMIT[ws.tier || "base"],
    log: (await listLog(env, ws)).slice(0, 12),
  });
}

/* ---------------------------------- brakes ---------------------------------- */
/** Pauses a store's sending when bounces or spam complaints over the last 7 days pass safe limits. */
async function checkBrakes(env, ws) {
  if (ws.paused) return;
  const from = [new Date(Date.now() - 7 * 864e5).toISOString(), ws.brake_from || ""].sort().pop();
  const s = await env.DB.prepare("SELECT COUNT(*) AS n, SUM(bounced_at IS NOT NULL) AS b, SUM(complained_at IS NOT NULL) AS k FROM sends WHERE ws = ? AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, from).first();
  if (!s.n || s.n < 200) return;
  const br = s.b / s.n, kr = s.k / s.n;
  let why = null;
  if (br > 0.05) why = `${Math.round(br * 1000) / 10}% of emails bounced in the last 7 days (safe is under 4%).`;
  else if (kr > 0.002) why = `${s.k} spam complaints in the last 7 days (${Math.round(kr * 10000) / 100}%, safe is under 0.1%).`;
  if (!why) return;
  await env.DB.batch([
    env.DB.prepare("UPDATE workspaces SET paused = ?, paused_at = ? WHERE id = ?").bind(why, now(), ws.id),
    env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE ws = ? AND status = 'sending'").bind("Stopped by Mailvyo: " + why, now(), ws.id),
  ]);
  await log(env, ws.id, "braked", null, why);
}
async function apiResume(env, ws) {
  if (!ws.paused) return json({ ok: true });
  await env.DB.prepare("UPDATE workspaces SET paused = NULL, paused_at = NULL, brake_from = ? WHERE id = ?").bind(now(), ws.id).run();
  await log(env, ws.id, "resumed", null, ws.paused);
  return json({ ok: true });
}

/* ----------------------------------- cron ----------------------------------- */
async function tick(env) {
  await ensure(env);
  env = await prepEnv(env);
  const t0 = Date.now();
  const BUDGET = +(env.TICK_BUDGET_MS || 40000);
  const list = await rows(env.DB.prepare(`SELECT * FROM workspaces WHERE resend_key IS NOT NULL OR shop_domain IS NOT NULL ORDER BY COALESCE(tick_at, '') LIMIT 500`));
  const out = { workspaces: 0, sent: 0 };
  for (let ws of list) {
    if (Date.now() - t0 > BUDGET) break;
    out.workspaces++;
    await env.DB.prepare("UPDATE workspaces SET tick_at = ? WHERE id = ?").bind(now(), ws.id).run();
    try {
      const b = billing(env, ws);
      if (ws.shopify_ok || ws.shop_secret || ws.shop_token) { if (b.can_send || b.state === "trial_over") await poll(env, ws, false); }
      ws = await loadWs(env, ws.id);
      const left = BUDGET - (Date.now() - t0);
      const c = await runCampaigns(env, ws, Math.min(20000, left * 0.6));
      const f = await runFlows(env, ws, Math.min(8000, left * 0.3), 40);
      out.sent += (c.sent || 0) + (f.sent || 0);
      if ((c.sent || 0) + (f.sent || 0) > 0) await checkBrakes(env, await loadWs(env, ws.id));
    } catch (e) {
      console.error("tick", ws.id, e && e.stack ? e.stack : e);
      await log(env, ws.id, "tick_error", null, String(e.message || e));
    }
  }
  return out;
}

/* --------------------------------- router --------------------------------- */
async function routeApi(request, env, url, seg) {
  const m = request.method;
  if (m === "POST") {
    // only our own pages may call the API
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return json({ error: "Wrong origin" }, 403);
    if (!(request.headers.get("content-type") || "").includes("application/json")) return json({ error: "Send JSON" }, 415);
  }
  const body = m === "POST" ? await readBody(request) : {};
  if (seg[1] === "auth") {
    if (m !== "POST") return json({ error: "Not found" }, 404);
    if (seg[2] === "signup") return auth.signup(request, env, body);
    if (seg[2] === "login") return auth.login(request, env, body);
    if (seg[2] === "logout") return auth.logout(request, env);
    if (seg[2] === "forgot") return auth.forgot(request, env, body);
    if (seg[2] === "reset") return auth.reset(request, env, body);
    return json({ error: "Not found" }, 404);
  }
  const session = await auth.getSession(request, env);
  if (!session) return json({ error: "Signed out" }, 401);
  if (seg[1] === "me" && m === "GET") return json(await auth.me(env, session));
  if (seg[1] === "password" && m === "POST") return auth.changePassword(env, session, body);
  if (seg[1] === "workspaces" && m === "POST") {
    if (!String(body.name || "").trim()) return json({ error: "Enter the store name." }, 400);
    const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM workspaces WHERE account_id = ?").bind(session.account_id).first()).n;
    if (n >= 20) return json({ error: "That's the most stores one account can have." }, 400);
    const w = await createWorkspace(env, session.account_id, { name: String(body.name).trim().slice(0, 100), site: body.site, reply_to: session.email });
    await env.DB.prepare("UPDATE sessions SET ws = ? WHERE id = ?").bind(w.id, session.id).run();
    return json({ ok: true, id: w.id });
  }
  if (seg[1] === "switch" && m === "POST") return auth.switchWorkspace(env, session, body.id);

  let ws = session.ws ? await env.DB.prepare("SELECT * FROM workspaces WHERE id = ? AND account_id = ?").bind(session.ws, session.account_id).first() : null;
  if (!ws) ws = await env.DB.prepare("SELECT * FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(session.account_id).first();
  if (!ws) return json({ error: "No store yet" }, 404);
  const id = +seg[2];
  switch (seg[1]) {
    case "home": return apiHome(env, ws);
    case "settings":
      if (m === "GET") return json({ ws: publicWs(ws), billing: billing(env, ws), contacts: await activeContacts(env, ws), hook_url: `${(env.PUBLIC_BASE || url.origin).replace(/\/$/, "")}/hook/${ws.id}`, payments: !!env.STRIPE_SECRET_KEY });
      if (seg[2] === "brand") return saveBrand(env, ws, body);
      if (seg[2] === "resend") return connectResend(env, ws, body);
      if (seg[2] === "hook") return saveHookSecret(env, ws, body);
      if (seg[2] === "domain") { const r = await checkDomain(env, ws); return r.error ? json(r, 400) : json(r); }
      if (seg[2] === "shopify") return connectShopify(env, ws, body);
      if (seg[2] === "shopify-off") return disconnectShopify(env, ws);
      if (seg[2] === "poll") return json(await poll(env, ws, true));
      if (seg[2] === "resume") return apiResume(env, ws);
      break;
    case "flows":
      if (m === "GET" && !seg[2]) return apiFlows(env, ws, url);
      if (m === "POST" && seg[3] === "toggle") return apiToggleFlow(env, ws, id, body);
      break;
    case "steps":
      if (m === "GET" && !seg[3]) return apiStep(env, ws, id);
      if (m === "POST" && !seg[3]) return apiSaveStep(env, ws, id, body);
      if (m === "POST" && seg[3] === "preview") return apiPreviewStep(env, ws, id, body);
      if (m === "POST" && seg[3] === "test") return apiTestStep(env, ws, id, body);
      break;
    case "campaigns":
      if (m === "GET" && !seg[2]) return apiCampaigns(env, ws);
      if (m === "POST" && !seg[2]) return apiCreateCampaign(env, ws, body);
      if (m === "GET" && !seg[3]) return apiCampaign(env, ws, id);
      if (m === "POST" && !seg[3]) return apiSaveCampaign(env, ws, id, body);
      if (m === "POST" && seg[3] === "delete") return apiDeleteCampaign(env, ws, id);
      if (m === "POST" && seg[3] === "preview") return apiPreviewCampaign(env, ws, id, body);
      if (m === "POST" && seg[3] === "test") return apiTestCampaign(env, ws, id, body);
      if (m === "POST" && seg[3] === "schedule") return apiScheduleCampaign(env, ws, id, body);
      if (m === "POST" && ["unschedule", "pause", "resume", "cancel"].includes(seg[3])) return apiCampaignAction(env, ws, id, seg[3]);
      break;
    case "contacts":
      if (m === "GET" && !seg[2]) return apiContacts(env, ws, url);
      if (m === "GET" && seg[2] === "export") return apiExport(env, ws);
      if (m === "POST" && seg[2] === "import") return apiImport(env, ws, body);
      if (m === "POST" && ["unsubscribe", "delete"].includes(seg[3])) return apiContactAction(env, ws, id, seg[3]);
      break;
    case "activity": {
      const sends = await rows(env.DB.prepare(`SELECT s.kind, s.email, s.status, s.test, s.sent_at, s.h_open_at, s.h_click_at, s.bounced_at, s.complained_at, s.unsub_at, s.error,
          COALESCE(f.name, c.name) AS what, COALESCE(st.subject, c.subject) AS subject FROM sends s LEFT JOIN flows f ON f.id = s.flow_id LEFT JOIN steps st ON st.id = s.step_id LEFT JOIN campaigns c ON c.id = s.campaign_id
          WHERE s.ws = ? ORDER BY s.id DESC LIMIT 60`).bind(ws.id));
      const events = await rows(env.DB.prepare("SELECT e.type, e.at, e.amount, e.cancelled, e.attr_send_id, c.email FROM events e LEFT JOIN contacts c ON c.id = e.contact_id WHERE e.ws = ? AND e.type != 'winback' ORDER BY e.at DESC LIMIT 40").bind(ws.id));
      const exits = await rows(env.DB.prepare("SELECT e.exit_reason, e.updated_at, f.name AS flow, c.email FROM enrollments e JOIN flows f ON f.id = e.flow_id JOIN contacts c ON c.id = e.contact_id WHERE e.ws = ? AND e.status = 'exited' ORDER BY e.updated_at DESC LIMIT 25").bind(ws.id));
      return json({ sends, events, exits, log: await listLog(env, ws) });
    }
    case "billing":
      if (m === "POST" && seg[2] === "checkout") return apiCheckout(env, ws, session, body);
      if (m === "POST" && seg[2] === "portal") return apiPortal(env, ws);
      if (m === "POST" && seg[2] === "tier") return apiTier(env, ws, body);
      break;
  }
  return json({ error: "Not found" }, 404);
}

/* Owner tools (ADMIN_KEY): invites and a look at all stores. */
async function routeAdmin(request, env, seg) {
  if (!env.ADMIN_KEY || request.headers.get("x-admin-key") !== env.ADMIN_KEY) return json({ error: "Not found" }, 404);
  const body = request.method === "POST" ? await readBody(request) : {};
  if (seg[1] === "invite" && request.method === "POST") {
    const code = "MV-" + randomId(6).replace(/[-_]/g, "X").toUpperCase().slice(0, 8);
    const email = body.email ? String(body.email).trim().toLowerCase() : null;
    if (email && !EMAIL_RE.test(email)) return json({ error: "bad email" }, 400);
    await env.DB.prepare("INSERT INTO invites (code, email, note, created_at) VALUES (?, ?, ?, ?)").bind(code, email, body.note || null, now()).run();
    if (email) await env.DB.prepare("UPDATE waitlist SET invited_at = ? WHERE email = ?").bind(now(), email).run();
    return json({ code, email, link: `${(env.PUBLIC_BASE || "").replace(/\/$/, "")}/signup?invite=${code}${email ? "&email=" + encodeURIComponent(email) : ""}` });
  }
  if (seg[1] === "overview") {
    return json({
      workspaces: await rows(env.DB.prepare("SELECT w.id, w.name, w.plan, w.tier, w.trial_ends, w.paused, w.shopify_ok, w.domain_status, w.created_at, a.email, (SELECT COUNT(*) FROM contacts c WHERE c.ws = w.id) AS contacts, (SELECT COUNT(*) FROM sends s WHERE s.ws = w.id AND s.test = 0 AND s.status = 'sent') AS sent FROM workspaces w JOIN accounts a ON a.id = w.account_id ORDER BY w.created_at DESC")),
      waitlist: await rows(env.DB.prepare("SELECT email, source, created_at, invited_at FROM waitlist ORDER BY id DESC LIMIT 200")),
      invites: await rows(env.DB.prepare("SELECT * FROM invites ORDER BY created_at DESC LIMIT 100")),
    });
  }
  if (seg[1] === "tick" && request.method === "POST") return json(await tick(env));
  return json({ error: "Not found" }, 404);
}

async function join(request, env) {
  const body = await readBody(request);
  if (body.company) return json({ ok: true }); // honeypot
  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ error: "Enter a valid email address." }, 400);
  const ipHash = (await sha256((request.headers.get("cf-connecting-ip") || "") + (env.ENC_KEY || "").slice(0, 8))).slice(0, 24);
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM waitlist WHERE ip_hash = ? AND created_at > ?").bind(ipHash, new Date(Date.now() - 3600e3).toISOString()).first();
  if (recent.n >= 5) return json({ error: "Too many sign-ups from here. Try again later." }, 429);
  await env.DB.prepare("INSERT OR IGNORE INTO waitlist (email, source, country, ip_hash, created_at) VALUES (?, ?, ?, ?, ?)").bind(email, String(body.source || "home").slice(0, 40), (request.cf && request.cf.country) || null, ipHash, now()).run();
  await log(env, null, "waitlist", email, null);
  return json({ ok: true });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const seg = path.split("/").filter(Boolean);
    if (url.hostname.startsWith("www.")) return Response.redirect(`https://${url.hostname.slice(4)}${path}${url.search}`, 301);
    try {
      await ensure(env);
      env = await prepEnv(env, url);
      if (seg[0] === "o" && seg[1]) return open(seg[1].replace(/\.gif$/, ""), env, ctx, request);
      if (seg[0] === "c" && seg[1] && seg[2]) return click(seg[1], seg[2], env, ctx, request);
      if (seg[0] === "u" && seg[1]) return unsubscribe(seg[1], request, env);
      if (seg[0] === "hook" && seg[1] && request.method === "POST") return hook(seg[1], request, env);
      if (path === "/stripe/hook" && request.method === "POST") return stripeHook(request, env);
      if (seg[0] === "api") return routeApi(request, env, url, seg);
      if (seg[0] === "admin") return routeAdmin(request, env, seg);
      if (path === "/join" && request.method === "POST") return join(request, env);
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Not found" }, 404);
      if (path === "/health") return json({ ok: true, version: "1.0.0" });
      if (path === "/hero.webp") return new Response(HERO, { headers: { "content-type": "image/webp", "cache-control": "public, max-age=604800" } });
      if (path === "/icon-180.png" || path === "/apple-touch-icon.png") return new Response(ICON, { headers: { "content-type": "image/png", "cache-control": "public, max-age=604800" } });
      if (path === "/icon.svg" || path === "/favicon.ico") return new Response(ICON_SVG, { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=604800" } });
      if (path === "/manifest.webmanifest") return new Response(MANIFEST, { headers: { "content-type": "application/manifest+json" } });
      if (path === "/robots.txt") return new Response("User-agent: *\nDisallow: /app\nDisallow: /api\n", { headers: { "content-type": "text/plain" } });
      const session = ["login", "signup", "reset", "app"].includes(seg[0]) || path === "/" ? await auth.getSession(request, env) : null;
      if (path === "/") return html(pageWith(SITE, env, { signedIn: !!session }), 200, { "cache-control": "public, max-age=300" });
      if (["/login", "/signup", "/reset", "/forgot"].includes(path)) {
        if (session && path !== "/reset") return Response.redirect(url.origin + "/app", 302);
        return html(pageWith(AUTH, env, { mode: path.slice(1) }));
      }
      if (seg[0] === "app") {
        if (!session) return Response.redirect(url.origin + "/login?next=" + encodeURIComponent(path), 302);
        return html(pageWith(APP, env));
      }
      return html(`<!doctype html><meta charset="utf-8"><title>Not found</title><body style="font-family:sans-serif;background:#f6f1e7;color:#14233a;padding:60px"><h1>Page not found</h1><p><a href="/">Mailvyo home</a></p>`, 404);
    } catch (e) {
      console.error(e && e.stack ? e.stack : e);
      return json({ error: "Something went wrong on our side. Try again." }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(tick(env).catch((e) => console.error("tick failed", e && e.stack ? e.stack : e)));
  },
};
export { tick };
