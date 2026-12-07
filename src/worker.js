// Mailvyo (MIT license) https://mailvyo.com
var __toBinary = /* @__PURE__ */ (() => {
  var table = new Uint8Array(128);
  for (var i = 0; i < 64; i++) table[i < 26 ? i + 65 : i < 52 ? i + 71 : i < 62 ? i - 4 : i * 4 - 205] = i;
  return (base64) => {
    var n = base64.length, bytes = new Uint8Array((n - (base64[n - 1] == "=") - (base64[n - 2] == "=")) * 3 / 4 | 0);
    for (var i2 = 0, j = 0; i2 < n; ) {
      var c0 = table[base64.charCodeAt(i2++)], c1 = table[base64.charCodeAt(i2++)];
      var c2 = table[base64.charCodeAt(i2++)], c3 = table[base64.charCodeAt(i2++)];
      bytes[j++] = c0 << 2 | c1 >> 4;
      bytes[j++] = c1 << 4 | c2 >> 2;
      bytes[j++] = c2 << 6 | c3;
    }
    return bytes;
  };
})();

// src/util.js
var EMAIL_RE = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[a-z0-9-]{2,}$/i;
var now = () => (/* @__PURE__ */ new Date()).toISOString();
var GIF = Uint8Array.from(atob("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"), (c) => c.charCodeAt(0));
var FAST_SECS = 60;
var DUAL_SECS = 1800;
var MS_OPEN_SECS = 600;
var BOT_UA = /bot\b|bot\/|crawl|spider|scan|preview|headless|python|curl|wget|java\/|go-http|okhttp|axios|node-fetch|httpclient|libwww|phantom|puppeteer|playwright|selenium|proofpoint|mimecast|barracuda|ironport|symantec|forcepoint|trendmicro|sophos|fortinet|safelinks|microsoft office|ms-office|msoffice|skypeuripreview|facebookexternalhit/i;
var SECURITY_ORG = /proofpoint|mimecast|barracuda|ironport|forcepoint|symantec|broadcom|trend ?micro|sophos|fortinet|amazon|aws|digitalocean|ovh|hetzner|linode|akamai connected cloud|oracle|alibaba|tencent|leaseweb|choopa|vultr|m247|datacamp|contabo|scaleway|ionos|hostinger|rackspace|softlayer/i;
var DUAL_ORG = /microsoft|google/i;
var SCANNER_ORG = /palo alto|zscaler|slashnext|netskope|menlo security|avanan|abnormal security|cofense|\binky\b|ironscales|perception point|vade secure|check point|cisco systems|trustwave|hornetsecurity|titanhq|libraesva|mailchannels|cloudmark|appriver|\bzix|darktrace|tessian|bitdefender|kaspersky|mcafee|trellix|fireeye|crowdstrike|sentinelone/i;
var APPLE_RELAY_ORG = /fastly|akamai|cloudflare|^apple/i;
function json(obj, status = 200, headers) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers || {} } });
}
function html(body, status = 200, headers) {
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "referrer-policy": "same-origin", ...headers || {} } });
}
function esc(s = "") {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function base(env) {
  return (env.PUBLIC_BASE || "https://mailvyo.com").replace(/\/$/, "");
}
function b64ToBytes(b64) {
  const bin = atob(b64);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
function bytesToB64(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}
var b64url = (u) => bytesToB64(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
var hex = (u) => [...new Uint8Array(u)].map((b) => b.toString(16).padStart(2, "0")).join("");
function randomId(bytes = 16) {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}
async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}
function safeEqual(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
var keys = {};
async function hmacKey(env) {
  if (!keys.h) keys.h = await crypto.subtle.importKey("raw", b64ToBytes(env.ENC_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return keys.h;
}
async function aesKey(env) {
  if (!keys.a) keys.a = await crypto.subtle.importKey("raw", b64ToBytes(env.ENC_KEY), "AES-GCM", false, ["encrypt", "decrypt"]);
  return keys.a;
}
async function seal(env, text) {
  if (text == null || text === "") return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return bytesToB64(out);
}
async function unseal(env, b64) {
  if (!b64) return null;
  try {
    const raw = b64ToBytes(b64);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, await aesKey(env), raw.slice(12));
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}
async function sign(env, text, len = 12) {
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), new TextEncoder().encode(text));
  return b64url(new Uint8Array(sig).slice(0, len));
}
async function makeToken(env, sendId) {
  return `${sendId}.${await sign(env, "s:" + sendId)}`;
}
async function readToken(env, token) {
  const p = String(token || "").split(".");
  if (p.length !== 2) return null;
  const id = parseInt(p[0], 10);
  if (!id || String(id) !== p[0]) return null;
  return safeEqual(await makeToken(env, id), token) ? id : null;
}
async function hashPassword(password, saltB64) {
  const salt = saltB64 ? b64ToBytes(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1e5 }, k, 256);
  return { hash: bytesToB64(new Uint8Array(bits)), salt: bytesToB64(salt) };
}
async function log(env, ws, type, email, detail) {
  try {
    await env.DB.prepare("INSERT INTO log (ws, ts, type, email, detail) VALUES (?, ?, ?, ?, ?)").bind(ws || null, now(), type, email || null, detail ? String(detail).slice(0, 500) : null).run();
  } catch (e) {
    console.error("log failed", e);
  }
}
function fromLine(name, email) {
  const n = String(name || "").replace(/["<>]/g, "").trim();
  return n ? `${n} <${email}>` : email;
}
function firstName(name) {
  const n = String(name || "").trim().split(/\s+/)[0] || "";
  if (/^[A-Z][a-z'-]+$/.test(n)) return n;
  if (/^[A-Z][A-Z'-]+$/.test(n) || /^[a-z][a-z'-]+$/.test(n)) return n.charAt(0).toUpperCase() + n.slice(1).toLowerCase();
  return "";
}
function money(n, cur) {
  const v = Number(n || 0);
  return (cur && cur !== "USD" ? cur + " " : "$") + v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
async function resend(env, key, method, path, body, extraHeaders) {
  const root = (env.RESEND_BASE || "https://api.resend.com").replace(/\/$/, "");
  let r;
  try {
    r = await fetch(root + path, {
      method,
      headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "user-agent": "Mailvyo/1.0", ...extraHeaders || {} },
      body: body === void 0 ? void 0 : JSON.stringify(body)
    });
  } catch (e) {
    return { ok: false, status: 0, data: { message: "Could not reach Resend: " + (e.message || e) } };
  }
  let data = null;
  const text = await r.text();
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { message: text.slice(0, 300) };
  }
  return { ok: r.ok, status: r.status, data, retryAfter: r.headers.get("retry-after") };
}
var resendErr = (r) => r.data && (r.data.message || r.data.error || r.data.name) || `Resend returned ${r.status}`;
function extractLinks(h) {
  const urls = [];
  const seen = /* @__PURE__ */ new Set();
  const re = /href\s*=\s*(["'])(https?:\/\/[^"']+)\1/gi;
  let m;
  while (m = re.exec(h)) {
    const u = m[2].replace(/&amp;/g, "&");
    if (!seen.has(u)) {
      seen.add(u);
      urls.push(u);
    }
  }
  return urls;
}
function toText(h) {
  let t = String(h).replace(/<(head|style|title|script)\b[\s\S]*?<\/\1>/gi, "").replace(/<div[^>]*display:\s*none[^>]*>[\s\S]*?<\/div>/gi, "");
  t = t.replace(/<a\b[^>]*href\s*=\s*(["'])([^"']+)\1[^>]*>([\s\S]*?)<\/a>/gi, (a, q, u, inner) => {
    const l = inner.replace(/<[^>]+>/g, "").trim();
    return l && l !== u ? `${l} (${u})` : u;
  });
  t = t.replace(/<br\s*\/?>/gi, "\n").replace(/<li[^>]*>/gi, "- ").replace(/<\/(p|div|tr|table|li|ul|ol|h\d)>/gi, "\n").replace(/<td[^>]*>/gi, " ").replace(/<img[^>]*>/gi, "").replace(/<[^>]+>/g, "");
  t = t.replace(/&middot;/g, "\xB7").replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
  return t.split("\n").map((l) => l.replace(/\s+/g, " ").trim()).join("\n").replace(/\n{3,}/g, "\n\n").trim();
}
function machineReason(kind, request, sentAt, at) {
  const ua = request.headers.get("user-agent") || "";
  const org = request.cf && request.cf.asOrganization || "";
  const secs = sentAt ? (at - Date.parse(sentAt)) / 1e3 : null;
  if (!ua || BOT_UA.test(ua)) return "robot browser";
  if (org && SCANNER_ORG.test(org)) return "email security scanner";
  if (org && SECURITY_ORG.test(org)) return "security or cloud network";
  if (kind === "open" && org && APPLE_RELAY_ORG.test(org)) return "Apple Mail privacy (loads every email)";
  if (kind === "open" && org && /microsoft/i.test(org) && secs !== null && secs < MS_OPEN_SECS) return "Microsoft scan at delivery";
  if (kind === "click" && org && DUAL_ORG.test(org) && secs !== null && secs < DUAL_SECS) return "security or cloud network";
  if (secs !== null && secs < FAST_SECS) return "within a minute of sending";
  return null;
}
function trackBase(env, ws) {
  const d = ws && ws.track_domain ? String(ws.track_domain).trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "") : "";
  return d ? "https://" + d : base(env);
}
async function readBody(request) {
  const t = await request.text();
  if (!t) return {};
  try {
    return JSON.parse(t);
  } catch {
    return {};
  }
}
var dayStart = () => (/* @__PURE__ */ new Date()).toISOString().slice(0, 10) + "T00:00:00.000Z";
var rows = async (stmt) => (await stmt.all()).results || [];

// schema.sql
var schema_default = "-- Mailvyo database (Cloudflare D1). Every customer table carries ws = the workspace it belongs to.\n-- The worker also runs these statements on start-up, so a fresh database needs no manual step.\n\nCREATE TABLE IF NOT EXISTS accounts (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  email TEXT NOT NULL UNIQUE,\n  name TEXT,\n  pass_hash TEXT NOT NULL,\n  pass_salt TEXT NOT NULL,\n  created_at TEXT NOT NULL,\n  last_login TEXT\n);\nCREATE TABLE IF NOT EXISTS sessions (\n  id TEXT PRIMARY KEY,               -- sha256 of the cookie value\n  account_id INTEGER NOT NULL,\n  ws TEXT,                           -- workspace in view\n  created_at TEXT NOT NULL,\n  expires_at TEXT NOT NULL\n);\nCREATE TABLE IF NOT EXISTS resets (\n  id TEXT PRIMARY KEY,               -- sha256 of the reset code\n  account_id INTEGER NOT NULL,\n  expires_at TEXT NOT NULL,\n  used_at TEXT\n);\nCREATE TABLE IF NOT EXISTS invites (\n  code TEXT PRIMARY KEY,\n  email TEXT,\n  note TEXT,\n  created_at TEXT NOT NULL,\n  used_by INTEGER,\n  used_at TEXT\n);\nCREATE TABLE IF NOT EXISTS waitlist (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  email TEXT NOT NULL UNIQUE,\n  source TEXT,\n  country TEXT,\n  ip_hash TEXT,\n  created_at TEXT NOT NULL,\n  invited_at TEXT\n);\n\nCREATE TABLE IF NOT EXISTS workspaces (\n  id TEXT PRIMARY KEY,\n  account_id INTEGER NOT NULL,\n  name TEXT NOT NULL,\n  site TEXT,\n  from_name TEXT, from_email TEXT, reply_to TEXT, company TEXT, address TEXT,\n  accent TEXT NOT NULL DEFAULT '#14233a',\n  -- Resend (the customer's own account)\n  resend_key TEXT, resend_ok INTEGER NOT NULL DEFAULT 0, resend_note TEXT,\n  hook_id TEXT, hook_secret TEXT, hook_seen_at TEXT,\n  domain_status TEXT, domain_records TEXT, domain_checked TEXT,\n  -- Shopify\n  shop_domain TEXT, shop_client_id TEXT, shop_secret TEXT, shop_token TEXT, shop_token_exp TEXT,\n  shopify_ok INTEGER NOT NULL DEFAULT 0, shopify_note TEXT, shop_info_at TEXT,\n  last_poll TEXT, orders_cursor TEXT, customers_cursor TEXT, winback_at TEXT,\n  -- sending limits and brakes\n  daily_max INTEGER NOT NULL DEFAULT 500, warmup_start TEXT,\n  paused TEXT, paused_at TEXT, brake_from TEXT,\n  -- billing\n  plan TEXT NOT NULL DEFAULT 'trial', trial_ends TEXT, tier TEXT NOT NULL DEFAULT 'base',\n  stripe_customer TEXT, stripe_sub TEXT, period_end TEXT,\n  tick_at TEXT,\n  created_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS ws_account ON workspaces (account_id);\n\nCREATE TABLE IF NOT EXISTS contacts (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL,\n  email TEXT NOT NULL,\n  first_name TEXT, last_name TEXT, shopify_id TEXT,\n  source TEXT NOT NULL DEFAULT 'shopify',\n  consent TEXT NOT NULL DEFAULT 'not_subscribed',   -- subscribed | not_subscribed | unsubscribed\n  consent_at TEXT,\n  status TEXT NOT NULL DEFAULT 'active',            -- active | unsubscribed | bounced | complained\n  reason TEXT,\n  orders_count INTEGER NOT NULL DEFAULT 0, total_spent REAL NOT NULL DEFAULT 0, last_order_at TEXT,\n  last_open_at TEXT,\n  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,\n  UNIQUE (ws, email)\n);\nCREATE INDEX IF NOT EXISTS contacts_send ON contacts (ws, status, consent, id);\n\nCREATE TABLE IF NOT EXISTS events (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, contact_id INTEGER, type TEXT NOT NULL, ext_id TEXT NOT NULL,\n  at TEXT NOT NULL, amount REAL, data TEXT, cancelled INTEGER NOT NULL DEFAULT 0,\n  attr_send_id INTEGER, attr_flow_id INTEGER, attr_campaign_id INTEGER,\n  created_at TEXT NOT NULL,\n  UNIQUE (ws, type, ext_id)\n);\nCREATE INDEX IF NOT EXISTS events_contact ON events (contact_id, type, at);\n\nCREATE TABLE IF NOT EXISTS flows (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,\n  enabled INTEGER NOT NULL DEFAULT 0, enabled_at TEXT, needs_consent INTEGER NOT NULL DEFAULT 0,\n  created_at TEXT NOT NULL,\n  UNIQUE (ws, kind)\n);\nCREATE TABLE IF NOT EXISTS steps (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  flow_id INTEGER NOT NULL, pos INTEGER NOT NULL, delay_hours REAL NOT NULL DEFAULT 0,\n  subject TEXT, preheader TEXT, html TEXT, enabled INTEGER NOT NULL DEFAULT 1, updated_at TEXT,\n  UNIQUE (flow_id, pos)\n);\nCREATE TABLE IF NOT EXISTS enrollments (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  flow_id INTEGER NOT NULL, ws TEXT NOT NULL, contact_id INTEGER NOT NULL, event_id INTEGER NOT NULL,\n  status TEXT NOT NULL DEFAULT 'active', next_pos INTEGER NOT NULL DEFAULT 0, next_at TEXT NOT NULL,\n  exit_reason TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,\n  UNIQUE (flow_id, event_id)\n);\nCREATE INDEX IF NOT EXISTS enr_due ON enrollments (ws, status, next_at);\nCREATE INDEX IF NOT EXISTS enr_contact ON enrollments (contact_id, status);\n\nCREATE TABLE IF NOT EXISTS campaigns (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, name TEXT NOT NULL,\n  subject TEXT, preheader TEXT, html TEXT,\n  audience TEXT NOT NULL DEFAULT 'subscribed',      -- subscribed | engaged\n  status TEXT NOT NULL DEFAULT 'draft',             -- draft | scheduled | sending | paused | sent | canceled\n  scheduled_at TEXT, started_at TEXT, finished_at TEXT,\n  total INTEGER NOT NULL DEFAULT 0, cursor_id INTEGER NOT NULL DEFAULT 0, note TEXT,\n  created_at TEXT NOT NULL, updated_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS camp_due ON campaigns (status, scheduled_at);\n\nCREATE TABLE IF NOT EXISTS sends (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, kind TEXT NOT NULL,             -- flow | campaign\n  flow_id INTEGER, step_id INTEGER, enrollment_id INTEGER, campaign_id INTEGER,\n  contact_id INTEGER, email TEXT NOT NULL,\n  status TEXT NOT NULL DEFAULT 'sending', test INTEGER NOT NULL DEFAULT 0,\n  resend_id TEXT, sent_at TEXT, delivered_at TEXT,\n  opened_at TEXT, h_open_at TEXT, clicked_at TEXT, h_click_at TEXT,\n  bounced_at TEXT, complained_at TEXT, unsub_at TEXT, error TEXT\n);\nCREATE INDEX IF NOT EXISTS sends_resend ON sends (resend_id);\nCREATE INDEX IF NOT EXISTS sends_contact ON sends (contact_id, sent_at);\nCREATE INDEX IF NOT EXISTS sends_ws ON sends (ws, sent_at);\nCREATE INDEX IF NOT EXISTS sends_campaign ON sends (campaign_id);\nCREATE UNIQUE INDEX IF NOT EXISTS sends_campaign_contact ON sends (campaign_id, contact_id) WHERE campaign_id IS NOT NULL AND test = 0;\n\nCREATE TABLE IF NOT EXISTS links (\n  owner TEXT NOT NULL,                              -- s<stepId> or c<campaignId>\n  idx INTEGER NOT NULL, url TEXT NOT NULL,\n  PRIMARY KEY (owner, idx)\n);\n\nCREATE TABLE IF NOT EXISTS log (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT, ts TEXT NOT NULL, type TEXT NOT NULL, email TEXT, detail TEXT\n);\nCREATE INDEX IF NOT EXISTS log_ws ON log (ws, id);\n\n-- Lists: named groups of people inside a workspace. A campaign can go to one list.\nCREATE TABLE IF NOT EXISTS lists (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,\n  UNIQUE (ws, name)\n);\nCREATE TABLE IF NOT EXISTS list_members (\n  list_id INTEGER NOT NULL, contact_id INTEGER NOT NULL, added_at TEXT NOT NULL,\n  PRIMARY KEY (list_id, contact_id)\n);\nCREATE INDEX IF NOT EXISTS list_members_contact ON list_members (contact_id);\n\n-- Every open and click, with who answered it (people or scanners), for engagement scores and delivery checks.\nCREATE TABLE IF NOT EXISTS hits (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  ws TEXT NOT NULL, send_id INTEGER NOT NULL, kind TEXT NOT NULL,  -- open | click\n  idx INTEGER, ts TEXT NOT NULL, secs REAL, org TEXT, country TEXT, ua TEXT,\n  machine INTEGER NOT NULL DEFAULT 0, reason TEXT\n);\nCREATE INDEX IF NOT EXISTS hits_send ON hits (send_id);\nCREATE INDEX IF NOT EXISTS hits_ws ON hits (ws, ts);\n\n-- Your own follow-up with engaged people (Engagement page).\nCREATE TABLE IF NOT EXISTS marks (\n  ws TEXT NOT NULL, contact_id INTEGER NOT NULL,\n  status TEXT NOT NULL DEFAULT 'new',               -- new | emailed | replied | meeting | not a fit\n  note TEXT, first_emailed_at TEXT, last_emailed_at TEXT, email_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT,\n  PRIMARY KEY (ws, contact_id)\n);\n\n-- Who runs the mailboxes of each email domain (from its MX records), for the delivery check.\nCREATE TABLE IF NOT EXISTS mx_cache (\n  domain TEXT PRIMARY KEY, kind TEXT, checked_at TEXT\n);\n\n-- Visits to the public pages (hosted mailvyo.com only), for the owner's Site traffic page.\nCREATE TABLE IF NOT EXISTS visits (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  vid TEXT NOT NULL, ts TEXT NOT NULL, path TEXT NOT NULL,\n  ref TEXT, utm TEXT, country TEXT, org TEXT, ua TEXT, who TEXT,\n  kind TEXT NOT NULL, bot TEXT,                     -- browser | signed_in | crawler | preview | script | cloud\n  js INTEGER NOT NULL DEFAULT 0, engaged INTEGER NOT NULL DEFAULT 0, clicks TEXT\n);\nCREATE INDEX IF NOT EXISTS visits_ts ON visits (ts);\nCREATE INDEX IF NOT EXISTS visits_vid ON visits (vid);\n\n-- Self-host settings kept by the app itself (a generated ENC_KEY, the public address).\nCREATE TABLE IF NOT EXISTS meta (\n  k TEXT PRIMARY KEY,\n  v TEXT\n);\n";

// src/db.js
var COLUMNS = [
  "ALTER TABLE campaigns ADD COLUMN list_id INTEGER",
  "ALTER TABLE sends ADD COLUMN m_hits INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE sends ADD COLUMN hooked_at TEXT",
  "ALTER TABLE workspaces ADD COLUMN track_domain TEXT",
  "ALTER TABLE workspaces ADD COLUMN gap_days INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE workspaces ADD COLUMN click_hook_url TEXT",
  "ALTER TABLE workspaces ADD COLUMN click_hook_key TEXT",
  "ALTER TABLE workspaces ADD COLUMN followup_subject TEXT",
  "ALTER TABLE workspaces ADD COLUMN followup_body TEXT"
];
var ready = false;
async function ensure(env) {
  if (ready) return;
  const stmts = schema_default.replace(/--[^\n]*/g, "").split(";").map((s) => s.trim()).filter(Boolean);
  await env.DB.batch(stmts.map((s) => env.DB.prepare(s)));
  for (const sql of COLUMNS) {
    try {
      await env.DB.prepare(sql).run();
    } catch (e) {
      if (!/duplicate column/i.test(String(e && e.message))) throw e;
    }
  }
  ready = true;
}
var selfHosted = (env) => env.SELF_HOSTED === "1" || env.SELF_HOSTED === "true";
function billing(env, ws) {
  if (selfHosted(env)) return { can_send: true, state: "self_hosted" };
  const t = Date.now();
  if (ws.plan === "active") return { can_send: true, state: "active" };
  if (ws.plan === "past_due") {
    const grace = ws.period_end ? Date.parse(ws.period_end) + 7 * 864e5 : 0;
    return grace > t ? { can_send: true, state: "past_due", note: "The last payment failed. Update your card to keep sending." } : { can_send: false, state: "past_due", note: "Sending is paused: the subscription payment failed." };
  }
  if (ws.plan === "trial") {
    if (ws.trial_ends && Date.parse(ws.trial_ends) > t) return { can_send: true, state: "trial", days_left: Math.ceil((Date.parse(ws.trial_ends) - t) / 864e5) };
    return { can_send: false, state: "trial_over", note: "Your free trial has ended. Subscribe to keep sending." };
  }
  return { can_send: false, state: ws.plan || "canceled", note: "Sending is paused: there is no active subscription." };
}
var TIER_LIMIT = { base: 1e4, plus: Infinity };

// src/templates.js
var BTN = (label, href) => `<p style="margin:26px 0;"><a href="${href}" style="display:inline-block;background:{{accent}};color:#ffffff;text-decoration:none;font-weight:600;padding:13px 24px;border-radius:6px;">${label}</a></p>`;
var FLOW_ORDER = ["welcome", "abandoned", "post_purchase", "winback"];
function defaultFlows() {
  return [
    { kind: "welcome", name: "Welcome", needs_consent: 1, steps: [
      { delay: 0, subject: "Welcome to {{store_name}}", preheader: "Thanks for signing up. Here's where to start.", html: `<p>Hi {{first_name}},</p><p>Thanks for signing up to hear from {{store_name}}. You'll be the first to know about new products and offers.</p><p>Not sure where to start? Reply to this email and tell us what you're looking for. A real person reads every reply.</p>${BTN("Visit the store", "{{shop_url}}")}` },
      { delay: 72, subject: "Our most popular picks", preheader: "What other customers buy first.", html: `<p>Hi {{first_name}},</p><p>If you're still deciding, here's a tip: start with what most customers pick first. You'll find our best sellers on the front page of the store.</p>${BTN("See the best sellers", "{{shop_url}}")}<p>Questions about sizes, shipping or returns? Just reply.</p>` }
    ] },
    { kind: "abandoned", name: "Abandoned checkout", needs_consent: 0, steps: [
      { delay: 1, subject: "You left something at checkout", preheader: "Your cart is saved. Pick up where you left off.", html: `<p>Hi {{first_name}},</p><p>You started an order with us but didn't finish. Your cart is saved:</p>{{cart_items}}<p>Total: <b>{{cart_total}}</b></p>${BTN("Finish your order", "{{checkout_url}}")}<p>Something stopping you? Reply to this email and we'll help.</p>` },
      { delay: 23, subject: "Still thinking it over?", preheader: "Your cart is still waiting.", html: `<p>Hi {{first_name}},</p><p>Your cart is still waiting:</p>{{cart_items}}${BTN("Complete checkout", "{{checkout_url}}")}<p>If you have a question about the product, shipping or returns, reply here and we'll answer it.</p>` }
    ] },
    { kind: "post_purchase", name: "Post-purchase", needs_consent: 0, steps: [
      { delay: 24, subject: "Thanks for your order {{order_name}}", preheader: "Here's what happens next.", html: `<p>Hi {{first_name}},</p><p>Thanks for ordering from {{store_name}}. Here's what you got:</p>{{order_items}}<p>You'll get a shipping email as soon as it's on the way. If anything about your order isn't right, reply to this email and we'll fix it.</p>` },
      { delay: 13 * 24, subject: "How is it working out?", preheader: "We'd love to hear from you.", html: `<p>Hi {{first_name}},</p><p>It's been about two weeks since your order {{order_name}}. How is it working out?</p><p>If something isn't right, reply and tell us. If you love it, we'd be glad to see you back:</p>${BTN("Shop again", "{{shop_url}}")}` }
    ] },
    { kind: "winback", name: "Winback", needs_consent: 1, steps: [
      { delay: 0, subject: "It's been a while", preheader: "Here's what's new at {{store_name}}.", html: `<p>Hi {{first_name}},</p><p>It's been a few months since your last order with {{store_name}}, and a lot has changed in the store since then.</p>${BTN("See what's new", "{{shop_url}}")}<p>Looking for something you can't find? Reply and tell us.</p>` },
      { delay: 7 * 24, subject: "Anything we can help with?", preheader: "Just reply to this email.", html: `<p>Hi {{first_name}},</p><p>Last note from us for now. If you need anything from {{store_name}}, reply to this email and we'll help you find it.</p>${BTN("Visit {{store_name}}", "{{shop_url}}")}` }
    ] }
  ];
}
function starterCampaign() {
  return `<h1 style="font-family:Georgia,serif;font-size:30px;line-height:1.15;margin:0 0 16px;">This week at {{store_name}}</h1>
<p>Hi {{first_name}},</p>
<p>Write your news here: a new product, a how-to, a story from the shop, or an offer.</p>
<p>Keep it short. One clear message and one button works best.</p>
${BTN("Shop now", "{{shop_url}}")}`;
}

// src/workspace.js
var SHOPIFY_API = "2026-01";
var TRIAL_DAYS = 14;
async function createWorkspace(env, accountId, p) {
  const id = "w" + randomId(9).replace(/[-_]/g, "x").slice(0, 11).toLowerCase();
  const ts = now();
  let site = String(p.site || "").trim();
  if (site && !/^https?:\/\//i.test(site)) site = "https://" + site;
  await env.DB.prepare(`INSERT INTO workspaces (id, account_id, name, site, from_name, reply_to, company, plan, trial_ends, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'trial', ?, ?)`).bind(id, accountId, p.name, site || null, p.from_name || p.name, p.reply_to || null, p.name, new Date(Date.now() + TRIAL_DAYS * 864e5).toISOString(), ts).run();
  for (const f of defaultFlows()) {
    const r = await env.DB.prepare("INSERT INTO flows (ws, kind, name, enabled, needs_consent, created_at) VALUES (?, ?, ?, 0, ?, ?)").bind(id, f.kind, f.name, f.needs_consent, ts).run();
    const fid = r.meta.last_row_id;
    await env.DB.batch(f.steps.map((s, i) => env.DB.prepare("INSERT INTO steps (flow_id, pos, delay_hours, subject, preheader, html, enabled, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)").bind(fid, i, s.delay, s.subject, s.preheader, s.html, ts)));
  }
  return { id };
}
var loadWs = (env, id) => env.DB.prepare("SELECT * FROM workspaces WHERE id = ?").bind(id).first();
function publicWs(ws) {
  const out = { ...ws };
  for (const k of ["resend_key", "hook_secret", "shop_secret", "shop_token", "shop_client_id", "orders_cursor", "customers_cursor", "stripe_customer", "stripe_sub", "click_hook_key"]) delete out[k];
  out.has_click_hook_key = !!ws.click_hook_key;
  out.has_resend = !!ws.resend_key;
  out.has_hook = !!ws.hook_secret;
  out.shopify_connected = !!(ws.shop_domain && (ws.shop_secret || ws.shop_token));
  out.domain_records = ws.domain_records ? JSON.parse(ws.domain_records) : null;
  out.sending_domain = String(ws.from_email || "").split("@")[1] || null;
  out.subscribed = !!ws.stripe_sub;
  return out;
}
async function saveBrand(env, ws, body) {
  const f = {};
  for (const k of ["name", "site", "from_name", "from_email", "reply_to", "company", "address", "accent"]) if (body[k] !== void 0) f[k] = String(body[k] == null ? "" : body[k]).trim().slice(0, 300);
  if (f.name !== void 0 && !f.name) return json({ error: "The store name can't be empty." }, 400);
  if (f.site) {
    if (!/^https?:\/\//i.test(f.site)) f.site = "https://" + f.site;
    try {
      new URL(f.site);
    } catch {
      return json({ error: "The store web address doesn't look right." }, 400);
    }
  }
  if (f.from_email !== void 0) {
    f.from_email = f.from_email.toLowerCase();
    if (!EMAIL_RE.test(f.from_email)) return json({ error: "The From address is not a valid email." }, 400);
  }
  if (f.reply_to && !EMAIL_RE.test(f.reply_to)) return json({ error: "The reply-to address is not a valid email." }, 400);
  if (f.accent !== void 0 && !/^#[0-9a-f]{6}$/i.test(f.accent)) return json({ error: "The color must look like #1f4e8c." }, 400);
  if (body.daily_max !== void 0) f.daily_max = Math.max(10, Math.min(5e4, parseInt(body.daily_max, 10) || 500));
  if (body.gap_days !== void 0) f.gap_days = Math.max(0, Math.min(60, parseInt(body.gap_days, 10) || 0));
  if (body.track_domain !== void 0) {
    const d = String(body.track_domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (d && !/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(d)) return json({ error: "The link domain should look like newsletter.yourdomain.com." }, 400);
    if (d && d !== ws.track_domain) {
      let ok = false;
      try {
        const r = await fetch(`https://${d}/health`, { signal: AbortSignal.timeout(5e3) });
        const j = await r.json();
        ok = r.ok && j && j.ok === true && /^\d/.test(String(j.version || ""));
      } catch {
      }
      if (!ok) return json({ error: `${d} doesn't reach Mailvyo yet. Point it at Mailvyo first, then save it here.` }, 400);
    }
    f.track_domain = d || null;
  }
  if (body.click_hook_url !== void 0) {
    const u = String(body.click_hook_url || "").trim();
    if (u && !/^https:\/\/[^\s]+$/i.test(u)) return json({ error: "The click webhook must be an https:// address." }, 400);
    f.click_hook_url = u || null;
  }
  if (body.click_hook_key !== void 0 && String(body.click_hook_key).trim()) f.click_hook_key = await seal(env, String(body.click_hook_key).trim().slice(0, 200));
  if (body.followup_subject !== void 0) f.followup_subject = String(body.followup_subject || "").trim().slice(0, 200) || null;
  if (body.followup_body !== void 0) f.followup_body = String(body.followup_body || "").slice(0, 4e3).trim() || null;
  const keys2 = Object.keys(f);
  if (!keys2.length) return json({ ok: true });
  const domainChanged = f.from_email !== void 0 && f.from_email.split("@")[1] !== String(ws.from_email || "").split("@")[1];
  await env.DB.prepare(`UPDATE workspaces SET ${keys2.map((k) => k + " = ?").join(", ")}${domainChanged ? ", domain_status = NULL, domain_records = NULL, domain_checked = NULL" : ""} WHERE id = ?`).bind(...keys2.map((k) => f[k]), ws.id).run();
  if (domainChanged && ws.resend_key) {
    const fresh = await loadWs(env, ws.id);
    const d = await checkDomain(env, fresh);
    return json({ ok: true, domain: d });
  }
  return json({ ok: true });
}
var HOOK_EVENTS = ["email.delivered", "email.bounced", "email.complained", "email.failed", "email.suppressed", "email.delivery_delayed"];
var HOOK_EVENTS_MIN = ["email.delivered", "email.bounced", "email.complained"];
async function connectResend(env, ws, body) {
  const key = String(body.key || "").trim();
  if (!/^re_[A-Za-z0-9_]{10,}$/.test(key)) return json({ error: "That doesn't look like a Resend API key. It starts with re_." }, 400);
  const test = await resend(env, key, "GET", "/domains");
  if (!test.ok) {
    if (test.status === 401 && /restricted|permission|sending/i.test(resendErr(test))) return json({ error: "This key can only send. In Resend, create a key with Full access so Mailvyo can check your domain and add its webhook." }, 400);
    return json({ error: "Resend didn't accept this key: " + resendErr(test) }, 400);
  }
  const sealed = await seal(env, key);
  await env.DB.prepare("UPDATE workspaces SET resend_key = ?, resend_ok = 1, resend_note = NULL WHERE id = ?").bind(sealed, ws.id).run();
  if (ws.hook_id) await resend(env, key, "DELETE", `/webhooks/${ws.hook_id}`);
  const endpoint = `${base(env)}/hook/${ws.id}`;
  let hook2 = await resend(env, key, "POST", "/webhooks", { endpoint, events: HOOK_EVENTS });
  if (!hook2.ok && hook2.status === 422) hook2 = await resend(env, key, "POST", "/webhooks", { endpoint, events: HOOK_EVENTS_MIN });
  let hookNote = null;
  if (hook2.ok && hook2.data && hook2.data.signing_secret) {
    await env.DB.prepare("UPDATE workspaces SET hook_id = ?, hook_secret = ? WHERE id = ?").bind(hook2.data.id || null, await seal(env, hook2.data.signing_secret), ws.id).run();
  } else {
    hookNote = "Mailvyo couldn't add its webhook to your Resend account (" + resendErr(hook2) + "). Bounces and spam complaints won't be tracked until you add it by hand.";
    await env.DB.prepare("UPDATE workspaces SET resend_note = ? WHERE id = ?").bind(hookNote, ws.id).run();
  }
  await log(env, ws.id, "resend_connected", null, hookNote);
  const fresh = await loadWs(env, ws.id);
  const domain = fresh.from_email ? await checkDomain(env, fresh) : null;
  return json({ ok: true, hook: !hookNote, hook_note: hookNote, domain });
}
async function saveHookSecret(env, ws, body) {
  const s = String(body.secret || "").trim();
  if (!/^whsec_[A-Za-z0-9+/=]{10,}$/.test(s)) return json({ error: "The signing secret starts with whsec_." }, 400);
  await env.DB.prepare("UPDATE workspaces SET hook_secret = ?, resend_note = NULL WHERE id = ?").bind(await seal(env, s), ws.id).run();
  return json({ ok: true });
}
async function wsKey(env, ws) {
  return unseal(env, ws.resend_key);
}
async function checkDomain(env, ws) {
  const key = await wsKey(env, ws);
  if (!key) return { error: "Connect Resend first." };
  if (!ws.from_email) return { error: "Set the From address first." };
  const name = String(ws.from_email).split("@")[1].toLowerCase();
  const fail = async (msg) => {
    await env.DB.prepare("UPDATE workspaces SET domain_status = ?, domain_checked = ? WHERE id = ?").bind("error: " + String(msg).slice(0, 200), now(), ws.id).run();
    return { error: msg };
  };
  const list = await resend(env, key, "GET", "/domains");
  if (!list.ok) return fail("Resend: " + resendErr(list));
  let dom = (list.data && list.data.data || []).find((d) => String(d.name).toLowerCase() === name);
  if (!dom) {
    const made = await resend(env, key, "POST", "/domains", { name });
    if (!made.ok) return fail(`Could not add ${name} to Resend: ` + resendErr(made));
    dom = made.data;
  }
  if (dom.status !== "verified") await resend(env, key, "POST", `/domains/${dom.id}/verify`);
  const full = await resend(env, key, "GET", `/domains/${dom.id}`);
  if (full.ok && full.data) dom = full.data;
  const recs = (dom.records || []).map((r) => ({ record: r.record, type: r.type, name: r.name, value: r.value, priority: r.priority, status: r.status }));
  await env.DB.prepare("UPDATE workspaces SET domain_status = ?, domain_records = ?, domain_checked = ? WHERE id = ?").bind(String(dom.status || "unknown"), JSON.stringify(recs), now(), ws.id).run();
  return { ok: true, domain: name, status: dom.status, records: recs };
}
var tokens = {};
function cleanShop(s) {
  let d = String(s || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (d && !d.includes(".")) d += ".myshopify.com";
  return /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(d) ? d : null;
}
async function adminToken(env, ws, fresh) {
  if (ws.shop_token && !ws.shop_secret) return unseal(env, ws.shop_token);
  const c = tokens[ws.id];
  if (!fresh && c && c.exp > Date.now() + 6e4) return c.token;
  const id = await unseal(env, ws.shop_client_id);
  const secret = await unseal(env, ws.shop_secret);
  if (!id || !secret) throw Object.assign(new Error("Shopify is not connected."), { access: true });
  const r = await fetch(`https://${ws.shop_domain}/admin/oauth/access_token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: id, client_secret: secret, grant_type: "client_credentials" })
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) {
    const msg = d.error_description || d.error || d.errors || `status ${r.status}`;
    throw Object.assign(new Error("Shopify would not give an access token: " + String(typeof msg === "string" ? msg : JSON.stringify(msg)).slice(0, 200) + ". Check the client ID and secret, and that the app is installed on this store."), { access: true });
  }
  tokens[ws.id] = { token: d.access_token, exp: Date.now() + Math.max(60, (d.expires_in || 86400) - 300) * 1e3 };
  return d.access_token;
}
var JOURNEY = "customerJourneySummary { firstVisit { landingPage utmParameters { source campaign } } lastVisit { landingPage utmParameters { source campaign } } }";
async function shopGql(env, ws, query, variables) {
  // if Shopify ever rejects the visit fields or the image/variant fields, retry without them so reading never stops
  try { return await shopGqlRaw(env, ws, query, variables); }
  catch (e) {
    if (e.access) throw e;
    let q2 = null;
    if (query.indexOf(JOURNEY) >= 0) q2 = query.split(JOURNEY).join("");
    else if (query.indexOf(SHOP_LI) >= 0) q2 = query.split(SHOP_LI).join("title quantity");
    if (!q2) throw e;
    console.error("fields rejected, retrying simpler:", e.message);
    return shopGql(env, ws, q2, variables);
  }
}
async function shopGqlRaw(env, ws, query, variables) {
  const token = await adminToken(env, ws);
  const r = await fetch(`https://${ws.shop_domain}/admin/api/${SHOPIFY_API}/graphql.json`, {
    method: "POST",
    headers: { "X-Shopify-Access-Token": token, "content-type": "application/json" },
    body: JSON.stringify({ query, variables: variables || {} })
  });
  if (r.status === 401) {
    delete tokens[ws.id];
    throw Object.assign(new Error("Shopify said the access token is not valid."), { access: true });
  }
  const d = await r.json().catch(() => ({}));
  const errs = d.errors ? Array.isArray(d.errors) ? d.errors.map((e) => e.message || String(e)).join("; ") : String(d.errors) : "";
  if (errs) throw Object.assign(new Error(errs.slice(0, 400)), { access: /access denied|scope|permission/i.test(errs) });
  if (!d.data) throw new Error("Shopify answered " + r.status);
  return d.data;
}
var NEEDED_SCOPES = ["read_customers", "read_orders"];
async function connectShopify(env, ws, body) {
  const shop = cleanShop(body.shop_domain);
  if (!shop) return json({ error: "Enter your store's myshopify.com address, like your-store.myshopify.com." }, 400);
  const id = String(body.client_id || "").trim();
  const secret = String(body.client_secret || "").trim();
  const token = String(body.access_token || "").trim();
  if (!token && (!id || !secret)) return json({ error: "Paste the app's Client ID and Client secret." }, 400);
  const trial = {
    ...ws,
    id: ws.id + ":check",
    shop_domain: shop,
    shop_client_id: id ? await seal(env, id) : null,
    shop_secret: secret ? await seal(env, secret) : null,
    shop_token: token ? await seal(env, token) : null
  };
  let info;
  try {
    info = await shopGql(env, trial, "{ shop { name contactEmail primaryDomain { url } billingAddress { address1 address2 city provinceCode zip countryCodeV2 } } currentAppInstallation { accessScopes { handle } } }");
  } catch (e) {
    return json({ error: e.message }, 400);
  }
  const have = (info.currentAppInstallation && info.currentAppInstallation.accessScopes || []).map((s) => s.handle);
  const missing = NEEDED_SCOPES.filter((s) => !have.includes(s) && !have.includes(s.replace("read_", "write_")));
  if (missing.length) return json({ error: `The app is missing access: ${missing.join(", ")}. Add it in the app's settings in Shopify, release a new version, and try again.` }, 400);
  const a = info.shop.billingAddress || {};
  const addr = [a.address1, a.address2, a.city, [a.provinceCode, a.zip].filter(Boolean).join(" ")].filter(Boolean).join(", ");
  const site = info.shop.primaryDomain && info.shop.primaryDomain.url || null;
  await env.DB.prepare(`UPDATE workspaces SET shop_domain = ?, shop_client_id = ?, shop_secret = ?, shop_token = ?, shopify_ok = 1, shopify_note = NULL,
      site = COALESCE(site, ?), address = COALESCE(address, ?), reply_to = COALESCE(reply_to, ?), shop_info_at = ?, last_poll = NULL,
      orders_cursor = CASE WHEN shop_domain = ? THEN orders_cursor ELSE NULL END, customers_cursor = CASE WHEN shop_domain = ? THEN customers_cursor ELSE NULL END WHERE id = ?`).bind(shop, trial.shop_client_id, trial.shop_secret, trial.shop_token, site, addr || null, info.shop.contactEmail || null, now(), shop, shop, ws.id).run();
  delete tokens[ws.id];
  await log(env, ws.id, "shopify_connected", null, shop);
  return json({ ok: true, shop: info.shop.name, scopes: have });
}
async function disconnectShopify(env, ws) {
  await env.DB.batch([
    env.DB.prepare("UPDATE workspaces SET shop_client_id = NULL, shop_secret = NULL, shop_token = NULL, shopify_ok = 0, shopify_note = 'Disconnected' WHERE id = ?").bind(ws.id),
    env.DB.prepare("UPDATE flows SET enabled = 0 WHERE ws = ?").bind(ws.id)
  ]);
  delete tokens[ws.id];
  await log(env, ws.id, "shopify_disconnected", null, ws.shop_domain);
  return json({ ok: true });
}
async function listLog(env, ws) {
  return rows(env.DB.prepare("SELECT ts, type, email, detail FROM log WHERE ws = ? ORDER BY id DESC LIMIT 60").bind(ws.id));
}

// src/auth.js
var COOKIE = "mv";
var SESSION_DAYS = 30;
function cookieOf(request) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)mv=([A-Za-z0-9_-]{20,})/);
  return m ? m[1] : null;
}
async function getSession(request, env) {
  const raw = cookieOf(request);
  if (!raw) return null;
  const s = await env.DB.prepare("SELECT s.*, a.email, a.name FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.id = ?").bind(await sha256(raw)).first();
  if (!s || Date.parse(s.expires_at) < Date.now()) return null;
  return s;
}
function setCookie(raw, maxAge) {
  return `${COOKIE}=${raw}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function startSession(env, accountId, ws) {
  const raw = randomId(32);
  const exp = new Date(Date.now() + SESSION_DAYS * 864e5).toISOString();
  await env.DB.prepare("INSERT INTO sessions (id, account_id, ws, created_at, expires_at) VALUES (?, ?, ?, ?, ?)").bind(await sha256(raw), accountId, ws || null, now(), exp).run();
  await env.DB.prepare("UPDATE accounts SET last_login = ? WHERE id = ?").bind(now(), accountId).run();
  return setCookie(raw, SESSION_DAYS * 86400);
}
async function tooManyTries(env, email) {
  const since = new Date(Date.now() - 15 * 6e4).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM log WHERE type = 'login_failed' AND email = ? AND ts > ?").bind(email, since).first();
  return r.n >= 8;
}
async function signup(request, env, body) {
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const name = String(body.name || "").trim().slice(0, 100);
  const storeName = String(body.store_name || "").trim().slice(0, 100);
  if (!EMAIL_RE.test(email)) return json({ error: "Enter a valid email address." }, 400);
  if (password.length < 10) return json({ error: "Use a password of at least 10 characters." }, 400);
  if (!storeName) return json({ error: "Enter the name of your store or brand." }, 400);
  const count = (await env.DB.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n;
  let invite = null;
  if (selfHosted(env)) {
    if (count > 0 && env.ALLOW_SIGNUP !== "1") return json({ error: "Sign-up is closed on this Mailvyo. Ask its owner for an account." }, 403);
    const owner = String(env.OWNER_EMAIL || "").trim().toLowerCase();
    if (count === 0 && owner && owner !== email) return json({ error: "This Mailvyo is waiting for its owner. Sign up with the email set in OWNER_EMAIL." }, 403);
  } else if (env.INVITE_ONLY === "1") {
    const code = String(body.invite || "").trim().toUpperCase();
    invite = code ? await env.DB.prepare("SELECT * FROM invites WHERE code = ?").bind(code).first() : null;
    if (!invite || invite.used_at) return json({ error: "Mailvyo is invite-only for now. Enter the invite code from your email, or join the waitlist." }, 403);
    if (invite.email && invite.email.toLowerCase() !== email) return json({ error: "This invite is for a different email address." }, 403);
  }
  const exists = await env.DB.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first();
  if (exists) return json({ error: "There is already an account for this email. Log in instead." }, 409);
  const { hash, salt } = await hashPassword(password);
  const r = await env.DB.prepare("INSERT INTO accounts (email, name, pass_hash, pass_salt, created_at) VALUES (?, ?, ?, ?, ?)").bind(email, name || null, hash, salt, now()).run();
  const accountId = r.meta.last_row_id;
  if (invite) await env.DB.prepare("UPDATE invites SET used_by = ?, used_at = ? WHERE code = ?").bind(accountId, now(), invite.code).run();
  const ws = await createWorkspace(env, accountId, { name: storeName, site: body.site, from_name: storeName, reply_to: email });
  await log(env, ws.id, "signup", email, storeName);
  return json({ ok: true, ws: ws.id }, 200, { "set-cookie": await startSession(env, accountId, ws.id) });
}
async function login(request, env, body) {
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!email || !password) return json({ error: "Enter your email and password." }, 400);
  if (await tooManyTries(env, email)) return json({ error: "Too many tries. Wait 15 minutes, or reset your password." }, 429);
  const a = await env.DB.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first();
  const check = await hashPassword(password, a ? a.pass_salt : void 0);
  if (!a || !safeEqual(check.hash, a.pass_hash)) {
    await log(env, null, "login_failed", email, null);
    return json({ error: "That email and password don't match." }, 401);
  }
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(a.id).first();
  return json({ ok: true }, 200, { "set-cookie": await startSession(env, a.id, ws && ws.id) });
}
async function logout(request, env) {
  const raw = cookieOf(request);
  if (raw) await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(await sha256(raw)).run();
  return json({ ok: true }, 200, { "set-cookie": setCookie("x", 0) });
}
async function systemEmail(env, to, subject, bodyHtml) {
  if (!env.SYSTEM_RESEND_KEY || !env.SYSTEM_FROM) return false;
  const r = await resend(env, env.SYSTEM_RESEND_KEY, "POST", "/emails", {
    from: env.SYSTEM_FROM,
    to: [to],
    subject,
    html: `<div style="font:16px/1.6 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#14233a;max-width:520px">${bodyHtml}<p style="color:#4c5566;font-size:13px;margin-top:28px">Mailvyo</p></div>`
  });
  return r.ok;
}
async function forgot(request, env, body) {
  const email = String(body.email || "").trim().toLowerCase();
  const a = EMAIL_RE.test(email) ? await env.DB.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first() : null;
  if (a && !await tooManyTries(env, email)) {
    const code = randomId(24);
    await env.DB.prepare("INSERT INTO resets (id, account_id, expires_at) VALUES (?, ?, ?)").bind(await sha256(code), a.id, new Date(Date.now() + 36e5).toISOString()).run();
    const link = `${base(env)}/reset?code=${code}`;
    const sent = await systemEmail(env, email, "Reset your Mailvyo password", `<p>Someone asked to reset the password for your Mailvyo account. If that was you, choose a new password here:</p><p><a href="${esc(link)}" style="color:#e2401c;font-weight:600">Choose a new password</a></p><p>The link works for one hour. If you didn't ask for this, ignore this email.</p>`);
    await log(env, null, sent ? "reset_sent" : "reset_unsent", email, sent ? null : "no system email configured");
  }
  if (email) await log(env, null, "login_failed", email, "reset request");
  return json({ ok: true });
}
async function reset(request, env, body) {
  const code = String(body.code || "");
  const password = String(body.password || "");
  if (password.length < 10) return json({ error: "Use a password of at least 10 characters." }, 400);
  const r = code ? await env.DB.prepare("SELECT * FROM resets WHERE id = ?").bind(await sha256(code)).first() : null;
  if (!r || r.used_at || Date.parse(r.expires_at) < Date.now()) return json({ error: "This reset link has expired. Ask for a new one." }, 400);
  const { hash, salt } = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare("UPDATE accounts SET pass_hash = ?, pass_salt = ? WHERE id = ?").bind(hash, salt, r.account_id),
    env.DB.prepare("UPDATE resets SET used_at = ? WHERE id = ?").bind(now(), r.id),
    env.DB.prepare("DELETE FROM sessions WHERE account_id = ?").bind(r.account_id)
  ]);
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(r.account_id).first();
  return json({ ok: true }, 200, { "set-cookie": await startSession(env, r.account_id, ws && ws.id) });
}
async function me(env, session) {
  const list = await rows(env.DB.prepare("SELECT w.id, w.name, w.plan, w.shopify_ok, w.domain_status, w.shop_domain, (SELECT COUNT(*) FROM flows f WHERE f.ws = w.id AND f.enabled = 1) AS flows_on, (SELECT COUNT(*) FROM flows f WHERE f.ws = w.id) AS flows FROM workspaces w WHERE w.account_id = ? ORDER BY w.created_at").bind(session.account_id));
  return { email: session.email, name: session.name, ws: session.ws, workspaces: list, self_hosted: selfHosted(env), owner: isOwner(env, session) };
}
async function switchWorkspace(env, session, id) {
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE id = ? AND account_id = ?").bind(String(id || ""), session.account_id).first();
  if (!ws) return json({ error: "Unknown workspace" }, 404);
  await env.DB.prepare("UPDATE sessions SET ws = ? WHERE id = ?").bind(ws.id, session.id).run();
  return json({ ok: true });
}
async function changePassword(env, session, body) {
  const a = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(session.account_id).first();
  const check = await hashPassword(String(body.current || ""), a.pass_salt);
  if (!safeEqual(check.hash, a.pass_hash)) return json({ error: "Your current password is not right." }, 400);
  if (String(body.password || "").length < 10) return json({ error: "Use a new password of at least 10 characters." }, 400);
  const { hash, salt } = await hashPassword(String(body.password));
  await env.DB.batch([
    env.DB.prepare("UPDATE accounts SET pass_hash = ?, pass_salt = ? WHERE id = ?").bind(hash, salt, a.id),
    env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND id != ?").bind(a.id, session.id)
  ]);
  return json({ ok: true });
}

// src/mail.js
function hostOf(site) {
  try {
    return new URL(site).hostname.replace(/^www\./, "");
  } catch {
    return site || "";
  }
}
function lineItems(items) {
  if (!items || !items.length) return "";
  return `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:8px 0 4px;">${items.map((i) => `<tr><td style="padding:8px 0;border-bottom:1px solid #e6e0d6;">${esc(i.title)}</td><td style="padding:8px 0;border-bottom:1px solid #e6e0d6;text-align:right;white-space:nowrap;color:#5b5664;">x ${+i.quantity || 1}</td></tr>`).join("")}</table>`;
}
// Product rows (<tr>) in the store's designed cart style, for {{cart_rows}} / {{order_rows}} inside a table body (same as the old newsletter tool).
var SHOP_LI = "title quantity variantTitle image { url }";
function shopItemOf(x) {
  const v = x.variantTitle && x.variantTitle !== "Default Title" ? String(x.variantTitle) : "";
  let img = x.image && x.image.url ? String(x.image.url) : "";
  if (img) img += (img.indexOf("?") < 0 ? "?" : "&") + "width=128";
  return { title: x.title, quantity: x.quantity, variant: v || void 0, image: img || void 0 };
}
function itemRows(items) {
  if (!items || !items.length) return "";
  return items.map((i) => {
    const thumb = i.image && /^https:\/\//i.test(i.image) ? `<td class="thumb-cell" valign="middle" width="64" style="width:64px;padding-right:16px;"><img class="thumb" src="${esc(i.image)}" width="64" alt="" style="display:block;width:64px;max-width:100%;height:auto;"></td>` : "";
    const spec = i.variant ? `<p class="item-spec" style="margin:3px 0 0;font:15px/21px Arial,Helvetica,sans-serif;color:#4d6170;">${esc(i.variant)}</p>` : "";
    return `<tr><td valign="middle" style="padding:14px 8px 14px 0;border-bottom:1px solid #d7e0e5;"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr>${thumb}<td valign="middle" style="overflow-wrap:anywhere;word-wrap:break-word;"><p class="item-name" style="margin:0;font:700 18px/24px Arial,Helvetica,sans-serif;color:#132d47;">${esc(i.title)}</p>${spec}</td></tr></table></td><td valign="middle" align="right" style="text-align:right;padding:14px 0;border-bottom:1px solid #d7e0e5;font:700 18px/24px Arial,Helvetica,sans-serif;color:#173651;">${+i.quantity || 1}</td></tr>`;
  }).join("");
}
function varsFor(ws, contact, ev) {
  const data = ev && ev.data ? typeof ev.data === "string" ? JSON.parse(ev.data) : ev.data : {};
  const items = lineItems(data.items || []);
  const site = ws.site || "";
  return {
    first_name: esc(firstName(contact && contact.first_name) || "there"),
    store_name: esc(ws.name),
    shop_url: site,
    accent: ws.accent || "#14233a",
    checkout_url: data.url || site,
    cart_items: ev && ev.type === "checkout" ? items : "",
    cart_total: ev && ev.amount != null ? money(ev.amount, data.currency) : "",
    order_name: esc(data.name || ""),
    order_items: ev && ev.type === "order" ? items : "",
    cart_rows: ev && ev.type === "checkout" ? itemRows(data.items || []) : "",
    order_rows: ev && ev.type === "order" ? itemRows(data.items || []) : "",
    unsubscribe_url: "%%U%%"
  };
}
function fill(text, vars) {
  return String(text || "").replace(/\{\{\s*([a-z_]+)\s*\}\}/gi, (m, k) => vars[k.toLowerCase()] !== void 0 ? vars[k.toLowerCase()] : m);
}
var plainSubject = (s) => String(s || "").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s+/g, " ").trim();
async function linkIndex(env, owner, filled) {
  const urls = extractLinks(filled);
  const have = await rows(env.DB.prepare("SELECT idx, url FROM links WHERE owner = ?").bind(owner));
  const map = new Map(have.map((r) => [r.url, r.idx]));
  let next = have.reduce((m, r) => Math.max(m, r.idx + 1), 0);
  const add = [];
  for (const u of urls) if (!map.has(u)) {
    map.set(u, next);
    add.push(env.DB.prepare("INSERT OR IGNORE INTO links (owner, idx, url) VALUES (?, ?, ?)").bind(owner, next, u));
    next++;
  }
  if (add.length) await env.DB.batch(add);
  return map;
}
function rewriteLinks(env, ws, h, index) {
  const b = trackBase(env, ws);
  return h.replace(/href\s*=\s*(["'])(https?:\/\/[^"']+)\1/gi, (all, q, u) => {
    const idx = index.get(u.replace(/&amp;/g, "&"));
    return idx === void 0 ? all : `href=${q}${b}/c/%%T%%/${idx}${q}`;
  });
}
function footer(env, ws, why, hasOwnUnsub) {
  const b = trackBase(env, ws);
  return `${esc(ws.company || ws.name)}${ws.address ? " &middot; " + esc(ws.address) : ""}<br>${esc(why)}${hasOwnUnsub ? "" : ` <a href="${b}/u/%%T%%" style="color:#8a8590;text-decoration:underline;">Unsubscribe</a>`}`;
}
function render(env, ws, { subject, preheader, body, kind }, index) {
  const b = trackBase(env, ws);
  const host = hostOf(ws.site);
  const why = kind === "campaign" ? `You are getting this because you signed up at ${host || ws.name}.` : `You are getting this because of your account or order at ${host || ws.name}.`;
  const pixel = `<img src="${b}/o/%%T%%.gif" width="1" height="1" alt="" style="display:block;border:0;width:1px;height:1px;">`;
  const pre = preheader ? `<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">${esc(preheader)}&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;</div>` : "";
  let h = rewriteLinks(env, ws, body, index);
  const ownUnsub = /%%U%%/.test(h);
  h = h.split("%%U%%").join(`${b}/u/%%T%%`);
  if (/<html[\s>]/i.test(h)) {
    // a fully designed automation email with its own unsubscribe link goes out as designed: only the open pixel is added
    if (kind !== "campaign" && ownUnsub) return /<\/body>/i.test(h) ? h.replace(/<\/body>/i, pixel + "</body>") : h + pixel;
    const foot = `<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td style="padding:18px 16px 24px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#8a8590;text-align:center;">${footer(env, ws, why, ownUnsub)}</td></tr></table>${pixel}`;
    if (/<body[^>]*>/i.test(h)) h = h.replace(/<body([^>]*)>/i, `<body$1>${pre}`);
    return /<\/body>/i.test(h) ? h.replace(/<\/body>/i, foot + "</body>") : h + foot;
  }
  const accent = ws.accent || "#14233a";
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(subject || "")}</title></head>
<body style="margin:0;padding:0;background:#f4f1ec;">${pre}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f1ec;"><tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:10px;overflow:hidden;border:1px solid #e6e0d6;">
<tr><td style="background:${accent};padding:18px 28px;font-family:Georgia,'Iowan Old Style',serif;font-size:21px;font-weight:bold;color:#ffffff;">${ws.site ? `<a href="${b}/c/%%T%%/h" style="color:#ffffff;text-decoration:none;">${esc(ws.name)}</a>` : esc(ws.name)}</td></tr>
<tr><td style="padding:28px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:16px;line-height:1.6;color:#1f1d24;">${h}
<p style="margin:28px 0 0;">The ${esc(ws.name)} team</p></td></tr></table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;"><tr><td style="padding:18px 16px 6px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#8a8590;text-align:center;">
${footer(env, ws, why, ownUnsub)}</td></tr></table>
</td></tr></table>${pixel}</body></html>`;
}
function message(env, ws, to, subject, htmlWithToken, token, tags, test) {
  return {
    from: fromLine(ws.from_name || ws.name, ws.from_email),
    to: [to],
    subject: (test ? "[TEST] " : "") + subject,
    reply_to: ws.reply_to || void 0,
    html: htmlWithToken,
    text: toText(htmlWithToken),
    headers: { "List-Unsubscribe": `<${trackBase(env, ws)}/u/${token}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
    tags
  };
}
var previewHtml = (h) => h.split("%%T%%").join("preview").replace(/<img src="[^"]*\/o\/preview\.gif"[^>]*>/, "");
function readiness(ws) {
  const miss = [];
  if (!ws.resend_key) miss.push("Connect your Resend account.");
  if (!ws.from_email) miss.push("Set the From address.");
  else if (ws.domain_status !== "verified") miss.push(`Verify ${String(ws.from_email).split("@")[1]} in Resend.`);
  if (!ws.address || ws.address.length < 10) miss.push("Add your postal address. Every marketing email must show it.");
  return miss;
}

// src/flows.js
var GAP_MS = 16 * 36e5;
var ATTR_MS = 5 * 864e5;
var WINBACK_DAYS = 90;
var flowOf = (env, ws, kind) => env.DB.prepare("SELECT * FROM flows WHERE ws = ? AND kind = ?").bind(ws, kind).first();
async function enroll(env, flow, contact, ev, triggerAt) {
  if (!flow || !flow.enabled || !contact) return false;
  const first = await env.DB.prepare("SELECT delay_hours FROM steps WHERE flow_id = ? AND pos = 0").bind(flow.id).first();
  const at = new Date(Date.parse(triggerAt || now()) + (first && first.delay_hours || 0) * 36e5).toISOString();
  const ts = now();
  const r = await env.DB.prepare("INSERT OR IGNORE INTO enrollments (flow_id, ws, contact_id, event_id, status, next_pos, next_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'active', 0, ?, ?, ?)").bind(flow.id, flow.ws, contact.id, ev.id, at, ts, ts).run();
  return !!(r.meta && r.meta.changes);
}
async function exitFlows(env, ws, contactId, kinds, reason) {
  await env.DB.prepare(`UPDATE enrollments SET status = 'exited', exit_reason = ?1, updated_at = ?2 WHERE status = 'active' AND contact_id = ?3 AND flow_id IN (SELECT id FROM flows WHERE ws = ?4 AND kind IN (${kinds.map((k) => `'${k}'`).join(",")}))`).bind(reason, now(), contactId, ws).run();
}
function warmupCap(ws) {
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
async function sendStep(env, key, ws, flow, step, contact, ev, enr, testTo) {
  const vars = varsFor(ws, contact, ev);
  const body = fill(step.html, vars);
  const subject = plainSubject(fill(step.subject, vars));
  const to = testTo || contact.email;
  const ins = await env.DB.prepare("INSERT INTO sends (ws, kind, flow_id, step_id, enrollment_id, contact_id, email, status, test) VALUES (?, 'flow', ?, ?, ?, ?, ?, 'sending', ?)").bind(ws.id, flow.id, step.id, enr ? enr.id : null, testTo ? null : contact && contact.id || null, to, testTo ? 1 : 0).run();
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
async function runFlows(env, ws, budgetMs, maxSends) {
  const t0 = Date.now();
  if (ws.paused || !billing(env, ws).can_send || readiness(ws).length) return { sent: 0, idle: true };
  const key = await wsKey(env, ws);
  if (!key) return { sent: 0, idle: true };
  const today = (await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE ws = ? AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, dayStart()).first()).n;
  let left = warmupCap(ws) - today;
  if (left <= 0) return { sent: 0, capped: true };
  const due = await rows(env.DB.prepare(`SELECT e.* FROM enrollments e JOIN flows f ON f.id = e.flow_id JOIN contacts c ON c.id = e.contact_id
      WHERE e.ws = ?1 AND e.status = 'active' AND e.next_at <= ?2 AND f.enabled = 1
      ORDER BY CASE f.kind WHEN 'abandoned' THEN 1 WHEN 'post_purchase' THEN 2 WHEN 'welcome' THEN 3 ELSE 4 END, c.orders_count DESC, c.total_spent DESC, e.next_at LIMIT ?3`).bind(ws.id, now(), Math.min(left, maxSends || 40)));
  let sent = 0;
  for (const enr of due) {
    if (Date.now() - t0 > budgetMs || left <= 0) break;
    const flow = await env.DB.prepare("SELECT * FROM flows WHERE id = ?").bind(enr.flow_id).first();
    const contact = await env.DB.prepare("SELECT * FROM contacts WHERE id = ?").bind(enr.contact_id).first();
    const ev = await env.DB.prepare("SELECT * FROM events WHERE id = ?").bind(enr.event_id).first();
    const steps = await rows(env.DB.prepare("SELECT * FROM steps WHERE flow_id = ? AND pos >= ? ORDER BY pos").bind(flow.id, enr.next_pos));
    const step = steps.find((s) => s.enabled && s.subject && s.html);
    if (!step) {
      await env.DB.prepare("UPDATE enrollments SET status = 'done', updated_at = ? WHERE id = ?").bind(now(), enr.id).run();
      continue;
    }
    const end = contact && ev ? await endCheck(env, flow, contact, ev) : "person or event missing";
    if (end) {
      await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = ?, updated_at = ? WHERE id = ?").bind(end, now(), enr.id).run();
      continue;
    }
    const last = await env.DB.prepare("SELECT MAX(sent_at) AS t FROM sends WHERE contact_id = ? AND kind = 'flow' AND test = 0 AND status = 'sent'").bind(contact.id).first();
    if (last && last.t && Date.now() - Date.parse(last.t) < GAP_MS) {
      await env.DB.prepare("UPDATE enrollments SET next_at = ?, updated_at = ? WHERE id = ?").bind(new Date(Date.parse(last.t) + GAP_MS).toISOString(), now(), enr.id).run();
      continue;
    }
    const res = await sendStep(env, key, ws, flow, step, contact, ev, enr, null);
    if (!res.ok) {
      if (res.status === 429 || res.status >= 500 || !res.status) {
        await log(env, ws.id, "flow_send_retry", contact.email, `${flow.name}: ${res.error}`);
        return { sent, retry: true };
      }
      if (res.status === 401 || res.status === 403) {
        await env.DB.prepare("UPDATE workspaces SET resend_ok = 0, resend_note = ? WHERE id = ?").bind("Resend refused the key: " + res.error, ws.id).run();
        return { sent, stopped: res.error };
      }
      await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = ?, updated_at = ? WHERE id = ?").bind("send failed: " + String(res.error).slice(0, 200), now(), enr.id).run();
      continue;
    }
    sent++;
    left--;
    const next = steps.find((s) => s.pos > step.pos);
    await env.DB.prepare("UPDATE enrollments SET next_pos = ?, next_at = ?, status = ?, updated_at = ? WHERE id = ?").bind(step.pos + 1, next ? new Date(Date.now() + (next.delay_hours || 0) * 36e5).toISOString() : now(), next ? "active" : "done", now(), enr.id).run();
  }
  return { sent };
}
var STEP_STATS = `SELECT step_id, COUNT(*) AS sent, SUM(delivered_at IS NOT NULL) AS delivered, SUM(h_open_at IS NOT NULL) AS opened, SUM(h_click_at IS NOT NULL) AS clicked,
  SUM(bounced_at IS NOT NULL) AS bounced, SUM(unsub_at IS NOT NULL) AS unsubscribed FROM sends WHERE ws = ?1 AND kind = 'flow' AND test = 0 AND status = 'sent' AND sent_at >= ?2 GROUP BY step_id`;
async function apiFlows(env, ws, url) {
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
    days,
    sent_today: today,
    warmup_cap: warmupCap(ws),
    flows: flows.map((f) => ({
      ...f,
      active: active[f.id] || 0,
      orders: (rev[f.id] || {}).orders || 0,
      revenue: (rev[f.id] || {}).revenue || 0,
      steps: steps.filter((s) => s.flow_id === f.id).map((s) => ({ ...s, stats: stats[s.id] || null }))
    }))
  });
}
async function ownStep(env, ws, id) {
  return env.DB.prepare("SELECT s.*, f.kind, f.name AS flow_name FROM steps s JOIN flows f ON f.id = s.flow_id WHERE s.id = ? AND f.ws = ?").bind(id, ws.id).first();
}
async function apiStep(env, ws, id) {
  const s = await ownStep(env, ws, id);
  return s ? json({ step: s }) : json({ error: "Unknown email" }, 404);
}
async function apiSaveStep(env, ws, id, body) {
  const s = await ownStep(env, ws, id);
  if (!s) return json({ error: "Unknown email" }, 404);
  const delay = Math.max(0, Math.min(24 * 120, Number(body.delay_hours)));
  if (Number.isNaN(delay)) return json({ error: "The wait must be a number of hours." }, 400);
  const h = String(body.html || "");
  if (h.length > 2e5) return json({ error: "That email is too large." }, 400);
  if (!String(body.subject || "").trim()) return json({ error: "Write a subject line." }, 400);
  await env.DB.prepare("UPDATE steps SET subject = ?, preheader = ?, html = ?, delay_hours = ?, enabled = ?, updated_at = ? WHERE id = ?").bind(String(body.subject).slice(0, 300), String(body.preheader || "").slice(0, 300) || null, h, delay, body.enabled === false ? 0 : 1, now(), id).run();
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
async function apiPreviewStep(env, ws, id, body) {
  const s = await ownStep(env, ws, id);
  if (!s) return json({ error: "Unknown email" }, 404);
  const step = { subject: body.subject != null ? body.subject : s.subject, preheader: body.preheader != null ? body.preheader : s.preheader, html: body.html != null ? body.html : s.html };
  const { ev, contact } = await sample(env, ws, s.kind);
  const vars = varsFor(ws, contact, ev);
  const subject = plainSubject(fill(step.subject, vars));
  return json({ subject, html: previewHtml(render(env, ws, { subject, preheader: fill(step.preheader, vars), body: fill(step.html, vars), kind: "flow" }, /* @__PURE__ */ new Map())) });
}
async function apiTestStep(env, ws, id, body) {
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
async function apiToggleFlow(env, ws, id, body) {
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
      env.DB.prepare(`UPDATE workspaces SET warmup_start = COALESCE(warmup_start, ?)${flow.kind === "winback" ? ", winback_at = NULL, last_poll = NULL" : ""} WHERE id = ?`).bind(ts, ws.id)
    ]);
  } else {
    await env.DB.prepare("UPDATE flows SET enabled = 0 WHERE id = ?").bind(id).run();
  }
  await log(env, ws.id, on ? "flow_on" : "flow_off", null, flow.name);
  const b = billing(env, ws);
  return json({ ok: true, note: on && !b.can_send ? b.note : null });
}

// src/shopify.js
var POLL_MS = 5 * 6e4;
var CUST = "id firstName lastName numberOfOrders amountSpent { amount } lastOrder { createdAt } defaultEmailAddress { emailAddress marketingState marketingUpdatedAt }";
function consentOf(state) {
  const s = String(state || "").toUpperCase();
  return s === "SUBSCRIBED" ? "subscribed" : s === "UNSUBSCRIBED" ? "unsubscribed" : "not_subscribed";
}
function contactStmt(env, ws, p, email, ts) {
  return env.DB.prepare(`INSERT INTO contacts (ws, email, first_name, last_name, shopify_id, source, consent, consent_at, orders_count, total_spent, last_order_at, created_at, updated_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?12, COALESCE(?6, 'not_subscribed'), ?7, COALESCE(?8, 0), COALESCE(?9, 0), ?10, ?11, ?11)
    ON CONFLICT(ws, email) DO UPDATE SET first_name = COALESCE(excluded.first_name, first_name), last_name = COALESCE(excluded.last_name, last_name),
      shopify_id = COALESCE(excluded.shopify_id, shopify_id),
      consent = CASE WHEN ?6 IS NULL THEN consent WHEN consent = 'unsubscribed' AND ?12 = 'import' THEN consent WHEN consent = 'subscribed' AND ?6 = 'not_subscribed' AND source != 'shopify' THEN consent ELSE ?6 END,
      consent_at = COALESCE(?7, consent_at),
      orders_count = MAX(orders_count, COALESCE(?8, 0)), total_spent = MAX(total_spent, COALESCE(?9, 0)),
      last_order_at = CASE WHEN ?10 IS NOT NULL AND (last_order_at IS NULL OR ?10 > last_order_at) THEN ?10 ELSE last_order_at END, updated_at = ?11`).bind(
    ws.id,
    email,
    p.first_name || null,
    p.last_name || null,
    p.shopify_id || null,
    p.consent || null,
    p.consent_at || null,
    p.orders_count == null ? null : +p.orders_count,
    p.total_spent == null ? null : +p.total_spent,
    p.last_order_at || null,
    ts,
    p.source || "shopify"
  );
}
async function upsertContact(env, ws, p) {
  const email = String(p.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) return null;
  const ts = now();
  await contactStmt(env, ws, p, email, ts).run();
  if (p.consent === "unsubscribed") {
    await env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed in Shopify', updated_at = ?1 WHERE status = 'active' AND contact_id = (SELECT id FROM contacts WHERE ws = ?2 AND email = ?3) AND flow_id IN (SELECT id FROM flows WHERE needs_consent = 1)").bind(ts, ws.id, email).run();
  }
  return env.DB.prepare("SELECT * FROM contacts WHERE ws = ? AND email = ?").bind(ws.id, email).first();
}
async function addEvent(env, ws, contactId, type, extId, at, amount, data) {
  const r = await env.DB.prepare("INSERT OR IGNORE INTO events (ws, contact_id, type, ext_id, at, amount, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(ws.id, contactId, type, String(extId), at, amount == null ? null : +amount, data ? JSON.stringify(data) : null, now()).run();
  const ev = await env.DB.prepare("SELECT * FROM events WHERE ws = ? AND type = ? AND ext_id = ?").bind(ws.id, type, String(extId)).first();
  return { ev, fresh: !!(r.meta && r.meta.changes) };
}
async function ingestOrder(env, ws, o) {
  const c = o.customer || {};
  const de = c.defaultEmailAddress || {};
  const contact = await upsertContact(env, ws, {
    email: o.email || de.emailAddress,
    first_name: c.firstName,
    last_name: c.lastName,
    shopify_id: c.id,
    consent: de.marketingState ? consentOf(de.marketingState) : null,
    consent_at: de.marketingUpdatedAt || null,
    orders_count: c.numberOfOrders != null ? +c.numberOfOrders : null,
    total_spent: c.amountSpent ? +c.amountSpent.amount : null,
    last_order_at: o.cancelledAt ? null : o.createdAt
  });
  if (!contact) return;
  const money2 = o.totalPriceSet && o.totalPriceSet.shopMoney;
  const items = (o.lineItems && o.lineItems.nodes || []).map(shopItemOf);
  const { ev, fresh } = await addEvent(env, ws, contact.id, "order", o.id, o.createdAt, money2 ? +money2.amount : 0, { name: o.name, items, currency: money2 && money2.currencyCode });
  if (o.cancelledAt && !ev.cancelled) {
    await env.DB.batch([
      env.DB.prepare("UPDATE events SET cancelled = 1 WHERE id = ?").bind(ev.id),
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'order cancelled', updated_at = ? WHERE event_id = ? AND status = 'active'").bind(now(), ev.id)
    ]);
  }
  if (!fresh || o.cancelledAt) return;
  await exitFlows(env, ws.id, contact.id, ["abandoned", "winback"], "placed an order");
  const lo = new Date(Date.parse(o.createdAt) - ATTR_MS).toISOString();
  const hit = await env.DB.prepare("SELECT id, flow_id, campaign_id FROM sends WHERE contact_id = ?1 AND test = 0 AND ((h_click_at BETWEEN ?2 AND ?3) OR (h_open_at BETWEEN ?2 AND ?3)) ORDER BY (h_click_at IS NOT NULL) DESC, sent_at DESC LIMIT 1").bind(contact.id, lo, o.createdAt).first();
  if (hit) await env.DB.prepare("UPDATE events SET attr_send_id = ?, attr_flow_id = ?, attr_campaign_id = ? WHERE id = ?").bind(hit.id, hit.flow_id, hit.campaign_id, ev.id).run();
  else await attributeByLink(env, ws, o, ev);
  const pp = await flowOf(env, ws.id, "post_purchase");
  if (pp && pp.enabled && pp.enabled_at && o.createdAt >= pp.enabled_at) await enroll(env, pp, contact, ev, o.createdAt);
}
async function ingestCustomer(env, ws, c) {
  const de = c.defaultEmailAddress || {};
  const consent = consentOf(de.marketingState);
  const contact = await upsertContact(env, ws, {
    email: de.emailAddress,
    first_name: c.firstName,
    last_name: c.lastName,
    shopify_id: c.id,
    consent,
    consent_at: de.marketingUpdatedAt || null,
    orders_count: c.numberOfOrders != null ? +c.numberOfOrders : null,
    total_spent: c.amountSpent ? +c.amountSpent.amount : null,
    last_order_at: c.lastOrder && c.lastOrder.createdAt || null
  });
  if (!contact || consent !== "subscribed") return;
  const since = de.marketingUpdatedAt || c.createdAt;
  const { ev, fresh } = await addEvent(env, ws, contact.id, "signup", c.id + ":" + (since || ""), since || now(), null, null);
  if (!fresh) return;
  const wf = await flowOf(env, ws.id, "welcome");
  if (wf && wf.enabled && wf.enabled_at && since && since >= wf.enabled_at && !(+c.numberOfOrders > 0)) await enroll(env, wf, contact, ev, since);
}
async function ingestCheckout(env, ws, k) {
  if (k.completedAt) return;
  const c = k.customer || {};
  const de = c.defaultEmailAddress || {};
  const contact = await upsertContact(env, ws, { email: de.emailAddress, first_name: c.firstName, last_name: c.lastName, shopify_id: c.id, consent: de.marketingState ? consentOf(de.marketingState) : null });
  if (!contact || !k.abandonedCheckoutUrl) return;
  const items = (k.lineItems && k.lineItems.nodes || []).map(shopItemOf);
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
async function poll(env, ws, force) {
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
      const d = await shopGql(env, ws, `query($q: String!) { orders(first: 25, sortKey: UPDATED_AT, query: $q) { nodes { id name createdAt updatedAt cancelledAt email totalPriceSet { shopMoney { amount currencyCode } } customer { ${CUST} } lineItems(first: 10) { nodes { ${SHOP_LI} } } ${JOURNEY} } } }`, { q: `updated_at:>'${cur}'` });
      const nodes = d.orders.nodes || [];
      for (const o of nodes) {
        await ingestOrder(env, ws, o);
        report.orders++;
        if (o.updatedAt > cur) cur = o.updatedAt;
      }
      await env.DB.prepare("UPDATE workspaces SET orders_cursor = ? WHERE id = ?").bind(cur, ws.id).run();
      if (nodes.length >= 25) more = true;
    } catch (e) {
      problems.push("orders: " + e.message);
      if (!e.access) throw e;
    }
    try {
      let cur = ws.customers_cursor || "2000-01-01T00:00:00Z";
      const d = await shopGql(env, ws, `query($q: String!) { customers(first: 25, sortKey: UPDATED_AT, query: $q) { nodes { createdAt updatedAt ${CUST} } } }`, { q: `updated_at:>'${cur}'` });
      const nodes = d.customers.nodes || [];
      for (const c of nodes) {
        await ingestCustomer(env, ws, c);
        report.customers++;
        if (c.updatedAt > cur) cur = c.updatedAt;
      }
      await env.DB.prepare("UPDATE workspaces SET customers_cursor = ? WHERE id = ?").bind(cur, ws.id).run();
      if (nodes.length >= 25) more = true;
    } catch (e) {
      problems.push("customers: " + e.message);
      if (!e.access) throw e;
    }
    try {
      const since = new Date(Date.now() - 3 * 864e5).toISOString();
      const d = await shopGql(env, ws, `query($q: String!) { abandonedCheckouts(first: 30, sortKey: CREATED_AT, reverse: true, query: $q) { nodes { id createdAt updatedAt completedAt abandonedCheckoutUrl totalPriceSet { shopMoney { amount currencyCode } } customer { ${CUST} } lineItems(first: 10) { nodes { ${SHOP_LI} } } } } }`, { q: `created_at:>'${since}'` });
      for (const k of d.abandonedCheckouts.nodes || []) {
        await ingestCheckout(env, ws, k);
        report.checkouts++;
      }
    } catch (e) {
      problems.push("abandoned checkouts: " + e.message);
      if (!e.access) throw e;
    }
    if (!ws.winback_at || Date.now() - Date.parse(ws.winback_at) > 36e5) {
      report.winback = await winback(env, ws);
      await env.DB.prepare("UPDATE workspaces SET winback_at = ? WHERE id = ?").bind(now(), ws.id).run();
    }
    if (ws.resend_key && ws.from_email && ws.domain_status !== "verified" && (!ws.domain_checked || Date.now() - Date.parse(ws.domain_checked) > 36e5)) {
      try {
        report.domain = await checkDomain(env, ws);
      } catch (e) {
        report.domain = { error: String(e.message || e) };
      }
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

// src/contacts.js
var FILTERS = {
  all: "1 = 1",
  subscribed: "status = 'active' AND consent = 'subscribed'",
  customers: "orders_count > 0",
  suppressed: "status != 'active'"
};
async function listsWithCounts(env, ws) {
  return rows(env.DB.prepare(`SELECT l.id, l.name, l.created_at, COUNT(c.id) AS people, SUM(c.status = 'active' AND c.consent = 'subscribed') AS subscribed
    FROM lists l LEFT JOIN list_members m ON m.list_id = l.id LEFT JOIN contacts c ON c.id = m.contact_id WHERE l.ws = ? GROUP BY l.id ORDER BY l.name`).bind(ws.id));
}
async function apiLists(env, ws) {
  return json({ lists: (await listsWithCounts(env, ws)).map((l) => ({ ...l, subscribed: l.subscribed || 0 })) });
}
async function listByName(env, ws, name) {
  const n = String(name || "").trim().replace(/\s+/g, " ").slice(0, 80);
  if (!n) return null;
  await env.DB.prepare("INSERT OR IGNORE INTO lists (ws, name, created_at) VALUES (?, ?, ?)").bind(ws.id, n, now()).run();
  return env.DB.prepare("SELECT * FROM lists WHERE ws = ? AND name = ?").bind(ws.id, n).first();
}
async function apiListAction(env, ws, id, action, body) {
  const l = await env.DB.prepare("SELECT * FROM lists WHERE id = ? AND ws = ?").bind(id, ws.id).first();
  if (!l) return json({ error: "Unknown list" }, 404);
  if (action === "rename") {
    const n = String(body.name || "").trim().replace(/\s+/g, " ").slice(0, 80);
    if (!n) return json({ error: "Enter a name." }, 400);
    try {
      await env.DB.prepare("UPDATE lists SET name = ? WHERE id = ?").bind(n, id).run();
    } catch {
      return json({ error: "There is already a list with that name." }, 400);
    }
  } else if (action === "delete") {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM list_members WHERE list_id = ?").bind(id),
      env.DB.prepare("DELETE FROM lists WHERE id = ?").bind(id),
      env.DB.prepare("UPDATE campaigns SET list_id = NULL WHERE list_id = ? AND status IN ('draft', 'scheduled')").bind(id)
    ]);
  } else return json({ error: "Unknown action" }, 400);
  await log(env, ws.id, "list_" + action, null, l.name);
  return json({ ok: true });
}
async function apiContacts(env, ws, url) {
  const f = FILTERS[url.searchParams.get("filter")] ? url.searchParams.get("filter") : "all";
  const q = String(url.searchParams.get("q") || "").trim().toLowerCase().slice(0, 100);
  const before = parseInt(url.searchParams.get("before") || "0", 10) || 0;
  const listId = parseInt(url.searchParams.get("list") || "0", 10) || 0;
  const params = [ws.id];
  let where = `ws = ?1 AND ${FILTERS[f]}`;
  if (listId) {
    params.push(listId);
    where += ` AND id IN (SELECT contact_id FROM list_members WHERE list_id = ?${params.length})`;
  }
  if (q) {
    params.push("%" + q.replace(/[%_]/g, "") + "%");
    where += ` AND (email LIKE ?${params.length} OR lower(COALESCE(first_name, '') || ' ' || COALESCE(last_name, '')) LIKE ?${params.length})`;
  }
  if (before) {
    params.push(before);
    where += ` AND id < ?${params.length}`;
  }
  const list = await rows(env.DB.prepare(`SELECT id, email, first_name, last_name, source, consent, status, reason, orders_count, total_spent, last_order_at, last_open_at, created_at FROM contacts WHERE ${where} ORDER BY id DESC LIMIT 50`).bind(...params));
  const counts = await env.DB.prepare(`SELECT COUNT(*) AS all_, SUM(status = 'active' AND consent = 'subscribed') AS subscribed, SUM(orders_count > 0) AS customers, SUM(status != 'active') AS suppressed FROM contacts WHERE ws = ?1${listId ? " AND id IN (SELECT contact_id FROM list_members WHERE list_id = ?2)" : ""}`).bind(...listId ? [ws.id, listId] : [ws.id]).first();
  return json({ contacts: list, more: list.length === 50, counts: { all: counts.all_ || 0, subscribed: counts.subscribed || 0, customers: counts.customers || 0, suppressed: counts.suppressed || 0 } });
}
function parseCsv(text) {
  const nl = text.indexOf("\n");
  const firstLine = nl < 0 ? text : text.slice(0, nl);
  const sep = (firstLine.match(/;/g) || []).length > (firstLine.match(/,/g) || []).length ? ";" : firstLine.includes("	") && !firstLine.includes(",") ? "	" : ",";
  const out = [];
  let row = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === sep) {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell);
      out.push(row);
      row = [];
      cell = "";
    } else cell += ch;
  }
  if (cell || row.length) {
    row.push(cell);
    out.push(row);
  }
  return out.filter((r) => r.some((c) => c.trim()));
}
async function apiImport(env, ws, body) {
  if (body.confirm !== true) return json({ error: "Confirm that everyone on this list said yes to getting your emails." }, 400);
  const text = String(body.csv || "");
  if (text.length > 5e6) return json({ error: "That file is too large. Split it into files under 5 MB." }, 400);
  const table = parseCsv(text);
  if (!table.length) return json({ error: "The file is empty." }, 400);
  const head = table[0].map((h) => h.trim().toLowerCase().replace(/[^a-z]/g, ""));
  let ei = head.findIndex((h) => h === "email" || h === "emailaddress" || h === "mail");
  let start = 1;
  if (ei < 0) {
    if (EMAIL_RE.test((table[0][0] || "").trim())) {
      ei = 0;
      start = 0;
    } else return json({ error: "The first row needs a column called email." }, 400);
  }
  const fi = head.findIndex((h) => h === "firstname" || h === "first" || h === "name");
  const li = head.findIndex((h) => h === "lastname" || h === "last" || h === "surname");
  if (table.length - start > 25e3) return json({ error: "That file has more than 25,000 people. Split it into smaller files." }, 400);
  const list = body.list ? await listByName(env, ws, body.list) : null;
  let added = 0, updated = 0, skipped = 0, kept = 0;
  const listed = [];
  const have = new Map((await rows(env.DB.prepare("SELECT email, status, consent FROM contacts WHERE ws = ?").bind(ws.id))).map((r) => [r.email, r]));
  const seen = /* @__PURE__ */ new Set();
  const ts = now();
  let stmts = [];
  for (let r = start; r < table.length; r++) {
    const email = String(table[r][ei] || "").trim().toLowerCase();
    if (!EMAIL_RE.test(email) || email.length > 254 || seen.has(email)) {
      skipped++;
      continue;
    }
    seen.add(email);
    const before = have.get(email);
    if (before && (before.status !== "active" || before.consent === "unsubscribed")) {
      kept++;
      continue;
    }
    if (list) listed.push(email);
    stmts.push(contactStmt(env, ws, { first_name: fi >= 0 ? String(table[r][fi] || "").trim().slice(0, 80) || null : null, last_name: li >= 0 ? String(table[r][li] || "").trim().slice(0, 80) || null : null, consent: "subscribed", consent_at: ts, source: "import" }, email, ts));
    before ? updated++ : added++;
    if (stmts.length >= 200) {
      await env.DB.batch(stmts);
      stmts = [];
    }
  }
  if (stmts.length) await env.DB.batch(stmts);
  for (let i = 0; i < listed.length; i += 200) {
    await env.DB.batch(listed.slice(i, i + 200).map((e) => env.DB.prepare("INSERT OR IGNORE INTO list_members (list_id, contact_id, added_at) SELECT ?, id, ? FROM contacts WHERE ws = ? AND email = ?").bind(list.id, ts, ws.id, e)));
  }
  await log(env, ws.id, "import", null, `${added} added, ${updated} updated, ${kept} kept off, ${skipped} skipped${list ? " \xB7 list " + list.name : ""}`);
  return json({ ok: true, added, updated, kept_off: kept, skipped, list: list ? list.name : null });
}
async function apiContactAction(env, ws, id, action) {
  const c = await env.DB.prepare("SELECT * FROM contacts WHERE id = ? AND ws = ?").bind(id, ws.id).first();
  if (!c) return json({ error: "Unknown person" }, 404);
  const ts = now();
  if (action === "unsubscribe") {
    await env.DB.batch([
      env.DB.prepare("UPDATE contacts SET status = 'unsubscribed', consent = 'unsubscribed', reason = 'removed by you', updated_at = ? WHERE id = ?").bind(ts, id),
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed', updated_at = ? WHERE contact_id = ? AND status = 'active'").bind(ts, id)
    ]);
  } else if (action === "delete") {
    await env.DB.batch([
      env.DB.prepare("UPDATE sends SET email = 'deleted', contact_id = NULL WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM enrollments WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM list_members WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM marks WHERE contact_id = ? AND ws = ?").bind(id, ws.id),
      env.DB.prepare("UPDATE events SET contact_id = NULL, data = NULL WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM contacts WHERE id = ?").bind(id)
    ]);
  } else return json({ error: "Unknown action" }, 400);
  await log(env, ws.id, "contact_" + action, action === "delete" ? null : c.email, null);
  return json({ ok: true });
}
async function apiExport(env, ws) {
  const list = await rows(env.DB.prepare("SELECT email, first_name, last_name, source, consent, status, orders_count, total_spent, last_order_at, created_at FROM contacts WHERE ws = ? ORDER BY id").bind(ws.id));
  const cell = (v) => {
    const s = v == null ? "" : String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const head = ["email", "first_name", "last_name", "source", "consent", "status", "orders_count", "total_spent", "last_order_at", "created_at"];
  const csv = [head.join(","), ...list.map((r) => head.map((h) => cell(r[h])).join(","))].join("\n");
  return new Response(csv, { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="${esc(ws.name).replace(/[^A-Za-z0-9 _-]/g, "")} contacts.csv"`, "cache-control": "no-store" } });
}

// src/campaigns.js
var BATCH = 100;
var ENGAGED_DAYS = 90;
var sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function audienceWhere(audience, listId, ws, campaignId) {
  let w = "ws = ?1 AND status = 'active' AND consent = 'subscribed'";
  if (audience === "engaged") {
    const open2 = new Date(Date.now() - ENGAGED_DAYS * 864e5).toISOString();
    const fresh = new Date(Date.now() - 30 * 864e5).toISOString();
    w += ` AND (last_open_at > '${open2}' OR created_at > '${fresh}')`;
  }
  const lid = parseInt(listId, 10) || 0;
  if (lid) w += ` AND id IN (SELECT contact_id FROM list_members WHERE list_id = ${lid})`;
  const gap = Math.max(0, Math.min(60, parseInt(ws && ws.gap_days, 10) || 0));
  if (gap) {
    const since = new Date(Date.now() - gap * 864e5).toISOString();
    w += ` AND NOT EXISTS (SELECT 1 FROM sends g WHERE g.contact_id = contacts.id AND g.kind = 'campaign' AND g.test = 0 AND g.status = 'sent' AND g.sent_at > '${since}'${campaignId ? ` AND g.campaign_id != ${parseInt(campaignId, 10)}` : ""})`;
  }
  return w;
}
async function audienceCount(env, ws, audience, listId, campaignId) {
  return (await env.DB.prepare(`SELECT COUNT(*) AS n FROM contacts WHERE ${audienceWhere(audience, listId, ws, campaignId)}`).bind(ws.id).first()).n;
}
async function heldBack(env, ws, audience, listId, campaignId) {
  if (!(parseInt(ws.gap_days, 10) > 0)) return 0;
  return await audienceCount(env, { ...ws, gap_days: 0 }, audience, listId, campaignId) - await audienceCount(env, ws, audience, listId, campaignId);
}
async function audienceInfo(env, ws, listId, campaignId) {
  return {
    subscribed: await audienceCount(env, ws, "subscribed", listId, campaignId),
    engaged: await audienceCount(env, ws, "engaged", listId, campaignId),
    held_back: await heldBack(env, ws, "subscribed", listId, campaignId),
    gap_days: parseInt(ws.gap_days, 10) || 0
  };
}
async function activeContacts(env, ws) {
  return (await env.DB.prepare("SELECT COUNT(*) AS n FROM contacts WHERE ws = ? AND status = 'active'").bind(ws.id).first()).n;
}
var STATS = `SELECT campaign_id, COUNT(*) AS sent, SUM(delivered_at IS NOT NULL) AS delivered, SUM(h_open_at IS NOT NULL) AS opened, SUM(h_click_at IS NOT NULL) AS clicked, SUM(opened_at IS NOT NULL) AS raw_opened, SUM(clicked_at IS NOT NULL) AS raw_clicked,
  SUM(bounced_at IS NOT NULL) AS bounced, SUM(complained_at IS NOT NULL) AS complained, SUM(unsub_at IS NOT NULL) AS unsubscribed
  FROM sends WHERE ws = ?1 AND kind = 'campaign' AND test = 0 AND status = 'sent' GROUP BY campaign_id`;
async function apiCampaigns(env, ws) {
  const list = await rows(env.DB.prepare("SELECT c.id, c.name, c.subject, c.audience, c.list_id, l.name AS list_name, c.status, c.scheduled_at, c.started_at, c.finished_at, c.total, c.note, c.created_at, c.updated_at FROM campaigns c LEFT JOIN lists l ON l.id = c.list_id WHERE c.ws = ? ORDER BY COALESCE(c.scheduled_at, c.updated_at) DESC LIMIT 200").bind(ws.id));
  const stats = {};
  for (const r of await rows(env.DB.prepare(STATS).bind(ws.id))) stats[r.campaign_id] = r;
  const rev = {};
  for (const r of await rows(env.DB.prepare("SELECT attr_campaign_id AS c, COUNT(*) AS orders, ROUND(SUM(amount), 2) AS revenue FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND attr_campaign_id IS NOT NULL GROUP BY attr_campaign_id").bind(ws.id))) rev[r.c] = r;
  return json({
    campaigns: list.map((c) => ({ ...c, stats: stats[c.id] || null, orders: (rev[c.id] || {}).orders || 0, revenue: (rev[c.id] || {}).revenue || 0 })),
    audience: { subscribed: await audienceCount(env, ws, "subscribed"), engaged: await audienceCount(env, ws, "engaged") }
  });
}
async function apiAudienceCount(env, ws, url) {
  return json(await audienceInfo(env, ws, url.searchParams.get("list"), parseInt(url.searchParams.get("campaign") || "0", 10) || 0));
}
var own = (env, ws, id) => env.DB.prepare("SELECT * FROM campaigns WHERE id = ? AND ws = ?").bind(id, ws.id).first();
async function apiCreateCampaign(env, ws, body) {
  const ts = now();
  let src = null;
  if (body.copy_of) src = await own(env, ws, +body.copy_of);
  const name = String(body.name || (src ? src.name + " (copy)" : "Untitled campaign")).slice(0, 200);
  const r = await env.DB.prepare("INSERT INTO campaigns (ws, name, subject, preheader, html, audience, list_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?)").bind(ws.id, name, src ? src.subject : "", src ? src.preheader : "", src ? src.html : starterCampaign(), src ? src.audience : "subscribed", src ? src.list_id || null : null, ts, ts).run();
  return json({ ok: true, id: r.meta.last_row_id });
}
async function apiCampaign(env, ws, id) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  const stats = await env.DB.prepare(STATS.replace("GROUP BY campaign_id", "AND campaign_id = ?2")).bind(ws.id, id).first();
  const links = await rows(env.DB.prepare(`SELECT l.idx, l.url FROM links l WHERE l.owner = ?`).bind("c" + id));
  if (links.length && c.status !== "draft") {
    const lc = {};
    for (const r of await rows(env.DB.prepare("SELECT h.idx, COUNT(DISTINCT h.send_id) AS n FROM hits h JOIN sends s ON s.id = h.send_id WHERE s.campaign_id = ? AND s.ws = ? AND h.kind = 'click' AND h.machine = 0 AND h.idx IS NOT NULL GROUP BY h.idx").bind(id, ws.id))) lc[r.idx] = r.n;
    for (const l of links) l.people = lc[l.idx] || 0;
  }
  const lists = (await listsWithCounts(env, ws)).map((l) => ({ id: l.id, name: l.name, subscribed: l.subscribed || 0 }));
  return json({ campaign: c, stats, links, lists, audience: await audienceInfo(env, ws, c.list_id, c.id) });
}
async function apiSaveCampaign(env, ws, id, body) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (!["draft", "scheduled"].includes(c.status)) return json({ error: "This campaign has started sending and can't be changed." }, 400);
  const h = String(body.html != null ? body.html : c.html || "");
  if (h.length > 4e5) return json({ error: "That email is too large (over 400 KB)." }, 400);
  const audience = body.audience === "engaged" ? "engaged" : body.audience === "subscribed" ? "subscribed" : c.audience;
  let listId = body.list_id !== void 0 ? parseInt(body.list_id, 10) || null : c.list_id;
  if (listId && !await env.DB.prepare("SELECT id FROM lists WHERE id = ? AND ws = ?").bind(listId, ws.id).first()) return json({ error: "Unknown list" }, 400);
  await env.DB.prepare("UPDATE campaigns SET name = ?, subject = ?, preheader = ?, html = ?, audience = ?, list_id = ?, updated_at = ? WHERE id = ?").bind(
    String(body.name != null ? body.name : c.name).slice(0, 200) || "Untitled campaign",
    String(body.subject != null ? body.subject : c.subject || "").slice(0, 300),
    String(body.preheader != null ? body.preheader : c.preheader || "").slice(0, 300),
    h,
    audience,
    listId,
    now(),
    id
  ).run();
  return json({ ok: true });
}
async function apiDeleteCampaign(env, ws, id) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  if (c.status !== "draft") return json({ error: "Only drafts can be deleted." }, 400);
  await env.DB.batch([env.DB.prepare("DELETE FROM campaigns WHERE id = ?").bind(id), env.DB.prepare("DELETE FROM links WHERE owner = ?").bind("c" + id)]);
  return json({ ok: true });
}
async function apiPreviewCampaign(env, ws, id, body) {
  const c = await own(env, ws, id);
  if (!c) return json({ error: "Unknown campaign" }, 404);
  const vars = varsFor(ws, { first_name: "Alex" }, null);
  const subject = plainSubject(fill(body.subject != null ? body.subject : c.subject, vars));
  const h = render(env, ws, { subject, preheader: fill(body.preheader != null ? body.preheader : c.preheader, vars), body: fill(body.html != null ? body.html : c.html, vars), kind: "campaign" }, /* @__PURE__ */ new Map());
  return json({ subject, html: previewHtml(h) });
}
async function apiTestCampaign(env, ws, id, body) {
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
async function apiScheduleCampaign(env, ws, id, body) {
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
  const total = await audienceCount(env, ws, c.audience, c.list_id, c.id);
  if (!total) return json({ error: ws.gap_days > 0 && await heldBack(env, ws, c.audience, c.list_id, c.id) ? `Everyone in this audience already got a campaign in the last ${ws.gap_days} days.` : "Nobody in this audience has said yes to email yet." }, 400);
  await env.DB.prepare("UPDATE campaigns SET status = 'scheduled', scheduled_at = ?, total = ?, note = NULL, updated_at = ? WHERE id = ?").bind(at, total, now(), id).run();
  await log(env, ws.id, "campaign_scheduled", null, `${c.name} \xB7 ${total} people \xB7 ${at}`);
  return json({ ok: true, at, total });
}
async function apiCampaignAction(env, ws, id, action) {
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
async function runCampaigns(env, ws, budgetMs) {
  const t0 = Date.now();
  await env.DB.prepare("UPDATE campaigns SET status = 'sending', started_at = COALESCE(started_at, ?1), updated_at = ?1 WHERE ws = ?2 AND status = 'scheduled' AND scheduled_at <= ?1").bind(now(), ws.id).run();
  const live = await rows(env.DB.prepare("SELECT * FROM campaigns WHERE ws = ? AND status = 'sending' ORDER BY started_at").bind(ws.id));
  if (!live.length) return { sent: 0 };
  const b = billing(env, ws);
  const stop = ws.paused || !b.can_send ? ws.paused ? "Store sending is paused: " + ws.paused : b.note : readiness(ws)[0];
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
      const people = await rows(env.DB.prepare(`SELECT id, email, first_name FROM contacts WHERE ${audienceWhere(c.audience, c.list_id, ws, c.id)} AND id > ?2 ORDER BY id LIMIT ${BATCH}`).bind(ws.id, cursor));
      if (!people.length) {
        await env.DB.prepare("UPDATE campaigns SET status = 'sent', finished_at = ?, cursor_id = ?, updated_at = ? WHERE id = ?").bind(now(), cursor, now(), c.id).run();
        await log(env, ws.id, "campaign_sent", null, c.name);
        break;
      }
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
            env.DB.prepare("UPDATE workspaces SET resend_ok = 0, resend_note = ? WHERE id = ?").bind("Resend refused the key: " + resendErr(r), ws.id)
          ]);
          return { sent, stopped: true };
        } else {
          for (const t of todo) {
            const one = await resend(env, key, "POST", "/emails", t.msg, { "Idempotency-Key": `mvc1-${t.s.id}` });
            if (one.ok && one.data) {
              await env.DB.prepare("UPDATE sends SET status = 'sent', resend_id = ?, sent_at = ? WHERE id = ?").bind(one.data.id, now(), t.s.id).run();
              sent++;
            } else await env.DB.prepare("UPDATE sends SET status = 'failed', error = ? WHERE id = ?").bind(resendErr(one).slice(0, 300), t.s.id).run();
            await sleep(500);
          }
        }
      }
      cursor = lastId;
      await env.DB.prepare("UPDATE campaigns SET cursor_id = ?, updated_at = ? WHERE id = ?").bind(cursor, now(), c.id).run();
      const st = await env.DB.prepare("SELECT COUNT(*) AS n, SUM(bounced_at IS NOT NULL) AS b, SUM(complained_at IS NOT NULL) AS k FROM sends WHERE campaign_id = ? AND test = 0 AND status = 'sent'").bind(c.id).first();
      if (st.n >= 300 && (st.b / st.n > 0.08 || st.k / st.n > 3e-3)) {
        await env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE id = ?").bind(`Stopped by Mailvyo: ${Math.round(st.b / st.n * 1e3) / 10}% bounced and ${st.k} spam complaints so far. Check the list before you resume.`, now(), c.id).run();
        await log(env, ws.id, "campaign_braked", null, c.name);
        break;
      }
      await sleep(env.BATCH_PAUSE_MS ? +env.BATCH_PAUSE_MS : 550);
    }
  }
  return { sent };
}

// src/engage.js
var STATUSES = ["new", "emailed", "replied", "meeting", "not a fit"];
var BOOKING_RE = /calendly\.com|cal\.com|savvycal|tidycal|hubspot\.com\/meetings|youcanbook\.me|acuityscheduling|zcal\.co|\/book(ing)?\b|\/schedule\b/i;
var MAIL_ORG = /google llc|microsoft|yahoo/i;
var UNCLEAR_ORG = /packethub|vpn|hosted|hosting|data ?cent|chinatelecom/i;
var PERSONAL = /(^|\.)(gmail|googlemail|yahoo|ymail|rocketmail|hotmail|outlook|live|msn|aol|icloud|me|mac|comcast|att|bellsouth|sbcglobal|verizon|earthlink|cox|charter|optonline|protonmail|proton|gmx|zoho|mail|juno|netzero|windstream|frontier|centurylink|q)\.(com|net|me)$|\.rr\.com$|\.edu$/i;
function netClass(org) {
  if (!org || UNCLEAR_ORG.test(org)) return "unclear";
  return MAIL_ORG.test(org) ? "mail" : "office";
}
var RANK = { office: 3, mail: 2, unclear: 1 };
async function apiEngagement(env, ws, url) {
  const days = Math.max(7, Math.min(365, parseInt(url.searchParams.get("days") || "90", 10) || 90));
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const listId = parseInt(url.searchParams.get("list") || "", 10) || 0;
  const hits = await rows(env.DB.prepare(`SELECT c.id AS cid, c.email, c.first_name, c.last_name, c.status AS c_status, c.orders_count,
      s.campaign_id, s.flow_id, COALESCE(cp.subject, st.subject) AS subject, s.kind AS skind, s.step_id, h.kind, h.idx, h.org, h.ts
    FROM hits h JOIN sends s ON s.id = h.send_id JOIN contacts c ON c.id = s.contact_id
    LEFT JOIN campaigns cp ON cp.id = s.campaign_id LEFT JOIN steps st ON st.id = s.step_id
    WHERE h.ws = ? AND h.machine = 0 AND h.ts >= ? AND s.test = 0${listId ? " AND c.id IN (SELECT m.contact_id FROM list_members m JOIN lists l ON l.id = m.list_id WHERE l.id = ? AND l.ws = ?)" : ""}`).bind(...(listId ? [ws.id, since, listId, ws.id] : [ws.id, since])));
  const owners = new Set(hits.filter((h) => h.kind === "click" && h.idx != null).map((h) => h.skind === "campaign" ? "c" + h.campaign_id : "s" + h.step_id));
  const linkUrl = /* @__PURE__ */ new Map();
  for (const o of owners) for (const l of await rows(env.DB.prepare("SELECT idx, url FROM links WHERE owner = ?").bind(o))) linkUrl.set(o + ":" + l.idx, l.url);
  const marks = new Map((await rows(env.DB.prepare("SELECT * FROM marks WHERE ws = ?").bind(ws.id))).map((m) => [m.contact_id, m]));
  const people = /* @__PURE__ */ new Map();
  for (const h of hits) {
    if (h.c_status !== "active") continue;
    let p = people.get(h.cid);
    if (!p) people.set(h.cid, p = { id: h.cid, email: h.email, name: [h.first_name, h.last_name].filter(Boolean).join(" "), customer: h.orders_count > 0, emails: /* @__PURE__ */ new Map(), last: h.ts });
    if (h.ts > p.last) p.last = h.ts;
    const key = h.skind === "campaign" ? "c" + h.campaign_id : "s" + h.step_id;
    let e = p.emails.get(key);
    if (!e) p.emails.set(key, e = { subject: h.subject || "", opens: 0, cls: null, links: /* @__PURE__ */ new Map() });
    if (h.kind === "open") {
      e.opens++;
      const k = netClass(h.org);
      if (!e.cls || RANK[k] > RANK[e.cls]) e.cls = k;
    } else {
      const u = h.idx == null ? "(store home page)" : linkUrl.get(key + ":" + h.idx) || "(link not recorded)";
      e.links.set(u, BOOKING_RE.test(u));
    }
  }
  const t = Date.now(), out = [];
  for (const p of people.values()) {
    let score = 0, clicks = 0, opens = 0, booked = false, best = null;
    const links = [], subjects = [];
    for (const e of p.emails.values()) {
      subjects.push(e.subject);
      if (e.opens) {
        score += { office: 10, mail: 6, unclear: 3 }[e.cls || "unclear"] + Math.min(6, 2 * (e.opens - 1));
        opens += e.opens;
        if (!best || RANK[e.cls] > RANK[best]) best = e.cls;
      }
      for (const [u, book] of e.links) {
        score += book ? 40 : 25;
        clicks++;
        if (book) booked = true;
        links.push(u);
      }
    }
    score += 5 * Math.max(0, p.emails.size - 1);
    const age = (t - Date.parse(p.last)) / 864e5;
    score = Math.round(score * (age <= 7 ? 1 : age <= 30 ? 0.7 : 0.4));
    const m = marks.get(p.id);
    out.push({
      id: p.id,
      email: p.email,
      name: p.name,
      domain: p.email.split("@")[1],
      customer: p.customer,
      score,
      heat: score >= 25 ? "Hot" : score >= 12 ? "Warm" : "Cool",
      clicks,
      booked,
      opens,
      network: best,
      links,
      subjects,
      last: p.last,
      status: m ? m.status : "new",
      note: m ? m.note : null,
      emailed_first: m ? m.first_emailed_at : null,
      emailed_last: m ? m.last_emailed_at : null,
      email_count: m ? m.email_count || 0 : 0,
      personal: PERSONAL.test(p.email.split("@")[1] || "")
    });
  }
  out.sort((a, b) => b.score - a.score || (b.last > a.last ? 1 : -1));
  return json({ days, statuses: STATUSES, people: out.slice(0, 2e3), total: out.length, followup: followup(ws) });
}
function followup(ws) {
  return {
    subject: ws.followup_subject || "Quick question",
    body: ws.followup_body || `Hi {{first_name}},

${ws.from_name || ws.name} here${ws.company && ws.company !== ws.from_name ? " from " + ws.company : ""}. Thanks for reading our last email. Is there anything I can help you with right now?

${ws.from_name || ws.name}`,
    custom: !!(ws.followup_subject || ws.followup_body)
  };
}
async function apiMark(env, ws, body) {
  const id = parseInt(body.id, 10);
  const c = id ? await env.DB.prepare("SELECT id, email FROM contacts WHERE id = ? AND ws = ?").bind(id, ws.id).first() : null;
  if (!c) return json({ error: "Unknown person" }, 404);
  const status = String(body.status || "");
  if (!body.emailed && !STATUSES.includes(status)) return json({ error: "Unknown status" }, 400);
  const note = body.note == null ? null : String(body.note).slice(0, 500);
  const ts = now();
  if (body.emailed === true) {
    await env.DB.prepare(`INSERT INTO marks (ws, contact_id, status, updated_at, first_emailed_at, last_emailed_at, email_count) VALUES (?1, ?2, 'emailed', ?3, ?3, ?3, 1)
      ON CONFLICT(ws, contact_id) DO UPDATE SET status = CASE WHEN marks.status = 'new' THEN 'emailed' ELSE marks.status END, first_emailed_at = COALESCE(marks.first_emailed_at, ?3), last_emailed_at = ?3, email_count = marks.email_count + 1, updated_at = ?3`).bind(ws.id, id, ts).run();
  } else if (status === "new") {
    await env.DB.prepare(`INSERT INTO marks (ws, contact_id, status, note, updated_at) VALUES (?1, ?2, 'new', ?3, ?4)
      ON CONFLICT(ws, contact_id) DO UPDATE SET status = 'new', note = COALESCE(?3, marks.note), first_emailed_at = NULL, last_emailed_at = NULL, email_count = 0, updated_at = ?4`).bind(ws.id, id, note, ts).run();
  } else {
    const mail = status === "emailed" ? ts : null;
    await env.DB.prepare(`INSERT INTO marks (ws, contact_id, status, note, updated_at, first_emailed_at, last_emailed_at, email_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, CASE WHEN ?6 IS NULL THEN 0 ELSE 1 END)
      ON CONFLICT(ws, contact_id) DO UPDATE SET status = ?3, note = COALESCE(?4, marks.note), updated_at = ?5, first_emailed_at = COALESCE(marks.first_emailed_at, ?6), last_emailed_at = COALESCE(marks.last_emailed_at, ?6),
      email_count = CASE WHEN marks.email_count = 0 AND ?6 IS NOT NULL THEN 1 ELSE marks.email_count END`).bind(ws.id, id, status, note, ts, mail).run();
  }
  const m = await env.DB.prepare("SELECT status, note, first_emailed_at, last_emailed_at, email_count FROM marks WHERE ws = ? AND contact_id = ?").bind(ws.id, id).first();
  return json({ ok: true, mark: m });
}
function device(ua) {
  ua = String(ua || "");
  if (!ua || ua === "Mozilla/5.0") return null;
  const dev = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android phone" : /Macintosh|Mac OS X/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows PC" : null;
  const app = /Outlook|ms-office|Microsoft Office/i.test(ua) ? "Outlook" : /Edg\//.test(ua) ? "Edge" : /CriOS|Chrome\//.test(ua) ? "Chrome" : /Firefox|FxiOS/.test(ua) ? "Firefox" : /Safari/.test(ua) ? "Safari" : null;
  return [dev, app ? "(" + app + ")" : null].filter(Boolean).join(" ") || null;
}
function network(org) {
  if (!org) return null;
  if (/google llc/i.test(org)) return "Gmail";
  if (/microsoft/i.test(org)) return "Outlook / Microsoft 365";
  if (/yahoo/i.test(org)) return "Yahoo Mail";
  return org;
}
var shortUrl = (u) => {
  try {
    const x = new URL(u);
    return (x.hostname.replace(/^www\./, "") + x.pathname).replace(/\/$/, "");
  } catch {
    return u;
  }
};
async function readSite(domain) {
  try {
    const r = await fetch("https://" + domain, { headers: { "user-agent": "Mozilla/5.0 (compatible; Mailvyo-lookup/1.0)" }, redirect: "follow", signal: AbortSignal.timeout(5e3) });
    if (!r.ok) return { url: "https://" + domain, ok: false };
    const h = (await r.text()).slice(0, 3e5);
    const pick = (re) => {
      const m = h.match(re);
      return m ? m[1].replace(/\s+/g, " ").replace(/&amp;/g, "&").replace(/&#0?39;|&apos;/g, "'").replace(/&quot;/g, '"').trim() : null;
    };
    return {
      url: r.url || "https://" + domain,
      ok: true,
      title: pick(/<title[^>]*>([^<]{2,200})<\/title>/i),
      description: pick(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{10,400})["']/i) || pick(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{10,400})["']/i),
      name: pick(/<meta[^>]+property=["']og:site_name["'][^>]+content=["']([^"']{2,120})["']/i),
      phone: pick(/href=["']tel:([+\d().\-\s]{7,20})["']/i)
    };
  } catch {
    return { url: "https://" + domain, ok: false };
  }
}
var fmtWhen = (iso, tz) => new Date(iso).toLocaleString("en-US", { timeZone: tz || "America/New_York", weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
async function apiPerson(env, ws, url) {
  const id = parseInt(url.searchParams.get("id") || "0", 10);
  const tz = /^[A-Za-z_]+\/[A-Za-z_\/]+$/.test(url.searchParams.get("tz") || "") ? url.searchParams.get("tz") : "America/New_York";
  const c = id ? await env.DB.prepare("SELECT * FROM contacts WHERE id = ? AND ws = ?").bind(id, ws.id).first() : null;
  if (!c) return json({ error: "Unknown person" }, 404);
  const W = (iso) => fmtWhen(iso, tz);
  const lists = (await rows(env.DB.prepare("SELECT l.name FROM list_members m JOIN lists l ON l.id = m.list_id WHERE m.contact_id = ? ORDER BY l.name").bind(id))).map((r) => r.name);
  const sends = await rows(env.DB.prepare(`SELECT s.id, s.kind, s.sent_at, s.bounced_at, s.unsub_at, s.complained_at, COALESCE(cp.subject, st.subject) AS subject, f.name AS flow
    FROM sends s LEFT JOIN campaigns cp ON cp.id = s.campaign_id LEFT JOIN steps st ON st.id = s.step_id LEFT JOIN flows f ON f.id = s.flow_id
    WHERE s.contact_id = ? AND s.ws = ? AND s.test = 0 AND s.sent_at IS NOT NULL ORDER BY s.sent_at`).bind(id, ws.id));
  const hits = await rows(env.DB.prepare(`SELECT h.kind, h.ts, h.org, h.ua, h.machine, h.reason, h.idx, s.kind AS skind, s.campaign_id, s.step_id
    FROM hits h JOIN sends s ON s.id = h.send_id WHERE s.contact_id = ? AND h.ws = ? ORDER BY h.ts`).bind(id, ws.id));
  for (const h of hits) {
    if (h.kind !== "click") continue;
    if (h.idx == null) {
      h.url = ws.site || null;
      continue;
    }
    const l = await env.DB.prepare("SELECT url FROM links WHERE owner = ? AND idx = ?").bind(h.skind === "campaign" ? "c" + h.campaign_id : "s" + h.step_id, h.idx).first();
    h.url = l ? l.url : null;
  }
  const human = hits.filter((h) => !h.machine), machine = hits.filter((h) => h.machine);
  const clicks = human.filter((h) => h.kind === "click"), opens = human.filter((h) => h.kind === "open");
  const mark = await env.DB.prepare("SELECT * FROM marks WHERE ws = ? AND contact_id = ?").bind(ws.id, id).first();
  const domain = c.email.split("@")[1];
  const firm = PERSONAL.test(domain) ? null : await readSite(domain);
  const story = [];
  story.push({ h: "On your list", t: `${lists.length ? "On " + lists.join(" and ") + ". " : ""}Added ${W(c.created_at)} (${c.source || "unknown source"}). Status: ${c.status === "active" ? c.consent === "subscribed" ? "said yes to email" : c.consent : c.status}.${c.orders_count ? ` Customer: ${c.orders_count} order${c.orders_count === 1 ? "" : "s"}.` : ""}` });
  if (sends.length) story.push({ h: "Emails received", t: sends.map((s) => `"${s.subject || s.flow || "email"}" (${W(s.sent_at)}${s.bounced_at ? ", bounced" : s.unsub_at ? ", unsubscribed" : ""})`).join("; ") + "." });
  if (human.length) {
    const f = clicks[0] || human[0], dev = device(f.ua), net = network(f.org);
    story.push({ h: "How they read it", t: [dev ? `Read on ${/^[aeiou]/i.test(dev) ? "an" : "a"} ${dev}` : "Device not known", net ? `on ${net}` : null].filter(Boolean).join(" ") + "." });
  }
  if (clicks.length) {
    const by = {};
    for (const k of clicks) (by[k.url || "(link not recorded)"] = by[k.url || "(link not recorded)"] || []).push(k.ts);
    story.push({ h: "What they clicked", t: "Clicked " + Object.entries(by).map(([u, ts]) => `${shortUrl(u)}${ts.length > 1 ? " " + ts.length + " times" : ""}`).join("; ") + "." + (clicks.some((k) => k.url && BOOKING_RE.test(k.url)) ? " That includes your booking link." : "") });
  } else if (opens.length) story.push({ h: "What they did", t: `Opened ${opens.length === 1 ? "once" : opens.length + " times"} but did not click.` });
  else story.push({ h: "What they did", t: "No real opens or clicks yet." });
  if (machine.length) story.push({ h: "Left out", t: `${machine.length === 1 ? "1 machine hit" : machine.length + " machine hits"} (security scanners, Apple Mail preloading) not counted.` });
  if (firm && firm.ok) story.push({ h: "Their company", t: `${firm.name || firm.title || domain}${firm.description ? ": " + firm.description : ""}${firm.phone ? ` Phone on the site: ${firm.phone}.` : ""}` });
  else if (firm) story.push({ h: "Their company", t: `Couldn't open ${domain} just now. Try the Website button.` });
  else story.push({ h: "Their company", t: `They use a personal ${domain} address, so there is no company website to read.` });
  story.push({ h: "Your follow-up", t: mark && mark.email_count ? `Emailed ${mark.email_count === 1 ? "once" : mark.email_count + " times"}, last ${W(mark.last_emailed_at)}. Status: ${mark.status}.${mark.note ? " Note: " + mark.note : ""}` : "Not emailed from Mailvyo yet. Check your own inbox for older conversations." });
  const timeline = [
    ...sends.map((s) => ({ ts: s.sent_at, what: `Sent "${s.subject || s.flow || "email"}"` })),
    ...human.map((h) => ({ ts: h.ts, what: h.kind === "click" ? "Clicked " + shortUrl(h.url || "(link not recorded)") : "Opened the email", where: [device(h.ua), network(h.org)].filter(Boolean).join(" \xB7 ") || null }))
  ].sort((a, b) => a.ts < b.ts ? -1 : 1).map((x) => ({ ...x, when: W(x.ts) }));
  return json({ id, email: c.email, name: [c.first_name, c.last_name].filter(Boolean).join(" "), story, timeline, firm, built_at: now() });
}
var HOOK_WAIT_MS = 5 * 6e4;
async function runClickHook(env, ws) {
  if (!ws.click_hook_url) return 0;
  const cutoff = new Date(Date.now() - HOOK_WAIT_MS).toISOString();
  const list = await rows(env.DB.prepare(`SELECT s.id, s.email, s.campaign_id, s.step_id, s.kind, s.h_click_at, c.first_name, c.last_name, COALESCE(cp.subject, st.subject) AS subject,
      (SELECT COUNT(DISTINCT s2.campaign_id) FROM sends s2 WHERE s2.contact_id = s.contact_id AND s2.h_click_at IS NOT NULL) AS emails_clicked
    FROM sends s LEFT JOIN contacts c ON c.id = s.contact_id LEFT JOIN campaigns cp ON cp.id = s.campaign_id LEFT JOIN steps st ON st.id = s.step_id
    WHERE s.ws = ? AND s.test = 0 AND s.h_click_at IS NOT NULL AND s.h_click_at <= ? AND s.hooked_at IS NULL ORDER BY s.h_click_at LIMIT 20`).bind(ws.id, cutoff));
  let n = 0;
  for (const s of list) {
    const owner = s.kind === "campaign" ? "c" + s.campaign_id : "s" + s.step_id;
    const links = await rows(env.DB.prepare("SELECT l.url FROM hits h JOIN links l ON l.owner = ? AND l.idx = h.idx WHERE h.send_id = ? AND h.kind = 'click' AND h.machine = 0 ORDER BY h.ts").bind(owner, s.id));
    const link = (links.find((l) => BOOKING_RE.test(l.url)) || links[0] || {}).url || "";
    const payload = { email: s.email, name: [s.first_name, s.last_name].filter(Boolean).join(" "), tier: BOOKING_RE.test(link) ? "Hot" : "Warm", subject: s.subject || "", link, clicked_at: s.h_click_at, campaign_id: s.campaign_id, campaigns_clicked: s.emails_clicked, workspace: ws.name, source: "mailvyo" };
    let ok = false, note = "";
    try {
      const key = ws.click_hook_key ? await unseal(env, ws.click_hook_key) || "" : "";
      const r = await fetch(ws.click_hook_url, { method: "POST", headers: { "content-type": "application/json", "user-agent": "Mailvyo/1.0", ...key ? { "x-mailvyo-key": key, "x-newsletter-key": key } : {} }, body: JSON.stringify(payload), signal: AbortSignal.timeout(8e3) });
      ok = r.ok;
      note = "answered " + r.status;
    } catch (e) {
      note = String(e.message || e).slice(0, 120);
    }
    if (!ok) {
      await log(env, ws.id, "click_hook_failed", s.email, note);
      break;
    }
    await env.DB.prepare("UPDATE sends SET hooked_at = ? WHERE id = ?").bind(now(), s.id).run();
    await log(env, ws.id, "click_hook", s.email, payload.tier + (link ? " \xB7 " + shortUrl(link) : ""));
    n++;
  }
  return n;
}

// src/delivery.js
var ORDER = { bad: 0, warn: 1, info: 2, good: 3 };
var sortChecks = (l) => l.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
var chk = (level, title, detail, fix) => ({ level, title, detail: detail || "", fix: fix || "" });
var pctTxt = (x) => !x ? "0%" : (x * 100).toFixed(x < 1e-3 ? 2 : 1) + "%";
var numTxt = (v) => Number(v || 0).toLocaleString("en-US");
async function doh(env, name, type) {
  try {
    const root = env.DOH_BASE || "https://cloudflare-dns.com/dns-query";
    const r = await fetch(`${root}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(4e3) });
    if (!r.ok) return { ok: false, nx: false, answers: [] };
    const d = await r.json();
    const want = { TXT: 16, MX: 15 }[type];
    return { ok: true, nx: d.Status === 3, answers: (d.Answer || []).filter((a) => a.type === want).map((a) => String(a.data).replace(/"\s+"/g, "").replace(/^"|"$/g, "")) };
  } catch {
    return { ok: false, nx: false, answers: [] };
  }
}
function orgDomain(h) {
  const p = String(h || "").toLowerCase().replace(/\.$/, "").split(".");
  return p.slice(/^(co|com|org|net|gov|ac)\.[a-z]{2}$/.test(p.slice(-2).join(".")) ? -3 : -2).join(".");
}
var txt = (res, re) => res.answers.find((a) => re.test(a)) || null;
function tag(rec, t) {
  const m = String(rec || "").match(new RegExp("(?:^|;)\\s*" + t + "\\s*=\\s*([^;\\s]+)", "i"));
  return m ? m[1].toLowerCase() : null;
}
function mxKind(list) {
  const m = list.join(" ").toLowerCase();
  if (!m || /^0 \.$/.test(m.trim())) return "none";
  if (/protection\.outlook\.com|outlook\.com|office365\.us/.test(m)) return "Microsoft 365";
  if (/google\.com|googlemail\.com/.test(m)) return "Google Workspace";
  if (/pphosted|proofpoint|ppe-hosted|mimecast|barracuda|cudasvc|messagelabs|iphmx|ironport|sophos|trendmicro|tmes\.|fortimail|mailcontrol|forcepoint|spamtitan|appriver|securence|zixmail|antispamcloud|spamexperts|hornetsecurity|libraesva|vadesecure|mailanyone|everycloudtech|mx\.cloudflare\.net/.test(m)) return "Security gateway";
  if (/secureserver\.net/.test(m)) return "GoDaddy mail";
  return "Other mail host";
}
async function apiDeliverySetup(env, ws) {
  const from = String(ws.from_email || "").toLowerCase();
  const dom = from.split("@")[1] || "";
  if (!dom) return json({ domain: null, checks: [chk("bad", "No From address", "Nothing can be sent without one.", "Set the From address in Settings.")], checked_at: now() });
  const org = orgDomain(dom);
  const out = [];
  const [dkim, rpTxt, rpMx, dmarc, orgDmarc, rootMx] = await Promise.all([
    doh(env, `resend._domainkey.${dom}`, "TXT"),
    doh(env, `send.${dom}`, "TXT"),
    doh(env, `send.${dom}`, "MX"),
    doh(env, `_dmarc.${dom}`, "TXT"),
    org !== dom ? doh(env, `_dmarc.${org}`, "TXT") : Promise.resolve({ ok: true, answers: [] }),
    doh(env, dom, "MX")
  ]);
  const key = await wsKey(env, ws);
  if (!key) out.push(chk("bad", "Resend is not connected", "Nothing can be sent until a Resend key is saved.", "Paste a Resend API key with Full access in Settings."));
  else {
    const list = await resend(env, key, "GET", "/domains");
    const d = list.ok && list.data && (list.data.data || []).find((x) => String(x.name).toLowerCase() === dom);
    if (!list.ok) out.push(chk("warn", "Could not reach Resend just now", resendErr(list), "Run the checks again in a minute."));
    else if (!d) out.push(chk("bad", `${dom} is not in Resend`, "Resend won't send from a domain it hasn't verified.", "Press Check domain in Settings and add the DNS records it shows."));
    else if (d.status !== "verified") out.push(chk("bad", `${dom} is not verified in Resend`, `Resend shows it as ${d.status}.`, "Add the DNS records listed in Settings, then press Check domain."));
    else out.push(chk("good", `${dom} is verified in Resend`, "Resend is allowed to send as this domain."));
  }
  if (txt(dkim, /p=/)) out.push(chk("good", "DKIM signature is set up", `Every email is signed as ${dom}. This is the first thing Gmail, Outlook and Yahoo check.`));
  else out.push(chk("bad", "DKIM signature is missing", `There is no TXT record at resend._domainkey.${dom}, so mailbox providers can't confirm the email really comes from ${dom}.`, "Copy the DKIM record shown in Settings into your DNS."));
  if (txt(rpTxt, /^v=spf1/i) && rpMx.answers.length) out.push(chk("good", "Bounce address (SPF) is set up", `send.${dom} has the SPF and MX records Resend needs, so SPF passes and bounces come back.`));
  else out.push(chk("bad", "Bounce address (SPF) is missing", `send.${dom} needs the TXT and MX records Resend gives you.`, "Copy the two send records shown in Settings into your DNS."));
  const own2 = txt(dmarc, /^v=DMARC1/i), rec = own2 || txt(orgDmarc, /^v=DMARC1/i);
  const pol = rec ? own2 ? tag(rec, "p") : tag(rec, "sp") || tag(rec, "p") : null;
  const from2 = own2 ? "" : `Taken from ${org}. `;
  if (!rec) out.push(chk("bad", "DMARC record is missing", "Gmail, Yahoo and Outlook require DMARC from anyone who sends in bulk. Without it, much of your email goes to junk or is refused.", `Add a TXT record at _dmarc.${dom} with the value: v=DMARC1; p=none; rua=mailto:dmarc@${org}`));
  else if (pol === "none") out.push(chk("warn", "DMARC is in watch-only mode (p=none)", from2 + "It meets the bulk-sender rules, but it doesn't stop anyone faking your domain, and some filters trust it less.", "When the DMARC reports show only your own senders for 2 to 4 weeks, change p=none to p=quarantine."));
  else out.push(chk("good", `DMARC policy is ${pol}`, from2 + `Email that fails the checks is ${pol === "reject" ? "refused" : "sent to junk"}, which protects your domain from fakes.`, tag(rec, "rua") ? "" : "Add rua=mailto:... to the record so you receive the daily DMARC reports."));
  const lh = new URL(trackBase(env, ws)).hostname;
  if (orgDomain(lh) === org) out.push(chk("good", "Links match your sending domain", `Tracked links, the open pixel and unsubscribe go through ${lh}, which matches ${dom}.`));
  else out.push(chk("warn", "Links go through a different domain", `Tracked links go through ${lh}, but the email comes from ${dom}. Outlook counts that mismatch against you.`, `Set a link domain on ${org} in Settings (for example newsletter.${org}).`));
  out.push(chk("good", "One-click unsubscribe is on", "Every email carries the unsubscribe headers Gmail and Yahoo require, plus a visible unsubscribe link."));
  if (ws.hook_secret) out.push(chk("good", "Bounces and spam complaints are handled", "Bounced addresses and people who mark you as spam come off the list by themselves."));
  else out.push(chk("bad", "Bounce reporting is not connected", "Bounced and complaining addresses stay on the list, which hurts your reputation with every send.", "Reconnect Resend in Settings, or add the webhook by hand."));
  const mk = rootMx.answers.length ? mxKind(rootMx.answers) : "";
  if (mk === "Microsoft 365" || mk === "Google Workspace") out.push(chk("warn", "The newsletter shares a domain with your everyday email", `${dom} also runs your ${mk} mailboxes. If the newsletter's reputation drops, your one-to-one email can start landing in junk too.`, `Send from a subdomain such as news.${org}: change the From address in Settings, then add the DNS records Resend shows. Replies can still go to ${ws.reply_to || from}.`));
  const since = new Date(Date.now() - 30 * 864e5).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS sent, SUM(bounced_at IS NOT NULL) AS bounced, SUM(complained_at IS NOT NULL) AS complained FROM sends WHERE ws = ? AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, since).first();
  const sent = r && r.sent || 0;
  if (sent < 200) out.push(chk("info", "Bounce and spam rates", `${numTxt(sent)} emails sent in the last 30 days, too few to judge yet.`));
  else {
    const br = (r.bounced || 0) / sent, cr = (r.complained || 0) / sent;
    const of = `${numTxt(r.bounced)} of ${numTxt(sent)} emails in the last 30 days bounced.`;
    out.push(br > 0.05 ? chk("bad", `Bounce rate is ${pctTxt(br)}`, of + " Above 2% looks like an old or bought list to Microsoft and Yahoo.", "The bounced addresses are already off the list. For the next sends, choose Only engaged people, and add older contacts back in small batches.") : br > 0.02 ? chk("warn", `Bounce rate is ${pctTxt(br)}`, of + " Keep it under 2%.", "The bounced addresses are already off the list. Send to engaged people first and add older contacts in smaller batches.") : chk("good", `Bounce rate is ${pctTxt(br)}`, of + " Under 2% is healthy."));
    const note = " Gmail doesn't report complaints back, so check Google Postmaster Tools for Gmail.";
    out.push(cr >= 3e-3 ? chk("bad", `Spam complaint rate is ${pctTxt(cr)}`, "Gmail and Yahoo start sending you to junk above 0.3%." + note, "Send only to people who asked for it, say in the first line why they're getting it, and make the unsubscribe link easy to find.") : cr >= 1e-3 ? chk("warn", `Spam complaint rate is ${pctTxt(cr)}`, "Keep it under 0.1%." + note, "Say in the first line why they're getting this email, and make the unsubscribe link easy to find.") : chk("good", `Spam complaint rate is ${pctTxt(cr)}`, `${numTxt(r.complained)} complaint${r.complained === 1 ? "" : "s"} in the last 30 days. Under 0.1% is healthy.` + note));
  }
  return json({ domain: dom, link_domain: lh, checks: sortChecks(out), checked_at: now() });
}
var SHORTENERS = /^(bit\.ly|tinyurl\.com|t\.co|ow\.ly|goo\.gl|rebrand\.ly|cutt\.ly|shorturl\.at|is\.gd|buff\.ly|rb\.gy|tiny\.cc|bl\.ink|t\.ly|lnkd\.in|shorte\.st)$/i;
var SPAMMY = /\b(act now|100% free|risk[- ]free|you('ve| have) won|winner|guaranteed|click here|limited time|urgent|cash bonus|no cost|free money|double your|congratulations)\b/i;
function scanEmail(ws, { html: html2, subject, preheader }) {
  html2 = String(html2 || "");
  subject = String(subject || "");
  const pre = String(preheader || "");
  const org = orgDomain(String(ws.from_email || "").split("@")[1] || "");
  const out = [];
  const hostOf2 = (u) => {
    try {
      return new URL(u).hostname.toLowerCase();
    } catch {
      return "";
    }
  };
  const links = [];
  for (const m of html2.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
    const h = (m[1].match(/href\s*=\s*(["'])(.*?)\1/i) || [])[2];
    if (h) links.push({ href: h.replace(/&amp;/g, "&").trim(), text: m[2].replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim() });
  }
  const web = links.filter((l) => /^https?:\/\//i.test(l.href));
  const shorts = [...new Set(web.map((l) => hostOf2(l.href)).filter((h) => SHORTENERS.test(h)))];
  if (shorts.length) out.push(chk("bad", "Link shorteners in the email", `${shorts.join(", ")} ${shorts.length === 1 ? "hides" : "hide"} where a link goes, so spam filters distrust ${shorts.length === 1 ? "it" : "them"}.`, "Use the full address of the page instead. Your links are tracked anyway."));
  if (web.some((l) => /^https?:\/\/\d+\.\d+\.\d+\.\d+/i.test(l.href))) out.push(chk("bad", "Links to a bare IP address", "Links like http://1.2.3.4 look like phishing.", "Link to a domain name instead."));
  const plain = web.filter((l) => /^http:\/\//i.test(l.href));
  if (plain.length) out.push(chk("warn", `${plain.length} link${plain.length === 1 ? "" : "s"} without https`, plain.slice(0, 3).map((l) => l.href).join(", "), "Change http:// to https://."));
  const shown = web.filter((l) => {
    if (!/^(https?:\/\/)?(www\.)?([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?$/i.test(l.text)) return false;
    const th = hostOf2(/^https?:/i.test(l.text) ? l.text : "https://" + l.text);
    return th && orgDomain(th) !== org;
  });
  if (shown.length) out.push(chk("warn", "A link shows another site's address as its text", `${shown.slice(0, 3).map((l) => l.text).join(", ")}. Every link goes through your link domain, so the address people see doesn't match where the link points. Outlook counts that as a phishing sign.`, 'Use words as the link text, like "Book a call", instead of the web address.'));
  if (web.length > 25) out.push(chk("warn", `${web.length} links`, "Lots of links makes an email look like an ad to filters.", "Keep only the links that matter, ideally under 15."));
  if (!shorts.length && !shown.length) out.push(web.length ? chk("good", `${web.length} link${web.length === 1 ? "" : "s"}, all fine`, "Every link is tracked through your own link domain.") : chk("info", "No links", "Without a link you won't see clicks, the most reliable sign that real people read it.", "Add at least one link to something worth reading."));
  let hidden = 0;
  for (const m of html2.matchAll(/<([a-z0-9]+)\b[^>]*style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden)[^"']*["'][^>]*>/gi)) {
    const rest = html2.slice(m.index + m[0].length), end = rest.search(new RegExp("</" + m[1] + "\\s*>", "i"));
    if (/<a\b[^>]*href/i.test(end < 0 ? rest.slice(0, 2e3) : rest.slice(0, end))) hidden++;
  }
  if (hidden) out.push(chk("bad", "Hidden links", `${hidden} hidden block${hidden === 1 ? " contains" : "s contain"} a link. Hidden links are a classic phishing trick and filters punish them.`, "Remove the hidden links or make them visible."));
  const blocked = ["script", "iframe", "form", "embed", "object", "video"].filter((t) => new RegExp("<" + t + "\\b", "i").test(html2));
  if (blocked.length) out.push(chk("bad", `Tags mail programs block: ${blocked.map((t) => "<" + t + ">").join(", ")}`, "Mail programs strip these, and spam filters treat them as a warning sign.", "Remove them. For a video, use a picture that links to the video page."));
  if (/src\s*=\s*["']data:image/i.test(html2)) out.push(chk("bad", "Pictures pasted into the HTML (data: images)", "Gmail and Outlook block them, and they make the email heavy.", "Host the pictures online and link to them with https:// addresses."));
  const imgs = [...html2.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]).filter((i) => !/\bwidth\s*=\s*["']?1["'\s>]/i.test(i));
  const text = html2.replace(/<(head|style|script|title)\b[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&[a-z#0-9]+;/gi, " ").replace(/\{\{[^}]+\}\}/g, "x").replace(/\s+/g, " ").trim();
  const words = text ? text.split(" ").length : 0;
  if (imgs.length && words < 60) out.push(chk("bad", "Mostly pictures, very little text", `${imgs.length} picture${imgs.length === 1 ? "" : "s"} and only ${words} words. Filters can't read pictures, and many company mail systems block them until the reader allows it.`, "Put the message in real text and use pictures only to support it."));
  else if (imgs.length && words / imgs.length < 40) out.push(chk("warn", "A lot of pictures for the amount of text", `${imgs.length} pictures and ${words} words.`, "Add more text or use fewer pictures. Aim for at least 60 words per picture."));
  else out.push(chk("good", "Good balance of text and pictures", `${numTxt(words)} words${imgs.length ? ` and ${imgs.length} picture${imgs.length === 1 ? "" : "s"}` : ", no pictures"}.`));
  const noAlt = imgs.filter((i) => !/\balt\s*=\s*(["'])\s*[^"'\s][^"']*\1/i.test(i)).length;
  if (noAlt) out.push(chk("warn", `${noAlt} picture${noAlt === 1 ? "" : "s"} without alt text`, "Readers whose mail program blocks pictures see empty boxes instead.", 'Add a short alt="..." description to each picture.'));
  const kb = Math.round((new TextEncoder().encode(html2).length + 1500) / 1024);
  if (kb > 102) out.push(chk("bad", `The email is ${kb} KB`, 'Gmail cuts off emails over 102 KB and hides the rest, including the unsubscribe link, behind "View entire message".', "Remove unused styles and comments, or shorten the email."));
  else if (kb > 80) out.push(chk("warn", `The email is ${kb} KB`, "Close to Gmail's 102 KB limit.", "Trim unused styles or shorten it a little."));
  else out.push(chk("good", `Size is fine (${kb} KB)`, "Under Gmail's 102 KB limit, so it won't be cut off."));
  if (!subject.trim()) out.push(chk("bad", "No subject line", "", "Write a subject line."));
  else {
    const issues = [];
    if (/\b[A-Z]{5,}\b/.test(subject)) issues.push("words in all caps");
    if (/!{2,}|\?{2,}/.test(subject)) issues.push("repeated ! or ?");
    if (/\$\$|\$\s?\d/.test(subject)) issues.push("dollar amounts");
    if (/^\s*(re|fwd?)\s*:/i.test(subject)) issues.push("a fake RE: or FWD:");
    const w = subject.match(SPAMMY);
    if (w) issues.push(`the phrase "${w[0]}"`);
    if (subject.length > 70) issues.push(`its length (${subject.length} characters; phones show about 40)`);
    out.push(issues.length ? chk("warn", "The subject line could trip filters", `It has ${issues.join(", ")}.`, "Write it the way you'd write to one customer you know.") : chk("good", "Subject line reads naturally", `"${subject}"`));
  }
  if (!pre.trim()) out.push(chk("info", "No preview text", `Without it, inboxes show the first words of the email, often a logo's alt text or "View in browser".`, "Add one short sentence as preview text."));
  const bw = text.match(SPAMMY);
  if (bw) out.push(chk("warn", `The email says "${bw[0]}"`, "Phrases like this are a classic spam sign.", "Say it in plainer words."));
  return { checks: sortChecks(out), words, images: imgs.length, links: web.length, kb };
}
async function apiDeliveryScan(env, ws, body) {
  let src = body;
  if (!String(body.html || "").trim() && body.campaign_id) {
    const c = await env.DB.prepare("SELECT subject, preheader, html FROM campaigns WHERE id = ? AND ws = ?").bind(+body.campaign_id, ws.id).first();
    if (c) src = c;
  }
  if (!String(src.html || "").trim()) return json({ error: "Write the email first." }, 400);
  return json({ ...scanEmail(ws, src), checked_at: now() });
}
var FREE = [
  ["Gmail", /^(gmail|googlemail)\.com$/],
  ["Outlook.com / Hotmail", /^(outlook|hotmail|live|msn)\.(com|co\.uk|net)$/],
  ["iCloud", /^(icloud|me|mac)\.com$/],
  ["Yahoo / AOL", /^(yahoo|ymail|rocketmail|aol|aim|verizon|att|sbcglobal|bellsouth)\.(com|net|co\.uk)$/]
];
var FIX = {
  "Gmail": "Check your domain in Google Postmaster Tools (free) for its reputation. Keep spam complaints under 0.1%, and send the next few campaigns only to engaged people.",
  "Outlook.com / Hotmail": "Microsoft weighs reputation and links heavily. Keep every link on your own domain, send only to engaged people for a few sends, and sign up for Microsoft SNDS. Ask a reader on Outlook to mark it Not junk.",
  "iCloud": "Apple is strict about DKIM and DMARC lining up with the From address, and about cold lists. Send to engaged people first and ask them to add your address to their contacts.",
  "Yahoo / AOL": "Yahoo and AOL punish email to old, inactive addresses. Stop sending to Yahoo and AOL addresses that haven't opened or clicked in 6 months, and sign up for the Yahoo Complaint Feedback Loop.",
  "Microsoft 365": "Company mailboxes on Microsoft 365 often send bulk email to Junk or Quarantine. Keep links on your own domain, keep the email mostly text, and ask the companies you work with to add your domain to their safe senders.",
  "Google Workspace": "Treat it like Gmail: check Google Postmaster Tools and send to engaged people first.",
  "Security gateway": "Proofpoint, Mimecast and Barracuda hold bulk email in quarantine. Ask your customers' IT to allowlist your domain, and keep the email mostly text with links on your own domain."
};
async function apiDeliveryInbox(env, ws, url) {
  const days = Math.max(7, Math.min(180, parseInt(url.searchParams.get("days") || "30", 10) || 30));
  const cid = parseInt(url.searchParams.get("campaign") || "0", 10) || 0;
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const campaigns = await rows(env.DB.prepare("SELECT id, name, subject, started_at, total FROM campaigns WHERE ws = ? AND started_at IS NOT NULL AND status IN ('sent','sending','paused','canceled') ORDER BY started_at DESC LIMIT 30").bind(ws.id));
  const data = await rows(env.DB.prepare(`SELECT lower(substr(email, instr(email, '@') + 1)) AS d, COUNT(*) AS n,
      SUM(delivered_at IS NOT NULL) AS dlv, SUM(bounced_at IS NOT NULL) AS bnc, SUM(complained_at IS NOT NULL) AS cmp,
      SUM(h_open_at IS NOT NULL) AS hum, SUM(h_click_at IS NOT NULL) AS clk, SUM(h_open_at IS NOT NULL OR m_hits > 0) AS seen
    FROM sends WHERE ws = ?1 AND test = 0 AND status = 'sent' AND ${cid ? "campaign_id = ?2" : "sent_at >= ?2"} GROUP BY d`).bind(ws.id, cid || since));
  const mx = /* @__PURE__ */ new Map();
  const doms = data.map((r) => r.d);
  for (let i = 0; i < doms.length; i += 90) {
    const part = doms.slice(i, i + 90);
    for (const r of await rows(env.DB.prepare(`SELECT domain, kind FROM mx_cache WHERE domain IN (${part.map(() => "?").join(",")})`).bind(...part))) mx.set(r.domain, r.kind);
  }
  const groups = /* @__PURE__ */ new Map();
  const add = (name, kind, r) => {
    let g = groups.get(name);
    if (!g) groups.set(name, g = { provider: name, kind, domains: 0, sent: 0, delivered: 0, bounced: 0, complained: 0, readers: 0, clickers: 0, seen: 0 });
    g.domains++;
    g.sent += r.n;
    g.delivered += r.dlv;
    g.bounced += r.bnc;
    g.complained += r.cmp;
    g.readers += r.hum;
    g.clickers += r.clk;
    g.seen += r.seen;
  };
  let pending = 0;
  for (const r of data) {
    const free = FREE.find(([, re]) => re.test(r.d));
    if (free) {
      add(free[0], free[0], r);
      continue;
    }
    const k = mx.get(r.d);
    if (!k) {
      pending++;
      add("Company email (provider not looked up yet)", "pending", r);
    } else if (k === "none") add("Domains that no longer take email", "none", r);
    else add(k === "Other mail host" ? "Company email on other mail hosts" : k === "Security gateway" ? "Company email behind a security filter" : "Company email on " + k, k, r);
  }
  const list = [...groups.values()];
  const isFree = (g) => FREE.some(([nm]) => nm === g.kind);
  const tot = list.reduce((a, g) => ({ d: a.d + g.delivered, r: a.r + g.readers }), { d: 0, r: 0 });
  const peer = (free) => list.filter((x) => x.kind !== "pending" && x.kind !== "none" && isFree(x) === free).reduce((a, x) => ({ d: a.d + x.delivered, s: a.s + x.seen }), { d: 0, s: 0 });
  const peers = { true: peer(true), false: peer(false) };
  for (const g of list) {
    const base2 = g.delivered || g.sent;
    const restD = tot.d - g.delivered, pp = peers[isFree(g)], peerD = pp.d - g.delivered;
    const expR = restD ? base2 * (tot.r - g.readers) / restD : 0, expS = peerD > 0 ? base2 * (pp.s - g.seen) / peerD : 0;
    g.bounce_rate = g.sent ? g.bounced / g.sent : 0;
    g.read_rate = base2 ? g.readers / base2 : 0;
    g.seen_rate = base2 ? g.seen / base2 : 0;
    g.others_read_rate = restD ? (tot.r - g.readers) / restD : 0;
    g.fix = FIX[g.kind] || "";
    const lowR = expR >= 4 && g.readers <= expR * 0.35, lowS = expS >= 8 && g.seen <= expS * 0.35;
    if (g.kind === "pending") Object.assign(g, { level: "info", verdict: "Being looked up", why: `${numTxt(g.domains)} company domains still need their mail provider looked up. This fills in over the next hour or two.` });
    else if (g.kind === "none") Object.assign(g, { level: "bad", verdict: "Dead addresses", why: "These domains no longer receive email. Sending to them hurts your reputation.", fix: "Remove these addresses from the list." });
    else if (expR < 4 && expS < 8) Object.assign(g, { level: "info", verdict: "Too few to judge", why: `Only ${numTxt(base2)} emails went to ${g.provider}, too few to compare.` });
    else if ((lowR || expR < 4) && (lowS || expS < 8)) Object.assign(g, { level: "bad", verdict: g.kind === "Security gateway" ? "Probably held in quarantine" : "Probably going to junk", why: `${pctTxt(g.read_rate)} of these readers opened or clicked, against ${pctTxt(g.others_read_rate)} everywhere else, and their mail apps barely loaded the email (${pctTxt(g.seen_rate)}).` });
    else if (expR >= 4 && g.readers <= expR * 0.6) Object.assign(g, { level: "warn", verdict: "Lower than the rest", why: `${pctTxt(g.read_rate)} opened or clicked, against ${pctTxt(g.others_read_rate)} everywhere else. Some of these emails are probably landing in junk.` });
    else Object.assign(g, { level: "good", verdict: "Looks normal", why: `${pctTxt(g.read_rate)} opened or clicked, in line with everyone else (${pctTxt(g.others_read_rate)}).`, fix: "" });
    if (g.level !== "bad" && g.kind !== "none" && g.sent >= 50 && g.bounce_rate > 0.05) Object.assign(g, { level: "bad", verdict: "Many bounces", why: `${pctTxt(g.bounce_rate)} of these emails bounced.`, fix: "The bounced addresses are already off the list. Check whether these contacts are old before the next send." });
  }
  list.sort((a, b) => b.sent - a.sent);
  return json({ days, campaign: cid || null, campaigns, providers: list, pending, checked_at: now() });
}
async function mxFill(env, limit) {
  const list = await rows(env.DB.prepare("SELECT DISTINCT lower(substr(email, instr(email, '@') + 1)) AS d FROM contacts WHERE lower(substr(email, instr(email, '@') + 1)) NOT IN (SELECT domain FROM mx_cache) LIMIT ?").bind(limit));
  const stmts = [];
  for (let i = 0; i < list.length; i += 20) {
    const part = list.slice(i, i + 20);
    const res = await Promise.all(part.map((r) => FREE.some(([, re]) => re.test(r.d)) ? Promise.resolve({ ok: true, free: true, answers: [] }) : doh(env, r.d, "MX")));
    part.forEach((r, k) => {
      const x = res[k];
      if (!x.ok) return;
      stmts.push(env.DB.prepare("INSERT OR REPLACE INTO mx_cache (domain, kind, checked_at) VALUES (?, ?, ?)").bind(r.d, x.free ? "free" : x.nx ? "none" : x.answers.length ? mxKind(x.answers) : "Other mail host", now()));
    });
  }
  if (stmts.length) await env.DB.batch(stmts);
  return stmts.length;
}

// src/track.js
var BURST_MS = 3e3;
async function record(env, s, kind, idx, request, ts) {
  const at = Date.parse(ts);
  let reason = machineReason(kind, request, s.sent_at, at);
  const cf = request.cf || {};
  const secs = s.sent_at ? Math.round((at - Date.parse(s.sent_at)) / 100) / 10 : null;
  if (!reason && kind === "click") {
    const lo = new Date(at - BURST_MS).toISOString();
    const other = await env.DB.prepare("SELECT COUNT(*) AS n FROM hits WHERE send_id = ? AND kind = 'click' AND ts >= ? AND COALESCE(idx, -1) != ?").bind(s.id, lo, idx == null ? -1 : idx).first();
    if (other && other.n) reason = "several links in seconds";
  }
  const human = !reason;
  const stmts = [
    env.DB.prepare("INSERT INTO hits (ws, send_id, kind, idx, ts, secs, org, country, ua, machine, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(s.ws, s.id, kind, idx == null ? null : idx, ts, secs, String(cf.asOrganization || "").slice(0, 120) || null, String(cf.country || "").slice(0, 4) || null, String(request.headers.get("user-agent") || "").slice(0, 300) || null, human ? 0 : 1, reason)
  ];
  if (kind === "open") stmts.push(env.DB.prepare(`UPDATE sends SET opened_at = COALESCE(opened_at, ?1)${human ? ", h_open_at = COALESCE(h_open_at, ?1)" : ", m_hits = m_hits + 1"} WHERE id = ?2`).bind(ts, s.id));
  else stmts.push(env.DB.prepare(`UPDATE sends SET clicked_at = COALESCE(clicked_at, ?1), opened_at = COALESCE(opened_at, ?1)${human ? ", h_click_at = COALESCE(h_click_at, ?1), h_open_at = COALESCE(h_open_at, ?1)" : ", m_hits = m_hits + 1"} WHERE id = ?2`).bind(ts, s.id));
  if (reason === "several links in seconds") {
    stmts.push(env.DB.prepare("UPDATE hits SET machine = 1, reason = 'several links in seconds' WHERE send_id = ? AND kind = 'click' AND machine = 0 AND ts >= ?").bind(s.id, new Date(at - BURST_MS).toISOString()));
  }
  if (human && s.contact_id) stmts.push(env.DB.prepare("UPDATE contacts SET last_open_at = ?1 WHERE id = ?2").bind(ts, s.contact_id));
  await env.DB.batch(stmts);
  if (reason === "several links in seconds") {
    const left = await env.DB.prepare("SELECT MIN(ts) AS o, MIN(CASE WHEN kind = 'click' THEN ts END) AS c FROM hits WHERE send_id = ? AND machine = 0").bind(s.id).first();
    await env.DB.prepare("UPDATE sends SET h_open_at = ?, h_click_at = ? WHERE id = ?").bind(left.o || null, left.c || null, s.id).run();
  }
}
async function open(token, env, ctx, request) {
  const id = await readToken(env, token);
  if (id && request.method === "GET") {
    const ts = now();
    ctx.waitUntil((async () => {
      const s = await env.DB.prepare("SELECT id, ws, sent_at, contact_id FROM sends WHERE id = ?").bind(id).first();
      if (!s) return;
      await record(env, s, "open", null, request, ts);
    })().catch((e) => console.error("open failed", e)));
  }
  return new Response(GIF, { headers: { "content-type": "image/gif", "cache-control": "no-store, max-age=0" } });
}
async function click(token, idxRaw, env, ctx, request) {
  const id = await readToken(env, token);
  if (!id) return new Response("This link is not valid.", { status: 404 });
  const s = await env.DB.prepare("SELECT s.id, s.ws, s.kind, s.step_id, s.campaign_id, s.contact_id, s.sent_at, f.kind AS flow_kind, w.site FROM sends s JOIN workspaces w ON w.id = s.ws LEFT JOIN flows f ON f.id = s.flow_id WHERE s.id = ?").bind(id).first();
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
    const idx = idxRaw === "h" ? null : parseInt(idxRaw, 10);
    ctx.waitUntil(record(env, s, "click", idx, request, ts).catch((e) => console.error("click failed", e)));
  }
  try {
    const u = new URL(url);
    const siteHost = s.site ? new URL(s.site).hostname.replace(/^www\./, "") : null;
    if (siteHost && u.hostname.replace(/^www\./, "") === siteHost && !u.searchParams.has("utm_source") && !/checkouts?\//.test(u.pathname)) {
      u.searchParams.set("utm_source", "mailvyo");
      u.searchParams.set("utm_medium", "email");
      u.searchParams.set("utm_campaign", s.kind === "campaign" ? "campaign-" + s.campaign_id : "flow-" + s.flow_kind);
      url = u.toString();
    }
  } catch {
  }
  return new Response(null, { status: 302, headers: { location: url, "cache-control": "no-store" } });
}
async function unsubscribe(token, request, env) {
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
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed', updated_at = ?1 WHERE contact_id = ?2 AND status = 'active'").bind(ts, s.contact_id)
    ]);
    if (s.status === "active") await log(env, s.ws, "unsubscribed", s.email, null);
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
async function verifySvix(secret, request, body) {
  const id = request.headers.get("svix-id"), ts = request.headers.get("svix-timestamp"), sigs = request.headers.get("svix-signature") || "";
  if (!id || !ts) return false;
  if (Math.abs(Date.now() / 1e3 - Number(ts)) > 600) return false;
  const key = await crypto.subtle.importKey("raw", b64ToBytes(secret.replace(/^whsec_/, "")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = bytesToB64(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${ts}.${body}`))));
  return sigs.split(" ").some((p) => {
    const [v, s] = p.split(",");
    return v === "v1" && safeEqual(s, mac);
  });
}
async function hook(wsId, request, env) {
  const ws = await env.DB.prepare("SELECT id, hook_secret FROM workspaces WHERE id = ?").bind(wsId).first();
  if (!ws || !ws.hook_secret) return json({ error: "unknown" }, 404);
  const body = await request.text();
  const secret = await unseal(env, ws.hook_secret);
  if (!secret || !await verifySvix(secret, request, body)) return json({ error: "bad signature" }, 401);
  let ev;
  try {
    ev = JSON.parse(body);
  } catch {
    return json({ error: "bad json" }, 400);
  }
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

// src/billing.js
async function stripe(env, method, path, params) {
  const body = params ? new URLSearchParams(params).toString() : void 0;
  const r = await fetch("https://api.stripe.com/v1" + path, {
    method,
    body,
    headers: { authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "content-type": "application/x-www-form-urlencoded", "stripe-version": "2025-03-31.basil" }
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error && d.error.message || "Stripe answered " + r.status);
  return d;
}
var priceFor = (env, tier) => tier === "plus" ? env.STRIPE_PRICE_PLUS : env.STRIPE_PRICE_BASE;
var tierOf = (env, priceId) => priceId && priceId === env.STRIPE_PRICE_PLUS ? "plus" : "base";
var ready2 = (env) => !!(env.STRIPE_SECRET_KEY && env.STRIPE_PRICE_BASE);
async function apiCheckout(env, ws, session, body) {
  if (selfHosted(env)) return json({ error: "This Mailvyo is self-hosted. There is nothing to pay." }, 400);
  if (!ready2(env)) return json({ error: "Payments are not switched on yet. You can keep using your free trial." }, 503);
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
      mode: "subscription",
      customer,
      client_reference_id: ws.id,
      "line_items[0][price]": priceFor(env, tier),
      "line_items[0][quantity]": "1",
      "subscription_data[metadata][ws]": ws.id,
      ...(ws.trial_ends && Date.parse(ws.trial_ends) > Date.now() + 2 * 864e5 ? { "subscription_data[trial_end]": String(Math.floor(Date.parse(ws.trial_ends) / 1e3)) } : {}),
      allow_promotion_codes: "true",
      success_url: `${base(env)}/app/settings?billing=done`,
      cancel_url: `${base(env)}/app/settings?billing=canceled`
    });
    return json({ url: s.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
async function apiPortal(env, ws) {
  if (!ready2(env) || !ws.stripe_customer) return json({ error: "There is no subscription to manage yet." }, 400);
  try {
    const p = await stripe(env, "POST", "/billing_portal/sessions", { customer: ws.stripe_customer, return_url: `${base(env)}/app/settings`, ...(env.STRIPE_PORTAL ? { configuration: env.STRIPE_PORTAL } : {}) });
    return json({ url: p.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
async function apiTier(env, ws, body) {
  if (!ready2(env) || !ws.stripe_sub) return json({ error: "Subscribe first." }, 400);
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
  if (Math.abs(Date.now() / 1e3 - Number(parts.t)) > 600) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.STRIPE_WEBHOOK_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${parts.t}.${body}`)));
  return sigs.some((s) => safeEqual(s, mac));
}
function planOf(status) {
  if (status === "active" || status === "trialing") return "active";
  if (status === "past_due" || status === "unpaid") return "past_due";
  return "canceled";
}
async function stripeHook(request, env) {
  const body = await request.text();
  if (!await verifyStripe(env, request, body)) return json({ error: "bad signature" }, 400);
  const ev = JSON.parse(body);
  const o = ev.data && ev.data.object;
  if (!o) return json({ ok: true });
  if (ev.type === "checkout.session.completed" && o.mode === "subscription" && o.client_reference_id) {
    await env.DB.prepare("UPDATE workspaces SET stripe_customer = ?, stripe_sub = ?, plan = 'active', paused = CASE WHEN paused LIKE 'Billing%' THEN NULL ELSE paused END WHERE id = ?").bind(o.customer, o.subscription, o.client_reference_id).run();
    await log(env, o.client_reference_id, "subscribed", null, null);
  } else if (ev.type.startsWith("customer.subscription.")) {
    const wsId = o.metadata && o.metadata.ws || (await env.DB.prepare("SELECT id FROM workspaces WHERE stripe_sub = ? OR stripe_customer = ?").bind(o.id, o.customer).first() || {}).id;
    if (!wsId) return json({ ok: true, unknown: true });
    const item = o.items && o.items.data && o.items.data[0];
    const end = item && item.current_period_end || o.current_period_end;
    const plan = ev.type === "customer.subscription.deleted" ? "canceled" : planOf(o.status);
    await env.DB.prepare("UPDATE workspaces SET stripe_sub = ?, stripe_customer = ?, plan = ?, tier = ?, period_end = ? WHERE id = ?").bind(o.id, o.customer, plan, tierOf(env, item && item.price && item.price.id), end ? new Date(end * 1e3).toISOString() : null, wsId).run();
    await log(env, wsId, "billing_" + plan, null, o.status);
  }
  return json({ ok: true });
}

// src/pages/site.html
var site_default = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Mailvyo: send the newsletter, automate the follow-up</title>
<meta name="description" content="Mailvyo sends your newsletter and runs the Shopify follow-up emails after it: welcome, abandoned checkout, post-purchase and winback. $9 a month, sent through your own Resend account.">
<meta name="theme-color" content="#14233a">
<link rel="icon" href="/icon.svg"><link rel="apple-touch-icon" href="/icon-180.png"><link rel="manifest" href="/manifest.webmanifest">
<script>/*CONFIG*/<\/script>
<meta property="og:title" content="Mailvyo: send the newsletter, automate the follow-up">
<meta property="og:description" content="Newsletters and automated follow-ups for your store: welcome, abandoned checkout, post-purchase and winback. $9 a month, sent through your own Resend.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://mailvyo.com/">
<meta property="og:site_name" content="Mailvyo">
<meta property="og:image" content="https://mailvyo.com/og.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Mailvyo: Life after send. Newsletters + automated follow-ups.">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Mailvyo: send the newsletter, automate the follow-up">
<meta name="twitter:description" content="Newsletters and automated follow-ups for your store. $9 a month, sent through your own Resend.">
<meta name="twitter:image" content="https://mailvyo.com/og.jpg">
<link rel="canonical" href="https://mailvyo.com/">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@500;600;700;800&family=Newsreader:ital,opsz,wght@0,6..72,500;0,6..72,600;1,6..72,500;1,6..72,600&display=swap" rel="stylesheet">
<style>
:root{--cream:#f6f1e7;--card:#fbf8f2;--navy:#14233a;--ink:#14233a;--red:#e2401c;--red-ink:#c7340f;--muted:#4c5566;--rule:#14233a;--soft:#d9d0c0;--grid:#e6f1f6;--gridline:#bcdcea;
--sans:"Inter Tight",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;--serif:"Newsreader",Georgia,"Times New Roman",serif}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--cream);color:var(--ink);font:17px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
a{color:inherit}
:focus-visible{outline:3px solid var(--red);outline-offset:3px}
.wrap{max-width:1440px;margin:0 auto;padding:0 clamp(18px,2.6vw,40px)}
/* header */
header{position:sticky;top:0;z-index:20;background:var(--cream)}
.bar{display:flex;align-items:center;gap:24px;height:78px;border-bottom:2px solid var(--rule)}
.logo{display:flex;align-items:center;gap:12px;font:800 34px/1 var(--sans);letter-spacing:-.045em;text-decoration:none;color:var(--navy)}
.logo svg{width:42px;height:30px;flex:none}
nav.main{display:flex;gap:clamp(24px,4vw,60px);margin-left:auto;margin-right:auto}
nav.main a,.login{font-weight:500;font-size:20px;text-decoration:none}
nav.main a:hover,.login:hover{text-decoration:underline;text-underline-offset:5px}
.right{display:flex;align-items:center;gap:30px}
.btn{display:inline-flex;align-items:center;gap:10px;background:var(--navy);color:#fff;text-decoration:none;font-weight:600;font-size:20px;padding:0 26px;min-height:50px;border-radius:3px;border:0;cursor:pointer;font-family:var(--sans)}
.btn:hover{background:#0b1626}
.btn svg,.link svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
.link{font-weight:500;font-size:22px;text-decoration:underline;text-decoration-thickness:2px;text-underline-offset:7px}
/* hero */
.hero{display:grid;grid-template-columns:minmax(0,41fr) minmax(0,59fr);gap:clamp(18px,1.6vw,28px);padding-top:clamp(28px,2.4vw,36px);align-items:start}
main{overflow-x:clip}
.hero-copy{padding-top:clamp(18px,2vw,30px)}
h1{margin:0;font:800 clamp(52px,6.6vw,104px)/.93 var(--sans);letter-spacing:-.055em;color:var(--navy)}
h1 em{display:block;font:italic 600 clamp(52px,6.5vw,102px)/.98 var(--serif);letter-spacing:-.035em;color:var(--red);margin:6px 0 0 -6px}
.lede{font-size:clamp(19px,1.75vw,27px);line-height:1.38;margin:30px 0 34px;max-width:590px}
.ctas{display:flex;gap:40px;align-items:center;flex-wrap:wrap;margin-bottom:40px}
.ctas .btn{font-size:clamp(20px,1.8vw,27px);min-height:60px;padding:0 36px}
/* hero visual */
.stage{position:relative;background-color:var(--grid);background-image:linear-gradient(var(--gridline) 1px,transparent 1px),linear-gradient(90deg,var(--gridline) 1px,transparent 1px);background-size:15px 15px;border:1px solid #cfe3ee;min-height:clamp(480px,44vw,680px);overflow:hidden}
.waves{position:absolute;right:22px;top:16px;width:clamp(110px,10vw,160px)}
.preview{position:absolute;left:5.5%;top:6%;width:61%;background:var(--card);border-radius:8px;box-shadow:0 18px 40px rgba(20,35,58,.16),0 2px 6px rgba(20,35,58,.1);padding:0 0 22px}
.pv-top{display:flex;align-items:center;gap:22px;padding:14px 22px 12px;border-bottom:2px solid var(--navy);margin:0 0 22px;font:500 clamp(15px,1.4vw,22px)/1.2 var(--serif)}
.dots{display:flex;gap:6px}.dots i{width:11px;height:11px;border-radius:50%;background:var(--red)}
.pv-title{font:500 clamp(40px,4.8vw,74px)/1 var(--serif);letter-spacing:-.025em;margin:0 22px 18px}
.pv-photo{display:block;margin:0 22px;width:calc(100% - 44px);aspect-ratio:444/346;object-fit:cover;background:#d9c7b6}
.pv-link{display:inline-flex;align-items:center;gap:10px;margin:16px 22px 0 38px;font:italic 500 clamp(18px,1.7vw,26px)/1.2 var(--serif);text-decoration:none;border-bottom:2.5px solid var(--red);padding:0 2px 6px}
.pv-link svg{width:18px;height:18px;fill:none;stroke:var(--navy);stroke-width:2;stroke-linecap:round}
.flow{position:absolute;right:3%;top:39%;width:44%;max-width:340px;background:var(--card);border-radius:8px;box-shadow:0 18px 40px rgba(20,35,58,.18),0 2px 6px rgba(20,35,58,.1);padding:18px 18px 20px}
.flow-h{display:flex;justify-content:space-between;align-items:center;font:500 clamp(18px,1.75vw,27px)/1.15 var(--serif);padding:0 6px 12px;border-bottom:2px solid var(--navy);margin-bottom:22px}
.flow-h i{width:11px;height:11px;border-radius:50%;background:var(--red)}
.node{display:flex;align-items:center;gap:16px;border:1.5px solid var(--navy);border-radius:5px;padding:14px 18px;font:400 clamp(15px,1.35vw,21px)/1.2 var(--serif)}
.node svg{width:30px;height:30px;flex:none;fill:none;stroke:var(--navy);stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.arrow{display:flex;justify-content:center;height:36px}
.arrow svg{width:16px;height:36px;fill:none;stroke:var(--red);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
/* band */
.band{background:var(--navy);color:#fff;margin-top:clamp(24px,2vw,34px)}
.band .wrap{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr) minmax(0,1fr);align-items:center;padding-top:44px;padding-bottom:44px}
.band h2{margin:0;font:500 clamp(34px,3.5vw,56px)/1.02 var(--serif);letter-spacing:-.03em;padding-right:28px}
.band h2 span{white-space:nowrap}
.band .col{border-left:1.5px solid #8b97a8;padding:4px 0 4px clamp(20px,3vw,48px);min-height:120px;display:flex;flex-direction:column;justify-content:center}
.band .col h3{display:flex;align-items:center;gap:22px;margin:0 0 10px;font:500 clamp(26px,2.5vw,40px)/1.1 var(--serif);letter-spacing:-.02em}
.band .col h3 svg{width:54px;height:40px;flex:none;fill:none;stroke:#fff;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.band .col p{margin:0;font-size:clamp(17px,1.5vw,23px);line-height:1.35;color:#e8ecf2}
.band a{text-decoration:none}.band a:hover h3{text-decoration:underline;text-underline-offset:6px;text-decoration-thickness:1.5px}
/* sections */
section.part{padding:clamp(56px,6vw,96px) 0;border-bottom:2px solid var(--rule)}
.kicker{display:inline-block;font:600 15px/1 var(--sans);letter-spacing:.14em;text-transform:uppercase;color:var(--red-ink);margin-bottom:18px}
h2.big{margin:0 0 18px;font:800 clamp(38px,4.4vw,66px)/1 var(--sans);letter-spacing:-.045em}
h2.big em{font:italic 600 1.02em/1 var(--serif);color:var(--red);letter-spacing:-.03em}
.intro{font-size:clamp(18px,1.5vw,23px);max-width:760px;margin:0 0 40px;color:var(--muted)}
.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;border-top:2px solid var(--rule)}
.grid4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;border-top:2px solid var(--rule)}
.item{padding:26px 28px 30px 0}
.item+.item{padding-left:28px;border-left:1.5px solid var(--soft)}
.item h3{margin:0 0 8px;font:500 clamp(23px,1.9vw,30px)/1.15 var(--serif);letter-spacing:-.015em}
.item p{margin:0;color:var(--muted);font-size:17px}
.item .when{display:block;font:600 13px/1 var(--sans);letter-spacing:.12em;text-transform:uppercase;color:var(--red-ink);margin-bottom:14px}
.split{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:clamp(30px,5vw,80px);align-items:start}
.guards{list-style:none;margin:0;padding:0;border-top:2px solid var(--rule)}
.guards li{display:grid;grid-template-columns:44px minmax(0,1fr);gap:14px;padding:18px 0;border-bottom:1.5px solid var(--soft)}
.guards svg{width:30px;height:30px;fill:none;stroke:var(--red);stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;margin-top:2px}
.guards b{display:block;font:500 22px/1.2 var(--serif);margin-bottom:3px}
.guards span{color:var(--muted)}
/* pricing + signup */
.price{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);border:2px solid var(--rule);background:var(--card)}
.price>div{padding:clamp(26px,3vw,44px)}
.price>div+div{border-left:2px solid var(--rule)}
.price .amt{font:800 clamp(56px,6vw,88px)/1 var(--sans);letter-spacing:-.05em}
.price .amt small{font:italic 500 .34em var(--serif);letter-spacing:0;color:var(--muted);margin-left:8px}
.price ul{margin:22px 0 0;padding:0;list-style:none}
.price li{padding:9px 0 9px 30px;position:relative;border-bottom:1px solid var(--soft)}
.price li:before{content:"";position:absolute;left:4px;top:17px;width:12px;height:7px;border-left:2.5px solid var(--red);border-bottom:2.5px solid var(--red);transform:rotate(-45deg)}
form.join{display:flex;gap:12px;flex-wrap:wrap;margin-top:22px}
form.join input[type=email]{flex:1;min-width:220px;min-height:56px;border:2px solid var(--navy);border-radius:3px;background:#fff;padding:0 16px;font:500 19px var(--sans);color:var(--navy)}
form.join .btn{min-height:56px}
.pt{font:500 clamp(28px,2.4vw,38px)/1.1 var(--serif);letter-spacing:-.02em;margin:0 0 10px}.pm{margin:0;color:var(--muted)}.pm a{color:var(--navy)}
.self{margin-top:34px;padding-top:26px;border-top:1px solid var(--soft)}.self .pt{font-size:clamp(22px,1.8vw,28px)}
.hp{position:absolute;left:-5000px;width:1px;height:1px;overflow:hidden}
.msg{min-height:24px;margin-top:12px;font-weight:600}.msg.ok{color:#2f6b3a}.msg.err{color:var(--red-ink)}
footer{padding:34px 0 46px;color:var(--muted);font-size:15px}
footer .wrap{display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap}
footer a{text-decoration:none}footer a:hover{text-decoration:underline}
/* responsive */
@media (max-width:1100px){nav.main{gap:28px}nav.main a,.login{font-size:18px}.right{gap:20px}.btn{font-size:18px}}
@media (max-width:980px){
.hero{grid-template-columns:1fr}
.stage{min-height:0;height:clamp(460px,92vw,700px)}
.band .wrap{grid-template-columns:1fr 1fr}.band h2{grid-column:1/-1;padding:0 0 26px}
.band .col:first-of-type{border-left:0;padding-left:0}
.grid4{grid-template-columns:1fr 1fr}.grid4 .item:nth-child(3){border-left:0;padding-left:0}.grid4 .item:nth-child(n+3){border-top:1.5px solid var(--soft)}
.split{grid-template-columns:1fr}
}
@media (max-width:760px){
nav.main{display:none}.right{margin-left:auto;gap:16px}.login{font-size:17px}
.bar{height:64px}.logo{font-size:28px}.logo svg{width:34px;height:24px}
.right .btn{font-size:16px;min-height:42px;padding:0 14px}
.ctas{gap:24px}.ctas .btn{width:100%;justify-content:center}
h1 em{margin-left:-3px}
.stage{height:auto;padding:18px 12px 22px}
.preview{position:relative;left:auto;top:auto;width:90%}
.flow{position:relative;right:auto;top:auto;width:74%;margin:-96px 0 0 auto}
.band h2 span{white-space:normal}
.node{padding:10px 12px;gap:10px}.node svg{width:24px;height:24px}.arrow{height:24px}.arrow svg{height:24px}
.band .wrap{grid-template-columns:1fr}.band .col{border-left:0;padding:18px 0;border-top:1.5px solid #3c4a5f;min-height:0}
.grid3,.grid4{grid-template-columns:1fr}.item,.item+.item{padding:22px 0;border-left:0}.item+.item{border-top:1.5px solid var(--soft)}
.price{grid-template-columns:1fr}.price>div+div{border-left:0;border-top:2px solid var(--rule)}
}
@media (max-width:420px){.right .btn{display:none}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
</style>
</head>
<body>
<header>
  <div class="wrap bar">
    <a class="logo" href="/" aria-label="Mailvyo home"><svg viewBox="0 0 42 30" aria-hidden="true"><rect x="1" y="1" width="40" height="28" rx="3" fill="#e2401c"/><path d="M3 4l18 13L39 4" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/></svg>mailvyo</a>
    <nav class="main" aria-label="Main"><a href="#campaigns">Campaigns</a><a href="#automations">Automations</a><a href="#pricing">Pricing</a></nav>
    <div class="right"><a class="login" href="/login">Log in</a><a class="btn" href="#start">Get started <svg viewBox="0 0 24 24"><path d="M7 17 17 7M8 7h9v9"/></svg></a></div>
  </div>
</header>
<main>
<div class="wrap hero">
  <div class="hero-copy">
    <h1>Send the newsletter.<em>Automate the follow-up.</em></h1>
    <p class="lede">Create email campaigns and build the customer journeys that follow, all in Mailvyo.</p>
    <div class="ctas"><a class="btn" href="#start">Get started <svg viewBox="0 0 24 24"><path d="M7 17 17 7M8 7h9v9"/></svg></a><a class="link" href="#campaigns">Explore the platform</a></div>
  </div>
  <div class="stage" aria-hidden="true">
    <svg class="waves" viewBox="0 0 160 70"><g fill="none" stroke="#e2401c" stroke-width="2.4" stroke-linecap="round"><path d="M2 14c13-10 26-10 39 0s26 10 39 0 26-10 39 0 26 10 39 0"/><path d="M2 30c13-10 26-10 39 0s26 10 39 0 26-10 39 0 26 10 39 0"/><path d="M2 46c13-10 26-10 39 0s26 10 39 0 26-10 39 0 26 10 39 0"/><path d="M2 62c13-10 26-10 39 0s26 10 39 0 26-10 39 0 26 10 39 0"/></g></svg>
    <div class="preview">
      <div class="pv-top"><span class="dots"><i></i><i></i><i></i></span>Campaign preview</div>
      <div class="pv-title">Sunday Roast</div>
      <img class="pv-photo" src="/hero.webp" alt="" width="444" height="346">
      <span class="pv-link">Shop the roast <svg viewBox="0 0 24 24"><path d="M7 17 17 7M8 7h9v9"/></svg></span>
    </div>
    <div class="flow">
      <div class="flow-h">Follow-up flow <i></i></div>
      <div class="node"><svg viewBox="0 0 32 32"><path d="M13 12l11 4-5 2 4 5-2 2-4-5-2 5z"/><path d="M9 3v4M3 9h4M4.5 4.5l3 3M15 4.5l-2.5 2.5M4.5 15l2.5-2.5"/></svg>Clicks shop link</div>
      <div class="arrow"><svg viewBox="0 0 16 36"><path d="M8 2v30M3 26l5 6 5-6"/></svg></div>
      <div class="node"><svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="12"/><path d="M16 9v7l5 3"/></svg>Wait 1 day</div>
      <div class="arrow"><svg viewBox="0 0 16 36"><path d="M8 2v30M3 26l5 6 5-6"/></svg></div>
      <div class="node"><svg viewBox="0 0 32 32"><rect x="3" y="7" width="26" height="18" rx="1.5"/><path d="M3 8l13 10L29 8"/></svg>Send brew guide</div>
    </div>
  </div>
</div>

<div class="band">
  <div class="wrap">
    <h2><span>One audience.</span><br><span>Two ways to reach them.</span></h2>
    <a class="col" href="#campaigns"><h3><svg viewBox="0 0 54 40"><rect x="3" y="4" width="48" height="32" rx="2"/><path d="M3 5l24 18L51 5"/></svg>Campaigns</h3><p>Send a newsletter to your list.</p></a>
    <a class="col" href="#automations"><h3><svg viewBox="0 0 54 40"><rect x="20" y="2" width="14" height="10" rx="1.5"/><rect x="3" y="28" width="14" height="10" rx="1.5"/><rect x="37" y="28" width="14" height="10" rx="1.5"/><path d="M27 12v8M10 28v-8h34v8"/></svg>Automations</h3><p>Follow up when a subscriber takes action.</p></a>
  </div>
</div>

<section class="part" id="campaigns">
  <div class="wrap">
    <span class="kicker">Campaigns</span>
    <h2 class="big">Your newsletter, <em>sent properly.</em></h2>
    <p class="intro">Write it, or paste the HTML you already have. Mailvyo handles the sending, the list and the numbers.</p>
    <div class="grid4">
      <div class="item"><h3>Paste or write</h3><p>Bring your own HTML or start from a layout. A live preview shows it on desktop and phone before it goes out.</p></div>
      <div class="item"><h3>Engaged first</h3><p>Send to everyone, or only the people most likely to open. Schedule it for later in your own time zone.</p></div>
      <div class="item"><h3>A clean list</h3><p>Bounces, spam complaints and unsubscribes come off the list by themselves. One click unsubscribes, as inboxes now require.</p></div>
      <div class="item"><h3>Honest numbers</h3><p>Opens and clicks from email security scanners are filtered out, so the stats show people, not robots.</p></div>
    </div>
  </div>
</section>

<section class="part" id="automations">
  <div class="wrap">
    <span class="kicker">Automations</span>
    <h2 class="big">The follow-up <em>runs itself.</em></h2>
    <p class="intro">Connect your Shopify store and Mailvyo sends the right email when a customer signs up, leaves checkout, buys or goes quiet.</p>
    <div class="grid4">
      <div class="item"><span class="when">When they sign up</span><h3>Welcome</h3><p>Say hello and show them where to start.</p></div>
      <div class="item"><span class="when">When they leave checkout</span><h3>Abandoned checkout</h3><p>Bring them back to the cart they left, with the items and the total.</p></div>
      <div class="item"><span class="when">After they buy</span><h3>Post-purchase</h3><p>Thank them, help them use it, and remind them when it is time to reorder.</p></div>
      <div class="item"><span class="when">When they go quiet</span><h3>Winback</h3><p>Reach customers who have not ordered in a while.</p></div>
    </div>
    <div class="split" style="margin-top:56px">
      <div><h3 style="font:500 clamp(30px,2.6vw,42px)/1.08 var(--serif);letter-spacing:-.02em;margin:0 0 14px">Built so you never send the wrong email.</h3><p class="intro" style="margin:0">Every email is checked against the latest store data the moment before it goes out.</p></div>
      <ul class="guards">
        <li><svg viewBox="0 0 32 32"><path d="M16 3l11 4v8c0 7-5 12-11 14C10 27 5 22 5 15V7z"/><path d="M11 16l4 4 7-8"/></svg><div><b>Consent first</b><span>Marketing flows only reach people who said yes to email. An unsubscribe stops everything at once.</span></div></li>
        <li><svg viewBox="0 0 32 32"><path d="M6 16h20M18 8l8 8-8 8"/></svg><div><b>Stops when they buy</b><span>An order ends the abandoned-checkout and winback emails for that person.</span></div></li>
        <li><svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="12"/><path d="M16 9v7l5 3"/></svg><div><b>Never too much</b><span>No one gets more than one follow-up email in 16 hours.</span></div></li>
        <li><svg viewBox="0 0 32 32"><path d="M4 26h24M8 22V14M14 22V9M20 22V12M26 22V5"/></svg><div><b>Warm-up built in</b><span>New senders start small and grow every few days, so mail lands in the inbox.</span></div></li>
        <li><svg viewBox="0 0 32 32"><path d="M16 4v24M21 9c-1-2-3-3-5-3-3 0-5 2-5 4 0 6 10 3 10 9 0 2-2 4-5 4-2 0-4-1-5-3"/></svg><div><b>Revenue per email</b><span>See which email brought the order back, not just who opened it.</span></div></li>
      </ul>
    </div>
  </div>
</section>

<section class="part" id="pricing">
  <div class="wrap">
    <span class="kicker">Pricing</span>
    <h2 class="big">One price. <em>Your own sending.</em></h2>
    <div class="price" id="start">
      <div>
        <div class="amt">$9<small>a month per store</small></div>
        <ul><li>Campaigns and all four automations</li><li>Shopify connection</li><li>Up to 10,000 contacts, then $29 a month</li><li>Bounce, spam and unsubscribe handling</li><li>Opens, clicks and revenue per email</li><li>Sends through your own Resend account. You pay Resend for sending; their free plan covers small stores.</li></ul>
      </div>
      <div>
        <div id="cta-open" hidden>
          <h3 class="pt">Try it free for 14 days</h3>
          <p class="pm">No card needed to start. Connect Resend and Shopify, and your automations are ready to switch on.</p>
          <p style="margin:22px 0 0"><a class="btn" href="/signup">Start your free trial <svg viewBox="0 0 24 24"><path d="M7 17 17 7M8 7h9v9"/></svg></a></p>
        </div>
        <div id="cta-wait">
          <h3 class="pt">Get early access</h3>
          <p class="pm">Mailvyo is opening to a first group of stores. Leave your email and we will send you an invite. <a href="/signup">Have an invite?</a></p>
          <form class="join" id="join" novalidate>
            <label class="hp" aria-hidden="true">Company <input name="company" tabindex="-1" autocomplete="off"></label>
            <input type="email" name="email" placeholder="you@yourstore.com" aria-label="Email address" required autocomplete="email">
            <button class="btn" type="submit">Join the list <svg viewBox="0 0 24 24"><path d="M7 17 17 7M8 7h9v9"/></svg></button>
          </form>
          <div class="msg" id="join-msg" role="status"></div>
        </div>
        <div class="self">
          <h3 class="pt">Or run it yourself, free</h3>
          <p class="pm">Mailvyo is open source under the MIT license. Deploy it to your own Cloudflare account and it costs you nothing. <span id="gh">The code goes public on GitHub at launch.</span></p>
        </div>
      </div>
    </div>
  </div>
</section>
</main>
<footer><div class="wrap"><span>\xA9 2026 Mailvyo</span><span><a href="#campaigns">Campaigns</a> \xB7 <a href="#automations">Automations</a> \xB7 <a href="#pricing">Pricing</a> \xB7 <a href="/login">Log in</a></span></div></footer>
<script>
(function () {
  const mv = window.MV || {};
  const open = !mv.inviteOnly && !mv.selfHosted;
  if (open) { document.getElementById("cta-open").hidden = false; document.getElementById("cta-wait").hidden = true; }
  document.querySelectorAll('a.btn[href="#start"]').forEach((a) => { if (mv.signedIn) { a.href = "/app"; a.firstChild.textContent = "Open Mailvyo "; } else if (open) a.href = "/signup"; });
  if (mv.signedIn) document.querySelectorAll('a[href="/login"]').forEach((a) => { a.href = "/app"; a.textContent = "Open app"; });
  if (mv.github) document.getElementById("gh").innerHTML = 'The code is on <a href="' + mv.github + '">GitHub</a>.';
})();
document.getElementById("join").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, m = document.getElementById("join-msg"), b = f.querySelector("button");
  const email = f.email.value.trim();
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}$/.test(email)) { m.className = "msg err"; m.textContent = "Enter a valid email address."; return; }
  b.disabled = true; m.className = "msg"; m.textContent = "Adding you\u2026";
  try {
    const r = await fetch("/join", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, company: f.company.value, source: location.search.slice(0, 120) }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "Something went wrong. Try again.");
    m.className = "msg ok"; m.textContent = "You are on the list. We will email you when your invite is ready.";
    f.reset();
  } catch (err) { m.className = "msg err"; m.textContent = err.message; }
  b.disabled = false;
});
<\/script>
</body>
</html>
`;

// src/pages/auth.html
var auth_default = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Mailvyo</title>
<meta name="robots" content="noindex">
<meta name="theme-color" content="#14233a">
<link rel="icon" href="/icon.svg"><link rel="apple-touch-icon" href="/icon-180.png"><link rel="manifest" href="/manifest.webmanifest">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@500;600;700;800&family=Newsreader:ital,opsz,wght@0,6..72,500;1,6..72,500&display=swap" rel="stylesheet">
<script>/*CONFIG*/<\/script>
<style>
:root{--cream:#f6f1e7;--card:#fbf8f2;--navy:#14233a;--red:#e2401c;--red-ink:#c7340f;--muted:#4c5566;--grid:#e6f1f6;--gridline:#bcdcea}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--cream);color:var(--navy);font:17px/1.5 "Inter Tight",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.bar{display:flex;align-items:center;justify-content:space-between;height:70px;margin:0 clamp(18px,2.6vw,40px);border-bottom:2px solid var(--navy)}
.bar a.sw{font-weight:500;font-size:17px;color:var(--navy)}
.logo{display:flex;align-items:center;gap:12px;font:800 30px/1 "Inter Tight",sans-serif;letter-spacing:-.045em;text-decoration:none;color:var(--navy)}
.logo svg{width:38px;height:27px}
.stage{flex:1;display:flex;align-items:center;justify-content:center;padding:40px 18px;background-color:var(--grid);background-image:linear-gradient(var(--gridline) 1px,transparent 1px),linear-gradient(90deg,var(--gridline) 1px,transparent 1px);background-size:15px 15px;margin:28px clamp(18px,2.6vw,40px) 40px;border:1px solid #cfe3ee}
.card{width:min(440px,100%);background:var(--card);border-radius:8px;box-shadow:0 18px 40px rgba(20,35,58,.16),0 2px 6px rgba(20,35,58,.1);padding:0 0 26px}
.top{display:flex;align-items:center;gap:18px;padding:14px 24px 12px;border-bottom:2px solid var(--navy);font:500 19px/1.2 Newsreader,Georgia,serif}
.dots{display:flex;gap:6px}.dots i{width:10px;height:10px;border-radius:50%;background:var(--red)}
h1{margin:22px 24px 4px;font:800 40px/1 "Inter Tight",sans-serif;letter-spacing:-.05em}
h1 em{font:italic 500 1.02em Newsreader,Georgia,serif;color:var(--red);letter-spacing:-.02em}
p{margin:0 24px 18px;color:var(--muted)}
label{display:block;margin:14px 24px 6px;font-weight:600;font-size:14px}
input{display:block;width:calc(100% - 48px);margin:0 24px;min-height:52px;border:2px solid var(--navy);border-radius:3px;background:#fff;padding:0 14px;font:500 18px "Inter Tight",sans-serif;color:var(--navy)}
input:focus{outline:3px solid #f3b4a4;outline-offset:1px}
.hint{margin:6px 24px 0;font-size:13px;color:var(--muted)}
button{display:flex;align-items:center;justify-content:center;gap:10px;width:calc(100% - 48px);margin:20px 24px 0;min-height:54px;border:0;border-radius:3px;background:var(--navy);color:#fff;font:600 19px "Inter Tight",sans-serif;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.err{margin:12px 24px 0;min-height:22px;color:var(--red-ink);font-weight:600;font-size:15px}
.ok{margin:12px 24px 0;color:#2f6b3a;font-weight:600;font-size:15px}
.foot{margin:8px 24px 0;font-size:15px;color:var(--muted)}.foot a{color:var(--navy);font-weight:600}
.fine{margin:14px 24px 0;font-size:13px;color:var(--muted)}.fine a{color:var(--muted)}
</style>
</head>
<body>
<div class="bar"><a class="logo" href="/"><svg viewBox="0 0 42 30" aria-hidden="true"><rect x="1" y="1" width="40" height="28" rx="3" fill="#e2401c"/><path d="M3 4l18 13L39 4" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/></svg>mailvyo</a><a class="sw" id="sw" href="/signup">Create an account</a></div>
<div class="stage">
  <!-- log in -->
  <form class="card" id="f-login" data-mode="login" hidden>
    <div class="top"><span class="dots"><i></i><i></i><i></i></span>Log in</div>
    <h1>Welcome <em>back.</em></h1>
    <p>Log in to your Mailvyo account.</p>
    <label for="l-email">Email</label><input id="l-email" name="email" type="email" autocomplete="email" required>
    <label for="l-pass">Password</label><input id="l-pass" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Log in</button>
    <div class="err" role="status"></div>
    <div class="foot"><a href="/forgot">Forgot your password?</a></div>
  </form>
  <!-- sign up -->
  <form class="card" id="f-signup" data-mode="signup" hidden>
    <div class="top"><span class="dots"><i></i><i></i><i></i></span>New account</div>
    <h1>Start <em>sending.</em></h1>
    <p id="su-lede">14 days free, no card needed. Then $9 a month per store.</p>
    <div id="su-invite" hidden><label for="s-invite">Invite code</label><input id="s-invite" name="invite" type="text" autocomplete="off" placeholder="MV-XXXXXXXX"></div>
    <label for="s-store">Store or brand name</label><input id="s-store" name="store_name" type="text" autocomplete="organization" required>
    <label for="s-site">Store web address <span style="font-weight:400;color:var(--muted)">(optional)</span></label><input id="s-site" name="site" type="text" inputmode="url" placeholder="yourstore.com">
    <label for="s-name">Your name</label><input id="s-name" name="name" type="text" autocomplete="name">
    <label for="s-email">Email</label><input id="s-email" name="email" type="email" autocomplete="email" required>
    <label for="s-pass">Password</label><input id="s-pass" name="password" type="password" autocomplete="new-password" minlength="10" required><div class="hint">At least 10 characters.</div>
    <button type="submit">Create account</button>
    <div class="err" role="status"></div>
    <div class="fine">By creating an account you agree to send email only to people who asked for it.</div>
  </form>
  <!-- forgot -->
  <form class="card" id="f-forgot" data-mode="forgot" hidden>
    <div class="top"><span class="dots"><i></i><i></i><i></i></span>Password</div>
    <h1>Forgot <em>it?</em></h1>
    <p>Enter your email and we'll send you a link to choose a new password.</p>
    <label for="g-email">Email</label><input id="g-email" name="email" type="email" autocomplete="email" required>
    <button type="submit">Send the link</button>
    <div class="err" role="status"></div>
    <div class="foot"><a href="/login">Back to log in</a></div>
  </form>
  <!-- reset -->
  <form class="card" id="f-reset" data-mode="reset" hidden>
    <div class="top"><span class="dots"><i></i><i></i><i></i></span>Password</div>
    <h1>New <em>password.</em></h1>
    <p>Choose a new password for your account.</p>
    <label for="r-pass">New password</label><input id="r-pass" name="password" type="password" autocomplete="new-password" minlength="10" required><div class="hint">At least 10 characters.</div>
    <button type="submit">Save and log in</button>
    <div class="err" role="status"></div>
  </form>
</div>
<script>
const mv = window.MV || {}, q = new URLSearchParams(location.search);
let mode = mv.mode || "login";
if (mode === "signup" && mv.selfHosted) document.getElementById("su-lede").textContent = "Create the account for this Mailvyo.";
if (mode === "signup" && mv.inviteOnly && !mv.selfHosted) {
  document.getElementById("su-invite").hidden = false;
  document.getElementById("su-lede").textContent = "Mailvyo is invite-only for now. Enter the code from your invite email.";
  if (q.get("invite")) document.getElementById("s-invite").value = q.get("invite");
}
if (q.get("email")) document.querySelectorAll('input[type=email]').forEach((i) => (i.value = q.get("email")));
const f = document.getElementById("f-" + mode) || document.getElementById("f-login");
f.hidden = false;
document.title = { login: "Log in", signup: "Create an account", forgot: "Forgot password", reset: "New password" }[mode] + " \xB7 Mailvyo";
const sw = document.getElementById("sw");
if (mode === "signup") { sw.href = "/login"; sw.textContent = "Log in"; }
if (mode === "login" && mv.inviteOnly) { sw.href = "/#start"; sw.textContent = "Get early access"; }
const go = () => { const nx = q.get("next") || "/app"; location.href = (/^\\/app(\\/[a-z0-9-]*)?$/i.test(nx) || /^\\/oauth\\/authorize\\?[^\\s]*$/.test(nx)) ? nx : "/app"; };
f.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = f.querySelector(".err"), b = f.querySelector("button");
  const data = Object.fromEntries(new FormData(f).entries());
  if (mode === "reset") data.code = q.get("code") || "";
  err.textContent = ""; b.disabled = true;
  try {
    const r = await fetch("/api/auth/" + mode, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || d.error) throw new Error(d.error || "Something went wrong. Try again.");
    if (mode === "forgot") { err.className = "ok"; err.textContent = "If there's an account for that email, the link is on its way. It works for one hour."; b.disabled = false; return; }
    go(); return;
  } catch (x) { err.className = "err"; err.textContent = x.message === "Failed to fetch" ? "Could not reach Mailvyo. Try again." : x.message; }
  b.disabled = false;
});
<\/script>
</body>
</html>
`;

// src/pages/app.html
var app_default = '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n<title>Mailvyo</title>\n<meta name="robots" content="noindex">\n<meta name="theme-color" content="#14233a">\n<meta name="apple-mobile-web-app-capable" content="yes">\n<meta name="mobile-web-app-capable" content="yes">\n<meta name="apple-mobile-web-app-title" content="Mailvyo">\n<meta name="apple-mobile-web-app-status-bar-style" content="default">\n<link rel="icon" href="/icon.svg"><link rel="apple-touch-icon" href="/icon-180.png"><link rel="manifest" href="/manifest.webmanifest">\n<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@400;500;600;700;800&family=Newsreader:ital,opsz,wght@0,6..72,500;0,6..72,600;1,6..72,500&display=swap" rel="stylesheet">\n<script>/*CONFIG*/<\/script>\n<style>\n:root{--cream:#f6f1e7;--card:#fbf8f2;--white:#fffdf9;--navy:#14233a;--navy-2:#22334d;--navy-3:#1c2c44;--ink:#14233a;--muted:#4c5566;--faint:#7a8191;--rule:#d6cdbd;--rule-soft:#e6dfd2;--wash:#efe8dc;\n--red:#e2401c;--red-ink:#c7340f;--red-wash:#fbe3da;--green:#2f6b3a;--green-wash:#dfe9d9;--amber:#7a5310;--amber-wash:#f6ecd5;--grid:#e6f1f6;--gridline:#bcdcea;\n--rail-w:clamp(230px,19vw,290px);--tab:64px;--sans:"Inter Tight",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;--serif:"Newsreader",Georgia,"Times New Roman",serif;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}\n*{box-sizing:border-box}html,body{margin:0}\nbody{background:var(--cream);color:var(--ink);font:16px/1.5 var(--sans);-webkit-font-smoothing:antialiased}\nbutton,input,textarea,select{font:inherit;color:inherit}\n[hidden]{display:none!important}\na{color:var(--navy)}\n:focus-visible{outline:3px solid var(--red);outline-offset:2px}\n.num{font-variant-numeric:tabular-nums}.muted{color:var(--muted)}.small{font-size:14px}\n/* rail */\n#rail{width:var(--rail-w);position:fixed;inset:0 auto 0 0;z-index:30;display:flex;flex-direction:column;overflow-y:auto;padding:24px 14px 20px;background:var(--navy);color:#f3f5f9}\n.brand{display:flex;align-items:center;gap:11px;padding:0 10px;font:800 30px/1 var(--sans);letter-spacing:-.05em;color:#fff;text-decoration:none}\n.brand svg{width:36px;height:26px;flex:none}\n.wsbox{margin:22px 4px 6px;position:relative}\n.wsbtn{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;min-height:48px;padding:8px 12px;border:1px solid #33465f;border-radius:5px;background:#1a2b43;color:#fff;cursor:pointer;text-align:left}\n.wsbtn b{font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.wsbtn small{display:block;color:#a9b4c4;font-size:12px;font-weight:500}\n.wsbtn svg{width:16px;height:16px;flex:none;fill:none;stroke:#a9b4c4;stroke-width:2}\n.wsmenu{position:absolute;left:0;right:0;top:calc(100% + 6px);background:#fff;color:var(--navy);border-radius:6px;box-shadow:0 18px 40px rgba(0,0,0,.25);padding:6px;z-index:5}\n.wsmenu button{display:block;width:100%;text-align:left;padding:10px 12px;border:0;background:none;border-radius:4px;cursor:pointer}\n.wsmenu button:hover{background:var(--wash)}.wsmenu button[aria-current]{font-weight:700}\n.wsmenu hr{border:0;border-top:1px solid var(--rule-soft);margin:4px 0}.wsmenu button b{display:block;font-weight:650}.wsmenu button .wm{display:block;margin-top:2px;font-size:12.5px;color:var(--muted)}.wsmenu button[aria-current]{background:var(--wash)}@media (max-width:760px){.wsmenu{left:auto;right:0;width:min(300px,calc(100vw - 32px))}}.wsmenu button[aria-current] b:after{content:" ✓";color:#e2401c}#a-stores,#p-stores,#eg-stores,.gstores{display:none!important}\n.rl{display:grid;gap:3px;margin-top:18px}\n.rl a{display:flex;align-items:center;gap:13px;min-height:46px;padding:8px 12px;border-radius:4px;color:#e9eef6;text-decoration:none;font-size:17px;font-weight:500}\n.rl a:hover{background:var(--navy-3)}\n.rl a[hidden]{display:none}\n.tr-legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin:0 0 10px;font-size:14px;color:var(--muted)}.tr-legend i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}\n.tr-bars rect.b{cursor:default}.tr-list{list-style:none;margin:0;padding:0}.tr-list li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;padding:9px 0;border-bottom:1px solid var(--rule-soft);font-size:15px}.tr-list li:last-child{border-bottom:0}.tr-list .bar{grid-column:1/-1;height:5px;border-radius:3px;background:var(--wash)}.tr-list .bar>i{display:block;height:5px;border-radius:3px;background:#2c5b94}.tr-list .bar.bot>i{background:#e2401c}.tr-kind{margin:14px 0 4px;font-size:12.5px;font-weight:650;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}.tr-kind:first-child{margin-top:0}\n@media (max-width:760px){#v-traffic .grid2{grid-template-columns:minmax(0,1fr)}}\n.rl a[aria-current="page"]{background:var(--navy-2);box-shadow:inset 4px 0 0 var(--red);color:#fff;font-weight:650}\n.rl svg,.tabbar svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex:none}\n.rail-foot{margin-top:auto;padding:16px 12px 0;border-top:1px solid #33465f;font-size:14px;color:#a9b4c4}\n.rail-foot a{color:#dfe6f0}\n.claude-st{display:flex;align-items:center;gap:11px;margin:0 -4px 14px;padding:10px 12px;border:1px solid #33465f;border-radius:5px;background:#1a2b43;text-decoration:none}\n.claude-st:hover{background:var(--navy-3)}\n.claude-st b{display:block;font-size:15px;font-weight:650;color:#fff}.claude-st small{display:block;font-size:12.5px;line-height:1.35;color:#a9b4c4}\n.cdot{width:10px;height:10px;border-radius:50%;flex:none;background:#36c275;box-shadow:0 0 0 4px rgba(54,194,117,.22)}\n.claude-st.off .cdot{background:transparent;border:2px solid #a9b4c4;box-shadow:none}\n.panel .sec-h+.lede{margin:0}\n.pv iframe{max-width:100%}\nol.howto a{overflow-wrap:anywhere}\n#v-settings.on{display:flex;flex-direction:column}\n#s-shopify{order:1}#s-rules,#s-followup{order:2}#s-platform{order:3}#s-billing,#s-claude{order:3}#v-settings>.panel:last-child{order:4}\n@media (min-width:821px){.tally.t3{grid-template-columns:repeat(3,minmax(0,1fr))}}\n/* analytics */\n.an-top{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:20px;align-items:stretch;margin-bottom:20px}\n.an-top .panel{margin:0}\n.an-eyebrow{margin:0;font:italic 500 clamp(22px,2vw,28px)/1.15 var(--serif);letter-spacing:-.01em}\n.an-head{display:flex;flex-wrap:wrap;align-items:center;gap:14px 34px;margin:8px 0 10px}\n.an-big{font:800 clamp(44px,5.2vw,76px)/1 var(--sans);letter-spacing:-.05em}\n.an-leg{display:grid;gap:7px;padding-left:26px;border-left:1px solid var(--rule);font-size:16px}\n.an-leg span{display:flex;align-items:center;gap:10px}.an-leg i,.an-tip i{display:inline-block;width:13px;height:13px;border-radius:3px;flex:none}\n.an-leg b{margin-left:auto;padding-left:18px;font-weight:650}\n.an-chart{position:relative;min-height:200px}.an-chart svg{display:block;width:100%;height:auto;overflow:visible}\n.an-tip{position:absolute;top:0;transform:translateX(-50%);pointer-events:none;background:var(--navy);color:#fff;border-radius:5px;padding:8px 11px;font-size:13px;line-height:1.5;white-space:nowrap;z-index:3;box-shadow:0 8px 22px rgba(20,35,58,.25)}\n.an-tip div{display:flex;align-items:center;gap:7px}.an-tip div b{margin-left:auto;padding-left:12px}\n.an-foot{margin:10px 0 0;font:italic 15px/1.45 var(--serif);color:var(--muted)}\n.an-follow{display:flex;flex-direction:column;justify-content:space-between;gap:18px;background:var(--navy);color:#fff;border-radius:6px;padding:28px 24px 24px;text-decoration:none;position:relative;overflow:hidden}\n.an-follow:after{content:"";position:absolute;right:18px;top:20px;width:74px;height:40px;background:repeating-linear-gradient(170deg,transparent 0 8px,rgba(226,64,28,.9) 8px 11px);border-radius:40%;opacity:.85}\n.an-follow b{display:block;font:800 clamp(56px,6vw,84px)/1 var(--sans);letter-spacing:-.05em}\n.an-follow h3{margin:10px 0 0;font:700 24px/1.15 var(--sans);letter-spacing:-.02em}.an-follow p{margin:8px 0 0;color:#c9d3e0;font-size:16px}\n.an-follow .go{display:flex;justify-content:space-between;align-items:center;background:#fff;color:var(--navy);border-radius:4px;padding:13px 16px;font-weight:700;font-size:17px}\n.an-follow:hover .go{background:var(--cream)}\n.an-bottom{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:20px;align-items:start}\n.an-bottom .panel{margin-bottom:20px}\n.pbar{display:grid;grid-template-columns:minmax(90px,140px) minmax(0,1fr) 54px;gap:12px;align-items:center;padding:7px 0;font-size:15px}\n.pbar .pn{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.pbar .pt{display:block;border-left:1px solid #b9b0a1;padding:3px 0}\n.pbar i{display:block;height:14px;border-radius:0 4px 4px 0;background:#2c5b94}\n.pbar.low i{background:#e2401c}.pbar b{text-align:right;font-weight:650}\n.an-key{display:inline-block;width:10px;height:10px;border-radius:2px;background:#e2401c;margin-right:6px;vertical-align:baseline}\n@media (max-width:1100px){.an-top{grid-template-columns:minmax(0,1fr)}.an-bottom{grid-template-columns:minmax(0,1fr)}}\n@media (max-width:820px){.an-leg{padding-left:0;border-left:0}.an-follow b{font-size:56px}.tbl.stack td[data-l]{display:inline-block;text-align:left;margin:4px 16px 0 0;font-size:14px}.tbl.stack td[data-l]:before{content:attr(data-l) " ";color:var(--muted)}}\n/* main */\n#main{margin-left:var(--rail-w);padding:0 clamp(18px,2.6vw,44px) 64px;min-width:0;overflow-x:clip}\n.show-sm{display:none}\n.top{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;flex-wrap:wrap;padding:34px 0 20px;border-bottom:2px solid var(--navy);margin-bottom:26px}\n.top h1{margin:0;font:800 clamp(36px,4vw,58px)/1 var(--sans);letter-spacing:-.05em}\n.top h1 em{font:italic 500 1em var(--serif);color:var(--red);letter-spacing:-.02em}\n.top p{margin:8px 0 0;color:var(--muted);font-size:17px;max-width:640px}\n.view{display:none}.view.on{display:block}\n/* buttons */\n.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:46px;padding:0 20px;border:2px solid var(--navy);border-radius:3px;background:var(--navy);color:#fff;font-weight:650;font-size:16px;cursor:pointer;text-decoration:none;white-space:nowrap}\n.btn:hover{background:#0b1626}\n.btn.ghost{background:transparent;color:var(--navy)}.btn.ghost:hover{background:var(--wash)}\n.btn.red{background:var(--red);border-color:var(--red)}.btn.red:hover{background:var(--red-ink)}\n.btn.sm{min-height:36px;padding:0 13px;font-size:14px}\n.btn:disabled{opacity:.45;cursor:not-allowed}\n.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}\n.msg{font-size:15px;font-weight:600;min-height:1em}.msg.err{color:var(--red-ink)}.msg.ok{color:var(--green)}\n/* panels */\n.panel{background:var(--card);border:1px solid var(--rule);border-radius:6px;padding:clamp(18px,2vw,26px);margin-bottom:20px}\n.panel>h2,.sec-h{margin:0 0 4px;font:600 clamp(22px,1.9vw,27px)/1.15 var(--serif);letter-spacing:-.01em}\n.panel>p.lede{margin:0 0 16px;color:var(--muted)}\n.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px 20px}\nlabel.f{display:block;font-weight:600;font-size:14px;margin:0 0 6px}\ninput.in,textarea.in,select.in{display:block;width:100%;min-height:46px;border:1.5px solid #b9b0a1;border-radius:3px;background:#fff;padding:9px 12px;font-size:16px}\ninput.in:focus,textarea.in:focus,select.in:focus{border-color:var(--navy);outline:3px solid #f3c8bb;outline-offset:0}\ntextarea.in{min-height:300px;font:13.5px/1.55 var(--mono);resize:vertical}\n.hint{font-size:13px;color:var(--muted);margin-top:5px}\n.field{margin-bottom:16px}\n/* banners */\n.banner{display:flex;gap:14px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;border:2px solid var(--navy);border-radius:6px;padding:14px 18px;margin-bottom:20px;background:var(--white)}\n.banner.warn{border-color:var(--amber);background:var(--amber-wash)}\n.banner.bad{border-color:var(--red);background:var(--red-wash)}\n.banner b{display:block;font-size:17px}\n/* tallies */\n.tally{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:2px solid var(--navy);border-radius:6px;background:var(--card);margin-bottom:22px}\n.tally>div{padding:16px 18px}.tally>div+div{border-left:1px solid var(--rule)}\n.tally b{display:block;font:800 clamp(28px,2.7vw,40px)/1 var(--sans);letter-spacing:-.04em}\n.tally span{display:block;margin-top:6px;color:var(--muted);font-size:14px}\n/* checklist */\n.steps-list{list-style:none;margin:0;padding:0;counter-reset:s}\n.steps-list li{display:flex;align-items:center;gap:14px;padding:13px 0;border-bottom:1px solid var(--rule-soft)}\n.steps-list li:last-child{border-bottom:0}\n.tick{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;flex:none;border:2px solid var(--navy);font-weight:800;font-size:14px}\n.tick.y{background:var(--navy);color:#fff}\n.steps-list li .t{flex:1}.steps-list li .t small{display:block;color:var(--muted)}\n/* tables */\n.tbl{width:100%;border-collapse:collapse;font-size:15px}\n.tbl th{text-align:left;font-size:13px;font-weight:650;color:var(--muted);padding:8px 10px;border-bottom:2px solid var(--navy);white-space:nowrap}\n.tbl td{padding:11px 10px;border-bottom:1px solid var(--rule-soft);vertical-align:top}\n.tbl tr.click{cursor:pointer}.tbl tr.click:hover td{background:var(--white)}\n.tbl .r{text-align:right}\n.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}\n.badge{display:inline-block;font-size:12.5px;font-weight:650;padding:2px 9px;border-radius:999px;background:var(--wash);color:var(--muted);white-space:nowrap}\n.badge.on,.badge.sent,.badge.verified,.badge.subscribed,.badge.active{background:var(--green-wash);color:var(--green)}\n.badge.sending,.badge.scheduled,.badge.warn,.badge.pending{background:var(--amber-wash);color:var(--amber)}\n.badge.paused,.badge.bad,.badge.failed,.badge.bounced,.badge.complained,.badge.unsubscribed,.badge.canceled{background:var(--red-wash);color:var(--red-ink)}\n.empty{padding:34px 20px;text-align:center;color:var(--muted);border:1.5px dashed var(--rule);border-radius:6px;background:var(--card)}\n.empty b{display:block;color:var(--navy);font:600 22px/1.2 var(--serif);margin-bottom:6px}\n/* flows */\n.flows{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}\n.flow{background:var(--card);border:1px solid var(--rule);border-radius:6px;display:flex;flex-direction:column}\n.flow-h{display:flex;justify-content:space-between;gap:14px;padding:18px 20px 14px;border-bottom:2px solid var(--navy)}\n.flow-h h3{margin:0;font:600 24px/1.15 var(--serif)}\n.flow-h p{margin:4px 0 8px;color:var(--muted);font-size:14.5px}\n.switch{position:relative;width:58px;height:32px;border-radius:999px;border:2px solid var(--navy);background:#fff;cursor:pointer;flex:none}\n.switch:after{content:"";position:absolute;top:3px;left:3px;width:22px;height:22px;border-radius:50%;background:var(--navy);transition:transform .15s}\n.switch[aria-checked="true"]{background:var(--red);border-color:var(--red)}.switch[aria-checked="true"]:after{transform:translateX(26px);background:#fff}\n.fstats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));border-bottom:1px solid var(--rule-soft)}\n.fstats div{padding:12px 14px}.fstats div+div{border-left:1px solid var(--rule-soft)}\n.fstats b{display:block;font:700 20px/1 var(--sans)}.fstats span{font-size:12.5px;color:var(--muted)}\n.fsteps{list-style:none;margin:0;padding:6px 0}\n.fstep{display:grid;grid-template-columns:96px minmax(0,1fr) auto;gap:12px;align-items:center;padding:11px 20px}\n.fstep+.fstep{border-top:1px dashed var(--rule)}\n.wait{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}.wait b{display:block;font-size:15px;color:var(--navy);text-transform:none;letter-spacing:0}\n.subj{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.ss{font-size:13px;color:var(--muted)}\n/* editor */\n.ed{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,6fr);gap:22px;align-items:start}\n.pv{position:sticky;top:16px;background:var(--grid);background-image:linear-gradient(var(--gridline) 1px,transparent 1px),linear-gradient(90deg,var(--gridline) 1px,transparent 1px);background-size:15px 15px;border:1px solid #cfe3ee;border-radius:6px;padding:14px;display:flex;flex-direction:column;height:calc(100vh - 40px);min-height:520px}\n.pv-cap{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;font-size:14px}\n.pv-cap b{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.pv iframe{flex:1;width:100%;margin:0 auto;border:0;border-radius:6px;background:#fff;box-shadow:0 18px 40px rgba(20,35,58,.14);transition:width .2s}\n.seg{display:inline-flex;border:2px solid var(--navy);border-radius:4px;overflow:hidden;flex:none}\n.seg button{border:0;background:#fff;padding:6px 12px;font-size:14px;font-weight:600;cursor:pointer}\n.seg button[aria-pressed="true"]{background:var(--navy);color:#fff}.storebar{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 20px}.storebar:empty{display:none}.storebar button{display:flex;flex-direction:column;align-items:flex-start;gap:4px;min-width:180px;padding:12px 16px;border:2px solid var(--rule);border-radius:6px;background:#fff;color:var(--navy);cursor:pointer;text-align:left;font:inherit}.storebar button:hover{border-color:var(--navy)}.storebar button b{font-size:17px;line-height:1.15}.storebar button span{font-size:13.5px;color:var(--muted)}.storebar button span.on{color:#2f7a4a;font-weight:600}.storebar button[aria-selected="true"]{border-color:var(--navy);background:var(--navy);color:#fff}.storebar button[aria-selected="true"] span{color:#c9d3e3}.listbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 16px}.listbar:empty{display:none}.listbar .lb-k{font-size:13px;font-weight:600;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin-right:4px}.listbar button{border:1.5px solid var(--rule);background:#fff;border-radius:999px;padding:7px 14px;font:inherit;font-size:14.5px;font-weight:600;color:var(--navy);cursor:pointer}.listbar button:hover{border-color:var(--navy)}.listbar button span{font-weight:500;opacity:.65;margin-left:5px}.listbar button[aria-pressed="true"]{background:var(--navy);border-color:var(--navy);color:#fff}.a-none{max-width:620px;min-width:0}@media (max-width:760px){#p-filter{max-width:100%;overflow-x:auto;scrollbar-width:none}#p-filter button{flex:none;white-space:nowrap}.listbar{flex-wrap:nowrap;overflow-x:auto;margin-right:-16px;padding-right:16px;scrollbar-width:none}.listbar button,.listbar .lb-k{flex:none}}.a-none .btn{white-space:normal;text-align:center;max-width:100%}.a-none h3{margin:0 0 6px;font-size:22px}.a-none p{margin:0 0 16px}@media (max-width:760px){.storebar{flex-wrap:nowrap;overflow-x:auto;margin-right:-16px;padding-right:16px}.storebar button{min-width:150px;flex:none}}\n.vars{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}\n.vars button{border:1px solid var(--rule);background:#fff;border-radius:3px;padding:3px 8px;font:12.5px var(--mono);cursor:pointer}\n.vars button:hover{border-color:var(--navy)}\n.aud{display:grid;gap:8px}\n.aud label{display:flex;gap:10px;align-items:flex-start;padding:12px 14px;border:1.5px solid var(--rule);border-radius:4px;background:#fff;cursor:pointer}\n.aud label:has(input:checked){border-color:var(--navy);box-shadow:inset 4px 0 0 var(--red)}\n.aud input{margin-top:4px;accent-color:var(--red)}\n.aud small{display:block;color:var(--muted)}\n.back{display:inline-flex;align-items:center;gap:6px;color:var(--navy);font-weight:600;text-decoration:none;margin-bottom:6px;font-size:15px}\n/* dns */\n.dns td{font:13px var(--mono);word-break:break-all}\ncode{font:13.5px var(--mono);background:var(--wash);padding:1px 6px;border-radius:3px;word-break:break-all}\nol.howto{margin:8px 0 16px;padding-left:22px}ol.howto li{margin:5px 0}\ndetails.help{margin:4px 0 16px;border:1px solid var(--rule);border-radius:4px;background:#fff;padding:10px 14px}\ndetails.help summary{cursor:pointer;font-weight:600}\n/* dialogs, toast */\ndialog{border:0;border-radius:8px;padding:0;max-width:min(560px,calc(100vw - 24px));width:100%;box-shadow:0 30px 80px rgba(20,35,58,.35);color:var(--ink);background:var(--card)}\ndialog::backdrop{background:rgba(20,35,58,.45)}\n.dlg{padding:22px 24px}.dlg h2{margin:0 0 8px;font:600 26px/1.15 var(--serif)}.dlg p{color:var(--muted)}\n#toast{position:fixed;left:50%;bottom:calc(var(--tab) + 18px + env(safe-area-inset-bottom));transform:translateX(-50%);background:var(--navy);color:#fff;padding:12px 18px;border-radius:5px;font-weight:600;z-index:60;box-shadow:0 10px 30px rgba(0,0,0,.25);max-width:calc(100vw - 30px)}\n@media (min-width:821px){#toast{bottom:24px}}\n/* phone */\n.tabbar{display:none}\n@media (max-width:1100px){.flows{grid-template-columns:1fr}.ed{grid-template-columns:minmax(0,1fr)}.pv{position:static;height:640px}}\n@media (max-width:820px){\n  #rail{display:none}\n  #main{margin-left:0;padding:0 16px calc(var(--tab) + 40px + env(safe-area-inset-bottom))}\n  .mtop{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:calc(12px + env(safe-area-inset-top)) 0 10px;border-bottom:1px solid var(--rule)}\n  .mtop .brand{color:var(--navy);font-size:26px;padding:0}\n  .mtop .wsbtn{background:#fff;color:var(--navy);border-color:var(--rule);min-height:40px;max-width:52vw}\n  .mtop .wsbtn small{display:none}\n  .top{padding:20px 0 14px;margin-bottom:18px}\n  .tally{grid-template-columns:repeat(2,minmax(0,1fr))}.tally>div:nth-child(3){border-left:0}.tally>div:nth-child(n+3){border-top:1px solid var(--rule)}\n  .grid2{grid-template-columns:minmax(0,1fr)}\n  .fstats{grid-template-columns:repeat(3,minmax(0,1fr))}.fstats div:nth-child(n+4){display:none}\n  .fstep{grid-template-columns:76px minmax(0,1fr) auto;padding:11px 14px}\n  .tbl.stack thead{display:none}.tbl.stack tr{display:block;padding:10px 0;border-bottom:1px solid var(--rule-soft)}.tbl.stack td{display:block;padding:2px 0;border:0}.tbl.stack td.hide-sm{display:block}\n  #p-rows td:last-child{width:1%}#p-rows td:last-child .btn{display:flex;width:100%;margin:0 0 6px}\n  .hide-sm{display:none}.show-sm{display:block}\n  .seg{max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}.seg button{white-space:nowrap}\n  #p-q{width:100%!important}\n  .tabbar{display:grid;grid-template-columns:repeat(7,1fr);position:fixed;left:0;right:0;bottom:0;z-index:40;background:var(--navy);padding:0 0 env(safe-area-inset-bottom);height:calc(var(--tab) + env(safe-area-inset-bottom))}\n  .tabbar a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;color:#a9b4c4;text-decoration:none;font-size:11.5px;font-weight:600}\n  .tabbar a[aria-current="page"]{color:#fff;box-shadow:inset 0 3px 0 var(--red)}\n  .btn{min-height:46px}\n}\n@media (min-width:821px){.mtop{display:none}}\n/* delivery and engagement */\n.cks{list-style:none;margin:0;padding:0;border-top:1px solid var(--rule-soft)}\n.cks li{display:grid;grid-template-columns:30px minmax(0,1fr);gap:12px;padding:13px 0;border-bottom:1px solid var(--rule-soft)}\n.cks .dot{display:grid;place-items:center;width:26px;height:26px;border-radius:50%;font-weight:800;font-size:14px;line-height:1;margin-top:1px;background:var(--wash);color:var(--muted)}\n.cks .bad .dot,.cks li.bad .dot{background:var(--red);color:#fff}.cks li.warn .dot{background:#e8a317;color:#1d1500}.cks li.good .dot{background:var(--green);color:#fff}\n.cks b{display:block;line-height:1.35}.cks p{margin:3px 0 0;font-size:14.5px;color:var(--muted)}\n.cks .fix{margin-top:7px;padding:8px 12px;background:var(--white);border-left:3px solid var(--red);color:var(--ink)}\ndetails.passed summary{cursor:pointer;font-weight:600;padding:12px 0;color:var(--muted)}\n.pill{display:inline-flex;align-items:center;gap:6px;padding:6px 14px;border-radius:999px;font-weight:700;font-size:15px}\n.pill.bad{background:var(--red-wash);color:var(--red-ink)}.pill.warn{background:var(--amber-wash);color:var(--amber)}.pill.good{background:var(--green-wash);color:var(--green)}\n.badge.info{background:var(--wash);color:var(--muted)}.badge.good{background:var(--green-wash);color:var(--green)}\n.pcard{border-bottom:1px solid var(--rule-soft);padding:14px 0}.pcard:first-child{border-top:2px solid var(--navy)}\n.pcard .top2{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}.pcard .nums{display:flex;flex-wrap:wrap;gap:4px 16px;margin-top:6px;font-size:14px;color:var(--muted)}.pcard .nums b{color:var(--ink)}\n.pcard p{margin:8px 0 0;font-size:14.5px;color:var(--muted)}.pcard .fix{padding:8px 12px;background:var(--white);border-left:3px solid var(--red);color:var(--ink)}\n.heat{display:inline-block;min-width:54px;text-align:center;padding:3px 10px;border-radius:999px;font-size:12.5px;font-weight:700}\n.heat.Hot{background:var(--red-wash);color:var(--red-ink)}.heat.Warm{background:var(--amber-wash);color:var(--amber)}.heat.Cool{background:var(--wash);color:var(--muted)}\n.eg-row{display:grid;grid-template-columns:70px minmax(0,1.3fr) minmax(0,1.6fr) 150px auto;gap:14px;align-items:start;padding:14px 0;border-bottom:1px solid var(--rule-soft)}\n.eg-row:first-child{border-top:2px solid var(--navy)}\n.eg-row .sc{display:block;font-size:12px;color:var(--muted);margin-top:4px;text-align:center}\n.eg-row .who b{display:block;overflow-wrap:anywhere}.eg-row .who small{display:block;color:var(--muted);font-size:13px;word-break:break-all}\n.eg-row .did{font-size:14px;color:var(--muted)}.eg-row .did b{color:var(--ink)}\n.eg-acts{display:flex;flex-direction:column;gap:6px}.eg-acts .btn{min-height:34px}\n.mailed{display:inline-block;margin-top:6px;padding:3px 8px;border-radius:5px;background:var(--green-wash);color:var(--green);font-size:12.5px;font-weight:650}\n.dd{grid-column:1/-1;background:var(--white);border:1px solid var(--rule);border-left:4px solid var(--red);border-radius:4px;padding:16px 18px}\n.dd-grid{display:grid;grid-template-columns:3fr 2fr;gap:24px}.dd h4{margin:0 0 8px;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}\n.dd p{margin:0 0 9px;font-size:14.5px}.tl{list-style:none;margin:0;padding:0;border-left:2px solid var(--rule)}.tl li{position:relative;padding:0 0 10px 14px;font-size:13.5px}\n.tl li:before{content:"";position:absolute;left:-5px;top:6px;width:8px;height:8px;border-radius:50%;background:var(--red)}.tl span,.tl small{display:block;color:var(--muted);font-size:12.5px}\n.gate{margin-top:12px;padding:10px 12px;border-left:4px solid var(--red);background:var(--red-wash);font-size:14.5px}\n@media (max-width:820px){.eg-row{grid-template-columns:62px minmax(0,1fr)}.eg-row .did,.eg-row .when{display:none}.eg-row .st{grid-column:2}.eg-acts{grid-column:1/-1;flex-direction:row;flex-wrap:wrap}.dd-grid{grid-template-columns:1fr}.tabbar a{font-size:10.5px}}\n</style>\n</head>\n<body>\n<aside id="rail" aria-label="Mailvyo">\n  <a class="brand" href="/app"><svg viewBox="0 0 42 30" aria-hidden="true"><rect x="1" y="1" width="40" height="28" rx="3" fill="#e2401c"/><path d="M3 4l18 13L39 4" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/></svg>mailvyo</a>\n  <div class="wsbox"><button class="wsbtn" data-wsmenu aria-haspopup="true"><span><small>Workspace</small><b class="wsname">\u2026</b></span><svg viewBox="0 0 24 24"><path d="m7 10 5 5 5-5"/></svg></button></div>\n  <nav class="rl" aria-label="Sections">\n    <a href="/app" data-nav="home"><svg viewBox="0 0 24 24"><path d="M3 11 12 4l9 7v9h-6v-6H9v6H3z"/></svg>Home</a>\n    <a href="/app/campaigns" data-nav="campaigns"><svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="m3 7 9 6 9-6"/></svg>Campaigns</a>\n    <a href="/app/automations" data-nav="automations"><svg viewBox="0 0 24 24"><path d="M4 6h10M4 12h7M4 18h10"/><circle cx="18" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></svg>Automations</a>\n    <a href="/app/audience" data-nav="audience"><svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.8 3.2-6 6.5-6s5.9 2.2 6.5 6"/><circle cx="17.5" cy="9" r="2.6"/><path d="M17 14c2.6.2 4.2 2 4.6 5"/></svg>Audience</a>\n    <a href="/app/engagement" data-nav="engagement"><svg viewBox="0 0 24 24"><path d="M12 3c1 3.5 5 5.5 5 10a5 5 0 0 1-10 0c0-2.2 1-3.6 2.2-4.8.2 1.6 1 2.6 2 3.1C11 9.3 11.4 6 12 3z"/></svg>Engagement</a>\n    <a href="/app/delivery" data-nav="delivery"><svg viewBox="0 0 24 24"><path d="M3 7l9 6 9-6M3 7v10h18V7M3 7l9-4 9 4"/><path d="m9 17 2 2 4-4"/></svg>Delivery</a>\n    <a href="/app/analytics" data-nav="analytics"><svg viewBox="0 0 24 24"><path d="M4 20h17M7 16v-5M12 16V6M17 16v-8"/></svg>Analytics</a>\n    <a href="/app/traffic" data-nav="traffic" id="rl-traffic" hidden><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/></svg>Site traffic</a>\n    <a href="/app/activity" data-nav="activity"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>Activity</a>\n    <a href="/app/settings" data-nav="settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.6 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.6-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>Settings</a>\n  </nav>\n  <div class="rail-foot"><a class="claude-st off" id="claude-st" href="/app/settings" hidden><span class="cdot"></span><span><b>Claude</b><small id="claude-st-t"></small></span></a><div id="who"></div><a href="#" data-logout>Log out</a></div>\n</aside>\n\n<main id="main">\n  <div class="mtop"><a class="brand" href="/app"><svg viewBox="0 0 42 30" aria-hidden="true"><rect x="1" y="1" width="40" height="28" rx="3" fill="#e2401c"/><path d="M3 4l18 13L39 4" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/></svg>mailvyo</a><div class="wsbox" style="margin:0"><button class="wsbtn" data-wsmenu aria-haspopup="true"><span><b class="wsname">\u2026</b></span><svg viewBox="0 0 24 24"><path d="m7 10 5 5 5-5"/></svg></button></div></div>\n\n  <!-- HOME -->\n  <section class="view" id="v-home">\n    <header class="top"><div><h1>Good to see you<em>.</em></h1><p id="h-sub">Here\'s how your email is doing.</p></div></header>\n    <div id="h-banners"></div>\n    <div class="tally num" id="h-tally"></div>\n    <div class="grid2" style="align-items:start">\n      <div class="panel" id="h-setup"><h2>Get set up</h2><p class="lede">A few steps before Mailvyo can send for you.</p><ol class="steps-list" id="h-steps"></ol></div>\n      <div class="panel"><h2>Your audience</h2><p class="lede">People Mailvyo knows about for this store.</p><div id="h-people"></div></div>\n    </div>\n    <div class="panel"><div class="row" style="justify-content:space-between"><h2 class="sec-h">Recent activity</h2><a class="btn ghost sm" href="/app/activity" data-link>See all</a></div><div class="scroll" style="margin-top:10px"><table class="tbl"><tbody id="h-log"></tbody></table></div></div>\n  </section>\n\n  <!-- CAMPAIGNS -->\n  <section class="view" id="v-campaigns">\n    <header class="top"><div><h1>Campaigns<em>.</em></h1><p>One email to everyone who said yes, or one list, now or at a time you pick.</p></div><div class="row"><a class="btn ghost" href="/app/delivery">Delivery check</a><button class="btn red" id="c-new">New campaign</button></div></header>\n    <div id="c-banners"></div>\n    <div id="c-list"></div>\n  </section>\n\n  <!-- CAMPAIGN EDITOR -->\n  <section class="view" id="v-campaign">\n    <header class="top"><div><a class="back" href="/app/campaigns" data-link>\u2190 Campaigns</a><h1 id="ce-title">Campaign</h1><p id="ce-status"></p></div>\n      <div class="row" id="ce-actions"></div></header>\n    <div id="ce-report"></div>\n    <div class="ed" id="ce-edit">\n      <div>\n        <div class="panel">\n          <div class="field"><label class="f" for="ce-name">Name <span class="muted" style="font-weight:400">(only you see this)</span></label><input class="in" id="ce-name" maxlength="200"></div>\n          <div class="field"><label class="f" for="ce-subject">Subject line</label><input class="in" id="ce-subject" maxlength="200" placeholder="What\'s in it for them?"></div>\n          <div class="field"><label class="f" for="ce-pre">Preview text</label><input class="in" id="ce-pre" maxlength="200" placeholder="Shown next to the subject in the inbox"></div>\n          <div class="field"><span class="f" style="display:block;font-weight:600;font-size:14px;margin-bottom:6px">Send to</span>\n            <select class="in" id="ce-list" aria-label="List" style="margin-bottom:8px"></select>\n            <div class="aud" id="ce-aud"></div><div class="hint" id="ce-held"></div></div>\n          <div class="field"><label class="f" for="ce-html">Email (HTML)</label><textarea class="in" id="ce-html" spellcheck="false"></textarea>\n            <div class="hint">Write the content, or paste a full HTML newsletter: Mailvyo keeps its design and adds the footer, unsubscribe link and tracking. Click to insert:</div>\n            <div class="vars" id="ce-vars"></div></div>\n          <div class="row"><button class="btn" id="ce-save">Save</button><span class="msg" id="ce-msg" role="status"></span></div>\n        </div>\n        <div class="panel">\n          <h2>Delivery check</h2><p class="lede">Looks for what sends email to junk: link problems, hidden content, too many pictures, size, the subject line.</p>\n          <div class="row"><button class="btn ghost" id="ce-dv">Check this email</button><span class="msg" id="ce-dvmsg" role="status"></span></div>\n          <div id="ce-dvout" aria-live="polite"></div>\n        </div>\n        <div class="panel">\n          <h2>Test it</h2><p class="lede">Sends one copy with [TEST] in the subject.</p>\n          <div class="row"><input class="in" type="email" id="ce-test" style="flex:1;min-width:200px" placeholder="you@yourstore.com"><button class="btn ghost" id="ce-send-test">Send test</button></div>\n          <div class="msg" id="ce-tmsg" role="status" style="margin-top:8px"></div>\n        </div>\n        <div class="panel">\n          <h2>Send it</h2><p class="lede" id="ce-send-lede"></p>\n          <div class="row"><button class="btn red" id="ce-now">Send now</button><span class="muted">or</span><input class="in" type="datetime-local" id="ce-when" style="width:auto;min-width:220px"><button class="btn ghost" id="ce-sched">Schedule</button></div>\n          <div class="msg" id="ce-smsg" role="status" style="margin-top:8px"></div>\n        </div>\n      </div>\n      <div class="pv"><div class="pv-cap"><b id="ce-psub">Preview</b><div class="seg" role="group" aria-label="Preview width"><button aria-pressed="true" data-w="100%">Desktop</button><button aria-pressed="false" data-w="390px">Phone</button></div></div><iframe id="ce-frame" title="Email preview" sandbox=""></iframe></div>\n    </div>\n  </section>\n\n  <!-- AUTOMATIONS -->\n  <section class="view" id="v-automations">\n    <header class="top"><div><h1>Automations<em>.</em></h1><p id="a-sub">Emails that send themselves when a Shopify customer signs up, leaves checkout, buys or goes quiet.</p></div><div class="muted num small" id="a-cap"></div></header>\n    <div class="storebar" id="a-stores" role="tablist" aria-label="Store"></div><div id="a-banners"></div>\n    <div class="flows" id="a-list"></div>\n    <p class="hint" style="margin-top:18px">Stats cover the last 30 days. Opens and clicks from email security scanners are not counted. An order counts for a flow when the buyer clicked (or opened) one of its emails in the 5 days before. Nobody gets more than one automation email in 16 hours, and new senders start at 50 a day, doubling every 3 days.</p>\n  </section>\n\n  <!-- AUDIENCE -->\n  <section class="view" id="v-audience">\n    <header class="top"><div><h1>Audience<em>.</em></h1><p id="p-sub">Customers from Shopify and anyone you import. Campaigns only go to people who said yes to email.</p></div>\n      <div class="row"><button class="btn ghost" id="p-import-btn">Import CSV</button><a class="btn ghost" href="/api/contacts/export" download>Export</a></div></header><div class="storebar" id="p-stores" role="tablist" aria-label="Store"></div><div class="listbar" id="p-lists" role="group" aria-label="List"></div>\n    <div class="row" style="justify-content:space-between;margin-bottom:14px">\n      <div class="seg" role="group" aria-label="Filter" id="p-filter"></div>\n      <div class="row"><select class="in" id="p-list" style="width:auto;max-width:100%" aria-label="List"></select><input class="in" type="search" id="p-q" placeholder="Search name or email" style="width:300px;max-width:100%"></div>\n    </div>\n    <div class="row small" id="p-listbar" style="margin:-4px 0 14px" hidden></div>\n    <div class="panel" style="padding:0"><div class="scroll"><table class="tbl"><thead><tr><th>Person</th><th class="hide-sm">Email</th><th class="hide-sm">Orders</th><th class="hide-sm">Source</th><th></th></tr></thead><tbody id="p-rows"></tbody></table></div></div>\n    <div class="row" style="justify-content:center"><button class="btn ghost" id="p-more" hidden>Show more</button></div>\n  </section>\n\n  <!-- ENGAGEMENT -->\n  <section class="view" id="v-engagement">\n    <header class="top"><div><h1>Engagement<em>.</em></h1><p id="eg-sub">People who really read or clicked, hottest first. Scanners, bots and people who left the list are not here.</p></div>\n      <div class="row"><select class="in" id="eg-days" style="width:auto"><option value="30">Last 30 days</option><option value="90" selected>Last 90 days</option><option value="365">Last 12 months</option></select></div></header><div class="storebar" id="eg-stores" role="tablist" aria-label="Store"></div><div class="listbar" id="eg-lists" role="group" aria-label="List"></div>\n    <div class="tally num" id="eg-tally"></div>\n    <div class="row" style="justify-content:space-between;margin-bottom:14px">\n      <div class="seg" role="group" aria-label="Heat" id="eg-heat"></div>\n      <div class="row"><select class="in" id="eg-status" style="width:auto" aria-label="Status"></select><input class="in" type="search" id="eg-q" placeholder="Search name, email or company" style="width:300px;max-width:100%"></div>\n    </div>\n    <div id="eg-list"></div>\n    <p class="hint" style="margin-top:16px">How the score works: a click is 25 (a booking link 40). An open is 10 on an office or home network, 6 in Gmail or Outlook, 3 when the network is unclear, plus 2 for each extra open. Another email with activity adds 5. Older activity counts less after 7 days. Hot means they clicked. The Email button opens a message in your own mail app (write it in Settings) and logs when you sent it. It never says they opened or clicked.</p>\n  </section>\n\n  <!-- DELIVERY -->\n  <section class="view" id="v-delivery">\n    <header class="top"><div><h1>Delivery<em>.</em></h1><p>Is your email reaching the inbox, and what to change if it isn\'t.</p></div><button class="btn ghost" id="dv-run">Run the checks again</button></header>\n    <div class="row" id="dv-sum" style="margin-bottom:16px" aria-live="polite"></div>\n    <div class="panel"><h2>Sending setup</h2><p class="lede">Checked live against your DNS and Resend.</p><div id="dv-setup"><p class="muted">Checking…</p></div></div>\n    <div class="panel"><div class="row" style="justify-content:space-between;align-items:flex-end"><div><h2 class="sec-h">Where your emails landed</h2><p class="lede" style="margin:0;color:var(--muted)">Real readers by mailbox provider. A provider far below the rest is filing you as junk.</p></div><select class="in" id="dv-camp" style="width:auto;max-width:100%" aria-label="Which campaign"><option value="">All campaigns, last 30 days</option></select></div><div id="dv-inbox" style="margin-top:14px"><p class="muted">Loading…</p></div>\n      <p class="hint">Opened or clicked counts people only. "Mail app loaded it" counts any load of the email, including Apple Mail and security scanners, so it shows the email at least reached the mailbox. For a sure answer, send a test to your own Gmail, Outlook and iCloud addresses and look in the junk folder.</p></div>\n  </section>\n\n  <!-- ACTIVITY -->\n  <section class="view" id="v-activity">\n    <header class="top"><div><h1>Activity<em>.</em></h1><p>What was sent, what came in from the store, and who left an automation early.</p></div><button class="btn ghost" id="act-poll">Check Shopify now</button></header>\n    <div class="panel"><h2>Emails sent</h2><div class="scroll"><table class="tbl stack"><thead><tr><th>When</th><th>To</th><th>Email</th><th class="hide-sm">Result</th></tr></thead><tbody id="act-sends"></tbody></table></div></div>\n    <div class="panel"><h2>From the store</h2><div class="scroll"><table class="tbl stack"><thead><tr><th>When</th><th>What</th><th>Who</th><th class="r">Amount</th></tr></thead><tbody id="act-events"></tbody></table></div></div>\n    <div class="panel"><h2>Left an automation early</h2><div class="scroll"><table class="tbl stack"><thead><tr><th>When</th><th>Who</th><th>Automation</th><th>Why</th></tr></thead><tbody id="act-exits"></tbody></table></div></div>\n    <div class="panel"><h2>Log</h2><div class="scroll"><table class="tbl"><tbody id="act-log"></tbody></table></div></div>\n  </section>\n\n  <!-- SITE TRAFFIC (owner only) -->\n  <section class="view" id="v-traffic">\n    <header class="top"><div><h1>Site traffic<em>.</em></h1><p id="tr-sub">Who comes to mailvyo.com: real people, and the bots that are not.</p></div><select class="in" id="tr-range" style="width:auto" aria-label="Date range"><option value="1">Today</option><option value="7">Last 7 days</option><option value="30" selected>Last 30 days</option><option value="90">Last 90 days</option></select></header>\n    <div class="tally num" id="tr-tally"></div>\n    <div class="panel"><h2 class="sec-h">People and bots, day by day</h2><p class="lede" style="color:var(--muted)">Visits to the home page, log-in and sign-up pages. You are left out when you are signed in.</p><div class="tr-legend"><span><i style="background:#2c5b94"></i>People</span><span><i style="background:#e2401c"></i>Bots and scripts</span></div><div id="tr-chart"></div></div>\n    <div class="grid2"><div class="panel"><h2 class="sec-h">What people did</h2><ul class="tr-list" id="tr-funnel"></ul></div><div class="panel"><h2 class="sec-h">Where people came from</h2><ul class="tr-list" id="tr-ref"></ul></div></div>\n    <div class="grid2"><div class="panel"><h2 class="sec-h">Countries</h2><ul class="tr-list" id="tr-geo"></ul></div><div class="panel"><h2 class="sec-h">The bots</h2><div id="tr-bots"></div></div></div>\n    <p class="hint">How visits are sorted: a person is a real browser that ran the page (a small script on the page reports back). Search and AI crawlers, link previews (when someone shares the link in LinkedIn, Slack or a text) and scripts are named by what they say they are. Visits from cloud servers are bots even when they look like a browser. A browser that never ran the page is a bot faking a browser, or someone who left at once. People are counted once a day.</p>\n  </section>\n\n  <!-- ANALYTICS -->\n  <section class="view" id="v-analytics">\n    <header class="top"><div><h1>Analytics<em>.</em></h1><p id="an-sub">What your email earned, and who is worth a follow-up.</p></div><select class="in" id="an-range" style="width:auto" aria-label="Date range"><option value="30">Last 30 days</option><option value="7">Last 7 days</option><option value="90">Last 90 days</option><option value="month">This month</option><option value="lastmonth">Last month</option><option value="year">This year</option></select></header>\n    <div class="an-top">\n      <div class="panel an-hero" id="an-hero"><p class="muted">Loading…</p></div>\n      <a class="an-follow" id="an-follow" href="/app/engagement" hidden></a>\n    </div>\n    <div class="an-bottom">\n      <div class="panel"><h2 class="sec-h">Campaign performance</h2><p class="lede" style="margin:0 0 6px;color:var(--muted)">Campaigns sent in this period. Real means people, not scanners.</p><div id="an-camps"></div></div>\n      <div class="panel"><h2 class="sec-h">Real reader rate</h2><p class="lede" id="an-prov-sub" style="margin:0 0 10px;color:var(--muted)">By mailbox provider</p><div id="an-prov"></div></div>\n    </div>\n    <div class="panel" id="an-flows-box" hidden><h2 class="sec-h">Automations</h2><p class="lede" style="margin:0 0 6px;color:var(--muted)">Emails sent in this period, and the orders they brought in.</p><div id="an-flows"></div></div>\n  </section>\n\n  <!-- SETTINGS -->\n  <section class="view" id="v-settings">\n    <header class="top"><div><h1>Settings<em>.</em></h1><p>Your store, your sending, your Shopify connection and your plan.</p></div></header>\n    <div id="s-banners"></div>\n\n    <div class="panel" id="s-resend">\n      <h2>1. Resend</h2>\n      <p class="lede">Mailvyo sends through your own Resend account, so your sending reputation stays yours. You pay Resend for sending.</p>\n      <div id="s-resend-state"></div>\n      <details class="help"><summary>How to get the key</summary><ol class="howto"><li>Sign in at <a href="https://resend.com" target="_blank" rel="noopener">resend.com</a> (or create a free account).</li><li>Open <b>API Keys</b> and click <b>Create API Key</b>.</li><li>Give it a name like "Mailvyo" and choose <b>Full access</b>, so Mailvyo can check your domain and add its webhook for bounces and spam complaints.</li><li>Copy the key (it starts with <code>re_</code>) and paste it here.</li></ol></details>\n      <div class="row"><input class="in" type="password" id="s-key" placeholder="re_\u2026" autocomplete="off" style="flex:1;min-width:220px"><button class="btn" id="s-key-save">Connect Resend</button></div>\n      <div class="msg" id="s-key-msg" role="status" style="margin-top:8px"></div>\n      <div id="s-hook" hidden style="margin-top:14px"></div>\n    </div>\n\n    <div class="panel">\n      <h2>2. Sender and footer</h2>\n      <p class="lede">Who your emails come from, and the details every marketing email must show.</p>\n      <div class="grid2">\n        <div><label class="f" for="b-name">Store name</label><input class="in" id="b-name"></div>\n        <div><label class="f" for="b-site">Store web address</label><input class="in" id="b-site" placeholder="https://yourstore.com"></div>\n        <div><label class="f" for="b-from_name">From name</label><input class="in" id="b-from_name"></div>\n        <div><label class="f" for="b-from_email">From address</label><input class="in" type="email" id="b-from_email" placeholder="hello@yourstore.com"><div class="hint">Use an address on your own domain. Mailvyo adds the domain to Resend for you.</div></div>\n        <div><label class="f" for="b-reply_to">Replies go to</label><input class="in" type="email" id="b-reply_to"></div>\n        <div><label class="f" for="b-company">Company name in the footer</label><input class="in" id="b-company"></div>\n        <div><label class="f" for="b-address">Postal address in the footer</label><input class="in" id="b-address"><div class="hint">Required by law in marketing email. Filled in from Shopify when you connect it.</div></div>\n        <div><label class="f" for="b-accent">Brand color</label><div class="row"><input type="color" id="b-accent-pick" style="width:46px;height:46px;border:1.5px solid #b9b0a1;border-radius:3px;padding:2px;background:#fff"><input class="in" id="b-accent" placeholder="#14233a" style="flex:1"></div></div>\n        <div><label class="f" for="b-daily_max">Most automation emails per day</label><input class="in" type="number" id="b-daily_max" min="10" max="50000" step="10"><div class="hint" id="b-warm"></div></div>\n      </div>\n      <div class="row" style="margin-top:16px"><button class="btn" id="b-save">Save</button><span class="msg" id="b-msg" role="status"></span></div>\n    </div>\n\n    <div class="panel" id="s-domain">\n      <h2>3. Sending domain</h2>\n      <p class="lede" id="d-lede">Your From address\'s domain must be verified in Resend before anything sends.</p>\n      <div id="d-state"></div>\n      <div class="row"><button class="btn ghost" id="d-check">Check domain</button><span class="msg" id="d-msg" role="status"></span></div>\n    </div>\n\n    <div class="panel" id="s-rules">\n      <h2>Links and sending rules</h2>\n      <p class="lede">Make your links match your domain, keep people from getting too much email, and pass real clickers to another tool.</p>\n      <div class="grid2">\n        <div><label class="f" for="r-track_domain">Link domain</label><input class="in" id="r-track_domain" placeholder="newsletter.yourdomain.com"><div class="hint" id="r-track-hint">Links, the open pixel and unsubscribe use this address, so they match your From domain (Outlook counts a mismatch against you). It must already point at this Mailvyo: Mailvyo checks before saving.</div></div>\n        <div><label class="f" for="r-gap_days">Days between campaigns to the same person</label><input class="in" type="number" id="r-gap_days" min="0" max="60" step="1"><div class="hint">0 means no limit. With 7, nobody gets two campaigns from this store within a week; they\'re skipped and counted before you send.</div></div>\n        <div><label class="f" for="r-click_hook_url">Click webhook</label><input class="in" id="r-click_hook_url" placeholder="https://…"><div class="hint">When a person (not a scanner) clicks, Mailvyo sends their email, name and link to this address 5 minutes later. Leave empty to turn it off.</div></div>\n        <div><label class="f" for="r-click_hook_key">Webhook key</label><input class="in" type="password" id="r-click_hook_key" autocomplete="off" placeholder="Sent as the x-mailvyo-key header"><div class="hint" id="r-key-hint"></div></div>\n      </div>\n      <div class="row" style="margin-top:16px"><button class="btn" id="r-save">Save</button><span class="msg" id="r-msg" role="status"></span></div>\n    </div>\n\n    <div class="panel" id="s-followup">\n      <h2>Follow-up email</h2>\n      <p class="lede">What the Email button on the Engagement page writes for you. It opens in your own mail app, so you can change it before sending. Use {{first_name}} for their first name.</p>\n      <div class="field"><label class="f" for="fu-subject">Subject</label><input class="in" id="fu-subject" maxlength="200"></div>\n      <div class="field"><label class="f" for="fu-body">Message</label><textarea class="in" id="fu-body" style="min-height:180px;font:15px/1.55 var(--sans)"></textarea></div>\n      <div class="row"><button class="btn" id="fu-save">Save</button><span class="msg" id="fu-msg" role="status"></span></div>\n    </div>\n\n    <div class="panel" id="s-shopify">\n      <h2>4. Shopify <span class="badge" style="vertical-align:middle">optional</span></h2>\n      <p class="lede">Only for Shopify stores: connect yours so Mailvyo can read customers, orders and abandoned checkouts. It only reads; it never changes your store.</p>\n      <div id="sh-state"></div>\n      <div id="sh-form">\n        <details class="help"><summary>How to connect (about 3 minutes)</summary><ol class="howto">\n          <li>In Shopify admin, go to <b>Settings \u2192 Apps \u2192 Develop apps</b> and choose <b>Build apps in Dev Dashboard</b>.</li>\n          <li>Click <b>Create app</b> and name it "Mailvyo".</li>\n          <li>Under <b>Versions</b>, set the Admin API scopes to <code>read_customers</code> and <code>read_orders</code>, then <b>Release</b> the version.</li>\n          <li>Back on the app\'s page, click <b>Install app</b> and pick your store.</li>\n          <li>Open the app\'s <b>Settings</b> and copy the <b>Client ID</b> and <b>Client secret</b> into the boxes below.</li></ol>\n          <p class="small muted" style="margin:0">Have an older custom app with an Admin API access token (<code>shpat_\u2026</code>)? <a href="#" id="sh-token-link">Use the token instead.</a></p></details>\n        <div class="grid2">\n          <div><label class="f" for="sh-domain">Store address</label><input class="in" id="sh-domain" placeholder="your-store.myshopify.com"></div>\n          <div id="sh-id-box"><label class="f" for="sh-id">Client ID</label><input class="in" id="sh-id" autocomplete="off"></div>\n          <div id="sh-secret-box"><label class="f" for="sh-secret">Client secret</label><input class="in" type="password" id="sh-secret" autocomplete="off"></div>\n          <div id="sh-token-box" hidden><label class="f" for="sh-token">Admin API access token</label><input class="in" type="password" id="sh-token" autocomplete="off" placeholder="shpat_\u2026"></div>\n        </div>\n        <div class="row" style="margin-top:16px"><button class="btn" id="sh-save">Connect Shopify</button><span class="msg" id="sh-msg" role="status"></span></div>\n      </div>\n    </div>\n\n    <div class="panel" id="s-platform" hidden><h2>Mailvyo payments <span class="badge" style="vertical-align:middle">owner only</span></h2><p class="lede">The Stripe account that takes payment for hosted Mailvyo, and the buy button on mailvyo.com. Only you see this. <a href="/app/traffic">See who visits mailvyo.com</a>.</p><div id="pf-body"></div></div>\n\n    <div class="panel" id="s-billing">\n      <h2>Plan</h2>\n      <div id="bl-state"></div>\n    </div>\n\n    <div class="panel" id="s-claude">\n      <h2>Claude</h2>\n      <p class="lede" id="cl-lede">Checking...</p>\n      <div id="cl-body"></div>\n    </div>\n\n    <div class="panel">\n      <h2>Account</h2>\n      <p class="lede" id="acct-who"></p>\n      <div class="grid2">\n        <div><label class="f" for="pw-cur">Current password</label><input class="in" type="password" id="pw-cur" autocomplete="current-password"></div>\n        <div><label class="f" for="pw-new">New password</label><input class="in" type="password" id="pw-new" autocomplete="new-password" minlength="10"></div>\n      </div>\n      <div class="row" style="margin-top:16px"><button class="btn ghost" id="pw-save">Change password</button><button class="btn ghost" data-logout>Log out</button><span class="msg" id="pw-msg" role="status"></span></div>\n    </div>\n  </section>\n</main>\n\n<nav class="tabbar" aria-label="Sections">\n  <a href="/app" data-nav="home"><svg viewBox="0 0 24 24"><path d="M3 11 12 4l9 7v9h-6v-6H9v6H3z"/></svg>Home</a>\n  <a href="/app/campaigns" data-nav="campaigns"><svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="m3 7 9 6 9-6"/></svg>Campaigns</a>\n  <a href="/app/automations" data-nav="automations"><svg viewBox="0 0 24 24"><path d="M4 6h10M4 12h7M4 18h10"/><circle cx="18" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></svg>Flows</a>\n  <a href="/app/audience" data-nav="audience"><svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.8 3.2-6 6.5-6s5.9 2.2 6.5 6"/><circle cx="17.5" cy="9" r="2.6"/><path d="M17 14c2.6.2 4.2 2 4.6 5"/></svg>People</a>\n  <a href="/app/engagement" data-nav="engagement"><svg viewBox="0 0 24 24"><path d="M12 3c1 3.5 5 5.5 5 10a5 5 0 0 1-10 0c0-2.2 1-3.6 2.2-4.8.2 1.6 1 2.6 2 3.1C11 9.3 11.4 6 12 3z"/></svg>Engage</a>\n  <a href="/app/analytics" data-nav="analytics"><svg viewBox="0 0 24 24"><path d="M4 20h17M7 16v-5M12 16V6M17 16v-8"/></svg>Stats</a>\n  <a href="/app/settings" data-nav="settings"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M4.9 4.9l2.1 2.1m10 10 2.1 2.1M4.9 19.1 7 17m10-10 2.1-2.1"/></svg>Settings</a>\n</nav>\n\n<dialog id="dlg-step" aria-labelledby="st-h" style="max-width:min(1180px,calc(100vw - 24px))">\n  <div class="dlg">\n    <div class="row" style="justify-content:space-between"><h2 id="st-h">Edit email</h2><button class="btn ghost sm" data-close>Close</button></div>\n    <p class="muted" id="st-flow" style="margin:0 0 14px"></p>\n    <div class="ed">\n      <div>\n        <div class="field"><label class="f" for="st-delay">Wait before sending (hours)</label><input class="in" type="number" id="st-delay" min="0" step="0.5"><div class="hint" id="st-delay-hint"></div></div>\n        <div class="field"><label class="f" for="st-subject">Subject line</label><input class="in" id="st-subject" maxlength="200"></div>\n        <div class="field"><label class="f" for="st-pre">Preview text</label><input class="in" id="st-pre" maxlength="200"></div>\n        <div class="field"><label class="f" for="st-html">Email (HTML)</label><textarea class="in" id="st-html" spellcheck="false" style="min-height:240px"></textarea>\n          <div class="hint">Write just the body and Mailvyo adds the store header, sign-off, address and unsubscribe link. A fully designed email that has {{unsubscribe_url}} goes out exactly as you made it. Click to insert:</div><div class="vars" id="st-vars"></div></div>\n        <div class="row"><button class="btn" id="st-save">Save</button><label class="row small" style="gap:6px"><input type="checkbox" id="st-enabled"> Send this email</label><span class="msg" id="st-msg" role="status"></span></div>\n        <div style="border-top:1px solid var(--rule);margin-top:18px;padding-top:14px">\n          <label class="f" for="st-test">Send a test to</label>\n          <div class="row"><input class="in" type="email" id="st-test" style="flex:1;min-width:180px" placeholder="you@yourstore.com"><button class="btn ghost" id="st-send">Send test</button></div>\n          <div class="msg" id="st-tmsg" role="status" style="margin-top:6px"></div>\n        </div>\n      </div>\n      <div class="pv" style="height:70vh;min-height:460px"><div class="pv-cap"><b id="st-psub">Preview</b><div class="seg" role="group" aria-label="Preview width"><button aria-pressed="true" data-w="100%">Desktop</button><button aria-pressed="false" data-w="390px">Phone</button></div></div><iframe id="st-frame" title="Email preview" sandbox=""></iframe></div>\n    </div>\n  </div>\n</dialog>\n\n<dialog id="dlg-confirm" aria-labelledby="cf-h"><div class="dlg"><h2 id="cf-h"></h2><p id="cf-body"></p><div class="row" style="justify-content:flex-end"><button class="btn ghost" data-close>Cancel</button><button class="btn red" id="cf-go"></button></div><div class="msg err" id="cf-msg" role="status" style="margin-top:10px"></div></div></dialog>\n\n<dialog id="dlg-import" aria-labelledby="im-h"><div class="dlg">\n  <h2 id="im-h">Import people</h2>\n  <p>Upload a CSV with an <code>email</code> column. <code>first_name</code> and <code>last_name</code> are used if they\'re there. Up to 25,000 rows per file.</p>\n  <input type="file" id="im-file" accept=".csv,text/csv,text/plain" class="in" style="padding:9px">\n  <label class="f" for="im-list" style="margin-top:14px">Add them to a list <span class="muted" style="font-weight:400">(optional)</span></label><input class="in" id="im-list" list="im-lists" placeholder="Type a new name or pick a list" autocomplete="off"><datalist id="im-lists"></datalist>\n  <label class="row" style="margin:16px 0;align-items:flex-start;gap:10px;flex-wrap:nowrap"><input type="checkbox" id="im-ok" style="margin-top:4px;accent-color:var(--red)"><span>Everyone on this list said yes to getting email from <b class="wsname"></b>. I\'m not importing a bought or scraped list.</span></label>\n  <p class="small">People who unsubscribed, bounced or complained here are never added back.</p>\n  <div class="row" style="justify-content:flex-end"><button class="btn ghost" data-close>Cancel</button><button class="btn" id="im-go">Import</button></div>\n  <div class="msg" id="im-msg" role="status" style="margin-top:10px"></div>\n</div></dialog>\n\n<dialog id="dlg-ws" aria-labelledby="ws-h"><div class="dlg">\n  <h2 id="ws-h">Add a store</h2><p>Each store has its own sender, Shopify connection, audience and plan.</p>\n  <div class="field"><label class="f" for="ws-name">Store name</label><input class="in" id="ws-name"></div>\n  <div class="field"><label class="f" for="ws-site">Web address</label><input class="in" id="ws-site" placeholder="yourstore.com"></div>\n  <div class="row" style="justify-content:flex-end"><button class="btn ghost" data-close>Cancel</button><button class="btn" id="ws-go">Add store</button></div>\n  <div class="msg err" id="ws-msg" role="status" style="margin-top:10px"></div>\n</div></dialog>\n\n<div id="toast" role="status" hidden></div>\n\n<script>\nconst MV = window.MV || {};\nconst $ = (s, r) => (r || document).querySelector(s), $$ = (s, r) => [...(r || document).querySelectorAll(s)];\nconst esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", \'"\': "&quot;" }[c]));\nconst fmt = (n) => Number(n || 0).toLocaleString("en-US");\nconst usd = (n) => "$" + Number(n || 0).toLocaleString("en-US", { maximumFractionDigits: 0 });\nconst pct = (a, b) => (b ? Math.round((a / b) * 1000) / 10 + "%" : "\u2013");\nconst when = (iso) => { if (!iso) return ""; const d = new Date(iso); return d.toLocaleDateString("en-US", { month: "short", day: "numeric" }) + ", " + d.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" }); };\nconst day = (iso) => (iso ? new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }) : "");\nconst waitLabel = (h) => { h = Number(h || 0); if (!h) return "Right away"; if (h < 24) return h + (h === 1 ? " hour" : " hours"); const d = Math.round((h / 24) * 10) / 10; return d + (d === 1 ? " day" : " days"); };\nlet ME = null, toastT = null;\n\nfunction toast(t) { const el = $("#toast"); el.textContent = t; el.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (el.hidden = true), 3200); }\nasync function api(path, body) {\n  const opt = body === undefined ? { credentials: "same-origin" } : { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) };\n  const r = await fetch("/api/" + path, opt);\n  if (r.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error("Signed out"); }\n  const d = await r.json().catch(() => ({ error: "Unexpected answer (" + r.status + ")" }));\n  if (!r.ok || d.error) throw new Error(d.error || "Error " + r.status);\n  return d;\n}\nasync function busy(btn, msgEl, fn, okText) {\n  btn.disabled = true; if (msgEl) { msgEl.className = "msg"; msgEl.textContent = "Working\u2026"; }\n  try { const r = await fn(); if (msgEl) { msgEl.className = "msg ok"; msgEl.textContent = okText === undefined ? "Saved." : (typeof okText === "function" ? okText(r) : okText); } return r; }\n  catch (e) { if (msgEl) { msgEl.className = "msg err"; msgEl.textContent = e.message; } else toast(e.message); }\n  finally { btn.disabled = false; }\n}\nfunction confirmBox(title, body, go) {\n  return new Promise((res) => {\n    const d = $("#dlg-confirm"); $("#cf-h").textContent = title; $("#cf-body").textContent = body; $("#cf-go").textContent = go; $("#cf-msg").textContent = "";\n    const done = (v) => { d.close(); $("#cf-go").onclick = null; res(v); };\n    $("#cf-go").onclick = () => done(true); d.onclose = () => res(false); d.showModal();\n  });\n}\n$$("[data-close]").forEach((b) => b.addEventListener("click", () => b.closest("dialog").close()));\nfunction frameWidth(seg, frame) { $$("button", seg).forEach((b) => b.addEventListener("click", () => { $$("button", seg).forEach((x) => x.setAttribute("aria-pressed", x === b)); frame.style.width = b.dataset.w; })); }\nfunction insertAt(ta, text) { const s = ta.selectionStart, e = ta.selectionEnd; ta.value = ta.value.slice(0, s) + text + ta.value.slice(e); ta.selectionStart = ta.selectionEnd = s + text.length; ta.focus(); ta.dispatchEvent(new Event("input")); }\nfunction badge(s, label) { return `<span class="badge ${esc(s)}">${esc(label || s)}</span>`; }\n\n/* ---------------- routing ---------------- */\nconst VIEWS = { "": "home", campaigns: "campaigns", automations: "automations", audience: "audience", engagement: "engagement", delivery: "delivery", analytics: "analytics", activity: "activity", traffic: "traffic", settings: "settings" };\nvar GST = null;\nasync function gStores(v) {\n  const view = $("#v-" + v); if (!view) return;\n  let bar = $(".gstores", view);\n  if (!bar) { bar = document.createElement("div"); bar.className = "storebar gstores"; bar.setAttribute("role", "tablist"); bar.setAttribute("aria-label", "Store"); const h = $("header.top", view); if (h) h.after(bar); else view.prepend(bar); }\n  try { if (!ME) ME = await api("me"); if (!GST || GST.ws !== ME.ws) GST = await api("stores"); } catch (e) { return; }\n  const ST = GST.stores || [];\n  const sub = (w) => v === "delivery" ? (w.domain_status === "verified" ? `<span class="on">Domain verified</span>` : `<span>${w.from_email ? "Domain not verified yet" : "No sender set"}</span>`) : `<span>${fmt(w.people)} people</span>`;\n  bar.innerHTML = ST.length > 1 ? ST.map((w) => `<button role="tab" data-gstore="${esc(w.id)}" aria-selected="${w.id === ME.ws}"><b>${esc(w.name)}</b>${sub(w)}</button>`).join("") : "";\n  const sel = $("[aria-selected=true]", bar); if (sel && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = sel.getBoundingClientRect().left - bar.getBoundingClientRect().left + bar.scrollLeft - 16;\n}\ndocument.addEventListener("click", async (e) => {\n  const s = e.target.closest("[data-gstore]"); if (!s || s.dataset.gstore === ME.ws) return;\n  await api("switch", { id: s.dataset.gstore }); await loadMe(); GST = null; route();\n});\nfunction route() {\n  const p = location.pathname.replace(/^\\/app\\/?/, "").split("/");\n  let v = VIEWS[p[0]] || "home";\n  if (p[0] === "campaigns" && p[1]) v = "campaign";\n  $$(".view").forEach((x) => x.classList.toggle("on", x.id === "v-" + v));\n  const nav = v === "campaign" ? "campaigns" : v;\n  $$("[data-nav]").forEach((a) => (a.dataset.nav === nav ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));\n  document.title = { home: "Home", campaigns: "Campaigns", campaign: "Campaign", automations: "Automations", audience: "Audience", engagement: "Engagement", delivery: "Delivery", analytics: "Analytics", activity: "Activity", traffic: "Site traffic", settings: "Settings" }[v] + " \xB7 Mailvyo";\n  ({ home: loadHome, campaigns: loadCampaigns, campaign: () => loadCampaign(+p[1]), automations: loadFlows, audience: () => Promise.resolve(loadPeople(true)).then(() => { if (/[?&]import=1/.test(location.search)) { history.replaceState(null, "", location.pathname); $("#p-import-btn").click(); } }), engagement: loadEngagement, delivery: () => loadDelivery(false), analytics: loadAnalytics, activity: loadActivity, traffic: loadTraffic, settings: loadSettings })[v]();\n  window.scrollTo(0, 0);\n}\nfunction go(path) { if (location.pathname !== path) history.pushState(null, "", path); route(); }\ndocument.addEventListener("click", (e) => {\n  const a = e.target.closest("a[href^=\'/app\']");\n  if (!a || a.hasAttribute("download") || e.metaKey || e.ctrlKey || e.shiftKey) return;\n  e.preventDefault(); go(a.getAttribute("href"));\n});\nwindow.addEventListener("popstate", route);\n$$("[data-logout]").forEach((a) => a.addEventListener("click", async (e) => { e.preventDefault(); await api("auth/logout", {}); location.href = "/login"; }));\n\n/* ---------------- stores menu ---------------- */\nasync function loadMe() {\n  ME = await api("me");\n  const cur = ME.workspaces.find((w) => w.id === ME.ws) || ME.workspaces[0];\n  $$(".wsname").forEach((e) => (e.textContent = cur ? cur.name : "Your store"));\n  $("#who").textContent = ME.email; $("#acct-who").textContent = "Logged in as " + ME.email + ".";\n  loadClaude();\n  loadPlatform();\n  $("#rl-traffic").hidden = !ME.owner;\n}\nasync function loadPlatform() {\n  const box = $("#s-platform"); if (!box) return;\n  let d; try { d = await api("platform/stripe"); } catch (e) { box.hidden = true; return; }\n  box.hidden = false;\n  const perms = ["Products: Write", "Prices: Write", "Customers: Write", "Checkout Sessions: Write", "Subscriptions: Write", "Customer portal: Write", "Webhook Endpoints: Write", "Account: Read"];\n  const form = `<details class="help"${d.connected ? "" : " open"}><summary>How to make the key (2 minutes)</summary><ol class="howto"><li>In your Stripe dashboard, go to <b>Developers → API keys</b> and click <b>Create restricted key</b>.</li><li>Name it <b>Mailvyo</b> and set these permissions:<div class="small" style="margin-top:6px;line-height:2">${perms.map((p) => `<code>${p}</code>`).join(" ")}</div></li><li>Create it, copy the key (it starts with <code>rk_live_</code>) and paste it below. It is stored sealed and never shown again.</li></ol></details><div class="row"><input class="in" type="password" id="pf-key" placeholder="rk_live_…" autocomplete="off" style="flex:1;min-width:220px"><button class="btn" id="pf-save">${d.connected ? "Replace key" : "Connect Stripe"}</button></div><div class="msg" id="pf-msg" role="status" style="margin-top:8px"></div>`;\n  const ok = (v) => v ? "ready" : "missing";\n  const state = d.connected ? `<p>${badge("active", d.mode === "live" ? "Live" : "Test mode")} ${esc(d.account || "Stripe connected")}</p><ul class="small" style="margin:0 0 14px;padding-left:20px"><li>$9 price ${ok(d.price_base)} · $29 price ${ok(d.price_plus)}</li><li>Webhook for subscriptions ${ok(d.webhook)}</li><li>Billing portal ${ok(d.portal)}</li><li>Paying stores: ${fmt(d.subscribers)}</li></ul><div class="row" style="margin-bottom:16px"><a class="btn ghost" href="${esc(d.buy_url)}" target="_blank" rel="noopener">Open the buy page</a><button class="btn ghost" id="pf-rerun">Check setup again</button></div>` : "";\n  $("#pf-body").innerHTML = state + form;\n}\ndocument.addEventListener("click", async (e) => {\n  const s = e.target.closest("#pf-save");\n  if (s) await busy(s, $("#pf-msg"), async () => { const r = await api("platform/stripe", { key: $("#pf-key").value.trim() }); $("#pf-key").value = ""; setTimeout(loadPlatform, 1500); return r; }, (r) => "Connected. " + (r.steps && r.steps.length ? r.steps.join(", ") + "." : "Everything was already set up."));\n  const r = e.target.closest("#pf-rerun");\n  if (r) { await busy(r, null, () => api("platform/stripe", { rerun: true })); loadPlatform(); toast("Setup checked."); }\n});\nasync function loadClaude() {\n  let d; try { d = await api("claude"); } catch (e) { return; }\n  const st = $("#claude-st"); st.hidden = false; st.classList.toggle("off", !d.connected);\n  $("b", st).textContent = d.connected ? "Claude connected" : "Connect Claude";\n  $("#claude-st-t").textContent = d.connected ? (d.last_used ? "Last used " + when(d.last_used) : "Ready, not used yet") : "Write your emails with Claude";\n  const b = $("#cl-body"); if (!b) return;\n  $("#cl-lede").textContent = d.connected ? "Claude can read your results and write, check and test emails in all your stores. It can only send a campaign after you tell it to, and it never sees your Resend key or Shopify token." : "Add Mailvyo to Claude as a custom connector with the address below. Log in, click Allow, then ask Claude to write, check and test your emails.";\n  b.innerHTML = (d.connected ? `<table class="tbl"><tbody>${d.apps.map((a) => `<tr><td><b>${esc(a.name)}</b></td><td class="small muted">${a.last_used ? "Last used " + esc(when(a.last_used)) : "Not used yet"}</td></tr>`).join("")}</tbody></table>` : "") + `<label class="f" style="margin-top:14px">Connector address</label><div class="row"><input class="in" readonly value="${esc(d.url)}" style="flex:1;min-width:0;font-family:var(--mono)"><button class="btn ghost" data-cl-copy>Copy</button></div>` + (d.connected ? `<div class="row" style="margin-top:16px"><button class="btn ghost" id="cl-off">Disconnect Claude</button><span class="msg" id="cl-msg" role="status"></span></div>` : "");\n}\ndocument.addEventListener("click", async (e) => {\n  if (e.target.closest("#claude-st")) setTimeout(() => { const p = $("#s-claude"); if (p) p.scrollIntoView({ behavior: "smooth", block: "start" }); }, 300);\n  const c = e.target.closest("[data-cl-copy]"); if (c) { const i = $("#cl-body input"); if (navigator.clipboard) navigator.clipboard.writeText(i.value); c.textContent = "Copied"; }\n  const o = e.target.closest("#cl-off"); if (o) { if (!confirm("Disconnect Claude? It loses access to Mailvyo until you connect it again.")) return; await busy(o, $("#cl-msg"), () => api("claude/disconnect", {}), "Disconnected."); loadClaude(); }\n});\ndocument.addEventListener("click", (e) => {\n  const btn = e.target.closest("[data-wsmenu]");\n  $$(".wsmenu").forEach((m) => { if (!btn || !btn.parentElement.contains(m)) m.remove(); });\n  if (!btn) return;\n  if ($(".wsmenu", btn.parentElement)) { $(".wsmenu", btn.parentElement).remove(); return; }\n  const m = document.createElement("div"); m.className = "wsmenu";\n  m.innerHTML = ME.workspaces.map((w) => `<button data-ws="${esc(w.id)}" ${w.id === ME.ws ? \'aria-current="true"\' : ""}><b>${esc(w.name)}</b><span class="wm" data-wm="${esc(w.id)}">${w.shopify_ok ? "Shopify store" : "Campaigns only"}</span></button>`).join("") + `<hr><button data-addws>+ Add a workspace</button>`; api("stores").then((d) => (d.stores || []).forEach((w) => { const s = m.querySelector(`[data-wm="${w.id}"]`); if (s) s.textContent = fmt(w.people) + " people" + (w.lists ? " \xB7 " + w.lists + (w.lists === 1 ? " list" : " lists") : "") + (w.shopify_ok ? " \xB7 Shopify" : ""); })).catch(() => {});\n  btn.parentElement.appendChild(m);\n  m.addEventListener("click", async (ev) => {\n    const b = ev.target.closest("button"); if (!b) return;\n    if (b.dataset.addws) { m.remove(); $("#ws-msg").textContent = ""; $("#dlg-ws").showModal(); return; }\n    await api("switch", { id: b.dataset.ws }); await loadMe(); m.remove(); GST = null; if (location.pathname.startsWith("/app/campaigns/")) go("/app/campaigns"); else route();\n  });\n});\n$("#ws-go").addEventListener("click", async () => {\n  try { await api("workspaces", { name: $("#ws-name").value, site: $("#ws-site").value }); $("#dlg-ws").close(); await loadMe(); go("/app/settings"); }\n  catch (e) { $("#ws-msg").textContent = e.message; }\n});\n\n/* ---------------- banners shared by views ---------------- */\nfunction bannersHtml(h) {\n  const out = [];\n  const b = h.billing || {};\n  if (h.ws && h.ws.paused) out.push(`<div class="banner bad"><div><b>Sending is paused for this store</b>${esc(h.ws.paused)} Mailvyo stopped to protect your domain. Clean the list, then resume.</div><button class="btn sm" data-resume>Resume sending</button></div>`);\n  if (!b.can_send && b.state !== "self_hosted") out.push(`<div class="banner bad"><div><b>${b.state === "trial_over" ? "Your free trial has ended" : "Sending is paused"}</b>${esc(b.note || "")}</div><a class="btn red sm" href="/app/settings#s-billing">Subscribe for $9 a month</a></div>`);\n  else if (b.state === "trial" && b.days_left <= 5) out.push(`<div class="banner warn"><div><b>${b.days_left} day${b.days_left === 1 ? "" : "s"} left in your free trial</b>Subscribe to keep your automations running.</div><a class="btn sm" href="/app/settings#s-billing">Subscribe</a></div>`);\n  else if (b.state === "past_due") out.push(`<div class="banner warn"><div><b>Payment problem</b>${esc(b.note || "")}</div><a class="btn sm" href="/app/settings#s-billing">Update card</a></div>`);\n  return out.join("");\n}\ndocument.addEventListener("click", async (e) => {\n  const r = e.target.closest("[data-resume]"); if (!r) return;\n  if (!(await confirmBox("Resume sending?", "Only resume after you\'ve removed the addresses that bounced or complained. If the numbers stay high, Mailvyo will pause again.", "Resume"))) return;\n  try { await api("settings/resume", {}); toast("Sending resumed."); route(); } catch (x) { toast(x.message); }\n});\nlet HOME = null;\nasync function home() { HOME = await api("home"); return HOME; }\n\n/* ---------------- HOME ---------------- */\nasync function loadHome() {\n  let h; try { h = await home(); } catch (e) { $("#h-sub").textContent = e.message; return; }\n  const hr = new Date().getHours();\n  $("#v-home h1").innerHTML = (hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening") + "<em>.</em>";\n  $("#h-sub").textContent = h.ws.name + " \xB7 last 30 days";\n  $("#h-banners").innerHTML = bannersHtml(h);\n  const m = h.month;\n  const SHOP = !!h.ws.shopify_connected, REV = SHOP || m.orders > 0;\n  $("#h-tally").classList.toggle("t3", !REV);\n  $("#h-tally").innerHTML = `<div><b>${fmt(m.sent)}</b><span>Emails sent</span></div><div><b>${pct(m.opened, m.sent)}</b><span>Opened (people, not scanners)</span></div><div><b>${pct(m.clicked, m.sent)}</b><span>Clicked</span></div>${REV ? `<div><b>${usd(m.revenue)}</b><span>Revenue from ${fmt(m.orders)} order${m.orders === 1 ? "" : "s"}</span></div>` : ""}`;\n  const links = { resend: "/app/settings#s-resend", sender: "/app/settings", domain: "/app/settings#s-domain", shopify: "/app/settings#s-shopify", flows: "/app/automations", audience: "/app/audience?import=1" };\n  const allDone = h.steps.every((s) => s.done || (s.optional && !SHOP));\n  $("#h-setup").hidden = allDone;\n  $("#h-setup").parentElement.style.gridTemplateColumns = allDone ? "1fr" : "";\n  $("#h-steps").innerHTML = h.steps.map((s) => `<li><span class="tick ${s.done ? "y" : ""}">${s.done ? "\u2713" : ""}</span><span class="t">${esc(s.label)}${s.note ? "<small>" + esc(s.note) + "</small>" : s.optional ? "<small>For automations</small>" : ""}</span>${s.done ? "" : `<a class="btn ghost sm" href="${links[s.id]}">Do it</a>`}</li>`).join("");\n  const p = h.people;\n  $("#h-people").innerHTML = `<div class="tally num" style="grid-template-columns:repeat(${SHOP || p.customers ? 3 : 2},minmax(0,1fr));margin:0"><div><b>${fmt(p.total)}</b><span>People</span></div><div><b>${fmt(p.subscribed)}</b><span>Said yes to email</span></div>${SHOP || p.customers ? `<div><b>${fmt(p.customers)}</b><span>Customers</span></div>` : ""}</div>\n    <p class="small muted" style="margin:12px 0 0">${SHOP ? `${h.flows_on} automation${h.flows_on === 1 ? "" : "s"} on \xB7 ${fmt(h.flow_sent_today)} of ${fmt(h.warmup_cap)} automation emails sent today` : "Campaigns only: no Shopify store connected"}${h.tier_limit ? ` \xB7 plan covers ${fmt(h.tier_limit)} contacts` : ""}</p>`;\n  $("#h-log").innerHTML = h.log.length ? h.log.map((l) => `<tr><td class="small muted" style="white-space:nowrap;width:1%">${when(l.ts)}</td><td>${esc(logText(l))}</td></tr>`).join("") : `<tr><td class="muted">Nothing yet.</td></tr>`;\n}\nconst LOG = { signup: "Account created", resend_connected: "Resend connected", shopify_connected: "Shopify connected", shopify_disconnected: "Shopify disconnected", flow_on: "Automation turned on", flow_off: "Automation turned off", campaign_scheduled: "Campaign scheduled", campaign_sent: "Campaign sent", campaign_pause: "Campaign paused", campaign_resume: "Campaign resumed", campaign_cancel: "Campaign stopped", campaign_unschedule: "Campaign unscheduled", campaign_braked: "Campaign stopped by Mailvyo (bounces)", braked: "Sending paused by Mailvyo", resumed: "Sending resumed", unsubscribed: "Unsubscribed", import: "Import", subscribed: "Subscribed to Mailvyo", contact_unsubscribe: "Removed by you", contact_delete: "Person deleted", flow_send_retry: "Resend busy, will retry", campaign_retry: "Resend busy, will retry", tick_error: "Error", claude_edit: "Claude", claude_disconnected: "Claude disconnected", moved: "Moved to Mailvyo", claude_connected: "Claude connected", stripe_connected: "Stripe connected", store_added: "Store added", billing_active: "Plan active", billing_canceled: "Plan canceled", billing_past_due: "Payment problem" };\nconst logText = (l) => [LOG[l.type] || l.type.replace(/_/g, " "), l.detail, l.email].filter(Boolean).join(" \xB7 ");\n\n/* ---------------- CAMPAIGNS ---------------- */\nconst CSTATE = { draft: "Draft", scheduled: "Scheduled", sending: "Sending", paused: "Paused", sent: "Sent", canceled: "Stopped" };\nasync function loadCampaigns() {\n  try { await home(); $("#c-banners").innerHTML = bannersHtml(HOME); } catch (e) {}\n  let d; try { d = await api("campaigns"); } catch (e) { $("#c-list").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }\n  if (!d.campaigns.length) { $("#c-list").innerHTML = `<div class="empty"><b>No campaigns yet</b>${fmt(d.audience.subscribed)} people can get your first one.<div style="margin-top:14px"><button class="btn red" onclick="newCampaign()">Write a campaign</button></div></div>`; return; }\n  $("#c-list").innerHTML = `<div class="panel" style="padding:0"><div class="scroll"><table class="tbl"><thead><tr><th>Campaign</th><th>Status</th><th class="r">Sent</th><th class="r hide-sm">Opened</th><th class="r hide-sm">Clicked</th><th class="r hide-sm">Revenue</th></tr></thead><tbody>${d.campaigns.map((c) => {\n    const s = c.stats || {};\n    const t = c.status === "scheduled" ? "for " + when(c.scheduled_at) : c.status === "sent" ? day(c.finished_at) : c.status === "draft" ? "edited " + day(c.updated_at) : c.note || "";\n    return `<tr class="click" data-c="${c.id}"><td><b>${esc(c.name)}</b><div class="small muted">${[c.subject && c.subject.trim() === String(c.name || "").trim() ? "" : esc(c.subject || "No subject yet"), c.list_name ? esc(c.list_name) : ""].filter(Boolean).join(" \xB7 ")}</div></td><td>${badge(c.status, CSTATE[c.status])}<div class="small muted">${esc(t)}</div></td><td class="r num">${s.sent ? fmt(s.sent) : "\u2013"}</td><td class="r num hide-sm">${s.sent ? pct(s.opened, s.sent) : "\u2013"}</td><td class="r num hide-sm">${s.sent ? pct(s.clicked, s.sent) : "\u2013"}</td><td class="r num hide-sm">${c.revenue ? usd(c.revenue) : "\u2013"}</td></tr>`;\n  }).join("")}</tbody></table></div></div>`;\n  $$("tr[data-c]").forEach((r) => r.addEventListener("click", () => go("/app/campaigns/" + r.dataset.c)));\n}\nasync function newCampaign(copyOf) { try { const d = await api("campaigns", copyOf ? { copy_of: copyOf } : {}); go("/app/campaigns/" + d.id); } catch (e) { toast(e.message); } }\n$("#c-new").addEventListener("click", () => newCampaign());\n\nlet CAMP = null, pvT = null;\nconst CVARS = ["first_name", "store_name", "shop_url", "unsubscribe_url"];\nasync function loadCampaign(id) {\n  let d; try { d = await api("campaigns/" + id); } catch (e) { $("#ce-title").textContent = e.message; return; }\n  CAMP = d.campaign;\n  const c = CAMP, editable = ["draft", "scheduled"].includes(c.status);\n  $("#ce-title").textContent = c.name;\n  $("#ce-status").innerHTML = badge(c.status, CSTATE[c.status]) + " " + esc(c.status === "scheduled" ? "Sends " + when(c.scheduled_at) : c.status === "sent" ? "Sent " + when(c.finished_at) : c.note || "");\n  $("#ce-edit").hidden = !editable;\n  const acts = [];\n  if (c.status === "scheduled") acts.push(`<button class="btn ghost" data-act="unschedule">Unschedule</button>`);\n  if (c.status === "sending") acts.push(`<button class="btn ghost" data-act="pause">Pause</button>`);\n  if (c.status === "paused") acts.push(`<button class="btn" data-act="resume">Resume</button>`, `<button class="btn ghost" data-act="cancel">Stop for good</button>`);\n  acts.push(`<button class="btn ghost" data-copy>Duplicate</button>`);\n  if (c.status === "draft") acts.push(`<button class="btn ghost" data-del>Delete</button>`);\n  $("#ce-actions").innerHTML = acts.join("");\n  $$("#ce-actions [data-act]").forEach((b) => b.addEventListener("click", async () => {\n    if (b.dataset.act === "cancel" && !(await confirmBox("Stop this campaign?", "People who haven\'t got it yet won\'t get it. This can\'t be undone.", "Stop campaign"))) return;\n    await busy(b, null, () => api(`campaigns/${c.id}/${b.dataset.act}`, {})); loadCampaign(c.id);\n  }));\n  $("#ce-actions [data-copy]").addEventListener("click", () => newCampaign(c.id));\n  const del = $("#ce-actions [data-del]");\n  if (del) del.addEventListener("click", async () => { if (await confirmBox("Delete this draft?", "This can\'t be undone.", "Delete")) { await api(`campaigns/${c.id}/delete`, {}); go("/app/campaigns"); } });\n  // report\n  const s = d.stats || {};\n  $("#ce-report").innerHTML = editable ? "" : `<div class="tally num"><div><b>${fmt(s.sent)}<small class="muted" style="font-size:.45em"> / ${fmt(c.total)}</small></b><span>Sent</span></div><div><b>${pct(s.delivered, s.sent)}</b><span>Delivered</span></div><div><b>${pct(s.opened, s.sent)}</b><span>Opened${s.raw_opened > s.opened ? `<small style="display:block">${pct(s.raw_opened, s.sent)} counting scanners</small>` : ""}</span></div><div><b>${pct(s.clicked, s.sent)}</b><span>Clicked${s.raw_clicked > s.clicked ? `<small style="display:block">${pct(s.raw_clicked, s.sent)} counting scanners</small>` : ""}</span></div></div>\n    <div class="grid2"><div class="panel"><h2>Problems</h2><p class="lede">${fmt(s.bounced)} bounced \xB7 ${fmt(s.complained)} marked as spam \xB7 ${fmt(s.unsubscribed)} unsubscribed. Bounces and complaints are taken off the list by themselves.</p></div>\n    <div class="panel"><h2>Links</h2>${d.links.length ? `<ol class="howto">${d.links.map((l) => `<li><a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.url.length > 70 ? l.url.slice(0, 70) + "\u2026" : l.url)}</a>${l.people != null ? ` <span class="small muted" style="white-space:nowrap">\xB7 ${fmt(l.people)} ${l.people === 1 ? "person" : "people"}</span>` : ""}</li>`).join("")}</ol>` : `<p class="lede">No links.</p>`}</div></div>\n    <div class="panel"><h2>The email</h2><p class="lede"><b>${esc(c.subject)}</b></p><button class="btn ghost sm" id="ce-show">Show the email</button><iframe id="ce-sent-frame" sandbox="" title="Sent email" style="display:none;width:100%;height:70vh;border:1px solid var(--rule);border-radius:6px;margin-top:12px;background:#fff"></iframe></div>`;\n  if (!editable) { $("#ce-show").addEventListener("click", async () => { const p = await api(`campaigns/${c.id}/preview`, {}); const f = $("#ce-sent-frame"); f.style.display = "block"; f.srcdoc = p.html; }); return; }\n  $("#ce-name").value = c.name; $("#ce-subject").value = c.subject || ""; $("#ce-pre").value = c.preheader || ""; $("#ce-html").value = c.html || "";\n  $("#ce-list").innerHTML = `<option value="">Everyone in this store</option>` + (d.lists || []).map((l) => `<option value="${l.id}">${esc(l.name)} (${fmt(l.subscribed)})</option>`).join("");\n  $("#ce-list").value = c.list_id || "";\n  $("#ce-list").hidden = !(d.lists || []).length;\n  paintAud(d.audience, c.audience);\n  $("#ce-vars").innerHTML = CVARS.map((v) => `<button type="button" data-v="${v}">{{${v}}}</button>`).join("");\n  $$("#ce-vars button").forEach((b) => b.addEventListener("click", () => insertAt($("#ce-html"), "{{" + b.dataset.v + "}}")));\n  $("#ce-dvout").innerHTML = ""; $("#ce-dvmsg").textContent = "";\n  if (c.scheduled_at) { const t = new Date(c.scheduled_at); $("#ce-when").value = new Date(t - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16); }\n  $$("#ce-msg,#ce-tmsg,#ce-smsg").forEach((m) => (m.textContent = ""));\n  campPreview();\n}\nfunction campBody() { return { name: $("#ce-name").value, subject: $("#ce-subject").value, preheader: $("#ce-pre").value, html: $("#ce-html").value, audience: ($(\'input[name="aud"]:checked\') || {}).value, list_id: $("#ce-list").value || null }; }\nlet AUD = null;\nfunction paintAud(a, chosen) {\n  AUD = a;\n  const listName = $("#ce-list").value ? $("#ce-list").selectedOptions[0].textContent.replace(/ \\(\\d[\\d,]*\\)$/, "") : "";\n  $("#ce-aud").innerHTML = `<label><input type="radio" name="aud" value="subscribed" ${chosen !== "engaged" ? "checked" : ""}><span><b>Everyone who said yes${listName ? " on " + esc(listName) : ""}</b><small>${fmt(a.subscribed)} people</small></span></label><label><input type="radio" name="aud" value="engaged" ${chosen === "engaged" ? "checked" : ""}><span><b>Only engaged people</b><small>${fmt(a.engaged)} people who opened or clicked in the last 90 days, or joined in the last 30. Best for a new domain.</small></span></label>`;\n  $("#ce-held").textContent = a.gap_days && a.held_back ? `${fmt(a.held_back)} ${a.held_back === 1 ? "person is" : "people are"} left out because they got a campaign in the last ${a.gap_days} days (Settings).` : "";\n  sendLede();\n}\nfunction sendLede() { if (!AUD) return; const eng = ($(\'input[name="aud"]:checked\') || {}).value === "engaged"; $("#ce-send-lede").textContent = `Goes to ${fmt(eng ? AUD.engaged : AUD.subscribed)} people in batches of 100. Save first; what\'s saved is what\'s sent.`; }\n$("#ce-aud").addEventListener("change", sendLede);\n$("#ce-list").addEventListener("change", async () => { try { const a = await api(`audience?list=${$("#ce-list").value}&campaign=${CAMP.id}`); paintAud(a, ($(\'input[name="aud"]:checked\') || {}).value); } catch (e) { toast(e.message); } });\nasync function campPreview() {\n  if (!CAMP) return;\n  try { const p = await api(`campaigns/${CAMP.id}/preview`, campBody()); $("#ce-frame").srcdoc = p.html; $("#ce-psub").textContent = p.subject || "No subject yet"; } catch (e) {}\n}\n["#ce-subject", "#ce-pre", "#ce-html"].forEach((s) => $(s).addEventListener("input", () => { clearTimeout(pvT); pvT = setTimeout(campPreview, 450); }));\nframeWidth($("#v-campaign .seg"), $("#ce-frame"));\n$("#ce-save").addEventListener("click", (e) => busy(e.target, $("#ce-msg"), async () => { await api("campaigns/" + CAMP.id, campBody()); $("#ce-title").textContent = $("#ce-name").value || "Untitled campaign"; }));\n$("#ce-send-test").addEventListener("click", (e) => busy(e.target, $("#ce-tmsg"), async () => { await api("campaigns/" + CAMP.id, campBody()); return api(`campaigns/${CAMP.id}/test`, { to: $("#ce-test").value }); }, (r) => "Test sent to " + r.to + "."));\nasync function schedule(at, btn) {\n  await api("campaigns/" + CAMP.id, campBody());\n  const eng = ($(\'input[name="aud"]:checked\') || {}).value === "engaged";\n  const who = AUD ? fmt(eng ? AUD.engaged : AUD.subscribed) + " people" : "everyone in the audience";\n  let gate = "";\n  try { const sc = await api("delivery/scan", { html: $("#ce-html").value, subject: $("#ce-subject").value, preheader: $("#ce-pre").value }); const bad = sc.checks.filter((x) => x.level === "bad"); if (bad.length) gate = ` The delivery check found ${bad.length === 1 ? "a problem" : bad.length + " problems"} that can send it to junk: ${bad.map((x) => x.title).join("; ")}.`; } catch (e) {}\n  const ok = await confirmBox(at ? "Schedule this campaign?" : "Send this campaign now?", `"${$("#ce-subject").value}" goes to ${who}${at ? " on " + when(at) : " right away"}. You can pause it while it sends.${gate}`, at ? "Schedule" : "Send now");\n  if (!ok) return;\n  await busy(btn, $("#ce-smsg"), async () => { const r = await api(`campaigns/${CAMP.id}/schedule`, { at }); toast(at ? "Scheduled." : "Sending. It starts within a minute."); loadCampaign(CAMP.id); return r; }, "");\n}\n$("#ce-now").addEventListener("click", (e) => schedule(null, e.target));\n$("#ce-sched").addEventListener("click", (e) => { const v = $("#ce-when").value; if (!v) { $("#ce-smsg").className = "msg err"; $("#ce-smsg").textContent = "Pick a date and time."; return; } schedule(new Date(v).toISOString(), e.target); });\n\n/* ---------------- AUTOMATIONS ---------------- */\nconst FDESC = {\n  welcome: "When someone subscribes to email in your store and hasn\'t bought yet. Needs email consent.",\n  abandoned: "When someone starts checkout and leaves. Stops the moment they order.",\n  post_purchase: "After every new order. Stops if the order is cancelled.",\n  winback: "When a subscribed customer hasn\'t ordered in 90 days. Stops if they order again. Needs email consent.",\n};\nconst FVARS = { welcome: ["first_name", "store_name", "shop_url", "unsubscribe_url"], abandoned: ["first_name", "cart_items", "cart_rows", "cart_total", "checkout_url", "shop_url", "unsubscribe_url"], post_purchase: ["first_name", "order_name", "order_items", "order_rows", "shop_url", "unsubscribe_url"], winback: ["first_name", "store_name", "shop_url", "unsubscribe_url"] };\nasync function loadFlows() {\n  let d;\n  try { [d] = await Promise.all([api("flows"), home()]); } catch (e) { $("#a-list").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }\n  const ws = HOME.ws;\n  const ST = (ME && ME.workspaces) || [], cur = ST.find((w) => w.id === ME.ws) || {}; const pickStore = async (id) => { if (id === ME.ws) return; await api("switch", { id }); await loadMe(); loadFlows(); };\n  $("#a-stores").innerHTML = ST.length > 1 ? [...ST].sort((a, b) => (b.shopify_ok ? 1 : 0) - (a.shopify_ok ? 1 : 0)).map((w) => `<button role="tab" data-store="${esc(w.id)}" aria-selected="${w.id === ME.ws}"><b>${esc(w.name)}</b><span class="${w.shopify_ok && w.flows_on ? "on" : ""}">${w.shopify_ok ? (w.flows_on ? w.flows_on + " of " + w.flows + " on" : "All off") : "No Shopify, campaigns only"}</span></button>`).join("") : "";\n  $$("#a-stores [data-store]").forEach((b) => b.addEventListener("click", () => pickStore(b.dataset.store))); { const sel = $("#a-stores [aria-selected=true]"); const bar = $("#a-stores"); if (sel && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = sel.getBoundingClientRect().left - bar.getBoundingClientRect().left + bar.scrollLeft - 16; }\n  $("#a-sub").innerHTML = ws.shopify_ok ? `Showing <b>${esc(ws.name)}</b>. These emails send themselves when a customer of ${esc(cur.shop_domain || "this Shopify store")} signs up, leaves checkout, buys or goes quiet.` : `<b>${esc(ws.name)}</b> has no Shopify store, so it has no automations.`;\n  if (!ws.shopify_ok) { const shops = ST.filter((w) => w.shopify_ok); $("#a-banners").innerHTML = bannersHtml(HOME); $("#a-cap").textContent = ""; $("#a-list").innerHTML = `<div class="panel a-none"><h3>Automations run on your Shopify stores</h3><p>${esc(ws.name)} sends campaigns only.${shops.length ? " Pick a store to see its automations." : ""}</p><div class="row">${shops.map((w) => `<button class="btn" data-store="${esc(w.id)}">${esc(w.name)} automations</button>`).join("")}<a class="btn ghost" href="/app/settings#s-shopify">Connect Shopify to ${esc(ws.name)}</a></div></div>`; $$("#a-list [data-store]").forEach((b) => b.addEventListener("click", () => pickStore(b.dataset.store))); return; }\n  const need = [];\n  if (!ws.shopify_ok) need.push(`<a href="/app/settings#s-shopify">connect Shopify</a>`);\n  HOME.missing.forEach((m) => need.push(esc(m.replace(/\\.$/, "").replace(/^./, (c) => c.toLowerCase()))));\n  $("#a-banners").innerHTML = bannersHtml(HOME) + (need.length ? `<div class="banner warn"><div><b>Before automations can send</b>${need.join(" \xB7 ")}.</div><a class="btn sm" href="/app/settings">Open settings</a></div>` : "");\n  $("#a-cap").textContent = `${fmt(d.sent_today)} of ${fmt(d.warmup_cap)} sent today`;\n  $("#a-list").innerHTML = d.flows.map((f) => {\n    const t = f.steps.reduce((a, s) => { const x = s.stats || {}; a.sent += x.sent || 0; a.opened += x.opened || 0; a.clicked += x.clicked || 0; return a; }, { sent: 0, opened: 0, clicked: 0 });\n    return `<article class="flow"><div class="flow-h"><div><h3>${esc(f.name)}</h3><p>${esc(FDESC[f.kind] || "")}</p>${badge(f.enabled ? "on" : "off", f.enabled ? "On" : "Off")} ${f.active ? badge("warn", fmt(f.active) + " in progress") : ""}</div>\n      <button class="switch" role="switch" aria-checked="${!!f.enabled}" aria-label="${esc(f.name)} on or off" data-flow="${f.id}" data-name="${esc(f.name)}"></button></div>\n      <div class="fstats num"><div><b>${fmt(t.sent)}</b><span>Sent</span></div><div><b>${pct(t.opened, t.sent)}</b><span>Opened</span></div><div><b>${pct(t.clicked, t.sent)}</b><span>Clicked</span></div><div><b>${fmt(f.orders)}</b><span>Orders</span></div><div><b>${usd(f.revenue)}</b><span>Revenue</span></div></div>\n      <ol class="fsteps">${f.steps.map((s) => { const x = s.stats || {}; return `<li class="fstep"><div class="wait">${s.pos ? "then wait" : "wait"}<b>${waitLabel(s.delay_hours)}</b></div><div style="min-width:0"><div class="subj">${esc(String(s.subject || "").split("{{store_name}}").join(ws.name || ""))}</div><div class="ss num">${x.sent ? `${fmt(x.sent)} sent \xB7 ${pct(x.opened, x.sent)} opened \xB7 ${pct(x.clicked, x.sent)} clicked` : s.enabled ? "Not sent yet" : "Skipped (turned off)"}</div></div><button class="btn ghost sm" data-step="${s.id}" data-kind="${f.kind}" data-fname="${esc(f.name)}">Edit</button></li>`; }).join("")}</ol></article>`;\n  }).join("");\n  $$(".switch[data-flow]").forEach((b) => b.addEventListener("click", async () => {\n    const on = b.getAttribute("aria-checked") !== "true";\n    if (on && !(await confirmBox(`Turn on ${b.dataset.name}?`, "From now on, every customer who qualifies gets these emails. Customers from before today are not emailed (except winback, which looks at everyone who hasn\'t ordered in 90 days).", "Turn on"))) return;\n    try { const r = await api(`flows/${b.dataset.flow}/toggle`, { enabled: on }); toast(r.note || (on ? b.dataset.name + " is on." : b.dataset.name + " is off.")); await loadMe(); loadFlows(); } catch (e) { toast(e.message); }\n  }));\n  $$("[data-step]").forEach((b) => b.addEventListener("click", () => openStep(+b.dataset.step, b.dataset.kind, b.dataset.fname)));\n}\nlet STEP = null;\nasync function openStep(id, kind, fname) {\n  const d = await api("steps/" + id);\n  STEP = d.step;\n  $("#st-h").textContent = "Email " + (STEP.pos + 1) + " of " + fname;\n  $("#st-flow").textContent = FDESC[kind] || "";\n  $("#st-delay").value = STEP.delay_hours; $("#st-subject").value = STEP.subject || ""; $("#st-pre").value = STEP.preheader || ""; $("#st-html").value = STEP.html || ""; $("#st-enabled").checked = !!STEP.enabled;\n  $("#st-delay-hint").textContent = STEP.pos ? "Counted from the email before it." : "Counted from when the customer " + ({ welcome: "subscribed", abandoned: "left checkout", post_purchase: "ordered", winback: "qualified" }[kind]) + ".";\n  $("#st-vars").innerHTML = (FVARS[kind] || []).map((v) => `<button type="button" data-v="${v}">{{${v}}}</button>`).join("");\n  $$("#st-vars button").forEach((b) => b.addEventListener("click", () => insertAt($("#st-html"), "{{" + b.dataset.v + "}}")));\n  $$("#st-msg,#st-tmsg").forEach((m) => (m.textContent = ""));\n  $("#dlg-step").showModal(); stepPreview();\n}\nasync function stepPreview() { if (!STEP) return; try { const p = await api(`steps/${STEP.id}/preview`, { subject: $("#st-subject").value, preheader: $("#st-pre").value, html: $("#st-html").value }); $("#st-frame").srcdoc = p.html; $("#st-psub").textContent = p.subject; } catch (e) {} }\n["#st-subject", "#st-pre", "#st-html"].forEach((s) => $(s).addEventListener("input", () => { clearTimeout(pvT); pvT = setTimeout(stepPreview, 450); }));\nframeWidth($("#dlg-step .seg"), $("#st-frame"));\nconst stepBody = () => ({ delay_hours: $("#st-delay").value, subject: $("#st-subject").value, preheader: $("#st-pre").value, html: $("#st-html").value, enabled: $("#st-enabled").checked });\n$("#st-save").addEventListener("click", (e) => busy(e.target, $("#st-msg"), async () => { await api("steps/" + STEP.id, stepBody()); loadFlows(); }));\n$("#st-send").addEventListener("click", (e) => busy(e.target, $("#st-tmsg"), async () => { await api("steps/" + STEP.id, stepBody()); return api(`steps/${STEP.id}/test`, { to: $("#st-test").value }); }, (r) => "Test sent to " + r.to + "."));\n\n/* ---------------- AUDIENCE ---------------- */\nlet PF = "all", PLAST = 0, pqT = null, PLIST = "", LISTS = [];\nlet STORES = null;\nfunction renderAud() {\n  const me = ME || {}, ST = (STORES && STORES.stores) || [], cur = ST.find((w) => w.id === me.ws) || {};\n  $("#p-stores").innerHTML = ST.length > 1 ? ST.map((w) => `<button role="tab" data-pstore="${esc(w.id)}" aria-selected="${w.id === me.ws}"><b>${esc(w.name)}</b><span>${fmt(w.people)} people${w.lists ? " \xB7 " + w.lists + (w.lists === 1 ? " list" : " lists") : ""}</span></button>`).join("") : "";\n  { const sel = $("#p-stores [aria-selected=true]"), bar = $("#p-stores"); if (sel && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = sel.getBoundingClientRect().left - bar.getBoundingClientRect().left + bar.scrollLeft - 16; }\n  if (cur.name) $("#p-sub").innerHTML = `Showing <b>${esc(cur.name)}</b>: ${fmt(cur.people)} people, ${fmt(cur.subscribed)} said yes to email. Campaigns only go to people who said yes.`;\n  $("#p-lists").innerHTML = LISTS.length ? `<span class="lb-k">Lists</span><button data-pl="" aria-pressed="${PLIST === ""}">Everyone<span>${fmt(cur.people || 0)}</span></button>` + LISTS.map((l) => `<button data-pl="${l.id}" aria-pressed="${String(l.id) === PLIST}">${esc(l.name)}<span>${fmt(l.people)}</span></button>`).join("") : "";\n}\ndocument.addEventListener("click", async (e) => {\n  const s = e.target.closest("[data-pstore]");\n  if (s) { if (s.dataset.pstore === ME.ws) return; await api("switch", { id: s.dataset.pstore }); await loadMe(); PLIST = ""; PF = "all"; $("#p-q").value = ""; loadPeople(true); return; }\n  const l = e.target.closest("#p-lists [data-pl]");\n  if (l) { PLIST = l.dataset.pl; loadPeople(true); }\n});\nasync function loadLists() {\n  const sp = (!STORES || !ME || STORES.ws !== ME.ws) ? api("stores").catch(() => null) : null;\n  try { LISTS = (await api("lists")).lists; } catch (e) { LISTS = []; }\n  if (sp) STORES = await sp;\n  $("#p-list").innerHTML = `<option value="">All lists</option>` + LISTS.map((l) => `<option value="${l.id}">${esc(l.name)} (${fmt(l.people)})</option>`).join("");\n  if (!LISTS.some((l) => String(l.id) === PLIST)) PLIST = "";\n  $("#p-list").value = PLIST; $("#p-list").hidden = true; renderAud();\n  $("#im-lists").innerHTML = LISTS.map((l) => `<option value="${esc(l.name)}">`).join("");\n  const l = LISTS.find((x) => String(x.id) === PLIST);\n  $("#p-listbar").hidden = !l;\n  if (l) $("#p-listbar").innerHTML = `<span class="muted">${esc(l.name)}: ${fmt(l.people)} people, ${fmt(l.subscribed)} said yes.</span> <button class="btn ghost sm" data-lrename>Rename</button> <button class="btn ghost sm" data-ldel>Delete list</button>`;\n}\n$("#p-list").addEventListener("change", () => { PLIST = $("#p-list").value; loadPeople(true); });\n$("#p-listbar").addEventListener("click", async (e) => {\n  const l = LISTS.find((x) => String(x.id) === PLIST); if (!l) return;\n  if (e.target.closest("[data-lrename]")) { const n = prompt("New name for this list", l.name); if (n && n.trim()) { try { await api(`lists/${l.id}/rename`, { name: n }); loadPeople(true); } catch (x) { toast(x.message); } } }\n  if (e.target.closest("[data-ldel]") && (await confirmBox(`Delete the list ${l.name}?`, "The people stay in your audience. Only the list goes. Drafts that used it go back to everyone.", "Delete list"))) { await api(`lists/${l.id}/delete`, {}); PLIST = ""; loadPeople(true); }\n});\nasync function loadPeople(reset) {\n  if (reset) { PLAST = 0; await loadLists(); }\n  const q = $("#p-q").value.trim();\n  let d; try { d = await api(`contacts?filter=${PF}&q=${encodeURIComponent(q)}${PLIST ? "&list=" + PLIST : ""}${PLAST ? "&before=" + PLAST : ""}`); } catch (e) { $("#p-rows").innerHTML = `<tr><td colspan="5">${esc(e.message)}</td></tr>`; return; }\n  const F = [["all", "All"], ["subscribed", "Said yes"], ["customers", "Customers"], ["suppressed", "Off the list"]];\n  $("#p-filter").innerHTML = F.map(([k, l]) => `<button aria-pressed="${PF === k}" data-f="${k}">${l} <span class="num" style="opacity:.7">${fmt(d.counts[k])}</span></button>`).join("");\n  $$("#p-filter button").forEach((b) => b.addEventListener("click", () => { PF = b.dataset.f; loadPeople(true); }));\n  const html = d.contacts.map((c) => {\n    const nm = [c.first_name, c.last_name].filter(Boolean).join(" ");\n    const st = c.status !== "active" ? badge(c.status, c.status) : c.consent === "subscribed" ? badge("subscribed", "said yes") : badge("", c.consent === "unsubscribed" ? "said no" : "no consent");\n    return `<tr><td><b>${esc(nm || "\u2013")}</b><div class="show-sm small" style="overflow-wrap:anywhere">${esc(c.email)}</div><div>${st}</div></td><td class="hide-sm" style="word-break:break-all">${esc(c.email)}${c.reason && c.status !== "active" ? `<div class="small muted">${esc(c.reason)}</div>` : ""}</td><td class="hide-sm num" style="white-space:nowrap">${c.orders_count ? fmt(c.orders_count) + " \xB7 " + usd(c.total_spent) : "\u2013"}</td><td class="hide-sm small muted">${esc(String(c.source || "").replace(/^shopify$/i, "Shopify").replace(/^import$/i, "Import"))}<br><span style="white-space:nowrap">${day(c.created_at)}</span></td><td class="r" style="white-space:nowrap">${c.status === "active" ? `<button class="btn ghost sm" data-unsub="${c.id}">Remove</button>` : ""} <button class="btn ghost sm" data-delp="${c.id}" title="Delete all data about this person">Delete</button></td></tr>`;\n  }).join("");\n  if (reset) $("#p-rows").innerHTML = html || `<tr><td colspan="5"><div class="empty" style="border:0"><b>Nobody here yet</b>Connect Shopify or import a CSV.</div></td></tr>`;\n  else $("#p-rows").insertAdjacentHTML("beforeend", html);\n  if (d.contacts.length) PLAST = d.contacts[d.contacts.length - 1].id;\n  $("#p-more").hidden = !d.more;\n}\n$("#p-more").addEventListener("click", () => loadPeople(false));\n$("#p-q").addEventListener("input", () => { clearTimeout(pqT); pqT = setTimeout(() => loadPeople(true), 300); });\n$("#p-rows").addEventListener("click", async (e) => {\n  const u = e.target.closest("[data-unsub]"), d = e.target.closest("[data-delp]");\n  if (u && (await confirmBox("Remove from the list?", "They won\'t get any more emails from this store, including automations.", "Remove"))) { await api(`contacts/${u.dataset.unsub}/unsubscribe`, {}); loadPeople(true); }\n  if (d && (await confirmBox("Delete this person?", "Everything Mailvyo knows about them is deleted. Use this for privacy requests. If they\'re still in Shopify, they come back on the next sync, so remove them there too.", "Delete"))) { await api(`contacts/${d.dataset.delp}/delete`, {}); loadPeople(true); }\n});\n$("#p-import-btn").addEventListener("click", () => { $("#im-msg").textContent = ""; $("#im-file").value = ""; $("#im-ok").checked = false; $("#im-list").value = PLIST ? (LISTS.find((x) => String(x.id) === PLIST) || {}).name || "" : ""; $("#dlg-import").showModal(); });\n$("#im-go").addEventListener("click", (e) => busy(e.target, $("#im-msg"), async () => {\n  const f = $("#im-file").files[0];\n  if (!f) throw new Error("Choose a CSV file.");\n  if (f.size > 5e6) throw new Error("That file is over 5 MB. Split it into smaller files.");\n  const r = await api("contacts/import", { csv: await f.text(), confirm: $("#im-ok").checked, list: $("#im-list").value.trim() || undefined });\n  STORES = null; loadPeople(true); return r;\n}, (r) => `${fmt(r.added)} added, ${fmt(r.updated)} updated${r.list ? ` to ${r.list}` : ""}${r.kept_off ? `, ${fmt(r.kept_off)} kept off (they left before)` : ""}${r.skipped ? `, ${fmt(r.skipped)} skipped (not valid or repeated)` : ""}.`));\n\n/* ---------------- SITE TRAFFIC (owner) ---------------- */\nconst TR_KIND = { crawler: "Search and AI crawlers", preview: "Link previews", script: "Scripts and tools", cloud: "Cloud servers", nojs: "Never ran the page" };\nfunction trList(rows, label, total, bot) { const max = Math.max(1, ...rows.map((r) => r.n)); return rows.length ? rows.map((r) => `<li><span>${esc(label(r))}</span><b class="num">${fmt(r.n)}${total ? ` <span class="muted" style="font-weight:500">${pct(r.n, total)}</span>` : ""}</b><span class="bar${bot ? " bot" : ""}"><i style="width:${Math.max(2, Math.round(r.n / max * 100))}%"></i></span></li>`).join("") : `<li><span class="muted">Nothing yet.</span></li>`; }\nasync function loadTraffic() {\n  const days = $("#tr-range").value;\n  $("#tr-tally").innerHTML = `<div><b>…</b><span>Loading</span></div>`;\n  let d; try { d = await api(`platform/traffic?days=${days}&tz=${new Date().getTimezoneOffset()}`); } catch (e) { $("#tr-tally").innerHTML = `<div><b>–</b><span>${esc(e.message)}</span></div>`; return; }\n  const t = d.totals, bots = t.crawler + t.preview + t.script + t.cloud + t.nojs, all = t.people + bots;\n  $("#tr-sub").textContent = `Who comes to mailvyo.com, ${days === "1" ? "today" : "the last " + days + " days"}.` + (d.counting_since ? ` Counting since ${day(d.counting_since)}.` : " Counting starts with the next visit.") + (d.live ? ` ${d.live} ${d.live === 1 ? "person is" : "people are"} on the site right now.` : "");\n  $("#tr-tally").innerHTML = `<div><b>${fmt(t.people_u)}</b><span>People (once a day each)</span></div><div><b>${fmt(t.people)}</b><span>Page views by people, ${fmt(t.engaged)} scrolled or clicked</span></div><div><b>${fmt(bots)}</b><span>Bot and script visits, ${pct(bots, all)} of all</span></div><div><b>${fmt(d.clicks.buy || 0)}</b><span>Clicked Start trial, ${fmt(d.paid)} paid</span></div>`;\n  const S = d.series, W = Math.max(320, Math.round($("#tr-chart").clientWidth || 900)), H = W < 600 ? 200 : 220, pad = 30, max = Math.max(4, ...S.map((x) => x.people + x.bots)), step = niceStep(max / 4), top = Math.ceil(max / step) * step, bw = (W - pad) / S.length, y = (v) => H - 22 - (v / top) * (H - 40);\n  let g = ""; for (let v = 0; v <= top; v += step) g += `<line x1="${pad}" x2="${W}" y1="${y(v)}" y2="${y(v)}" stroke="#d9d2c3" stroke-width="1"/><text x="${pad - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11" fill="#6b6b6b">${fmt(v)}</text>`;\n  const lab = Math.ceil(S.length / (W < 600 ? 5 : 10));\n  S.forEach((x, i) => { const x0 = pad + i * bw + Math.min(6, bw * 0.15), w = Math.max(2, bw - 2 * Math.min(6, bw * 0.15)), yp = y(x.people), yb = y(x.people + x.bots), dd = new Date(x.d + "T12:00:00"); g += `<g><title>${dd.toLocaleDateString("en-US", { month: "short", day: "numeric" })}: ${x.uniq} ${x.uniq === 1 ? "person" : "people"} (${x.people} views), ${x.bots} bot visits</title><rect class="b" x="${x0}" y="${yp}" width="${w}" height="${Math.max(0, H - 22 - yp)}" fill="#2c5b94" rx="2"/>${x.bots ? `<rect class="b" x="${x0}" y="${yb}" width="${w}" height="${Math.max(0, yp - yb - 2)}" fill="#e2401c" rx="2"/>` : ""}${i % lab === 0 ? `<text x="${x0 + w / 2}" y="${H - 6}" text-anchor="middle" font-size="11" fill="#6b6b6b">${dd.toLocaleDateString("en-US", { month: "short", day: "numeric" })}</text>` : ""}</g>`; });\n  $("#tr-chart").innerHTML = `<svg class="tr-bars" viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="People and bot visits by day">${g}</svg>`;\n  const c = d.clicks, people = Math.max(1, t.people_u);\n  const F = [["Visited", t.people_u], ["Scrolled or clicked", t.engaged], ["Clicked Start trial", c.buy || 0], ["Reached Stripe checkout", d.buy_hits], ["Paid", d.paid], ["Clicked Deploy to Cloudflare", c.deploy || 0], ["Opened GitHub", c.github || 0], ["Copied the Claude connector", c.copy_mcp || 0], ["Went to log in", c.login || 0]];\n  $("#tr-funnel").innerHTML = trList(F.map(([l, n]) => ({ l, n })), (r) => r.l, people);\n  $("#tr-ref").innerHTML = trList(d.refs.map((r) => ({ l: r.src, n: r.n })), (r) => r.l, people);\n  let dn; try { dn = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) {}\n  $("#tr-geo").innerHTML = trList(d.geo.map((r) => ({ l: r.c === "??" ? "Unknown" : (dn ? dn.of(r.c) : r.c), n: r.n })), (r) => r.l, people);\n  const groups = {}; d.bots.forEach((b) => (groups[b.k] = groups[b.k] || []).push(b));\n  $("#tr-bots").innerHTML = Object.keys(TR_KIND).filter((k) => groups[k]).map((k) => `<p class="tr-kind">${TR_KIND[k]} \xB7 ${fmt(groups[k].reduce((a, b) => a + b.n, 0))}</p><ul class="tr-list">${trList(groups[k].slice(0, 6).map((b) => ({ l: b.name || TR_KIND[k], n: b.n })), (r) => r.l, 0, true)}</ul>`).join("") || `<p class="muted">No bots yet.</p>`;\n}\n$("#tr-range").addEventListener("change", loadTraffic);\n/* ---------------- ANALYTICS ---------------- */\nconst AN_BLUE = "#2c5b94", AN_RED = "#e2401c";\nlet AN = null, AN_K = null;\nfunction niceStep(x) { const p = Math.pow(10, Math.floor(Math.log10(x || 1))); const n = x / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; }\nfunction anYmd(x) { return x.getFullYear() + "-" + String(x.getMonth() + 1).padStart(2, "0") + "-" + String(x.getDate()).padStart(2, "0"); }\nfunction anRange(v) {\n  const d = new Date(); let a, b = new Date(d);\n  if (v === "month") a = new Date(d.getFullYear(), d.getMonth(), 1);\n  else if (v === "lastmonth") { a = new Date(d.getFullYear(), d.getMonth() - 1, 1); b = new Date(d.getFullYear(), d.getMonth(), 0); }\n  else if (v === "year") a = new Date(d.getFullYear(), 0, 1);\n  else a = new Date(d.getFullYear(), d.getMonth(), d.getDate() - (+v - 1));\n  return { from: anYmd(a), to: anYmd(b) };\n}\nfunction anDay(d, y) { return new Date(d + "T12:00:00").toLocaleDateString("en-US", y ? { month: "short", day: "numeric", year: "numeric" } : { month: "short", day: "numeric" }); }\nfunction anPct(r) { return !r ? "0%" : (r * 100).toFixed(r < 0.1 ? 1 : 0) + "%"; }\nfunction anChart(box, rows, keys, fmtv, bucket) {\n  if (!box || !rows.length) return;\n  const W = Math.max(300, Math.round(box.clientWidth || 700)), H = W < 520 ? 210 : 260, L = 54, R = 6, T = 10, BM = 26;\n  const totals = rows.map((r) => keys.reduce((s, k) => s + (r[k.k] || 0), 0));\n  const max = Math.max(0, ...totals), money = keys[0].k === "camp";\n  let step = niceStep((max || 4) / 4); if (!money) step = Math.max(1, Math.round(step));\n  const top = Math.max(step, Math.ceil(max / step) * step);\n  const pw = W - L - R, ph = H - T - BM, band = pw / rows.length, bw = Math.max(2, Math.min(24, band * 0.62));\n  const Y = (v) => T + ph - v / top * ph, f1 = (n) => n.toFixed(1);\n  let g = "";\n  for (let v = 0; v <= top + step / 1000; v += step) g += `<line x1="${L}" x2="${W - R}" y1="${f1(Y(v))}" y2="${f1(Y(v))}" stroke="${v ? "#ebe5d9" : "#b9b0a1"}" stroke-width="1"/><text x="${L - 8}" y="${f1(Y(v) + 4)}" text-anchor="end" font-size="12" fill="#4c5566">${fmtv(v, true)}</text>`;\n  rows.forEach((r, i) => {\n    const x = L + i * band + (band - bw) / 2; let base = 0;\n    const segs = keys.filter((k) => (r[k.k] || 0) > 0);\n    segs.forEach((k, j) => {\n      const v = r[k.k], y0 = Y(base) - (j ? 2 : 0), h = Math.max(1, y0 - Y(base + v)), yt = y0 - h, rr = j === segs.length - 1 ? Math.min(4, h, bw / 2) : 0;\n      g += `<path d="M${f1(x)} ${f1(y0)}V${f1(yt + rr)}Q${f1(x)} ${f1(yt)} ${f1(x + rr)} ${f1(yt)}H${f1(x + bw - rr)}Q${f1(x + bw)} ${f1(yt)} ${f1(x + bw)} ${f1(yt + rr)}V${f1(y0)}Z" fill="${k.c}"/>`;\n      base += v;\n    });\n  });\n  const every = Math.max(1, Math.ceil(rows.length / (W < 520 ? 4 : 7)));\n  rows.forEach((r, i) => { if (i % every === 0) g += `<text x="${f1(L + i * band + band / 2)}" y="${H - 6}" text-anchor="middle" font-size="12" fill="#4c5566">${anDay(r.d)}</text>`; });\n  rows.forEach((r, i) => { g += `<rect data-i="${i}" x="${f1(L + i * band)}" y="${T}" width="${f1(band)}" height="${ph}" fill="transparent"/>`; });\n  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${esc(keys.map((k) => k.n).join(" and "))} by ${bucket === "week" ? "week" : "day"}">${g}</svg><div class="an-tip" hidden></div>`;\n  const tip = $(".an-tip", box), hits = $$("rect[data-i]", box);\n  const clear = () => { tip.hidden = true; hits.forEach((x) => x.setAttribute("fill", "transparent")); };\n  const show = (e) => {\n    const t = e.target.closest("rect[data-i]"); if (!t) return clear();\n    const r = rows[+t.dataset.i];\n    tip.innerHTML = `<b>${bucket === "week" ? "Week of " : ""}${anDay(r.d, true)}</b>` + keys.map((k) => `<div><i style="background:${k.c}"></i>${esc(k.n)} <b>${fmtv(r[k.k] || 0)}</b></div>`).join("");\n    tip.hidden = false;\n    const bx = box.getBoundingClientRect(), tb = t.getBoundingClientRect();\n    tip.style.left = Math.min(bx.width - 100, Math.max(100, tb.left - bx.left + tb.width / 2)) + "px";\n    hits.forEach((x) => x.setAttribute("fill", x === t ? "rgba(20,35,58,.06)" : "transparent"));\n  };\n  box.onmousemove = show; box.onclick = show; box.onmouseleave = clear;\n}\nasync function loadAnalytics() {\n  const rg = anRange($("#an-range").value);\n  $("#an-hero").innerHTML = `<p class="muted">Loading…</p>`;\n  let d; try { d = await api(`analytics?from=${rg.from}&to=${rg.to}&tz=${new Date().getTimezoneOffset()}`); } catch (e) { $("#an-hero").innerHTML = `<p class="msg err">${esc(e.message)}</p>`; return; }\n  AN = d;\n  const name = ((ME && ME.workspaces.find((w) => w.id === ME.ws)) || {}).name || "";\n  $("#an-sub").textContent = `${name ? name + " · " : ""}${anDay(d.from, true)} to ${anDay(d.to, true)}`;\n  const rev = d.shop || d.revenue.total > 0;\n  let head, keys, fmtv, foot;\n  if (rev) {\n    keys = [{ k: "camp", c: AN_BLUE, n: "Campaigns" }, { k: "flow", c: AN_RED, n: "Automations" }];\n    fmtv = (v, ax) => ax && v >= 10000 ? "$" + Math.round(v / 1000) + "K" : usd(v);\n    const share = d.revenue.store_total ? Math.round(d.revenue.total / d.revenue.store_total * 100) : 0;\n    head = `<p class="an-eyebrow">Email-attributed revenue</p><div class="an-head"><div class="an-big num">${usd(d.revenue.total)}</div><div class="an-leg"><span><i style="background:${AN_BLUE}"></i>Campaigns<b class="num">${usd(d.revenue.campaigns)}</b></span><span><i style="background:${AN_RED}"></i>Automations<b class="num">${usd(d.revenue.automations)}</b></span></div></div><p class="small muted" style="margin:0 0 12px">${fmt(d.revenue.orders)} order${d.revenue.orders === 1 ? "" : "s"} from email · ${share}% of all store sales in this period (${usd(d.revenue.store_total)} from ${fmt(d.revenue.store_orders)} order${d.revenue.store_orders === 1 ? "" : "s"})</p>`;\n    foot = "An order counts when the buyer really clicked or opened one of your emails in the 5 days before, or came to the store through a Mailvyo link.";\n  } else {\n    d.series.forEach((s) => { s.other = Math.max(0, s.clickers - s.booked); });\n    keys = [{ k: "other", c: AN_BLUE, n: "Other links" }, { k: "booked", c: AN_RED, n: "Booking link" }];\n    fmtv = (v) => fmt(v);\n    head = `<p class="an-eyebrow">People who really clicked</p><div class="an-head"><div class="an-big num">${fmt(d.totals.clickers)}</div><div class="an-leg"><span><i style="background:${AN_BLUE}"></i>Other links<b class="num">${fmt(Math.max(0, d.totals.clickers - d.totals.booked))}</b></span><span><i style="background:${AN_RED}"></i>Booking link<b class="num">${fmt(d.totals.booked)}</b></span></div></div><p class="small muted" style="margin:0 0 12px">${fmt(d.totals.sent)} emails sent · ${fmt(d.totals.readers)} real readers (${anPct(d.totals.sent ? d.totals.readers / d.totals.sent : 0)})</p>`;\n    foot = "Each person counts once a day. Email security scanners and bots are left out. Connect Shopify to see sales here.";\n  }\n  AN_K = { keys, fmtv };\n  $("#an-hero").innerHTML = head + `<div class="an-chart" id="an-chart"></div><p class="an-foot">${foot}</p><details class="help" style="margin:12px 0 0"><summary>Show as a table</summary><div class="scroll"><table class="tbl"><thead><tr><th>${d.bucket === "week" ? "Week of" : "Day"}</th>${keys.map((k) => `<th class="r">${esc(k.n)}</th>`).join("")}</tr></thead><tbody>${d.series.map((s) => `<tr><td>${anDay(s.d, true)}</td>${keys.map((k) => `<td class="r num">${fmtv(s[k.k] || 0)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;\n  if (d.series.some((s) => keys.some((k) => (s[k.k] || 0) > 0))) anChart($("#an-chart"), d.series, keys, fmtv, d.bucket);\n  else $("#an-chart").innerHTML = `<div class="empty" style="margin:6px 0 0"><b>${rev ? "No sales from email in this period" : "No real clicks in this period"}</b>${rev ? (d.revenue.store_orders ? `The store made ${usd(d.revenue.store_total)} from ${fmt(d.revenue.store_orders)} order${d.revenue.store_orders === 1 ? "" : "s"}. None came within 5 days of a real click or open, or through a Mailvyo link.` : "No orders came in from the store in this period.") : "Pick a longer range at the top."}</div>`;\n  const fo = $("#an-follow"); fo.hidden = false;\n  fo.innerHTML = `<div><b class="num">${fmt(d.ready)}</b><h3>Ready for follow-up</h3><p>${d.ready === 1 ? "Person" : "People"} who really clicked in the last 90 days and you have not emailed yet.</p></div><span class="go">View readers <span aria-hidden="true">→</span></span>`;\n  const C = d.campaigns, last = rev ? "Revenue" : "Booking clicks";\n  $("#an-camps").innerHTML = C.length ? `<div class="scroll"><table class="tbl stack"><thead><tr><th>Campaign</th><th class="r">Real readers</th><th class="r">Real clickers</th><th class="r">${last}</th></tr></thead><tbody>${C.map((c) => `<tr class="click" data-c="${c.id}"><td><b>${esc(c.name)}</b><div class="small muted">${day(c.started_at)} · ${fmt(c.sent)} sent</div></td><td class="r num" data-l="Real readers">${fmt(c.readers)}</td><td class="r num" data-l="Real clickers">${fmt(c.clickers)}</td><td class="r num" data-l="${last}">${rev ? usd(c.revenue) : fmt(c.booked)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty" style="margin-top:10px"><b>No campaigns sent in this period</b>Pick a longer range at the top.</div>`;\n  $$("#an-camps tr[data-c]").forEach((t) => t.addEventListener("click", () => go("/app/campaigns/" + t.dataset.c)));\n  const P = d.providers, pmax = Math.max(0.0001, ...P.map((p) => p.read_rate));\n  $("#an-prov-sub").textContent = `Share of emails a real person opened or clicked, by mailbox provider, last ${d.provider_days} days`;\n  $("#an-prov").innerHTML = P.length ? P.map((p) => `<div class="pbar${p.low ? " low" : ""}" title="${esc(p.verdict || "")}"><span class="pn">${esc(p.name)}</span><span class="pt"><i style="width:${Math.max(1.5, p.read_rate / pmax * 100).toFixed(1)}%"></i></span><b class="num">${anPct(p.read_rate)}</b></div>`).join("") + (P.some((p) => p.low) ? `<p class="small muted" style="margin:12px 0 0"><span class="an-key"></span>Red is far below the rest, so some of those emails are probably landing in junk. <a href="/app/delivery">See what to change</a>.</p>` : "") : `<p class="muted">Not enough email yet to compare providers.</p>`;\n  const F = d.automations || [];\n  $("#an-flows-box").hidden = !F.length;\n  $("#an-flows").innerHTML = F.length ? `<div class="scroll"><table class="tbl stack"><thead><tr><th>Automation</th><th class="r">Sent</th><th class="r">Real clickers</th><th class="r">Orders</th><th class="r">Revenue</th></tr></thead><tbody>${F.map((f) => `<tr><td><b>${esc(f.name)}</b> ${f.enabled ? badge("on", "On") : badge("", "Off")}</td><td class="r num" data-l="Sent">${fmt(f.sent)}</td><td class="r num" data-l="Real clickers">${fmt(f.clickers)}</td><td class="r num" data-l="Orders">${fmt(f.orders)}</td><td class="r num" data-l="Revenue">${usd(f.revenue)}</td></tr>`).join("")}</tbody></table></div>` : "";\n}\n$("#an-range").addEventListener("change", loadAnalytics);\nwindow.addEventListener("resize", () => { clearTimeout(window.anT); window.anT = setTimeout(() => { if (AN && AN_K && $("#an-chart svg") && $("#v-analytics").classList.contains("on")) anChart($("#an-chart"), AN.series, AN_K.keys, AN_K.fmtv, AN.bucket); }, 150); });\n\n/* ---------------- ACTIVITY ---------------- */\nasync function loadActivity() {\n  try { if (!HOME || !ME || HOME.ws.id !== ME.ws) await home(); $("#act-poll").hidden = !HOME.ws.shopify_connected; } catch (e) {}\n  let d; try { d = await api("activity"); } catch (e) { $("#act-sends").innerHTML = `<tr><td colspan="4">${esc(e.message)}</td></tr>`; return; }\n  const res = (s) => s.status === "failed" ? badge("failed", "failed") : s.complained_at ? badge("complained", "spam") : s.bounced_at ? badge("bounced", "bounced") : s.unsub_at ? badge("unsubscribed", "unsubscribed") : s.h_click_at ? badge("sent", "clicked") : s.h_open_at ? badge("sent", "opened") : badge("", s.status);\n  $("#act-sends").innerHTML = d.sends.map((s) => `<tr><td class="small" style="white-space:nowrap">${when(s.sent_at)}</td><td style="word-break:break-all">${esc(s.email)}${s.test ? " " + badge("warn", "test") : ""}</td><td><b>${esc(s.what || "Deleted campaign")}</b>${s.subject && s.subject !== s.what ? `<div class="small muted">${esc(s.subject)}</div>` : ""}</td><td class="hide-sm">${res(s)}${s.error ? `<div class="small muted">${esc(s.error)}</div>` : ""}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">Nothing sent yet.</td></tr>`;\n  const EV = { order: "Order", checkout: "Left checkout", signup: "Subscribed" };\n  $("#act-events").innerHTML = d.events.map((e) => `<tr><td class="small" style="white-space:nowrap">${when(e.at)}</td><td>${EV[e.type] || e.type}${e.cancelled ? " " + badge("canceled", "cancelled") : ""}${e.attr_send_id ? " " + badge("sent", "from email") : ""}</td><td style="word-break:break-all">${esc(e.email || "")}</td><td class="r num">${e.amount != null ? usd(e.amount) : ""}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">Nothing from the store yet.</td></tr>`;\n  $("#act-exits").innerHTML = d.exits.map((x) => `<tr><td class="small" style="white-space:nowrap">${when(x.updated_at)}</td><td style="word-break:break-all">${esc(x.email)}</td><td>${esc(x.flow)}</td><td>${esc(x.exit_reason)}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">Nobody yet.</td></tr>`;\n  $("#act-log").innerHTML = d.log.map((l) => `<tr><td class="small muted" style="white-space:nowrap">${when(l.ts)}</td><td>${esc(logText(l))}</td></tr>`).join("") || `<tr><td class="muted">Nothing yet.</td></tr>`;\n}\n$("#act-poll").addEventListener("click", (e) => busy(e.target, null, async () => { const r = await api("settings/poll", {}); toast(r.error ? "Shopify: " + r.error : r.skipped ? "Shopify isn\'t connected." : `Read ${r.orders} orders, ${r.customers} customers, ${r.checkouts} checkouts.`); loadActivity(); }));\n\n/* ---------------- SETTINGS ---------------- */\nlet SET = null;\nasync function loadSettings() {\n  try { SET = await api("settings"); await home(); } catch (e) { $("#s-banners").textContent = e.message; return; }\n  const w = SET.ws;\n  $("#s-banners").innerHTML = bannersHtml(HOME);\n  // resend\n  $("#s-resend-state").innerHTML = w.has_resend ? `<p>${badge(w.resend_ok ? "verified" : "bad", w.resend_ok ? "Connected" : "Problem")} ${w.resend_note ? esc(w.resend_note) : "Your Resend key is saved, encrypted. Paste a new key to replace it."}</p>` : "";\n  $("#s-key-save").textContent = w.has_resend ? "Replace key" : "Connect Resend";\n  const hk = $("#s-hook");\n  hk.hidden = !(w.has_resend && !w.has_hook);\n  hk.innerHTML = `<p class="small"><b>Add the webhook by hand:</b> in Resend, open <b>Webhooks \u2192 Add endpoint</b>, paste <code>${esc(SET.hook_url)}</code>, tick the email.delivered, email.bounced and email.complained events, save, then paste the signing secret here.</p><div class="row"><input class="in" id="s-hook-secret" placeholder="whsec_\u2026" style="flex:1;min-width:200px"><button class="btn ghost" id="s-hook-save">Save secret</button></div><div class="msg" id="s-hook-msg"></div>`;\n  if ($("#s-hook-save")) $("#s-hook-save").addEventListener("click", (e) => busy(e.target, $("#s-hook-msg"), () => api("settings/hook", { secret: $("#s-hook-secret").value })));\n  // brand\n  for (const k of ["name", "site", "from_name", "from_email", "reply_to", "company", "address", "accent", "daily_max"]) $("#b-" + k).value = w[k] == null ? "" : w[k];\n  $("#b-accent-pick").value = /^#[0-9a-f]{6}$/i.test(w.accent || "") ? w.accent : "#14233a";\n  $("#b-warm").textContent = `New senders start at 50 a day and double every 3 days up to this number.`;\n  // links and sending rules, follow-up email\n  for (const k of ["track_domain", "gap_days", "click_hook_url"]) $("#r-" + k).value = w[k] == null ? "" : w[k];\n  $("#r-click_hook_key").value = "";\n  $("#r-key-hint").textContent = w.has_click_hook_key ? "A key is saved, encrypted. Type a new one to replace it." : "Optional. The receiving tool can check it.";\n  $("#fu-subject").value = SET.followup.subject; $("#fu-body").value = SET.followup.body;\n  // domain\n  const dom = w.sending_domain;\n  const vs = w.domain_status || "not checked";\n  $("#d-lede").textContent = dom ? `${dom} must be verified in Resend before anything sends.` : "Set a From address first.";\n  $("#d-state").innerHTML = dom ? `<p>${badge(vs === "verified" ? "verified" : /^error/.test(vs) ? "bad" : "pending", vs)} ${w.domain_checked ? "checked " + when(w.domain_checked) : ""}</p>` + (vs !== "verified" && w.domain_records && w.domain_records.length ? `<p class="small">Add these records at the company that hosts ${esc(dom)}\'s DNS (often your domain registrar or Cloudflare). Verification usually takes a few minutes, sometimes up to a few hours; Mailvyo checks every hour.</p><div class="scroll"><table class="tbl dns"><thead><tr><th>Type</th><th>Name</th><th>Value</th><th>Status</th></tr></thead><tbody>${w.domain_records.map((r) => `<tr><td>${esc(r.type)}${r.priority != null ? " " + esc(r.priority) : ""}</td><td>${esc(r.name)}</td><td>${esc(r.value)}</td><td>${badge(r.status === "verified" ? "verified" : "pending", r.status || "")}</td></tr>`).join("")}</tbody></table></div>` : "") : "";\n  // shopify\n  $("#sh-state").innerHTML = w.shopify_connected ? `<p>${badge(w.shopify_ok ? "verified" : "bad", w.shopify_ok ? "Connected" : "Problem")} <b>${esc(w.shop_domain)}</b>${w.last_poll ? " \xB7 last read " + when(w.last_poll) : ""}${w.shopify_note ? `<br><span class="small">${esc(w.shopify_note)}</span>` : ""}</p><div class="row"><button class="btn ghost sm" id="sh-poll">Read Shopify now</button><button class="btn ghost sm" id="sh-change">Change connection</button><button class="btn ghost sm" id="sh-off">Disconnect</button></div>` : "";\n  $("#sh-form").hidden = !!w.shopify_connected;\n  $("#sh-domain").value = w.shop_domain || "";\n  if ($("#sh-poll")) {\n    $("#sh-poll").addEventListener("click", (e) => busy(e.target, null, async () => { const r = await api("settings/poll", {}); toast(r.error ? "Shopify: " + r.error : `Read ${r.orders} orders, ${r.customers} customers, ${r.checkouts} checkouts.`); loadSettings(); }));\n    $("#sh-change").addEventListener("click", () => { $("#sh-form").hidden = false; });\n    $("#sh-off").addEventListener("click", async () => { if (await confirmBox("Disconnect Shopify?", "All automations turn off. Your audience and stats stay.", "Disconnect")) { await api("settings/shopify-off", {}); loadSettings(); } });\n  }\n  // billing\n  const b = SET.billing;\n  let bl = "";\n  if (b.state === "self_hosted") bl = `<p class="lede">This Mailvyo runs on your own Cloudflare account. There is nothing to pay.</p>`;\n  else {\n    const tierName = w.tier === "plus" ? "Plus, $29 a month" : "$9 a month";\n    const head = b.state === "active" ? `${badge("active", "Active")} ${tierName}${w.period_end ? " \xB7 renews " + day(w.period_end) : ""}` : b.state === "trial" ? `${badge("warn", "Free trial")} ${b.days_left} day${b.days_left === 1 ? "" : "s"} left` : b.state === "past_due" ? `${badge("warn", "Payment problem")} ${esc(b.note)}` : `${badge("bad", "No plan")} ${esc(b.note || "")}`;\n    const over = SET.contacts > 10000;\n    bl = `<p>${head}</p><p class="lede">$9 a month per store covers campaigns, all automations and up to 10,000 contacts. Above that it\'s $29 a month. This store has ${fmt(SET.contacts)} contacts.${over && w.tier !== "plus" ? " <b>Switch to Plus to keep sending campaigns.</b>" : ""}</p>`;\n    if (!SET.payments) bl += b.state === "trial" ? `<p class="small muted">Payments open soon. Your trial keeps running until then.</p>` : "";\n    else if (w.subscribed && ["active", "past_due"].includes(w.plan)) bl += `<div class="row"><button class="btn" id="bl-portal">Manage billing</button>${over && w.tier !== "plus" ? `<button class="btn red" data-tier="plus">Switch to Plus</button>` : ""}${!over && w.tier === "plus" ? `<button class="btn ghost" data-tier="base">Switch to $9</button>` : ""}</div>`;\n    else if (b.state === "active" && !w.subscribed) bl += `<p class="small muted">Included free with the owner account. No card, nothing to pay.</p>`;\n    else bl += `<div class="row"><button class="btn red" id="bl-sub" data-t="${over ? "plus" : "base"}">Subscribe, ${over ? "$29" : "$9"} a month</button></div>`;\n    bl += `<div class="msg" id="bl-msg" style="margin-top:8px"></div>`;\n  }\n  $("#bl-state").innerHTML = bl;\n  if ($("#bl-sub")) $("#bl-sub").addEventListener("click", (e) => busy(e.target, $("#bl-msg"), async () => { const r = await api("billing/checkout", { tier: e.target.dataset.t }); location.href = r.url; }, "Opening Stripe\u2026"));\n  if ($("#bl-portal")) $("#bl-portal").addEventListener("click", (e) => busy(e.target, $("#bl-msg"), async () => { const r = await api("billing/portal", {}); location.href = r.url; }, "Opening Stripe\u2026"));\n  $$("[data-tier]").forEach((x) => x.addEventListener("click", (e) => busy(e.target, $("#bl-msg"), async () => { await api("billing/tier", { tier: x.dataset.tier }); loadSettings(); }, "Plan changed.")));\n  const q = new URLSearchParams(location.search);\n  if (q.get("billing") === "done") { toast("Thanks! Your subscription is active."); history.replaceState(null, "", location.pathname); }\n  if (location.hash) { const el = $(location.hash); if (el) setTimeout(() => el.scrollIntoView({ behavior: "smooth", block: "start" }), 60); }\n}\n$("#s-key-save").addEventListener("click", (e) => busy(e.target, $("#s-key-msg"), async () => { const r = await api("settings/resend", { key: $("#s-key").value }); $("#s-key").value = ""; loadSettings(); return r; },\n  (r) => "Connected." + (r.hook ? " Webhook added." : "") + (r.domain && r.domain.status ? " Domain: " + r.domain.status + "." : "")));\n$("#b-accent-pick").addEventListener("input", (e) => ($("#b-accent").value = e.target.value));\n$("#b-save").addEventListener("click", (e) => busy(e.target, $("#b-msg"), async () => {\n  const body = {}; for (const k of ["name", "site", "from_name", "from_email", "reply_to", "company", "address", "accent", "daily_max"]) body[k] = $("#b-" + k).value;\n  const r = await api("settings/brand", body); loadSettings(); loadMe(); return r;\n}));\n$("#r-save").addEventListener("click", (e) => busy(e.target, $("#r-msg"), async () => {\n  const body = { track_domain: $("#r-track_domain").value, gap_days: $("#r-gap_days").value, click_hook_url: $("#r-click_hook_url").value };\n  if ($("#r-click_hook_key").value.trim()) body.click_hook_key = $("#r-click_hook_key").value;\n  await api("settings/brand", body); loadSettings();\n}));\n$("#fu-save").addEventListener("click", (e) => busy(e.target, $("#fu-msg"), async () => { await api("settings/brand", { followup_subject: $("#fu-subject").value, followup_body: $("#fu-body").value }); }));\n$("#d-check").addEventListener("click", (e) => busy(e.target, $("#d-msg"), async () => { const r = await api("settings/domain", {}); loadSettings(); return r; }, (r) => r.domain + ": " + r.status + "."));\n$("#sh-token-link").addEventListener("click", (e) => { e.preventDefault(); $("#sh-token-box").hidden = false; $("#sh-id-box").hidden = $("#sh-secret-box").hidden = true; });\n$("#sh-save").addEventListener("click", (e) => busy(e.target, $("#sh-msg"), async () => {\n  const r = await api("settings/shopify", { shop_domain: $("#sh-domain").value, client_id: $("#sh-id").value, client_secret: $("#sh-secret").value, access_token: $("#sh-token-box").hidden ? "" : $("#sh-token").value });\n  $("#sh-secret").value = $("#sh-token").value = ""; loadSettings(); return r;\n}, (r) => "Connected to " + r.shop + ". Reading your customers now."));\n$("#pw-save").addEventListener("click", (e) => busy(e.target, $("#pw-msg"), async () => { await api("password", { current: $("#pw-cur").value, password: $("#pw-new").value }); $("#pw-cur").value = $("#pw-new").value = ""; }, "Password changed."));\n\n/* ---------------- DELIVERY ---------------- */\nconst DOT = { bad: "✕", warn: "!", good: "✓", info: "i" }, WORD = { bad: "Problem", warn: "Worth fixing", good: "OK", info: "Note" };\nfunction checksHtml(list) {\n  const item = (c) => `<li class="${c.level}"><span class="dot" aria-hidden="true">${DOT[c.level]}</span><div><b><span style="position:absolute;left:-9999px">${WORD[c.level]}: </span>${esc(c.title)}</b>${c.detail ? `<p>${esc(c.detail)}</p>` : ""}${c.fix ? `<p class="fix"><b style="display:inline">${c.level === "good" ? "Tip:" : "What to change:"}</b> ${esc(c.fix)}</p>` : ""}</div></li>`;\n  const top = list.filter((c) => c.level !== "good"), good = list.filter((c) => c.level === "good");\n  return (top.length ? `<ul class="cks">${top.map(item).join("")}</ul>` : "") + (good.length ? `<details class="passed"${top.length ? "" : " open"}><summary>${good.length} check${good.length === 1 ? "" : "s"} passed</summary><ul class="cks">${good.map(item).join("")}</ul></details>` : "");\n}\nlet DV = { setup: null, inbox: null };\nasync function loadDelivery(force) {\n  if (force || !DV.setup) $("#dv-setup").innerHTML = `<p class="muted">Checking your DNS and Resend…</p>`;\n  const camp = $("#dv-camp").value;\n  await Promise.all([\n    api("delivery/setup").then((d) => (DV.setup = d)).catch((e) => ($("#dv-setup").innerHTML = `<p class="msg err">${esc(e.message)}</p>`)),\n    api("delivery/inbox" + (camp ? "?campaign=" + camp : "")).then((d) => (DV.inbox = d)).catch((e) => ($("#dv-inbox").innerHTML = `<p class="msg err">${esc(e.message)}</p>`)),\n  ]);\n  paintDelivery();\n}\nfunction paintDelivery() {\n  const all = [];\n  if (DV.setup) { $("#dv-setup").innerHTML = checksHtml(DV.setup.checks); all.push(...DV.setup.checks); }\n  if (DV.inbox) {\n    const I = DV.inbox, keep = $("#dv-camp").value;\n    $("#dv-camp").innerHTML = `<option value="">All campaigns, last ${I.days} days</option>` + I.campaigns.map((c) => `<option value="${c.id}">${esc((c.subject || c.name || "").slice(0, 60))} \xB7 ${esc(day(c.started_at))}</option>`).join("");\n    $("#dv-camp").value = keep;\n    $("#dv-inbox").innerHTML = I.providers.length ? I.providers.map((g) => {\n      const base = g.delivered || g.sent, flag = g.level === "bad" || g.level === "warn" || g.kind === "pending";\n      return `<div class="pcard"><div class="top2"><b>${esc(g.provider)}${g.domains > 1 && /^Company|^Domains/.test(g.provider) ? `<span class="small muted" style="font-weight:400"> \xB7 ${fmt(g.domains)} domains</span>` : ""}</b>${badge(g.level, g.verdict)}</div>\n        <div class="nums num"><span><b>${pct(g.readers, base)}</b> opened or clicked</span><span><b>${pct(g.clickers, base)}</b> clicked</span><span>${fmt(g.sent)} emails</span><span>${pct(g.bounced, g.sent)} bounced</span><span>${pct(g.seen, base)} mail app loaded it</span></div>\n        ${flag ? `<p>${esc(g.why)}</p>${g.fix ? `<p class="fix"><b>What to change:</b> ${esc(g.fix)}</p>` : ""}` : ""}</div>`;\n    }).join("") : `<div class="empty"><b>Nothing sent yet</b>This fills in after your first campaign.</div>`;\n    all.push(...I.providers.filter((g) => g.level === "bad" || g.level === "warn").map((g) => ({ level: g.level })));\n  }\n  const n = { bad: 0, warn: 0 }; all.forEach((c) => { if (n[c.level] !== undefined) n[c.level]++; });\n  $("#dv-sum").innerHTML = (n.bad ? `<span class="pill bad">✕ ${n.bad} problem${n.bad === 1 ? "" : "s"}</span>` : "") + (n.warn ? `<span class="pill warn">! ${n.warn} thing${n.warn === 1 ? "" : "s"} worth fixing</span>` : "") + (!n.bad && !n.warn && all.length ? `<span class="pill good">✓ Everything looks right</span>` : "");\n}\n$("#dv-run").addEventListener("click", (e) => busy(e.target, null, () => loadDelivery(true)));\n$("#dv-camp").addEventListener("change", async () => { $("#dv-inbox").innerHTML = `<p class="muted">Loading…</p>`; try { DV.inbox = await api("delivery/inbox" + ($("#dv-camp").value ? "?campaign=" + $("#dv-camp").value : "")); } catch (e) { $("#dv-inbox").innerHTML = `<p class="msg err">${esc(e.message)}</p>`; return; } paintDelivery(); });\n$("#ce-dv").addEventListener("click", (e) => busy(e.target, $("#ce-dvmsg"), async () => {\n  const d = await api("delivery/scan", { html: $("#ce-html").value, subject: $("#ce-subject").value, preheader: $("#ce-pre").value });\n  $("#ce-dvout").innerHTML = checksHtml(d.checks); $("#ce-dvout").style.opacity = 1;\n  return d;\n}, (d) => { const b = d.checks.filter((c) => c.level === "bad").length, w = d.checks.filter((c) => c.level === "warn").length; return b ? `${b} problem${b === 1 ? "" : "s"} to fix` : w ? `${w} thing${w === 1 ? "" : "s"} worth fixing` : "Looks good"; }));\n["#ce-subject", "#ce-pre", "#ce-html"].forEach((s) => $(s).addEventListener("input", () => { if ($("#ce-dvout").innerHTML) { $("#ce-dvout").style.opacity = 0.5; $("#ce-dvmsg").className = "msg"; $("#ce-dvmsg").textContent = "Edited since this check."; } }));\n\n/* ---------------- ENGAGEMENT ---------------- */\nlet EG = null, EGH = "All", EGOPEN = {}, EGDD = {}, EGN = 50;\nconst NETW = { office: "office or home network", mail: "Gmail / Outlook", unclear: "network unclear" };\nlet EGL = "";\nasync function egBars() {\n  if (!STORES || !ME || STORES.ws !== ME.ws) STORES = await api("stores").catch(() => null);\n  let L = []; try { L = (await api("lists")).lists || []; } catch (e) {}\n  if (!L.some((l) => String(l.id) === EGL)) EGL = "";\n  const me = ME || {}, ST = (STORES && STORES.stores) || [], cur = ST.find((w) => w.id === me.ws) || {}, lst = L.find((l) => String(l.id) === EGL);\n  $("#eg-stores").innerHTML = ST.length > 1 ? ST.map((w) => `<button role="tab" data-egstore="${esc(w.id)}" aria-selected="${w.id === me.ws}"><b>${esc(w.name)}</b><span>${fmt(w.people)} people${w.lists ? " \xB7 " + w.lists + (w.lists === 1 ? " list" : " lists") : ""}</span></button>`).join("") : "";\n  { const sel = $("#eg-stores [aria-selected=true]"), bar = $("#eg-stores"); if (sel && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = sel.getBoundingClientRect().left - bar.getBoundingClientRect().left + bar.scrollLeft - 16; }\n  $("#eg-lists").innerHTML = L.length ? `<span class="lb-k">Lists</span><button data-egl="" aria-pressed="${EGL === ""}">Everyone<span>${fmt(cur.people || 0)}</span></button>` + L.map((l) => `<button data-egl="${l.id}" aria-pressed="${String(l.id) === EGL}">${esc(l.name)}<span>${fmt(l.people)}</span></button>`).join("") : "";\n  if (cur.name) $("#eg-sub").innerHTML = `Showing <b>${esc(cur.name)}</b>${lst ? " \xB7 " + esc(lst.name) : ""}: people who really read or clicked, hottest first. Scanners, bots and people who left the list are not here.`;\n}\ndocument.addEventListener("click", async (e) => {\n  const s = e.target.closest("[data-egstore]");\n  if (s) { if (s.dataset.egstore === ME.ws) return; await api("switch", { id: s.dataset.egstore }); await loadMe(); EGL = ""; EG = null; $("#eg-q").value = ""; loadEngagement(); return; }\n  const l = e.target.closest("#eg-lists [data-egl]");\n  if (l && l.dataset.egl !== EGL) { EGL = l.dataset.egl; EG = null; loadEngagement(); }\n});\nasync function loadEngagement() {\n  await egBars();\n  if (!EG) $("#eg-list").innerHTML = `<p class="muted">Loading…</p>`;\n  try { EG = await api("engagement?days=" + $("#eg-days").value + (EGL ? "&list=" + EGL : "")); } catch (e) { $("#eg-list").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }\n  const keep = $("#eg-status").value;\n  $("#eg-status").innerHTML = `<option value="">Any status</option>` + EG.statuses.map((s) => `<option value="${esc(s)}">${esc(s[0].toUpperCase() + s.slice(1))}</option>`).join("");\n  $("#eg-status").value = keep;\n  paintEngagement();\n}\nconst egFirst = (p) => { const n = String(p.name || "").trim().split(/\\s+/)[0] || ""; if (/^[A-Za-z][a-z\'-]+$/.test(n)) return n; if (/^[A-Z]{2,}$/.test(n)) return n[0] + n.slice(1).toLowerCase(); const l = p.email.split("@")[0].split(/[._-]/)[0]; return l.length > 2 && /^[a-z]+$/i.test(l) ? l[0].toUpperCase() + l.slice(1).toLowerCase() : "there"; };\nconst egMailto = (p) => { const f = EG.followup, fill = (t) => String(t || "").replace(/\\{\\{\\s*first_name\\s*\\}\\}/gi, egFirst(p)); return "mailto:" + encodeURIComponent(p.email) + "?subject=" + encodeURIComponent(fill(f.subject)) + "&body=" + encodeURIComponent(fill(f.body)); };\nconst egLink = (u) => { try { const x = new URL(u); return (x.hostname.replace(/^www\\./, "") + x.pathname).replace(/\\/$/, ""); } catch (e) { return u; } };\nconst egWhen = (t) => (t ? new Date(t).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" }) + " \xB7 " + new Date(t).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" }) : "");\nfunction paintEngagement() {\n  const P = EG.people, q = $("#eg-q").value.trim().toLowerCase(), fs = $("#eg-status").value;\n  const c = { Hot: 0, Warm: 0, Cool: 0 }; let mailed = 0; P.forEach((p) => { c[p.heat]++; if (p.email_count) mailed++; });\n  $("#eg-tally").innerHTML = `<div><b>${fmt(c.Hot)}</b><span>Hot \xB7 clicked</span></div><div><b>${fmt(c.Warm)}</b><span>Warm \xB7 real opens</span></div><div><b>${fmt(c.Cool)}</b><span>Cool \xB7 one open</span></div><div><b>${fmt(mailed)}</b><span>You emailed</span></div>`;\n  $("#eg-heat").innerHTML = ["All", "Hot", "Warm", "Cool"].map((h) => `<button aria-pressed="${EGH === h}" data-h="${h}">${h}</button>`).join("");\n  const rows = P.filter((p) => (EGH === "All" || p.heat === EGH) && (!fs || p.status === fs) && (!q || (p.name + " " + p.email).toLowerCase().includes(q)));\n  if (!rows.length) { $("#eg-list").innerHTML = `<div class="empty"><b>${P.length ? "Nobody matches" : "No real readers yet"}</b>${P.length ? "Try other filters." : "People show up here as soon as they open or click a campaign."}</div>`; return; }\n  $("#eg-list").innerHTML = `<div>${rows.slice(0, EGN).map((p) => {\n    const did = [];\n    if (p.clicks) did.push(`<b>Clicked</b> ${p.links.map((u) => esc(egLink(u))).join(", ")}${p.booked ? ` <b style="color:var(--red-ink)">\xB7 booking link</b>` : ""}`);\n    if (p.opens) did.push(`Opened ${p.opens} time${p.opens === 1 ? "" : "s"}${p.network ? " \xB7 " + NETW[p.network] : ""}`);\n    did.push(`<span class="muted">${esc(p.subjects.join(" \xB7 "))}</span>`);\n    const site = !p.personal ? { href: "https://" + p.domain, label: "Website" } : { href: "https://www.google.com/search?q=" + encodeURIComponent(p.name ? \'"\' + p.name + \'"\' : \'"\' + p.email + \'"\'), label: "Find them" };\n    const open = !!EGOPEN[p.id];\n    return `<div class="eg-row"><div><span class="heat ${p.heat}">${p.heat}</span><span class="sc num">${p.score}</span></div>\n      <div class="who"><b>${esc(p.name || p.email.split("@")[0])}${p.customer ? " " + badge("sent", "customer") : ""}</b><small>${esc(p.email)}</small>${p.note ? `<small>${esc(p.note)}</small>` : ""}</div>\n      <div class="did">${did.map((x) => `<div>${x}</div>`).join("")}</div>\n      <div class="st"><select class="in" style="min-height:36px;padding:4px 8px;font-size:14px" data-st="${p.id}" aria-label="Status for ${esc(p.email)}">${EG.statuses.map((s) => `<option value="${esc(s)}"${s === p.status ? " selected" : ""}>${esc(s[0].toUpperCase() + s.slice(1))}</option>`).join("")}</select>${p.email_count ? `<div class="mailed">✓ Emailed ${esc(egWhen(p.emailed_last))}${p.email_count > 1 ? ` \xB7 ${p.email_count}\xD7` : ""}</div>` : ""}<div class="small muted when" style="margin-top:4px">Last seen ${esc(egWhen(p.last))}</div></div>\n      <div class="eg-acts"><a class="btn ghost sm" href="${esc(egMailto(p))}" data-mail="${p.id}">${p.email_count ? "Email again" : "Email"}</a><a class="btn ghost sm" href="${esc(site.href)}" target="_blank" rel="noopener noreferrer">${site.label} ↗</a><button class="btn ghost sm" data-dd="${p.id}">${open ? "Close" : "Deep dive"}</button></div>\n      ${open ? ddHtml(p.id) : ""}</div>`;\n  }).join("")}</div>${rows.length > EGN ? `<div class="row" style="justify-content:center;margin-top:14px"><button class="btn ghost" data-more>Show more (${fmt(Math.min(50, rows.length - EGN))} of ${fmt(rows.length - EGN)} left)</button></div>` : ""}`;\n}\nfunction ddHtml(id) {\n  const d = EGDD[id];\n  if (!d || d.loading) return `<div class="dd"><p class="muted" style="margin:0">Building the deep dive: list history, every open and click, and their company\'s website…</p></div>`;\n  if (d.error) return `<div class="dd"><p class="msg err" style="margin:0">${esc(d.error)}</p></div>`;\n  return `<div class="dd"><div class="dd-grid"><div><h4>What we know</h4>${d.story.map((s) => `<p><b>${esc(s.h)}.</b> ${esc(s.t)}</p>`).join("")}${d.firm && d.firm.ok ? `<p><a href="${esc(d.firm.url)}" target="_blank" rel="noopener">Open ${esc(d.firm.url.replace(/^https?:\\/\\/(www\\.)?/, "").replace(/\\/$/, ""))} ↗</a></p>` : ""}</div>\n    <div><h4>Timeline</h4>${d.timeline.length ? `<ol class="tl">${d.timeline.map((x) => `<li><span class="num">${esc(x.when)}</span>${esc(x.what)}${x.where ? `<small>${esc(x.where)}</small>` : ""}</li>`).join("")}</ol>` : `<p class="muted">Nothing yet.</p>`}</div></div></div>`;\n}\n$("#eg-heat").addEventListener("click", (e) => { const b = e.target.closest("[data-h]"); if (!b) return; EGH = b.dataset.h; EGN = 50; paintEngagement(); });\n$("#eg-status").addEventListener("change", () => { EGN = 50; if (EG) paintEngagement(); });\n$("#eg-days").addEventListener("change", () => { EG = null; EGN = 50; loadEngagement(); });\n$("#eg-q").addEventListener("input", () => { EGN = 50; if (EG) paintEngagement(); });\n$("#eg-list").addEventListener("change", async (e) => {\n  const s = e.target.closest("[data-st]"); if (!s) return;\n  const p = EG.people.find((x) => x.id === +s.dataset.st);\n  try { const r = await api("engagement/mark", { id: p.id, status: s.value }); Object.assign(p, { status: r.mark.status, emailed_last: r.mark.last_emailed_at, email_count: r.mark.email_count }); } catch (x) { toast(x.message); }\n  paintEngagement();\n});\n$("#eg-list").addEventListener("click", async (e) => {\n  if (e.target.closest("[data-more]")) { EGN += 50; paintEngagement(); return; }\n  const dd = e.target.closest("[data-dd]");\n  if (dd) {\n    const id = +dd.dataset.dd;\n    if (EGOPEN[id]) { delete EGOPEN[id]; paintEngagement(); return; }\n    EGOPEN[id] = 1;\n    if (!EGDD[id] || EGDD[id].error) { EGDD[id] = { loading: true }; paintEngagement(); try { EGDD[id] = await api(`engagement/person?id=${id}&tz=${encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone || "")}`); } catch (x) { EGDD[id] = { error: x.message }; } }\n    paintEngagement(); return;\n  }\n  const m = e.target.closest("[data-mail]");\n  if (m) {\n    const p = EG.people.find((x) => x.id === +m.dataset.mail);\n    if (p.email_count && !confirm(`You already emailed ${p.email} on ${egWhen(p.emailed_last)}. Write another email?`)) { e.preventDefault(); return; }\n    setTimeout(async () => { try { const r = await api("engagement/mark", { id: p.id, emailed: true }); Object.assign(p, { status: r.mark.status, emailed_last: r.mark.last_emailed_at, email_count: r.mark.email_count }); paintEngagement(); } catch (x) { toast(x.message); } }, 300);\n  }\n});\n\nloadMe().then(route).catch((e) => toast(e.message));\n<\/script>\n</body>\n</html>\n';

// src/pages/hero.webp
var hero_default = __toBinary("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");

// src/pages/icon-180.png
var icon_180_default = __toBinary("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");

// src/index.js
var ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><path d="M2 2h28v20H2z" fill="#e2401c"/><path d="M2 2l14 11L30 2" fill="none" stroke="#fff" stroke-width="3"/></svg>`;
var MANIFEST = JSON.stringify({ name: "Mailvyo", short_name: "Mailvyo", start_url: "/app", display: "standalone", background_color: "#f6f1e7", theme_color: "#14233a", icons: [{ src: "/icon-180.png", sizes: "180x180", type: "image/png" }, { src: "/icon.svg", sizes: "any", type: "image/svg+xml" }] });
function pageWith(tpl, env, extra) {
  const cfg = { selfHosted: selfHosted(env), inviteOnly: env.INVITE_ONLY === "1", github: env.GITHUB_URL || null, buy: !selfHosted(env) && !!(env.STRIPE_SECRET_KEY && env.STRIPE_PRICE_BASE), ...extra || {} };
  const out = tpl.replace("/*CONFIG*/", "window.MV=" + JSON.stringify(cfg).replace(/</g, "\\u003c") + ";");
  return cfg.vid ? out.replace("</body>", BEACON + "</body>") : out;
}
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
    { id: "audience", done: (people.subscribed || 0) > 0, label: "Upload your audience", note: "Import a CSV of people who said yes, or connect Shopify" },
    { id: "shopify", done: !!ws.shopify_ok, label: "Connect your Shopify store", optional: true },
    { id: "flows", done: flowsOn > 0, label: "Turn on your first automation", optional: true }
  ];
  return json({
    ws: publicWs(ws),
    billing: billing(env, ws),
    missing: readiness(ws),
    steps,
    people: { total: people.total || 0, active: people.active || 0, subscribed: people.subscribed || 0, customers: people.customers || 0 },
    month: { sent: s.sent || 0, opened: s.opened || 0, clicked: s.clicked || 0, bounced: s.bounced || 0, complained: s.complained || 0, orders: rev.orders || 0, revenue: rev.revenue || 0 },
    flows_on: flowsOn,
    flow_sent_today: today,
    warmup_cap: warmupCap(ws),
    tier_limit: TIER_LIMIT[ws.tier || "base"] === Infinity ? null : TIER_LIMIT[ws.tier || "base"],
    log: (await listLog(env, ws)).slice(0, 12)
  });
}
async function checkBrakes(env, ws) {
  if (ws.paused) return;
  const from = [new Date(Date.now() - 7 * 864e5).toISOString(), ws.brake_from || ""].sort().pop();
  const s = await env.DB.prepare("SELECT COUNT(*) AS n, SUM(bounced_at IS NOT NULL) AS b, SUM(complained_at IS NOT NULL) AS k FROM sends WHERE ws = ? AND test = 0 AND status = 'sent' AND sent_at >= ?").bind(ws.id, from).first();
  if (!s.n || s.n < 200) return;
  const br = s.b / s.n, kr = s.k / s.n;
  let why = null;
  if (br > 0.05) why = `${Math.round(br * 1e3) / 10}% of emails bounced in the last 7 days (safe is under 4%).`;
  else if (kr > 2e-3) why = `${s.k} spam complaints in the last 7 days (${Math.round(kr * 1e4) / 100}%, safe is under 0.1%).`;
  if (!why) return;
  await env.DB.batch([
    env.DB.prepare("UPDATE workspaces SET paused = ?, paused_at = ? WHERE id = ?").bind(why, now(), ws.id),
    env.DB.prepare("UPDATE campaigns SET status = 'paused', note = ?, updated_at = ? WHERE ws = ? AND status = 'sending'").bind("Stopped by Mailvyo: " + why, now(), ws.id)
  ]);
  await log(env, ws.id, "braked", null, why);
}
async function apiResume(env, ws) {
  if (!ws.paused) return json({ ok: true });
  await env.DB.prepare("UPDATE workspaces SET paused = NULL, paused_at = NULL, brake_from = ? WHERE id = ?").bind(now(), ws.id).run();
  await log(env, ws.id, "resumed", null, ws.paused);
  return json({ ok: true });
}
async function tick(env) {
  await ensure(env);
  env = await prepEnv(env);
  const t0 = Date.now();
  const BUDGET = +(env.TICK_BUDGET_MS || 4e4);
  const list = await rows(env.DB.prepare(`SELECT * FROM workspaces WHERE resend_key IS NOT NULL OR shop_domain IS NOT NULL ORDER BY COALESCE(tick_at, '') LIMIT 500`));
  const out = { workspaces: 0, sent: 0 };
  for (let ws of list) {
    if (Date.now() - t0 > BUDGET) break;
    out.workspaces++;
    await env.DB.prepare("UPDATE workspaces SET tick_at = ? WHERE id = ?").bind(now(), ws.id).run();
    try {
      const b = billing(env, ws);
      if (ws.shopify_ok || ws.shop_secret || ws.shop_token) {
        if (b.can_send || b.state === "trial_over") await poll(env, ws, false);
      } else if (ws.resend_key && ws.from_email && ws.domain_status !== "verified" && (!ws.domain_checked || Date.now() - Date.parse(ws.domain_checked) > 9e5)) {
        await checkDomain(env, ws).catch((e) => console.error("domain check", e && e.message));
      }
      ws = await loadWs(env, ws.id);
      const left = BUDGET - (Date.now() - t0);
      const c = await runCampaigns(env, ws, Math.min(2e4, left * 0.6));
      const f = await runFlows(env, ws, Math.min(8e3, left * 0.3), 40);
      out.sent += (c.sent || 0) + (f.sent || 0);
      if ((c.sent || 0) + (f.sent || 0) > 0) await checkBrakes(env, await loadWs(env, ws.id));
      if (ws.click_hook_url && Date.now() - t0 < BUDGET) await runClickHook(env, ws);
    } catch (e) {
      console.error("tick", ws.id, e && e.stack ? e.stack : e);
      await log(env, ws.id, "tick_error", null, String(e.message || e));
    }
  }
  if (Date.now() - t0 < BUDGET - 8e3) {
    try {
      out.mx = await mxFill(env, out.sent ? 60 : 200);
    } catch (e) {
      console.error("mx", e && e.stack ? e.stack : e);
    }
  }
  return out;
}
async function routeApi(request, env, url, seg) {
  const m = request.method;
  if (m === "POST") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return json({ error: "Wrong origin" }, 403);
    if (!(request.headers.get("content-type") || "").includes("application/json")) return json({ error: "Send JSON" }, 415);
  }
  const body = m === "POST" ? await readBody(request) : {};
  if (seg[1] === "auth") {
    if (m !== "POST") return json({ error: "Not found" }, 404);
    if (seg[2] === "signup") return signup(request, env, body);
    if (seg[2] === "login") return login(request, env, body);
    if (seg[2] === "logout") return logout(request, env);
    if (seg[2] === "forgot") return forgot(request, env, body);
    if (seg[2] === "reset") return reset(request, env, body);
    return json({ error: "Not found" }, 404);
  }
  const session = await getSession(request, env);
  if (!session) return json({ error: "Signed out" }, 401);
  if (seg[1] === "me" && m === "GET") return json(await me(env, session));
  if (seg[1] === "password" && m === "POST") return changePassword(env, session, body);
  if (seg[1] === "platform" && seg[2] === "stripe") return apiPlatformStripe(request, env, session, body);
  if (seg[1] === "platform" && seg[2] === "traffic" && m === "GET") return apiTraffic(env, session, url);
  if (seg[1] === "claude") {
    await mcpEnsure(env);
    if (m === "POST" && seg[2] === "disconnect") {
      await env.DB.batch([env.DB.prepare("DELETE FROM mcp_tokens WHERE account_id = ?").bind(session.account_id), env.DB.prepare("DELETE FROM mcp_codes WHERE account_id = ?").bind(session.account_id)]);
      await log(env, session.ws || null, "claude_disconnected", session.email, null);
      return json({ ok: true });
    }
    if (m === "GET" && !seg[2]) {
      const apps = await rows(env.DB.prepare("SELECT t.client_id, COALESCE(c.name, 'Claude') AS name, MAX(t.last_used) AS last_used, MIN(t.created_at) AS since FROM mcp_tokens t LEFT JOIN mcp_clients c ON c.id = t.client_id WHERE t.account_id = ? AND t.expires_at > ? GROUP BY t.client_id ORDER BY MAX(t.last_used) DESC").bind(session.account_id, now()));
      const last = apps.reduce((acc, a) => a.last_used && (!acc || a.last_used > acc) ? a.last_used : acc, null);
      return json({ connected: apps.length > 0, last_used: last, apps: apps.map((a) => ({ name: a.name, last_used: a.last_used, since: a.since })), url: mcpBase(env, url) + "/mcp" });
    }
    return json({ error: "Not found" }, 404);
  }
  if (seg[1] === "workspaces" && m === "POST") {
    if (!String(body.name || "").trim()) return json({ error: "Enter the store name." }, 400);
    const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM workspaces WHERE account_id = ?").bind(session.account_id).first()).n;
    if (n >= 20) return json({ error: "That's the most stores one account can have." }, 400);
    const w = await createWorkspace(env, session.account_id, { name: String(body.name).trim().slice(0, 100), site: body.site, reply_to: session.email });
    await env.DB.prepare("UPDATE sessions SET ws = ? WHERE id = ?").bind(w.id, session.id).run();
    return json({ ok: true, id: w.id });
  }
  if (seg[1] === "switch" && m === "POST") return switchWorkspace(env, session, body.id);
  if (seg[1] === "stores" && m === "GET") {
    const stores = await rows(env.DB.prepare("SELECT w.id, w.name, w.shopify_ok, w.domain_status, w.from_email, (SELECT COUNT(*) FROM contacts c WHERE c.ws = w.id) AS people, (SELECT COUNT(*) FROM contacts c WHERE c.ws = w.id AND c.status = 'active' AND c.consent = 'subscribed') AS subscribed, (SELECT COUNT(*) FROM lists l WHERE l.ws = w.id) AS lists FROM workspaces w WHERE w.account_id = ? ORDER BY w.created_at").bind(session.account_id));
    return json({ stores, ws: session.ws });
  }
  let ws = session.ws ? await env.DB.prepare("SELECT * FROM workspaces WHERE id = ? AND account_id = ?").bind(session.ws, session.account_id).first() : null;
  if (!ws) ws = await env.DB.prepare("SELECT * FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(session.account_id).first();
  if (!ws) return json({ error: "No store yet" }, 404);
  const id = +seg[2];
  switch (seg[1]) {
    case "home":
      return apiHome(env, ws);
    case "settings":
      if (m === "GET") return json({ ws: publicWs(ws), billing: billing(env, ws), contacts: await activeContacts(env, ws), hook_url: `${(env.PUBLIC_BASE || url.origin).replace(/\/$/, "")}/hook/${ws.id}`, payments: !!env.STRIPE_SECRET_KEY, followup: followup(ws) });
      if (seg[2] === "brand") return saveBrand(env, ws, body);
      if (seg[2] === "resend") return connectResend(env, ws, body);
      if (seg[2] === "hook") return saveHookSecret(env, ws, body);
      if (seg[2] === "domain") {
        const r = await checkDomain(env, ws);
        return r.error ? json(r, 400) : json(r);
      }
      if (seg[2] === "shopify") return connectShopify(env, ws, body);
      if (seg[2] === "shopify-off") return disconnectShopify(env, ws);
      if (seg[2] === "poll") return json(await poll(env, ws, true));
      if (seg[2] === "resume") return apiResume(env, ws);
      break;
    case "lists":
      if (m === "GET" && !seg[2]) return apiLists(env, ws);
      if (m === "POST" && ["rename", "delete"].includes(seg[3])) return apiListAction(env, ws, id, seg[3], body);
      break;
    case "audience":
      if (m === "GET") return apiAudienceCount(env, ws, url);
      break;
    case "engagement":
      if (m === "GET" && !seg[2]) return apiEngagement(env, ws, url);
      if (m === "GET" && seg[2] === "person") return apiPerson(env, ws, url);
      if (m === "POST" && seg[2] === "mark") return apiMark(env, ws, body);
      break;
    case "delivery":
      if (m === "GET" && seg[2] === "setup") return apiDeliverySetup(env, ws);
      if (m === "GET" && seg[2] === "inbox") return apiDeliveryInbox(env, ws, url);
      if (m === "POST" && seg[2] === "scan") return apiDeliveryScan(env, ws, body);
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
    case "analytics":
      if (m === "GET") return apiAnalytics(env, ws, url);
      break;
    case "billing":
      if (m === "POST" && seg[2] === "checkout") return apiCheckout(env, ws, session, body);
      if (m === "POST" && seg[2] === "portal") return apiPortal(env, ws);
      if (m === "POST" && seg[2] === "tier") return apiTier(env, ws, body);
      break;
  }
  return json({ error: "Not found" }, 404);
}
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
      invites: await rows(env.DB.prepare("SELECT * FROM invites ORDER BY created_at DESC LIMIT 100"))
    });
  }
  if (seg[1] === "tick" && request.method === "POST") return json(await tick(env));
  return json({ error: "Not found" }, 404);
}
async function join(request, env) {
  const body = await readBody(request);
  if (body.company) return json({ ok: true });
  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ error: "Enter a valid email address." }, 400);
  const ipHash = (await sha256((request.headers.get("cf-connecting-ip") || "") + (env.ENC_KEY || "").slice(0, 8))).slice(0, 24);
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM waitlist WHERE ip_hash = ? AND created_at > ?").bind(ipHash, new Date(Date.now() - 36e5).toISOString()).first();
  if (recent.n >= 5) return json({ error: "Too many sign-ups from here. Try again later." }, 429);
  await env.DB.prepare("INSERT OR IGNORE INTO waitlist (email, source, country, ip_hash, created_at) VALUES (?, ?, ?, ?, ?)").bind(email, String(body.source || "home").slice(0, 40), request.cf && request.cf.country || null, ipHash, now()).run();
  await log(env, null, "waitlist", email, null);
  return json({ ok: true });
}
// src/traffic.js: who visits the public pages. Every page view is logged and sorted as a person or a kind of bot; a small script on the page reports back when a real browser ran it.
var CRAWLERS = [[/googlebot|google-inspectiontool|googleother|adsbot-google|mediapartners-google|google-extended/i, "Google"], [/bingbot|bingpreview|msnbot/i, "Bing"], [/gptbot|oai-searchbot|chatgpt-user/i, "OpenAI"], [/claudebot|claude-user|claude-searchbot|anthropic-ai/i, "Anthropic"], [/perplexitybot|perplexity-user/i, "Perplexity"], [/applebot/i, "Apple"], [/duckduckbot|duckassistbot/i, "DuckDuckGo"], [/yandex/i, "Yandex"], [/baiduspider/i, "Baidu"], [/ahrefsbot/i, "Ahrefs"], [/semrushbot/i, "Semrush"], [/amazonbot/i, "Amazon"], [/bytespider/i, "ByteDance"], [/meta-externalagent/i, "Meta AI"], [/ccbot/i, "Common Crawl"], [/mj12bot|dotbot|petalbot|dataforseobot|blexbot|seznambot|timpibot|imagesiftbot|diffbot|barkrowler|serpstatbot|rogerbot|screaming frog|sitebulb|(?:^|[^a-z])(?:crawler|spider|bot)(?:[^a-z]|$)|[a-z]bot\/\d/i, "Other crawler"]];
var PREVIEWS = [[/facebookexternalhit|facebookcatalog|meta-externalfetcher/i, "Facebook"], [/twitterbot/i, "X"], [/linkedinbot/i, "LinkedIn"], [/slackbot|slack-imgproxy/i, "Slack"], [/discordbot/i, "Discord"], [/whatsapp/i, "WhatsApp"], [/telegrambot/i, "Telegram"], [/skypeuripreview|microsoft teams|msteams/i, "Microsoft Teams"], [/iframely|embedly|redditbot|pinterest|vkshare|google-pagerenderer/i, "Other preview"]];
var SCRIPTS = /curl|wget|python|aiohttp|httpx|go-http|okhttp|java\/|libwww|axios|node-fetch|undici|node\.js|deno|bun\/|postman|insomnia|headlesschrome|phantomjs|puppeteer|playwright|selenium|scrapy|httpclient|guzzle|ruby|perl|php\//i;
var CLOUD_ORGS = /anthropic|openai|amazon|aws|google cloud|google llc|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai connected|vultr|choopa|oracle|alibaba|tencent|huawei cloud|contabo|scaleway|leaseweb|m247|datacamp|hostinger|ionos|godaddy|zenlayer|psychz|quadranet|colocrossing|hosting|data ?cent|servers?\b|cloud computing|cloud services|cloud infra/i;
var CLICKS = ["buy", "deploy", "github", "signup", "login", "copy_mcp"];
function sortVisit(ua, org, signedIn) {
  if (signedIn) return ["signed_in", null];
  for (const [re, n] of PREVIEWS) if (re.test(ua)) return ["preview", n];
  for (const [re, n] of CRAWLERS) if (re.test(ua)) return ["crawler", n];
  if (!ua || !/mozilla|opera/i.test(ua) || SCRIPTS.test(ua)) {
    const first = ua.split(/[\/\s;(]/)[0], m = ua.match(SCRIPTS);
    return ["script", (first && !/^mozilla$/i.test(first) ? first : m ? m[0] : "No user agent").slice(0, 40)];
  }
  if (org && CLOUD_ORGS.test(org) && !/cloudflare|akamai technologies|fastly|apple/i.test(org)) return ["cloud", org.slice(0, 60)];
  return ["browser", null];
}
function trackVisit(env, ctx, request, url, path, session) {
  if (selfHosted(env)) return null;
  const vid = randomId(9);
  ctx.waitUntil((async () => {
    const ua = String(request.headers.get("user-agent") || "").slice(0, 300);
    const cf = request.cf || {};
    const org = String(cf.asOrganization || "").slice(0, 120);
    const [kind, bot] = sortVisit(ua, org, !!session);
    let ref = null;
    try { const r = new URL(request.headers.get("referer") || ""); if (r.hostname !== url.hostname) ref = r.hostname.replace(/^www\./, ""); } catch {}
    const utm = (url.searchParams.get("utm_source") || url.searchParams.get("ref") || "").slice(0, 60) || null;
    const ts = now();
    const who = (await sha256((request.headers.get("cf-connecting-ip") || "") + "|" + ua + "|" + ts.slice(0, 10) + "|" + (env.ENC_KEY || "").slice(0, 8))).slice(0, 16);
    await env.DB.prepare("INSERT INTO visits (vid, ts, path, ref, utm, country, org, ua, who, kind, bot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(vid, ts, path, ref, utm, String(cf.country || "").slice(0, 4) || null, org || null, ua || null, who, kind, bot).run();
    if (Math.random() < 0.01) await env.DB.prepare("DELETE FROM visits WHERE ts < ?").bind(new Date(Date.now() - 400 * 864e5).toISOString()).run();
  })().catch((e) => console.error("visit log failed", e)));
  return vid;
}
async function visitBeacon(request, env) {
  let b = {};
  try { b = JSON.parse((await request.text()).slice(0, 2000)); } catch {}
  const vid = String(b.v || "").slice(0, 20);
  if (!vid) return new Response(null, { status: 204 });
  const since = new Date(Date.now() - 864e5).toISOString();
  if (b.k === "seen") await env.DB.prepare("UPDATE visits SET js = 1 WHERE vid = ? AND ts >= ?").bind(vid, since).run();
  else if (b.k === "engaged") await env.DB.prepare("UPDATE visits SET js = 1, engaged = 1 WHERE vid = ? AND ts >= ?").bind(vid, since).run();
  else if (b.k === "click" && CLICKS.includes(b.x)) await env.DB.prepare("UPDATE visits SET js = 1, engaged = 1, clicks = CASE WHEN clicks IS NULL THEN ?1 WHEN instr(clicks, ?1) > 0 THEN clicks ELSE clicks || ',' || ?1 END WHERE vid = ?2 AND ts >= ?3").bind(b.x, vid, since).run();
  return new Response(null, { status: 204 });
}
var BEACON = '<script>(function(){var v=(window.MV||{}).vid;if(!v||!navigator.sendBeacon)return;var seen=0,eng=0;function send(k,x){try{navigator.sendBeacon("/t/v",JSON.stringify({v:v,k:k,x:x||null}))}catch(e){}}setTimeout(function(){if(!seen&&document.visibilityState==="visible"){seen=1;send("seen")}},1500);["scroll","pointerdown","keydown","touchstart","mousemove"].forEach(function(n){addEventListener(n,function(){if(eng)return;eng=1;seen=1;send("engaged")},{passive:true,once:true})});document.addEventListener("click",function(e){var a=e.target&&e.target.closest?e.target.closest("a,button"):null;if(!a)return;var h=a.getAttribute("href")||"",w=null;if(h.indexOf("/buy")===0)w="buy";else if(h.indexOf("deploy.workers.cloudflare")>=0)w="deploy";else if(h.indexOf("github.com")>=0)w="github";else if(h.indexOf("/signup")===0)w="signup";else if(h.indexOf("/login")===0)w="login";else if(a.classList&&a.classList.contains("cbtn"))w="copy_mcp";if(w)send("click",w)},true)})();</script>';
async function apiTraffic(env, session, url) {
  if (!isOwner(env, session)) return json({ error: "Not found" }, 404);
  const days = Math.max(1, Math.min(365, parseInt(url.searchParams.get("days") || "30", 10) || 30));
  const tz = Math.max(-840, Math.min(840, parseInt(url.searchParams.get("tz") || "0", 10) || 0));
  const shift = `${-tz} minutes`;
  const dayKey = (d) => new Date(d.getTime() - tz * 6e4).toISOString().slice(0, 10);
  const today = dayKey(new Date());
  const startDay = dayKey(new Date(Date.now() - (days - 1) * 864e5));
  const since = new Date(Date.parse(startDay + "T00:00:00Z") + tz * 6e4).toISOString();
  const W = "ts >= ? AND path != '/buy'";
  const P = "kind = 'browser' AND js = 1";
  const q = (sql, ...a) => rows(env.DB.prepare(sql).bind(...a));
  const [kinds, daily, refs, geo, pages, bots, clicks, buy, live] = await Promise.all([
    q(`SELECT kind, js, COUNT(*) AS n, COUNT(DISTINCT who) AS u, SUM(engaged) AS e FROM visits WHERE ${W} GROUP BY kind, js`, since),
    q(`SELECT date(ts, ?) AS d, SUM(${P}) AS people, COUNT(DISTINCT CASE WHEN ${P} THEN who END) AS uniq, SUM(kind IN ('crawler', 'preview', 'script', 'cloud') OR (kind = 'browser' AND js = 0)) AS bots FROM visits WHERE ${W} GROUP BY d ORDER BY d`, shift, since),
    q(`SELECT COALESCE(utm, ref, 'Direct or typed in') AS src, COUNT(DISTINCT who) AS n FROM visits WHERE ${W} AND ${P} GROUP BY src ORDER BY n DESC LIMIT 10`, since),
    q(`SELECT COALESCE(country, '??') AS c, COUNT(DISTINCT who) AS n FROM visits WHERE ${W} AND ${P} GROUP BY c ORDER BY n DESC LIMIT 10`, since),
    q(`SELECT path, COUNT(*) AS n, COUNT(DISTINCT who) AS u FROM visits WHERE ${W} AND ${P} GROUP BY path ORDER BY n DESC`, since),
    q(`SELECT CASE WHEN kind = 'browser' THEN 'nojs' ELSE kind END AS k, COALESCE(bot, '') AS name, COUNT(*) AS n FROM visits WHERE ${W} AND (kind IN ('crawler', 'preview', 'script', 'cloud') OR (kind = 'browser' AND js = 0)) GROUP BY k, name ORDER BY n DESC LIMIT 40`, since),
    q(`SELECT ${CLICKS.map((c) => `COUNT(DISTINCT CASE WHEN instr(COALESCE(clicks, ''), '${c}') > 0 THEN who END) AS ${c}`).join(", ")} FROM visits WHERE ${W} AND ${P}`, since),
    q("SELECT COUNT(*) AS n FROM visits WHERE ts >= ? AND path = '/buy' AND kind IN ('browser', 'signed_in')", since),
    q(`SELECT COUNT(DISTINCT who) AS n FROM visits WHERE ts >= ? AND ${P}`, new Date(Date.now() - 5 * 6e4).toISOString())
  ]);
  const k = { people: 0, people_u: 0, engaged: 0, nojs: 0, crawler: 0, preview: 0, script: 0, cloud: 0, signed_in: 0 };
  for (const r of kinds) {
    if (r.kind === "browser" && r.js) { k.people += r.n; k.people_u += r.u; k.engaged += r.e || 0; }
    else if (r.kind === "browser") k.nojs += r.n;
    else if (r.kind === "signed_in") k.signed_in += r.n;
    else k[r.kind] = (k[r.kind] || 0) + r.n;
  }
  const byDay = new Map(daily.map((r) => [r.d, r]));
  const series = [];
  for (let t = Date.parse(startDay + "T00:00:00Z"); ; t += 864e5) {
    const d = new Date(t).toISOString().slice(0, 10);
    const r = byDay.get(d) || {};
    series.push({ d, people: r.people || 0, uniq: r.uniq || 0, bots: r.bots || 0 });
    if (d >= today) break;
  }
  const acc = await env.DB.prepare("SELECT COUNT(*) AS n FROM accounts WHERE created_at >= ?").bind(since).first();
  let paid = 0;
  try { paid = (await env.DB.prepare("SELECT COUNT(*) AS n FROM paid_signups WHERE created_at >= ?").bind(since).first()).n; } catch {}
  const first = await env.DB.prepare("SELECT MIN(ts) AS t FROM visits").first();
  return json({ days, from: startDay, to: today, counting_since: first && first.t, totals: k, series, refs, geo, pages, bots, clicks: clicks[0] || {}, buy_hits: buy[0].n, live: live[0].n, new_accounts: acc.n, paid });
}
// src/setup.js: self-host setup, so a one-click "Deploy to Cloudflare" copy works with no terminal.
// ENC_KEY can be any password (hashed into a key), or empty (a random key is made once and kept in D1).
// When PUBLIC_BASE is not set, the first public address the Worker is opened on is kept for links (the cron has no request to read it from).
// Only runs when SELF_HOSTED=1.
var SETUP = {};
async function setupMeta(env, k) {
  const r = await env.DB.prepare("SELECT v FROM meta WHERE k = ?").bind(k).first();
  return r ? r.v : null;
}
async function setupKeep(env, k, v) {
  await env.DB.prepare("INSERT OR IGNORE INTO meta (k, v) VALUES (?, ?)").bind(k, v).run();
  return setupMeta(env, k);
}
async function prepEnv(env, url) {
  if (!selfHosted(env)) return env;
  if (!SETUP.key) {
    const given = String(env.ENC_KEY || "").trim();
    let ok32 = false;
    try { ok32 = !!given && b64ToBytes(given).length === 32; } catch {}
    if (ok32) SETUP.key = given;
    else if (given) SETUP.key = bytesToB64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(given))));
    else SETUP.key = await setupMeta(env, "enc_key") || await setupKeep(env, "enc_key", bytesToB64(crypto.getRandomValues(new Uint8Array(32))));
  }
  let origin = env.PUBLIC_BASE || SETUP.origin || null;
  if (!origin) {
    origin = await setupMeta(env, "origin");
    const h = url ? url.hostname : "";
    const local = h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h.endsWith(".localhost");
    if (!origin && url && url.protocol === "https:" && !local) origin = await setupKeep(env, "origin", url.origin);
    if (origin) SETUP.origin = origin;
  }
  const out = Object.create(env);
  out.ENC_KEY = SETUP.key;
  if (origin) out.PUBLIC_BASE = origin;
  return out;
}
// src/pay.js: Stripe for hosted Mailvyo. The owner pastes a restricted key once in Settings; it is sealed in D1 (never in code or chat), and Mailvyo sets up its own product, prices, webhook and billing portal with it.
var PLAT = { at: 0, v: null };
async function withPlatform(env) {
  if (selfHosted(env)) return env;
  if (!PLAT.v || Date.now() - PLAT.at > 6e4) {
    const v = {};
    try {
      for (const r of await rows(env.DB.prepare("SELECT k, v FROM platform"))) v[r.k] = r.v;
    } catch {
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS platform (k TEXT PRIMARY KEY, v TEXT, updated_at TEXT)").run();
    }
    try {
      if (v.stripe_key) v.stripe_key = await unseal(env, v.stripe_key);
      if (v.stripe_hook) v.stripe_hook = await unseal(env, v.stripe_hook);
    } catch (e) {
      console.error("platform unseal", e && e.message);
    }
    PLAT = { at: Date.now(), v };
  }
  const v = PLAT.v, x = Object.create(env);
  x.STRIPE_SECRET_KEY = env.STRIPE_SECRET_KEY || v.stripe_key || void 0;
  x.STRIPE_WEBHOOK_SECRET = env.STRIPE_WEBHOOK_SECRET || v.stripe_hook || void 0;
  x.STRIPE_PRICE_BASE = env.STRIPE_PRICE_BASE || v.price_base || void 0;
  x.STRIPE_PRICE_PLUS = env.STRIPE_PRICE_PLUS || v.price_plus || void 0;
  x.STRIPE_PORTAL = env.STRIPE_PORTAL || v.portal || void 0;
  return x;
}
async function platSet(env, k, val) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS platform (k TEXT PRIMARY KEY, v TEXT, updated_at TEXT)").run();
  if (val == null) await env.DB.prepare("DELETE FROM platform WHERE k = ?").bind(k).run();
  else await env.DB.prepare("INSERT INTO platform (k, v, updated_at) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at").bind(k, String(val), now()).run();
  PLAT.at = 0;
}
var isOwner = (env, session) => !!env.OWNER_ACCOUNT && String(session.account_id) === String(env.OWNER_ACCOUNT);
async function stripeWith(key, method, path, params) {
  const body = params ? new URLSearchParams(params).toString() : void 0;
  const r = await fetch("https://api.stripe.com/v1" + path, { method, body, headers: { authorization: `Bearer ${key}`, "content-type": "application/x-www-form-urlencoded", "stripe-version": "2025-03-31.basil" } });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error && d.error.message || "Stripe answered " + r.status), { status: r.status });
  return d;
}
var STRIPE_EVENTS = ["checkout.session.completed", "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"];
async function platformStripeSetup(env, key) {
  const steps = [];
  // prices
  const want = [["base", "mailvyo_base_monthly", 900, "Mailvyo"], ["plus", "mailvyo_plus_monthly", 2900, "Mailvyo Plus"]];
  const found = await stripeWith(key, "GET", "/prices?active=true&limit=10&lookup_keys[]=mailvyo_base_monthly&lookup_keys[]=mailvyo_plus_monthly");
  const byKey = new Map((found.data || []).map((p) => [p.lookup_key, p]));
  let product = (found.data || [])[0] && found.data[0].product;
  for (const [tier, lk, amount, nick] of want) {
    let p = byKey.get(lk);
    if (!p) {
      if (!product) {
        const pr = await stripeWith(key, "POST", "/products", { name: "Mailvyo", description: "Hosted Mailvyo: campaigns, Shopify automations and engagement, sent through your own Resend account. One store.", "metadata[app]": "mailvyo", statement_descriptor: "MAILVYO" }).catch(() => stripeWith(key, "POST", "/products", { name: "Mailvyo", "metadata[app]": "mailvyo" }));
        product = pr.id;
        steps.push("product created");
      }
      p = await stripeWith(key, "POST", "/prices", { product, currency: "usd", unit_amount: String(amount), "recurring[interval]": "month", lookup_key: lk, nickname: nick + " monthly", "metadata[tier]": tier });
      steps.push(nick + " price created");
    }
    await platSet(env, "price_" + tier, p.id);
  }
  // webhook
  const url = base(env) + "/stripe/hook";
  const hooks = await stripeWith(key, "GET", "/webhook_endpoints?limit=100");
  const old = (hooks.data || []).filter((h) => h.url === url);
  const haveSecret = !!(PLAT.v && PLAT.v.stripe_hook);
  if (!old.length || !haveSecret) {
    for (const h of old) await stripeWith(key, "DELETE", "/webhook_endpoints/" + h.id).catch(() => null);
    const params = { url, description: "Mailvyo subscriptions" };
    STRIPE_EVENTS.forEach((e, i) => { params[`enabled_events[${i}]`] = e; });
    const h = await stripeWith(key, "POST", "/webhook_endpoints", params);
    await platSet(env, "stripe_hook", await seal(env, h.secret));
    await platSet(env, "hook_id", h.id);
    steps.push("webhook added");
  }
  // billing portal: update card, see invoices, cancel at period end
  if (!(PLAT.v && PLAT.v.portal)) {
    try {
      const pc = await stripeWith(key, "POST", "/billing_portal/configurations", {
        "business_profile[headline]": "Manage your Mailvyo plan",
        "features[payment_method_update][enabled]": "true",
        "features[invoice_history][enabled]": "true",
        "features[subscription_cancel][enabled]": "true",
        "features[subscription_cancel][mode]": "at_period_end",
        "default_return_url": base(env) + "/app/settings"
      });
      await platSet(env, "portal", pc.id);
      steps.push("billing portal set up");
    } catch (e) {
      steps.push("billing portal not set up: " + e.message);
    }
  }
  try {
    const a = await stripeWith(key, "GET", "/account");
    await platSet(env, "account_name", (a.settings && a.settings.dashboard && a.settings.dashboard.display_name) || (a.business_profile && a.business_profile.name) || a.id);
  } catch {
  }
  return steps;
}
async function apiPlatformStripe(request, env, session, body) {
  if (!isOwner(env, session)) return json({ error: "Not found" }, 404);
  if (request.method === "POST" && body.key) {
    const key = String(body.key).trim();
    if (!/^(rk|sk)_(live|test)_[A-Za-z0-9]{20,}$/.test(key)) return json({ error: "That doesn't look like a Stripe key. It starts with rk_live_ (restricted) or sk_live_." }, 400);
    try {
      await stripeWith(key, "GET", "/prices?limit=1");
    } catch (e) {
      return json({ error: "Stripe didn't accept that key: " + e.message }, 400);
    }
    await platSet(env, "stripe_key", await seal(env, key));
    await platSet(env, "stripe_mode", key.includes("_live_") ? "live" : "test");
    PLAT.at = 0;
    await withPlatform(env);
    let steps;
    try {
      steps = await platformStripeSetup(env, key);
    } catch (e) {
      return json({ error: "The key works, but setup stopped: " + e.message + ". Check the key's permissions, then paste it again." }, 400);
    }
    await log(env, null, "stripe_connected", session.email, steps.join(", "));
    return json({ ok: true, steps, ...(await platformStatus(env)) });
  }
  if (request.method === "POST" && body.rerun) {
    const e2 = await withPlatform(env);
    if (!e2.STRIPE_SECRET_KEY) return json({ error: "Connect Stripe first." }, 400);
    try {
      return json({ ok: true, steps: await platformStripeSetup(env, e2.STRIPE_SECRET_KEY), ...(await platformStatus(env)) });
    } catch (e) {
      return json({ error: e.message }, 400);
    }
  }
  return json(await platformStatus(env));
}
async function platformStatus(env) {
  PLAT.at = 0;
  const e = await withPlatform(env), v = PLAT.v || {};
  const signups = await env.DB.prepare("SELECT COUNT(*) AS n FROM workspaces WHERE stripe_sub IS NOT NULL").first().catch(() => ({ n: 0 }));
  return { connected: !!e.STRIPE_SECRET_KEY, mode: v.stripe_mode || null, account: v.account_name || null, price_base: e.STRIPE_PRICE_BASE || null, price_plus: e.STRIPE_PRICE_PLUS || null, webhook: !!e.STRIPE_WEBHOOK_SECRET, portal: !!e.STRIPE_PORTAL, buy_url: base(env) + "/buy", subscribers: signups.n || 0 };
}
// public buy: card up front, 14-day free trial, then the account is made on /welcome
async function buyStart(env, url) {
  if (!ready2(env)) return Response.redirect(base(env) + "/#pricing", 302);
  const tier = url.searchParams.get("tier") === "plus" ? "plus" : "base";
  try {
    const s = await stripe(env, "POST", "/checkout/sessions", {
      mode: "subscription",
      "line_items[0][price]": priceFor(env, tier),
      "line_items[0][quantity]": "1",
      "subscription_data[trial_period_days]": "14",
      "subscription_data[metadata][signup]": "web",
      "metadata[signup]": "web",
      payment_method_collection: "always",
      allow_promotion_codes: "true",
      success_url: `${base(env)}/welcome?cs={CHECKOUT_SESSION_ID}`,
      cancel_url: `${base(env)}/#pricing`
    });
    return Response.redirect(s.url, 303);
  } catch (e) {
    console.error("buy", e.message);
    return mcpPage("Checkout", `<h1>Checkout isn't available right now.</h1><p>${esc(e.message)}</p><p><a href="/">Back to Mailvyo</a></p>`);
  }
}
async function paidSession(env, cs) {
  if (!/^cs_(live|test)_[A-Za-z0-9]{10,}$/.test(cs || "")) return null;
  try {
    return await stripe(env, "GET", `/checkout/sessions/${cs}`);
  } catch {
    return null;
  }
}
function welcomeForm(s, email, existing, msg) {
  const err = msg ? `<p style="color:#c7340f;font-weight:600">${esc(msg)}</p>` : "";
  const f = (id, label, type, extra) => `<label style="display:block;font-weight:600;font-size:14px;margin:14px 0 6px" for="${id}">${label}</label><input id="${id}" name="${id}" type="${type}" ${extra || ""} style="display:block;width:100%;min-height:48px;border:1.5px solid #b9b0a1;border-radius:4px;padding:10px 12px;font:16px Inter Tight,sans-serif">`;
  return mcpPage("Welcome", `<h1>You're in. Let's set up your store.</h1>
<p>Your 14-day free trial has started. Nothing is charged until it ends, and you can cancel any time in Settings.</p>
<div class="who">Account email: <b>${esc(email)}</b></div>${err}
<form method="post" action="/welcome"><input type="hidden" name="cs" value="${esc(s)}">
${f("store_name", "Store or brand name", "text", 'required maxlength="100" autocomplete="organization"')}
${existing ? f("password", "Your Mailvyo password (you already have an account)", "password", 'required autocomplete="current-password"') : f("name", "Your name", "text", 'maxlength="100" autocomplete="name"') + f("password", "Choose a password (10 characters or more)", "password", 'required minlength="10" autocomplete="new-password"')}
<div class="row" style="margin-top:20px"><button class="yes" type="submit">Open Mailvyo</button></div></form>
<small>Next you'll paste your Resend key and, if you have one, connect your Shopify store.</small>`);
}
async function welcome(request, env, url) {
  if (!ready2(env)) return Response.redirect(base(env) + "/", 302);
  const isPost = request.method === "POST";
  if (isPost) {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return mcpPage("Not allowed", "<h1>That request came from another site.</h1>");
  }
  const b = isPost ? Object.fromEntries(new URLSearchParams(await request.text())) : {};
  const cs = isPost ? b.cs : url.searchParams.get("cs");
  const s = await paidSession(env, cs);
  if (!s) return mcpPage("Not found", `<h1>We couldn't find that checkout.</h1><p>If you just paid, wait a moment and reload this page. Otherwise <a href="/">start again</a>.</p>`);
  if (s.status !== "complete" || !s.subscription) return mcpPage("Not finished", `<h1>Checkout isn't finished yet.</h1><p><a href="/buy">Go back to checkout</a></p>`);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS paid_signups (cs TEXT PRIMARY KEY, ws TEXT, account_id INTEGER, created_at TEXT)").run();
  const done = await env.DB.prepare("SELECT * FROM paid_signups WHERE cs = ?").bind(cs).first();
  if (done) return mcpPage("Ready", `<h1>Your store is ready.</h1><p><a href="/login?next=%2Fapp">Log in to Mailvyo</a></p>`);
  const email = String(s.customer_details && s.customer_details.email || s.customer_email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return mcpPage("Email missing", "<h1>Stripe didn't give us an email for this checkout.</h1><p>Reply to your receipt and we'll set you up by hand.</p>");
  const acct = await env.DB.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first();
  if (!isPost) return welcomeForm(cs, email, !!acct);
  const storeName = String(b.store_name || "").trim().slice(0, 100);
  const password = String(b.password || "");
  if (!storeName) return welcomeForm(cs, email, !!acct, "Enter the name of your store or brand.");
  let accountId;
  if (acct) {
    if (await tooManyTries(env, email)) return welcomeForm(cs, email, true, "Too many tries. Wait 15 minutes, or reset your password from the log-in page.");
    const check = await hashPassword(password, acct.pass_salt);
    if (!safeEqual(check.hash, acct.pass_hash)) {
      await log(env, null, "login_failed", email, null);
      return welcomeForm(cs, email, true, "That password doesn't match your account.");
    }
    accountId = acct.id;
  } else {
    if (password.length < 10) return welcomeForm(cs, email, false, "Use a password of at least 10 characters.");
    const { hash, salt } = await hashPassword(password);
    const r = await env.DB.prepare("INSERT INTO accounts (email, name, pass_hash, pass_salt, created_at) VALUES (?, ?, ?, ?, ?)").bind(email, String(b.name || "").trim().slice(0, 100) || null, hash, salt, now()).run();
    accountId = r.meta.last_row_id;
  }
  const claim = await env.DB.prepare("INSERT OR IGNORE INTO paid_signups (cs, account_id, created_at) VALUES (?, ?, ?)").bind(cs, accountId, now()).run();
  if (!claim.meta.changes) return mcpPage("Ready", `<h1>Your store is ready.</h1><p><a href="/login?next=%2Fapp">Log in to Mailvyo</a></p>`);
  const ws = await createWorkspace(env, accountId, { name: storeName, from_name: storeName, reply_to: email });
  let tier = "base", end = null;
  try {
    const sub = await stripe(env, "POST", `/subscriptions/${s.subscription}`, { "metadata[ws]": ws.id });
    const item = sub.items && sub.items.data && sub.items.data[0];
    tier = tierOf(env, item && item.price && item.price.id);
    end = sub.trial_end || item && item.current_period_end || null;
    await stripe(env, "POST", `/customers/${s.customer}`, { "metadata[ws]": ws.id }).catch(() => null);
  } catch (e) {
    console.error("welcome sub metadata", e.message);
  }
  await env.DB.batch([
    env.DB.prepare("UPDATE workspaces SET stripe_customer = ?, stripe_sub = ?, plan = 'active', tier = ?, period_end = ? WHERE id = ?").bind(s.customer, s.subscription, tier, end ? new Date(end * 1e3).toISOString() : null, ws.id),
    env.DB.prepare("UPDATE paid_signups SET ws = ? WHERE cs = ?").bind(ws.id, cs)
  ]);
  await log(env, ws.id, acct ? "store_added" : "signup", email, storeName + " (paid, 14-day trial)");
  const cookie = await startSession(env, accountId, ws.id);
  return new Response(null, { status: 303, headers: { location: "/app", "set-cookie": cookie, "cache-control": "no-store" } });
}
// src/analytics.js: the Analytics page. Revenue from Shopify orders matched to real clicks or opens (or a Mailvyo link), real clickers, campaign results and reader rate by provider.
async function apiAnalytics(env, ws, url) {
  const D = 864e5;
  const tz = Math.max(-840, Math.min(840, parseInt(url.searchParams.get("tz") || "0", 10) || 0));
  const isDay = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s || "");
  const today = new Date(Date.now() - tz * 6e4).toISOString().slice(0, 10);
  let to = isDay(url.searchParams.get("to")) ? url.searchParams.get("to") : today;
  let from = isDay(url.searchParams.get("from")) ? url.searchParams.get("from") : new Date(Date.parse(to) - 29 * D).toISOString().slice(0, 10);
  if (from > to) [from, to] = [to, from];
  if (Date.parse(to) - Date.parse(from) > 366 * D) from = new Date(Date.parse(to) - 366 * D).toISOString().slice(0, 10);
  const f0 = Date.parse(from + "T00:00:00Z");
  const lo = new Date(f0 + tz * 6e4).toISOString();
  const hi = new Date(Date.parse(to + "T00:00:00Z") + D + tz * 6e4 - 1).toISOString();
  const localDay = (iso) => new Date(Date.parse(iso) - tz * 6e4).toISOString().slice(0, 10);
  const nDays = Math.round((Date.parse(to) - f0) / D) + 1;
  const week = nDays > 62;
  const bucketOf = (d) => week ? new Date(f0 + Math.floor((Date.parse(d + "T00:00:00Z") - f0) / D / 7) * 7 * D).toISOString().slice(0, 10) : d;
  const series = [];
  for (let i = 0; i < nDays; i += week ? 7 : 1) series.push({ d: new Date(f0 + i * D).toISOString().slice(0, 10), camp: 0, flow: 0, orders: 0, clickers: 0, booked: 0 });
  const B = new Map(series.map((b) => [b.d, b]));
  const shop = !!(ws.shop_domain && (ws.shop_secret || ws.shop_token));
  const pInbox = apiDeliveryInbox(env, ws, new URL("https://mailvyo.local/?days=" + Math.max(7, Math.min(180, nDays)))).then((r) => r.json()).catch(() => ({}));
  const pEng = apiEngagement(env, ws, new URL("https://mailvyo.local/?days=90")).then((r) => r.json()).catch(() => ({}));
  const orders = await rows(env.DB.prepare("SELECT at, amount, attr_campaign_id, attr_flow_id, json_extract(data, '$.attr_via') AS via, json_extract(data, '$.currency') AS cur FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND at BETWEEN ? AND ?").bind(ws.id, lo, hi));
  const revenue = { total: 0, campaigns: 0, automations: 0, orders: 0, via_link: 0, store_total: 0, store_orders: orders.length };
  const flowRev = new Map();
  let currency = null;
  for (const o of orders) {
    const amt = +o.amount || 0;
    revenue.store_total += amt;
    if (o.cur && !currency) currency = o.cur;
    if (!o.attr_campaign_id && !o.attr_flow_id) continue;
    revenue.orders++;
    revenue.total += amt;
    if (o.via === "link") revenue.via_link++;
    const b = B.get(bucketOf(localDay(o.at)));
    if (o.attr_campaign_id) { revenue.campaigns += amt; if (b) b.camp += amt; }
    else {
      revenue.automations += amt;
      if (b) b.flow += amt;
      const fr = flowRev.get(o.attr_flow_id) || { orders: 0, revenue: 0 };
      fr.orders++; fr.revenue += amt; flowRev.set(o.attr_flow_id, fr);
    }
    if (b) b.orders++;
  }
  for (const k of ["total", "campaigns", "automations", "store_total"]) revenue[k] = Math.round(revenue[k] * 100) / 100;
  for (const b of series) { b.camp = Math.round(b.camp * 100) / 100; b.flow = Math.round(b.flow * 100) / 100; }
  const hits = await rows(env.DB.prepare("SELECT h.ts, h.idx, s.kind AS skind, s.campaign_id, s.step_id, s.contact_id FROM hits h JOIN sends s ON s.id = h.send_id WHERE h.ws = ? AND h.kind = 'click' AND h.machine = 0 AND s.test = 0 AND h.ts BETWEEN ? AND ?").bind(ws.id, lo, hi));
  const owners = new Set(hits.filter((h) => h.idx != null).map((h) => h.skind === "campaign" ? "c" + h.campaign_id : "s" + h.step_id));
  const linkUrl = new Map();
  for (const o of owners) for (const l of await rows(env.DB.prepare("SELECT idx, url FROM links WHERE owner = ?").bind(o))) linkUrl.set(o + ":" + l.idx, l.url);
  const dayPeople = new Set(), bookedPeople = new Set(), allPeople = new Set(), campBooked = new Map();
  for (const h of hits) {
    const key = h.skind === "campaign" ? "c" + h.campaign_id : "s" + h.step_id;
    const isBook = h.idx != null && BOOKING_RE.test(linkUrl.get(key + ":" + h.idx) || "");
    const b = B.get(bucketOf(localDay(h.ts)));
    allPeople.add(h.contact_id);
    if (b && !dayPeople.has(b.d + ":" + h.contact_id)) { dayPeople.add(b.d + ":" + h.contact_id); b.clickers++; }
    if (isBook && !bookedPeople.has(h.contact_id)) { bookedPeople.add(h.contact_id); if (b) b.booked++; }
    if (isBook && h.skind === "campaign") { let s = campBooked.get(h.campaign_id); if (!s) campBooked.set(h.campaign_id, s = new Set()); s.add(h.contact_id); }
  }
  const tot = await env.DB.prepare("SELECT COUNT(*) AS sent, SUM(h_open_at IS NOT NULL) AS readers FROM sends WHERE ws = ? AND test = 0 AND status = 'sent' AND sent_at BETWEEN ? AND ?").bind(ws.id, lo, hi).first();
  const totals = { sent: tot.sent || 0, readers: tot.readers || 0, clickers: allPeople.size, booked: bookedPeople.size };
  const camps = await rows(env.DB.prepare("SELECT id, name, subject, started_at FROM campaigns WHERE ws = ? AND started_at BETWEEN ? AND ? ORDER BY started_at DESC LIMIT 50").bind(ws.id, lo, hi));
  let campaigns = [];
  if (camps.length) {
    const ids = camps.map((c) => +c.id).join(",");
    const st = new Map((await rows(env.DB.prepare(`SELECT campaign_id, COUNT(*) AS sent, SUM(h_open_at IS NOT NULL) AS readers, SUM(h_click_at IS NOT NULL) AS clickers FROM sends WHERE ws = ? AND kind = 'campaign' AND test = 0 AND status = 'sent' AND campaign_id IN (${ids}) GROUP BY campaign_id`).bind(ws.id))).map((r) => [r.campaign_id, r]));
    const rv = new Map((await rows(env.DB.prepare(`SELECT attr_campaign_id AS c, COUNT(*) AS orders, ROUND(SUM(amount), 2) AS revenue FROM events WHERE ws = ? AND type = 'order' AND cancelled = 0 AND attr_campaign_id IN (${ids}) GROUP BY attr_campaign_id`).bind(ws.id))).map((r) => [r.c, r]));
    campaigns = camps.map((c) => {
      const s = st.get(c.id) || {}, r = rv.get(c.id) || {};
      return { id: c.id, name: c.name, subject: c.subject, started_at: c.started_at, sent: s.sent || 0, readers: s.readers || 0, clickers: s.clickers || 0, booked: (campBooked.get(c.id) || new Set()).size, orders: r.orders || 0, revenue: r.revenue || 0 };
    });
  }
  let automations = [];
  if (shop) {
    const fl = await rows(env.DB.prepare("SELECT f.id, f.name, f.kind, f.enabled, COUNT(s.id) AS sent, SUM(s.h_open_at IS NOT NULL) AS readers, SUM(s.h_click_at IS NOT NULL) AS clickers FROM flows f LEFT JOIN sends s ON s.flow_id = f.id AND s.test = 0 AND s.status = 'sent' AND s.sent_at BETWEEN ? AND ? WHERE f.ws = ? GROUP BY f.id").bind(lo, hi, ws.id));
    fl.sort((a, b) => FLOW_ORDER.indexOf(a.kind) - FLOW_ORDER.indexOf(b.kind));
    automations = fl.map((f) => { const r = flowRev.get(f.id) || {}; return { id: f.id, name: f.name, enabled: !!f.enabled, sent: f.sent || 0, readers: f.readers || 0, clickers: f.clickers || 0, orders: r.orders || 0, revenue: Math.round((r.revenue || 0) * 100) / 100 }; });
  }
  const pdays = Math.max(7, Math.min(180, nDays));
  let providers = [];
  try {
    const inbox = await pInbox;
    providers = (inbox.providers || []).filter((p) => p.kind !== "pending" && p.kind !== "none" && p.sent >= 20).slice(0, 6).map((p) => ({
      name: String(p.provider).replace(/^Company email on /, "").replace(/^Company email behind a /, "").replace(/^other mail hosts$/, "Other mail hosts").replace(/^security filter$/, "Security filters"),
      sent: p.sent, read_rate: p.read_rate || 0, low: p.level === "bad" || p.level === "warn", verdict: p.verdict
    }));
  } catch (e) {
    console.error("analytics providers", e && e.message);
  }
  let ready = 0;
  try {
    const eng = await pEng;
    ready = (eng.people || []).filter((p) => p.clicks > 0 && p.status === "new").length;
  } catch (e) {
    console.error("analytics engagement", e && e.message);
  }
  return json({ from, to, days: nDays, bucket: week ? "week" : "day", shop, currency: currency || "USD", revenue, totals, series, campaigns, automations, providers, provider_days: pdays, ready });
}
function orderUtm(o) {
  const j = o && o.customerJourneySummary;
  if (!j) return null;
  for (const v of [j.lastVisit, j.firstVisit]) {
    if (!v) continue;
    let src = v.utmParameters && v.utmParameters.source, camp = v.utmParameters && v.utmParameters.campaign;
    if (!src && v.landingPage) {
      try {
        const u = new URL(v.landingPage, "https://shop.invalid");
        src = u.searchParams.get("utm_source");
        camp = u.searchParams.get("utm_campaign");
      } catch {
      }
    }
    if (String(src || "").toLowerCase() === "mailvyo" && camp) return String(camp);
  }
  return null;
}
async function attributeByLink(env, ws, o, ev) {
  const camp = orderUtm(o);
  if (!camp) return;
  let cid = null, fid = null;
  const m = /^campaign-(\d+)$/.exec(camp), f = /^flow-([a-z_]+)$/.exec(camp);
  if (m) {
    const c = await env.DB.prepare("SELECT id FROM campaigns WHERE id = ? AND ws = ?").bind(+m[1], ws.id).first();
    cid = c ? c.id : null;
  } else if (f) {
    const fl = await flowOf(env, ws.id, f[1]);
    fid = fl ? fl.id : null;
  }
  if (cid || fid) await env.DB.prepare("UPDATE events SET attr_flow_id = ?, attr_campaign_id = ?, data = json_set(COALESCE(data, '{}'), '$.attr_via', 'link') WHERE id = ?").bind(fid, cid, ev.id).run();
}
// src/mcp.js: Connect Claude. OAuth 2.1 (dynamic client registration + PKCE) and a streamable-HTTP MCP endpoint at /mcp.
var MCP_ACCESS_DAYS = 30;
var MCP_REFRESH_DAYS = 180;
var mcpReady = false;
async function mcpEnsure(env) {
  if (mcpReady) return;
  await env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS mcp_clients (id TEXT PRIMARY KEY, name TEXT, redirect_uris TEXT NOT NULL, created_at TEXT NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS mcp_codes (id TEXT PRIMARY KEY, account_id INTEGER NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, expires_at TEXT NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS mcp_tokens (id TEXT PRIMARY KEY, account_id INTEGER NOT NULL, client_id TEXT NOT NULL, kind TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL, last_used TEXT)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS mcp_tokens_acct ON mcp_tokens (account_id)")
  ]);
  mcpReady = true;
}
var MCP_CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST, DELETE, OPTIONS", "access-control-allow-headers": "authorization, content-type, mcp-protocol-version, mcp-session-id", "access-control-expose-headers": "www-authenticate, mcp-session-id" };
function mcpJson(obj, status, extra) {
  return new Response(obj === null ? null : JSON.stringify(obj), { status: status || 200, headers: { "content-type": "application/json", "cache-control": "no-store", ...MCP_CORS, ...(extra || {}) } });
}
function mcpBase(env, url) {
  return (env.PUBLIC_BASE || url.origin).replace(/\/$/, "");
}
async function mcpS256(v) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));
  let s = "";
  for (const b of d) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function mcpForm(request) {
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) return await request.json().catch(() => ({}));
  const t = await request.text();
  return Object.fromEntries(new URLSearchParams(t));
}
function mcpOkRedirect(u) {
  try {
    const x = new URL(u);
    if (x.hash) return false;
    if (x.protocol === "https:") return true;
    return x.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(x.hostname);
  } catch {
    return false;
  }
}
async function mcpClient(env, id) {
  if (!id) return null;
  const c = await env.DB.prepare("SELECT * FROM mcp_clients WHERE id = ?").bind(String(id)).first();
  if (!c) return null;
  c.uris = JSON.parse(c.redirect_uris || "[]");
  return c;
}
function mcpPage(title, inner) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="robots" content="noindex"><meta name="theme-color" content="#14233a"><title>${esc(title)} \xB7 Mailvyo</title><link rel="icon" href="/icon.svg">
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@500;600;700;800&display=swap" rel="stylesheet">
<style>:root{--cream:#f6f1e7;--card:#fbf8f2;--navy:#14233a;--red:#e2401c;--muted:#4c5566}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;background:var(--cream);color:var(--navy);font:17px/1.5 "Inter Tight",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.card{width:min(460px,100%);background:var(--card);border:2px solid var(--navy);border-radius:10px;padding:28px 26px;box-shadow:0 18px 40px rgba(20,35,58,.12)}
.logo{display:flex;align-items:center;gap:10px;font:800 26px/1 "Inter Tight",sans-serif;letter-spacing:-.045em;margin-bottom:22px}
h1{font-size:24px;line-height:1.2;letter-spacing:-.02em;margin:0 0 10px}p{margin:0 0 14px;color:var(--muted)}ul{margin:0 0 18px;padding-left:20px}li{margin:4px 0}
.who{font-size:15px;background:#fff;border:1px solid #e3dccd;border-radius:8px;padding:10px 12px;margin-bottom:18px}
.row{display:flex;gap:10px;flex-wrap:wrap}button{flex:1;min-height:48px;border-radius:8px;font:700 17px "Inter Tight",sans-serif;cursor:pointer;border:2px solid var(--navy)}
.yes{background:var(--red);border-color:var(--red);color:#fff}.no{background:transparent;color:var(--navy)}small{display:block;margin-top:16px;color:var(--muted);font-size:13px}</style></head>
<body><main class="card"><div class="logo"><svg width="34" height="24" viewBox="0 0 38 27" aria-hidden="true"><rect x="1" y="1" width="36" height="25" rx="3" fill="none" stroke="#14233a" stroke-width="2.4"/><path d="M2 3l17 13L36 3" fill="none" stroke="#e2401c" stroke-width="2.6"/></svg>Mailvyo</div>${inner}</main></body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY" } });
}
async function oauthAuthorize(request, env, url) {
  const p = request.method === "POST" ? await mcpForm(request) : Object.fromEntries(url.searchParams);
  if (request.method === "POST") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return mcpPage("Not allowed", "<h1>That request came from another site.</h1><p>Start the connection again from Claude.</p>");
  }
  const client = await mcpClient(env, p.client_id);
  if (!client) return mcpPage("Unknown app", "<h1>This app isn't registered.</h1><p>Remove the connector in Claude and add it again.</p>");
  const redirect = String(p.redirect_uri || (client.uris.length === 1 ? client.uris[0] : ""));
  if (!client.uris.includes(redirect)) return mcpPage("Wrong address", "<h1>That return address doesn't match.</h1><p>Remove the connector in Claude and add it again.</p>");
  const back = (q) => {
    const u = new URL(redirect);
    for (const [k, v] of Object.entries(q)) if (v) u.searchParams.set(k, v);
    if (p.state) u.searchParams.set("state", p.state);
    return new Response(null, { status: 303, headers: { location: u.toString(), "cache-control": "no-store" } });
  };
  if (p.response_type !== "code") return back({ error: "unsupported_response_type" });
  if (!p.code_challenge || (p.code_challenge_method || "plain") !== "S256") return back({ error: "invalid_request", error_description: "PKCE with S256 is required" });
  const session = await getSession(request, env);
  if (!session) {
    if (request.method === "POST") return mcpPage("Signed out", "<h1>You were signed out.</h1><p>Start the connection again from Claude.</p>");
    return Response.redirect(`${url.origin}/login?next=${encodeURIComponent(url.pathname + url.search)}`, 302);
  }
  if (request.method === "GET") {
    const stores = await rows(env.DB.prepare("SELECT name FROM workspaces WHERE account_id = ? ORDER BY created_at").bind(session.account_id));
    const keep = ["response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "scope", "resource"];
    const hidden = keep.filter((k) => p[k] != null).map((k) => `<input type="hidden" name="${k}" value="${esc(p[k])}">`).join("");
    const app = esc(String(client.name || "Claude").slice(0, 60));
    const names = stores.length ? stores.map((s) => esc(s.name)).join(", ") : "no stores yet";
    return mcpPage("Connect " + (client.name || "Claude"), `<h1>Let ${app} work in your Mailvyo?</h1>
<div class="who">Signed in as <b>${esc(session.email)}</b><br>Stores: ${names}</div>
<p>${app} will be able to:</p>
<ul><li>Read your campaigns, automations, lists and results</li><li>Write and edit campaigns and automation emails</li><li>Send test emails and run the inbox check</li><li>Schedule a campaign, but only when you tell it to</li></ul>
<form method="post" action="/oauth/authorize">${hidden}<div class="row"><button class="no" name="decision" value="deny">Cancel</button><button class="yes" name="decision" value="allow">Allow</button></div></form>
<small>It can't see your Resend key or Shopify token. You can disconnect it any time in Claude's settings.</small>`);
  }
  if (p.decision !== "allow") return back({ error: "access_denied" });
  const raw = "mvc_" + randomId(32);
  await env.DB.prepare("INSERT INTO mcp_codes (id, account_id, client_id, redirect_uri, challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?)").bind(await sha256(raw), session.account_id, client.id, redirect, String(p.code_challenge), new Date(Date.now() + 5 * 6e4).toISOString()).run();
  await log(env, null, "claude_connected", session.email, client.name || null);
  return back({ code: raw });
}
async function mcpIssue(env, accountId, clientId) {
  const access = "mva_" + randomId(32);
  const refresh = "mvr_" + randomId(40);
  const ts = now();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO mcp_tokens (id, account_id, client_id, kind, expires_at, created_at) VALUES (?, ?, ?, 'access', ?, ?)").bind(await sha256(access), accountId, clientId, new Date(Date.now() + MCP_ACCESS_DAYS * 864e5).toISOString(), ts),
    env.DB.prepare("INSERT INTO mcp_tokens (id, account_id, client_id, kind, expires_at, created_at) VALUES (?, ?, ?, 'refresh', ?, ?)").bind(await sha256(refresh), accountId, clientId, new Date(Date.now() + MCP_REFRESH_DAYS * 864e5).toISOString(), ts),
    env.DB.prepare("DELETE FROM mcp_tokens WHERE expires_at < ?").bind(ts),
    env.DB.prepare("DELETE FROM mcp_codes WHERE expires_at < ?").bind(ts)
  ]);
  return mcpJson({ access_token: access, token_type: "Bearer", expires_in: MCP_ACCESS_DAYS * 86400, refresh_token: refresh, scope: "mailvyo" });
}
async function oauthToken(request, env) {
  const b = await mcpForm(request);
  const bad = (error, d) => mcpJson({ error, error_description: d }, 400);
  if (b.grant_type === "authorization_code") {
    const id = await sha256(String(b.code || ""));
    const c = await env.DB.prepare("SELECT * FROM mcp_codes WHERE id = ?").bind(id).first();
    if (!c) return bad("invalid_grant", "Unknown or used code");
    await env.DB.prepare("DELETE FROM mcp_codes WHERE id = ?").bind(id).run();
    if (Date.parse(c.expires_at) < Date.now()) return bad("invalid_grant", "Code expired");
    if (b.client_id && b.client_id !== c.client_id) return bad("invalid_grant", "Wrong client");
    if (b.redirect_uri && b.redirect_uri !== c.redirect_uri) return bad("invalid_grant", "Wrong redirect_uri");
    if (!b.code_verifier || await mcpS256(String(b.code_verifier)) !== c.challenge) return bad("invalid_grant", "PKCE check failed");
    return mcpIssue(env, c.account_id, c.client_id);
  }
  if (b.grant_type === "refresh_token") {
    const id = await sha256(String(b.refresh_token || ""));
    const t = await env.DB.prepare("SELECT * FROM mcp_tokens WHERE id = ? AND kind = 'refresh'").bind(id).first();
    if (!t || Date.parse(t.expires_at) < Date.now()) return bad("invalid_grant", "Unknown or expired refresh token");
    if (b.client_id && b.client_id !== t.client_id) return bad("invalid_grant", "Wrong client");
    await env.DB.prepare("DELETE FROM mcp_tokens WHERE id = ?").bind(id).run();
    return mcpIssue(env, t.account_id, t.client_id);
  }
  return bad("unsupported_grant_type", "Use authorization_code or refresh_token");
}
async function oauthRegister(request, env) {
  const b = await request.json().catch(() => null);
  if (!b) return mcpJson({ error: "invalid_client_metadata", error_description: "Send JSON" }, 400);
  const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map(String).slice(0, 10) : [];
  if (!uris.length || !uris.every(mcpOkRedirect)) return mcpJson({ error: "invalid_redirect_uri", error_description: "redirect_uris must be https (or http on localhost)" }, 400);
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM mcp_clients WHERE created_at > ?").bind(new Date(Date.now() - 36e5).toISOString()).first();
  if (recent.n > 300) return mcpJson({ error: "temporarily_unavailable" }, 429);
  const id = "mvapp_" + randomId(18);
  const name = String(b.client_name || "Claude").slice(0, 80);
  const ts = now();
  await env.DB.prepare("INSERT INTO mcp_clients (id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)").bind(id, name, JSON.stringify(uris), ts).run();
  return mcpJson({ client_id: id, client_id_issued_at: Math.floor(Date.now() / 1e3), client_name: name, redirect_uris: uris, grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none" }, 201);
}
function oauthMeta(env, url) {
  const b = mcpBase(env, url);
  return mcpJson({ issuer: b, authorization_endpoint: b + "/oauth/authorize", token_endpoint: b + "/oauth/token", registration_endpoint: b + "/oauth/register", response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"], scopes_supported: ["mailvyo"] });
}
function resourceMeta(env, url) {
  const b = mcpBase(env, url);
  return mcpJson({ resource: b + "/mcp", authorization_servers: [b], scopes_supported: ["mailvyo"], bearer_methods_supported: ["header"], resource_name: "Mailvyo" });
}
var MCP_INSTRUCTIONS = `Mailvyo sends email for Shopify stores through the store owner's own Resend account. One account can have several stores; most tools take "store" (the store name or id from list_stores).
Writing emails: the html you save is the email body. Mailvyo wraps it in the store's layout and always adds the footer with the company, address and an unsubscribe link, plus click and open tracking. Use simple inline-styled HTML (tables, max 600px wide, web-safe fonts, absolute https image URLs). A complete <html> document is also fine.
Merge tags: {{first_name}} (falls back to "there"), {{store_name}}, {{shop_url}}, {{accent}} (brand color). Automation emails also get {{checkout_url}}, {{cart_rows}}, {{cart_total}} (abandoned checkout) and {{order_name}}, {{order_rows}} (post-purchase). {{unsubscribe_url}} places your own unsubscribe link.
Workflow: write the draft, run check_email, send a test to the user, then show them what it says. schedule_campaign emails real customers: only call it after the user has clearly said to send or schedule that campaign.`;
var MCP_STORE = { type: "string", description: "Store name or id from list_stores. Can be left out when the account has one store." };
var MCP_CID = { type: "integer", description: "Campaign id" };
var MCP_SID = { type: "integer", description: "Automation email id (from list_automations: flows[].steps[].id)" };
function mcpTool(name, title, description, props, required, ann) {
  return { name, title, description, inputSchema: { type: "object", properties: props, required: required || [], additionalProperties: false }, annotations: { title, ...(ann || {}) } };
}
var MCP_RO = { readOnlyHint: true, openWorldHint: false };
var MCP_TOOLS = [
  mcpTool("list_stores", "List stores", "The stores in this Mailvyo account, with their brand settings (from name, reply-to, accent color, site, address), whether Resend and Shopify are connected, and how many subscribed contacts each has.", {}, [], MCP_RO),
  mcpTool("get_overview", "Store overview", "A store's dashboard: sends, opens, clicks, revenue from email, setup steps still open and anything that needs attention.", { store: MCP_STORE }, [], MCP_RO),
  mcpTool("list_campaigns", "List campaigns", "Every campaign in a store with status (draft, scheduled, sending, sent, paused), schedule, results (sent, delivered, opened, clicked, bounced, unsubscribed) and attributed revenue, plus audience sizes.", { store: MCP_STORE }, [], MCP_RO),
  mcpTool("get_campaign", "Get campaign", "One campaign in full: subject, preview text, html, audience, list, stats and links.", { store: MCP_STORE, campaign_id: MCP_CID }, ["campaign_id"], MCP_RO),
  mcpTool("create_campaign", "Create campaign draft", "Create a new campaign draft. Nothing is sent. Give the subject, preview text and the html body. audience is 'subscribed' (everyone who said yes, the default) or 'engaged' (opened or clicked lately). list_id limits it to one list from list_lists. copy_of duplicates an existing campaign first.", {
    store: MCP_STORE,
    name: { type: "string", description: "Internal name, e.g. 'December gift guide'" },
    subject: { type: "string" },
    preheader: { type: "string", description: "Preview text shown after the subject in the inbox" },
    html: { type: "string", description: "Email body HTML (see the server instructions for merge tags)" },
    audience: { type: "string", enum: ["subscribed", "engaged"] },
    list_id: { type: ["integer", "null"] },
    copy_of: { type: "integer", description: "Campaign id to duplicate" }
  }, ["name"], { readOnlyHint: false, destructiveHint: false, openWorldHint: false }),
  mcpTool("update_campaign", "Edit campaign", "Change a draft or scheduled campaign. Only the fields you pass change. Campaigns that have started sending can't be edited.", {
    store: MCP_STORE, campaign_id: MCP_CID, name: { type: "string" }, subject: { type: "string" }, preheader: { type: "string" }, html: { type: "string" }, audience: { type: "string", enum: ["subscribed", "engaged"] }, list_id: { type: ["integer", "null"] }
  }, ["campaign_id"], { readOnlyHint: false, destructiveHint: false, openWorldHint: false }),
  mcpTool("delete_campaign", "Delete draft", "Delete a campaign that is still a draft.", { store: MCP_STORE, campaign_id: MCP_CID }, ["campaign_id"], { readOnlyHint: false, destructiveHint: true, openWorldHint: false }),
  mcpTool("check_email", "Inbox check", "Mailvyo's pre-send check for spam triggers, broken or risky links, missing alt text, size over Gmail's clipping limit, subject and preview text. Pass campaign_id, or subject + preheader + html to check a draft that isn't saved.", { store: MCP_STORE, campaign_id: MCP_CID, subject: { type: "string" }, preheader: { type: "string" }, html: { type: "string" } }, [], MCP_RO),
  mcpTool("send_test_campaign", "Send test", "Send one test copy of a saved campaign. Goes to the account owner's email unless 'to' is given. Merge tags use sample values.", { store: MCP_STORE, campaign_id: MCP_CID, to: { type: "string", description: "Email address; defaults to the account owner" } }, ["campaign_id"], { readOnlyHint: false, destructiveHint: false, openWorldHint: true }),
  mcpTool("schedule_campaign", "Schedule or send campaign", "Send a campaign to its audience now, or at 'at' (ISO time, within 90 days). This emails real customers. Only call it after the user has explicitly told you to send or schedule this campaign in this conversation, and set user_confirmed to true.", { store: MCP_STORE, campaign_id: MCP_CID, at: { type: "string", description: "ISO 8601 time; leave out to send now" }, user_confirmed: { type: "boolean", description: "true only if the user said to send/schedule it" } }, ["campaign_id", "user_confirmed"], { readOnlyHint: false, destructiveHint: true, openWorldHint: true }),
  mcpTool("campaign_action", "Pause, resume, unschedule or cancel", "unschedule a scheduled campaign (back to draft), pause or resume one that is sending, or cancel it.", { store: MCP_STORE, campaign_id: MCP_CID, action: { type: "string", enum: ["unschedule", "pause", "resume", "cancel"] } }, ["campaign_id", "action"], { readOnlyHint: false, destructiveHint: true, openWorldHint: false }),
  mcpTool("list_lists", "List lists", "The store's contact lists with how many subscribed contacts are in each.", { store: MCP_STORE }, [], MCP_RO),
  mcpTool("list_automations", "List automations", "The store's automations (welcome, abandoned checkout, post-purchase, winback and others): on or off, each email's wait, subject and results, people in the flow, and revenue over the last 'days' days.", { store: MCP_STORE, days: { type: "integer", description: "Window for results, default 30" } }, [], MCP_RO),
  mcpTool("get_automation_email", "Get automation email", "One automation email in full: subject, preview text, html, wait and whether it is on.", { store: MCP_STORE, email_id: MCP_SID }, ["email_id"], MCP_RO),
  mcpTool("update_automation_email", "Edit automation email", "Change one automation email. Only the fields you pass change. delay_hours is the wait before this email (after the trigger for the first email, after the previous email for the rest).", { store: MCP_STORE, email_id: MCP_SID, subject: { type: "string" }, preheader: { type: "string" }, html: { type: "string" }, delay_hours: { type: "number" }, enabled: { type: "boolean" } }, ["email_id"], { readOnlyHint: false, destructiveHint: false, openWorldHint: false }),
  mcpTool("send_test_automation_email", "Send test of automation email", "Send one test of an automation email filled with the store's latest real order or checkout (or sample data). Goes to the account owner unless 'to' is given.", { store: MCP_STORE, email_id: MCP_SID, to: { type: "string" } }, ["email_id"], { readOnlyHint: false, destructiveHint: false, openWorldHint: true }),
  mcpTool("get_engagement", "Engagement", "Who is opening and clicking: the most engaged people over the last 'days' days, with their company network where known.", { store: MCP_STORE, days: { type: "integer", description: "7 to 365, default 90" } }, [], MCP_RO),
  mcpTool("get_delivery_report", "Delivery report", "Sending setup (domain records, warmup) and inbox placement by provider (Gmail, Outlook, iCloud, Yahoo) with fixes.", { store: MCP_STORE }, [], MCP_RO),
  mcpTool("get_analytics", "Analytics", "Results for a date range: revenue from email (Shopify stores: orders within 5 days of a real click or open, or that came in through a Mailvyo link), split between campaigns and automations, by day; real clickers and booking-link clicks; each campaign's real readers, clickers and revenue; reader rate by mailbox provider; and how many people are ready for a personal follow-up. Dates are YYYY-MM-DD; the default is the last 30 days.", { store: MCP_STORE, from: { type: "string", description: "YYYY-MM-DD" }, to: { type: "string", description: "YYYY-MM-DD" } }, [], MCP_RO),
  mcpTool("get_activity", "Recent activity", "The latest sends, orders, checkouts, people leaving flows and the store's log.", { store: MCP_STORE }, [], MCP_RO)
];
async function mcpUnwrap(p) {
  const r = await p;
  let d = null;
  try {
    d = await r.json();
  } catch {
  }
  if (!r.ok || d && d.error) throw new Error(d && d.error || `Mailvyo returned ${r.status}`);
  return d;
}
async function mcpWs(env, acct, store) {
  const list = await rows(env.DB.prepare("SELECT * FROM workspaces WHERE account_id = ? ORDER BY created_at").bind(acct));
  if (!list.length) throw new Error("This account has no stores yet. Add one at mailvyo.com/app.");
  const names = list.map((w) => `${w.name} (${w.id})`).join(", ");
  if (store == null || String(store).trim() === "") {
    if (list.length === 1) return list[0];
    throw new Error("Say which store. This account has: " + names);
  }
  const s = String(store).trim().toLowerCase();
  const hit = list.find((w) => w.id.toLowerCase() === s) || list.find((w) => String(w.name || "").toLowerCase() === s);
  if (hit) return hit;
  const part = list.filter((w) => String(w.name || "").toLowerCase().includes(s) || s.includes(String(w.name || "").toLowerCase()));
  if (part.length === 1) return part[0];
  throw new Error(`No single store matches "${store}". This account has: ${names}`);
}
var mcpFakeUrl = (q) => new URL("https://mailvyo.local/?" + new URLSearchParams(q || {}).toString());
async function mcpRun(env, acct, name, a) {
  const ws = () => mcpWs(env, acct, a.store);
  const toAddr = async () => {
    if (a.to) return String(a.to);
    return (await env.DB.prepare("SELECT email FROM accounts WHERE id = ?").bind(acct).first()).email;
  };
  const need = (k) => {
    if (a[k] == null || a[k] === "") throw new Error(`${k} is required`);
    return +a[k];
  };
  switch (name) {
    case "list_stores": {
      const list = await rows(env.DB.prepare("SELECT * FROM workspaces WHERE account_id = ? ORDER BY created_at").bind(acct));
      const out = [];
      for (const w of list) {
        const pw = publicWs(w);
        out.push({ id: w.id, name: w.name, site: w.site, from_name: w.from_name, from_email: w.from_email, reply_to: w.reply_to, company: w.company, address: w.address, accent: w.accent || "#14233a", resend_connected: pw.has_resend, sending_domain: pw.sending_domain, shopify_connected: pw.shopify_connected, paused: w.paused || null, subscribed_contacts: await activeContacts(env, w), billing: billing(env, w).state });
      }
      return { stores: out };
    }
    case "get_overview":
      return mcpUnwrap(apiHome(env, await ws()));
    case "list_campaigns":
      return mcpUnwrap(apiCampaigns(env, await ws()));
    case "get_campaign":
      return mcpUnwrap(apiCampaign(env, await ws(), need("campaign_id")));
    case "create_campaign": {
      const w = await ws();
      const made = await mcpUnwrap(apiCreateCampaign(env, w, { name: a.name, copy_of: a.copy_of }));
      const patch = {};
      for (const k of ["name", "subject", "preheader", "html", "audience", "list_id"]) if (a[k] !== void 0) patch[k] = a[k];
      if (Object.keys(patch).length) {
        try {
          await mcpUnwrap(apiSaveCampaign(env, w, made.id, patch));
        } catch (e) {
          await apiDeleteCampaign(env, w, made.id);
          throw e;
        }
      }
      await log(env, w.id, "claude_edit", null, "Claude created campaign " + (a.name || made.id));
      return { ok: true, campaign_id: made.id, status: "draft", edit_in_app: `${env.PUBLIC_BASE || ""}/app/campaigns/${made.id}` };
    }
    case "update_campaign": {
      const w = await ws();
      const patch = {};
      for (const k of ["name", "subject", "preheader", "html", "audience", "list_id"]) if (a[k] !== void 0) patch[k] = a[k];
      await mcpUnwrap(apiSaveCampaign(env, w, need("campaign_id"), patch));
      return { ok: true, campaign_id: +a.campaign_id };
    }
    case "delete_campaign":
      return mcpUnwrap(apiDeleteCampaign(env, await ws(), need("campaign_id")));
    case "check_email": {
      const body = a.campaign_id && !a.html ? { campaign_id: a.campaign_id } : { subject: a.subject || "", preheader: a.preheader || "", html: a.html || "" };
      return mcpUnwrap(apiDeliveryScan(env, await ws(), body));
    }
    case "send_test_campaign":
      return mcpUnwrap(apiTestCampaign(env, await ws(), need("campaign_id"), { to: await toAddr() }));
    case "schedule_campaign": {
      if (a.user_confirmed !== true) throw new Error("Not sent. Ask the user to confirm they want this campaign sent to customers, then call again with user_confirmed true.");
      const w = await ws();
      const r = await mcpUnwrap(apiScheduleCampaign(env, w, need("campaign_id"), { at: a.at }));
      await log(env, w.id, "claude_edit", null, `Claude scheduled campaign ${a.campaign_id}`);
      return r;
    }
    case "campaign_action":
      if (!["unschedule", "pause", "resume", "cancel"].includes(a.action)) throw new Error("action must be unschedule, pause, resume or cancel");
      return mcpUnwrap(apiCampaignAction(env, await ws(), need("campaign_id"), a.action));
    case "list_lists":
      return mcpUnwrap(apiLists(env, await ws()));
    case "list_automations":
      return mcpUnwrap(apiFlows(env, await ws(), mcpFakeUrl({ days: a.days || 30 })));
    case "get_automation_email":
      return mcpUnwrap(apiStep(env, await ws(), need("email_id")));
    case "update_automation_email": {
      const w = await ws();
      const id = need("email_id");
      const s = await ownStep(env, w, id);
      if (!s) throw new Error("Unknown automation email");
      const body = { subject: a.subject !== void 0 ? a.subject : s.subject, preheader: a.preheader !== void 0 ? a.preheader : s.preheader, html: a.html !== void 0 ? a.html : s.html, delay_hours: a.delay_hours !== void 0 ? a.delay_hours : s.delay_hours, enabled: a.enabled !== void 0 ? !!a.enabled : !!s.enabled };
      await mcpUnwrap(apiSaveStep(env, w, id, body));
      await log(env, w.id, "claude_edit", null, `Claude edited "${s.flow_name}" email ${s.pos + 1}`);
      return { ok: true, email_id: id };
    }
    case "send_test_automation_email":
      return mcpUnwrap(apiTestStep(env, await ws(), need("email_id"), { to: await toAddr() }));
    case "get_engagement":
      return mcpUnwrap(apiEngagement(env, await ws(), mcpFakeUrl({ days: a.days || 90 })));
    case "get_delivery_report": {
      const w = await ws();
      return { setup: await mcpUnwrap(apiDeliverySetup(env, w)), inbox: await mcpUnwrap(apiDeliveryInbox(env, w, mcpFakeUrl({}))) };
    }
    case "get_analytics": {
      const q = {};
      if (a.from) q.from = a.from;
      if (a.to) q.to = a.to;
      return mcpUnwrap(apiAnalytics(env, await ws(), mcpFakeUrl(q)));
    }
    case "get_activity": {
      const w = await ws();
      const sends = await rows(env.DB.prepare(`SELECT s.kind, s.email, s.status, s.test, s.sent_at, s.h_open_at, s.h_click_at, s.bounced_at, s.unsub_at, COALESCE(f.name, c.name) AS what FROM sends s LEFT JOIN flows f ON f.id = s.flow_id LEFT JOIN campaigns c ON c.id = s.campaign_id WHERE s.ws = ? ORDER BY s.id DESC LIMIT 40`).bind(w.id));
      const events = await rows(env.DB.prepare("SELECT e.type, e.at, e.amount, e.cancelled, c.email FROM events e LEFT JOIN contacts c ON c.id = e.contact_id WHERE e.ws = ? AND e.type != 'winback' ORDER BY e.at DESC LIMIT 30").bind(w.id));
      return { sends, events, log: await listLog(env, w) };
    }
  }
  throw new Error("Unknown tool " + name);
}
async function mcpAuth(request, env) {
  const m = (request.headers.get("authorization") || "").match(/^Bearer\s+(\S+)$/i);
  if (!m) return null;
  const t = await env.DB.prepare("SELECT * FROM mcp_tokens WHERE id = ? AND kind = 'access'").bind(await sha256(m[1])).first();
  if (!t || Date.parse(t.expires_at) < Date.now()) return null;
  if (!t.last_used || Date.now() - Date.parse(t.last_used) > 36e5) await env.DB.prepare("UPDATE mcp_tokens SET last_used = ? WHERE id = ?").bind(now(), t.id).run();
  return t;
}
var MCP_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
async function mcpOne(env, tok, msg) {
  const id = msg && msg.id;
  const isNote = !msg || msg.id === void 0 || msg.id === null;
  const ok = (result) => ({ jsonrpc: "2.0", id, result });
  const err = (code, message) => ({ jsonrpc: "2.0", id: id === void 0 ? null : id, error: { code, message } });
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return isNote ? null : err(-32600, "Invalid request");
  const p = msg.params || {};
  switch (msg.method) {
    case "initialize":
      return ok({ protocolVersion: MCP_VERSIONS.includes(p.protocolVersion) ? p.protocolVersion : MCP_VERSIONS[1], capabilities: { tools: { listChanged: false } }, serverInfo: { name: "Mailvyo", title: "Mailvyo", version: "1.0.0", websiteUrl: "https://mailvyo.com" }, instructions: MCP_INSTRUCTIONS });
    case "ping":
      return ok({});
    case "tools/list":
      return ok({ tools: MCP_TOOLS });
    case "tools/call": {
      if (!MCP_TOOLS.some((t) => t.name === p.name)) return err(-32602, "Unknown tool: " + p.name);
      try {
        const out = await mcpRun(env, tok.account_id, p.name, p.arguments || {});
        let text = JSON.stringify(out, null, 1);
        if (text.length > 9e4) text = text.slice(0, 9e4) + "\n… (cut off, ask for less)";
        return ok({ content: [{ type: "text", text }] });
      } catch (e) {
        return ok({ content: [{ type: "text", text: String(e && e.message || e) }], isError: true });
      }
    }
    case "resources/list":
      return ok({ resources: [] });
    case "prompts/list":
      return ok({ prompts: [] });
  }
  if (isNote) return null;
  return err(-32601, "Method not found: " + msg.method);
}
async function mcpHttp(request, env, url) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: MCP_CORS });
  const tok = await mcpAuth(request, env);
  if (!tok) return mcpJson({ error: "invalid_token", error_description: "Connect Mailvyo in Claude to get a token" }, 401, { "www-authenticate": `Bearer realm="mailvyo", resource_metadata="${mcpBase(env, url)}/.well-known/oauth-protected-resource"` });
  if (request.method === "GET") return mcpJson({ error: "This server does not stream. POST JSON-RPC here." }, 405, { allow: "POST" });
  if (request.method === "DELETE") return new Response(null, { status: 204, headers: MCP_CORS });
  if (request.method !== "POST") return mcpJson({ error: "Method not allowed" }, 405);
  let msg;
  try {
    msg = await request.json();
  } catch {
    return mcpJson({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  if (Array.isArray(msg)) {
    const outs = (await Promise.all(msg.map((m) => mcpOne(env, tok, m)))).filter(Boolean);
    return outs.length ? mcpJson(outs) : new Response(null, { status: 202, headers: MCP_CORS });
  }
  const out = await mcpOne(env, tok, msg);
  return out ? mcpJson(out) : new Response(null, { status: 202, headers: MCP_CORS });
}
async function routeMcp(request, env, url) {
  const path = url.pathname.replace(/\/$/, "") || "/";
  const m = request.method;
  if (!["/mcp", "/oauth/authorize", "/oauth/token", "/oauth/register"].includes(path) && !path.startsWith("/.well-known/oauth-")) return null;
  if (m === "OPTIONS") return new Response(null, { status: 204, headers: MCP_CORS });
  await mcpEnsure(env);
  if (path.startsWith("/.well-known/oauth-protected-resource")) return resourceMeta(env, url);
  if (path.startsWith("/.well-known/oauth-authorization-server")) return oauthMeta(env, url);
  if (path === "/mcp") return mcpHttp(request, env, url);
  if (path === "/oauth/authorize" && (m === "GET" || m === "POST")) return oauthAuthorize(request, env, url);
  if (path === "/oauth/token" && m === "POST") return oauthToken(request, env);
  if (path === "/oauth/register" && m === "POST") return oauthRegister(request, env);
  return mcpJson({ error: "Not found" }, 404);
}
var src_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const seg = path.split("/").filter(Boolean);
    if (url.hostname.startsWith("www.")) return Response.redirect(`https://${url.hostname.slice(4)}${path}${url.search}`, 301);
    try {
      await ensure(env);
      env = await withPlatform(env);
      env = await prepEnv(env, url);
      if (seg[0] === "o" && seg[1]) return open(seg[1].replace(/\.gif$/, ""), env, ctx, request);
      if (seg[0] === "c" && seg[1] && seg[2]) return click(seg[1], seg[2], env, ctx, request);
      if (seg[0] === "u" && seg[1]) return unsubscribe(seg[1], request, env);
      if (seg[0] === "hook" && seg[1] && request.method === "POST") return hook(seg[1], request, env);
      if (path === "/stripe/hook" && request.method === "POST") return stripeHook(request, env);
      // Unsubscribes for emails a store sent from an older sending tool before it moved to Mailvyo. Needs MV_SYNC_KEY and OLD_UNSUB_WS (JSON: store code to workspace id).
      if (path === "/internal/old-unsub" && request.method === "POST") {
        if (!env.MV_SYNC_KEY || request.headers.get("x-mv-sync") !== env.MV_SYNC_KEY) return json({ error: "Not found" }, 404);
        const b = await readBody(request);
        let oldWs = {};
        try { oldWs = JSON.parse(env.OLD_UNSUB_WS || "{}"); } catch {}
        const wsId = oldWs[b.store];
        const email = String(b.email || "").trim().toLowerCase();
        if (!wsId || !email) return json({ error: "bad request" }, 400);
        const c = await env.DB.prepare("SELECT id, status FROM contacts WHERE ws = ? AND email = ?").bind(wsId, email).first();
        if (!c) return json({ ok: true, unknown: true });
        const ts = now();
        await env.DB.batch([
          env.DB.prepare("UPDATE contacts SET status = 'unsubscribed', consent = 'unsubscribed', reason = 'unsubscribe link (old tool)', updated_at = ?1 WHERE id = ?2 AND status = 'active'").bind(ts, c.id),
          env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed', updated_at = ?1 WHERE contact_id = ?2 AND status = 'active'").bind(ts, c.id),
        ]);
        if (c.status === "active") await log(env, wsId, "unsubscribed", email, "from an email sent before the move");
        return json({ ok: true });
      }
      if (path === "/t/v" && request.method === "POST") return visitBeacon(request, env);
      if (path === "/buy" && request.method === "GET") { trackVisit(env, ctx, request, url, "/buy", null); return buyStart(env, url); }
      if (path === "/welcome" && (request.method === "GET" || request.method === "POST")) return welcome(request, env, url);
      const mcpRes = await routeMcp(request, env, url);
      if (mcpRes) return mcpRes;
      if (seg[0] === "api") return routeApi(request, env, url, seg);
      if (seg[0] === "admin") return routeAdmin(request, env, seg);
      if (path === "/join" && request.method === "POST") return join(request, env);
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Not found" }, 404);
      if (path === "/health") return json({ ok: true, version: "1.1.0" });
      const home = env.PUBLIC_BASE ? new URL(env.PUBLIC_BASE).hostname : null;
      if (home && url.hostname !== home && !url.hostname.endsWith(".workers.dev")) {
        const w = await env.DB.prepare("SELECT site FROM workspaces WHERE track_domain = ? AND site IS NOT NULL ORDER BY created_at LIMIT 1").bind(url.hostname.toLowerCase()).first();
        return Response.redirect(w && /^https?:\/\//.test(w.site) ? w.site : env.PUBLIC_BASE, 302);
      }
      if (path === "/og.jpg" && env.ASSETS_KV) {
        const og = await env.ASSETS_KV.get("og.jpg", "arrayBuffer");
        if (og) return new Response(og, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=86400" } });
      }
      if (path === "/hero.webp") return new Response(hero_default, { headers: { "content-type": "image/webp", "cache-control": "public, max-age=604800" } });
      if (path === "/icon-180.png" || path === "/apple-touch-icon.png") return new Response(icon_180_default, { headers: { "content-type": "image/png", "cache-control": "public, max-age=604800" } });
      if (path === "/icon.svg" || path === "/favicon.ico") return new Response(ICON_SVG, { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=604800" } });
      if (path === "/manifest.webmanifest") return new Response(MANIFEST, { headers: { "content-type": "application/manifest+json" } });
      if (path === "/robots.txt") return new Response("User-agent: *\nDisallow: /app\nDisallow: /api\n", { headers: { "content-type": "text/plain" } });
      const session = ["login", "signup", "reset", "app"].includes(seg[0]) || path === "/" ? await getSession(request, env) : null;
      if (path === "/" && selfHosted(env)) {
        if (session) return Response.redirect(url.origin + "/app", 302);
        const anyone = await env.DB.prepare("SELECT id FROM accounts LIMIT 1").first();
        return Response.redirect(url.origin + (anyone ? "/login" : "/signup"), 302);
      }
      if (path === "/") {
        // the homepage is kept in ASSETS_KV ("site.html") so it can change without a full deploy; the built-in copy is the fallback
        const kvSite = env.ASSETS_KV ? await env.ASSETS_KV.get("site.html", { cacheTtl: 300 }).catch(() => null) : null;
        return html(pageWith(kvSite || site_default, env, { signedIn: !!session, vid: trackVisit(env, ctx, request, url, "/", session) }), 200, { "cache-control": "no-store" });
      }
      if (["/login", "/signup", "/reset", "/forgot"].includes(path)) {
        if (session && path !== "/reset") return Response.redirect(url.origin + "/app", 302);
        return html(pageWith(auth_default, env, { mode: path.slice(1), vid: trackVisit(env, ctx, request, url, path, session) }));
      }
      if (seg[0] === "app") {
        if (!session) return Response.redirect(url.origin + "/login?next=" + encodeURIComponent(path), 302);
        return html(pageWith(app_default, env));
      }
      return html(`<!doctype html><meta charset="utf-8"><title>Not found</title><body style="font-family:sans-serif;background:#f6f1e7;color:#14233a;padding:60px"><h1>Page not found</h1><p><a href="/">Mailvyo home</a></p>`, 404);
    } catch (e) {
      console.error(e && e.stack ? e.stack : e);
      return json({ error: "Something went wrong on our side. Try again." }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(tick(env).catch((e) => console.error("tick failed", e && e.stack ? e.stack : e)));
  }
};
export {
  src_default as default,
  tick
};
