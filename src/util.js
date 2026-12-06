/* Shared helpers: responses, escaping, crypto (sealing secrets, signed tokens, passwords), Resend calls. */

export const EMAIL_RE = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[a-z0-9-]{2,}$/i;
export const now = () => new Date().toISOString();
export const GIF = Uint8Array.from(atob("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"), (c) => c.charCodeAt(0));

// Scanner filter: opens and clicks from email security systems are kept but not counted as people.
export const FAST_SECS = 60, DUAL_SECS = 1800;
export const BOT_UA = /bot\b|bot\/|crawl|spider|scan|preview|headless|python|curl|wget|java\/|go-http|okhttp|axios|node-fetch|httpclient|libwww/i;
export const SECURITY_ORG = /proofpoint|mimecast|amazon|aws|barracuda|forcepoint/i;
export const DUAL_ORG = /microsoft|google/i;
export const SCANNER_ORG = /palo alto|zscaler/i;
export const APPLE_RELAY_ORG = /fastly|akamai|cloudflare|^apple/i;

export function json(obj, status = 200, headers) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...(headers || {}) } });
}
export function html(body, status = 200, headers) {
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "referrer-policy": "same-origin", ...(headers || {}) } });
}
export function esc(s = "") {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
export function base(env) {
  return (env.PUBLIC_BASE || "https://mailvyo.com").replace(/\/$/, "");
}
export function b64ToBytes(b64) {
  const bin = atob(b64);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
export function bytesToB64(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}
export const b64url = (u) => bytesToB64(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const hex = (u) => [...new Uint8Array(u)].map((b) => b.toString(16).padStart(2, "0")).join("");
export function randomId(bytes = 16) {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}
export async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}
export function safeEqual(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/* ENC_KEY (32 random bytes, base64) seals customer secrets and signs tracking links. */
const keys = {};
async function hmacKey(env) {
  if (!keys.h) keys.h = await crypto.subtle.importKey("raw", b64ToBytes(env.ENC_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return keys.h;
}
async function aesKey(env) {
  if (!keys.a) keys.a = await crypto.subtle.importKey("raw", b64ToBytes(env.ENC_KEY), "AES-GCM", false, ["encrypt", "decrypt"]);
  return keys.a;
}
export async function seal(env, text) {
  if (text == null || text === "") return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return bytesToB64(out);
}
export async function unseal(env, b64) {
  if (!b64) return null;
  try {
    const raw = b64ToBytes(b64);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, await aesKey(env), raw.slice(12));
    return new TextDecoder().decode(pt);
  } catch { return null; }
}
export async function sign(env, text, len = 12) {
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), new TextEncoder().encode(text));
  return b64url(new Uint8Array(sig).slice(0, len));
}
/** Tracking token for one send: <sendId>.<signature> */
export async function makeToken(env, sendId) {
  return `${sendId}.${await sign(env, "s:" + sendId)}`;
}
export async function readToken(env, token) {
  const p = String(token || "").split(".");
  if (p.length !== 2) return null;
  const id = parseInt(p[0], 10);
  if (!id || String(id) !== p[0]) return null;
  return safeEqual(await makeToken(env, id), token) ? id : null;
}

/* Passwords: PBKDF2-SHA256, 100,000 rounds (the most Workers allow). */
export async function hashPassword(password, saltB64) {
  const salt = saltB64 ? b64ToBytes(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, k, 256);
  return { hash: bytesToB64(new Uint8Array(bits)), salt: bytesToB64(salt) };
}

export async function log(env, ws, type, email, detail) {
  try {
    await env.DB.prepare("INSERT INTO log (ws, ts, type, email, detail) VALUES (?, ?, ?, ?, ?)")
      .bind(ws || null, now(), type, email || null, detail ? String(detail).slice(0, 500) : null).run();
  } catch (e) { console.error("log failed", e); }
}

export function fromLine(name, email) {
  const n = String(name || "").replace(/["<>]/g, "").trim();
  return n ? `${n} <${email}>` : email;
}
export function firstName(name) {
  const n = String(name || "").trim().split(/\s+/)[0] || "";
  if (/^[A-Z][a-z'-]+$/.test(n)) return n;
  if (/^[A-Z][A-Z'-]+$/.test(n) || /^[a-z][a-z'-]+$/.test(n)) return n.charAt(0).toUpperCase() + n.slice(1).toLowerCase();
  return "";
}
export function money(n, cur) {
  const v = Number(n || 0);
  return (cur && cur !== "USD" ? cur + " " : "$") + v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

/* Resend: always with the workspace's own key. */
export async function resend(env, key, method, path, body, extraHeaders) {
  const root = (env.RESEND_BASE || "https://api.resend.com").replace(/\/$/, "");
  let r;
  try {
    r = await fetch(root + path, {
      method,
      headers: { authorization: `Bearer ${key}`, "content-type": "application/json", "user-agent": "Mailvyo/1.0", ...(extraHeaders || {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    return { ok: false, status: 0, data: { message: "Could not reach Resend: " + (e.message || e) } };
  }
  let data = null;
  const text = await r.text();
  try { data = text ? JSON.parse(text) : null; } catch { data = { message: text.slice(0, 300) }; }
  return { ok: r.ok, status: r.status, data, retryAfter: r.headers.get("retry-after") };
}
export const resendErr = (r) => (r.data && (r.data.message || r.data.error || r.data.name)) || `Resend returned ${r.status}`;

/** Links to track, in order of first appearance. */
export function extractLinks(h) {
  const urls = [];
  const seen = new Set();
  const re = /href\s*=\s*(["'])(https?:\/\/[^"']+)\1/gi;
  let m;
  while ((m = re.exec(h))) {
    const u = m[2].replace(/&amp;/g, "&");
    if (!seen.has(u)) { seen.add(u); urls.push(u); }
  }
  return urls;
}
/** Plain-text version of an email. */
export function toText(h) {
  let t = String(h).replace(/<(head|style|title|script)\b[\s\S]*?<\/\1>/gi, "").replace(/<div[^>]*display:\s*none[^>]*>[\s\S]*?<\/div>/gi, "");
  t = t.replace(/<a\b[^>]*href\s*=\s*(["'])([^"']+)\1[^>]*>([\s\S]*?)<\/a>/gi, (a, q, u, inner) => { const l = inner.replace(/<[^>]+>/g, "").trim(); return l && l !== u ? `${l} (${u})` : u; });
  t = t.replace(/<br\s*\/?>/gi, "\n").replace(/<li[^>]*>/gi, "- ").replace(/<\/(p|div|tr|table|li|ul|ol|h\d)>/gi, "\n").replace(/<td[^>]*>/gi, " ").replace(/<img[^>]*>/gi, "").replace(/<[^>]+>/g, "");
  t = t.replace(/&middot;/g, "·").replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
  return t.split("\n").map((l) => l.replace(/\s+/g, " ").trim()).join("\n").replace(/\n{3,}/g, "\n\n").trim();
}
/** Is this open or click from a person, or from a mail scanner? */
export function isHuman(kind, request, sentAt, at) {
  const ua = request.headers.get("user-agent") || "";
  const org = (request.cf && request.cf.asOrganization) || "";
  const secs = sentAt ? (at - Date.parse(sentAt)) / 1000 : null;
  if (!ua || BOT_UA.test(ua)) return false;
  if (org && (SCANNER_ORG.test(org) || SECURITY_ORG.test(org))) return false;
  if (kind === "open" && org && APPLE_RELAY_ORG.test(org)) return false;
  if (kind === "click" && org && DUAL_ORG.test(org) && secs !== null && secs < DUAL_SECS) return false;
  if (secs !== null && secs < FAST_SECS) return false;
  return true;
}
export async function readBody(request) {
  const t = await request.text();
  if (!t) return {};
  try { return JSON.parse(t); } catch { return {}; }
}
export const dayStart = () => new Date().toISOString().slice(0, 10) + "T00:00:00.000Z";
export const rows = async (stmt) => (await stmt.all()).results || [];
