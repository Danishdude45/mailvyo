/* Self-host setup, so a one-click "Deploy to Cloudflare" copy works with no terminal:
 * - ENC_KEY: any string works. If it is not 32 bytes of base64 it is hashed into a key.
 *   If it is left empty, a random key is made once and kept in the database.
 * - PUBLIC_BASE: if it is not set, the first public address the Worker is opened on is kept
 *   and used for tracking, unsubscribe and webhook links (the cron has no request to read it from).
 * Only runs when SELF_HOSTED=1. */
import { selfHosted } from "./db.js";
import { b64ToBytes, bytesToB64 } from "./util.js";

const cache = {};

async function meta(env, k) {
  const r = await env.DB.prepare("SELECT v FROM meta WHERE k = ?").bind(k).first();
  return r ? r.v : null;
}
async function keep(env, k, v) {
  await env.DB.prepare("INSERT OR IGNORE INTO meta (k, v) VALUES (?, ?)").bind(k, v).run();
  return meta(env, k);
}
function is32(b64) {
  try { return b64ToBytes(b64).length === 32; } catch { return false; }
}
const local = (host) => host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost");

export async function prepEnv(env, url) {
  if (!selfHosted(env)) return env;
  if (!cache.key) {
    const given = String(env.ENC_KEY || "").trim();
    if (given && is32(given)) cache.key = given;
    else if (given) cache.key = bytesToB64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(given))));
    else cache.key = (await meta(env, "enc_key")) || (await keep(env, "enc_key", bytesToB64(crypto.getRandomValues(new Uint8Array(32)))));
  }
  let origin = env.PUBLIC_BASE || cache.origin || null;
  if (!origin) {
    origin = await meta(env, "origin");
    if (!origin && url && url.protocol === "https:" && !local(url.hostname)) origin = await keep(env, "origin", url.origin);
    if (origin) cache.origin = origin;
  }
  const out = Object.create(env);
  out.ENC_KEY = cache.key;
  if (origin) out.PUBLIC_BASE = origin;
  return out;
}
