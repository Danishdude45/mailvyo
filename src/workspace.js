/* A workspace = one store or brand: its sender details, its own Resend key, its Shopify store, its people. */
import { EMAIL_RE, json, now, randomId, seal, unseal, resend, resendErr, base, log, rows } from "./util.js";
import { defaultFlows } from "./templates.js";

export const SHOPIFY_API = "2026-01";
const TRIAL_DAYS = 14;

export async function createWorkspace(env, accountId, p) {
  const id = "w" + randomId(9).replace(/[-_]/g, "x").slice(0, 11).toLowerCase();
  const ts = now();
  let site = String(p.site || "").trim();
  if (site && !/^https?:\/\//i.test(site)) site = "https://" + site;
  await env.DB.prepare(`INSERT INTO workspaces (id, account_id, name, site, from_name, reply_to, company, plan, trial_ends, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'trial', ?, ?)`)
    .bind(id, accountId, p.name, site || null, p.from_name || p.name, p.reply_to || null, p.name, new Date(Date.now() + TRIAL_DAYS * 864e5).toISOString(), ts).run();
  for (const f of defaultFlows()) {
    const r = await env.DB.prepare("INSERT INTO flows (ws, kind, name, enabled, needs_consent, created_at) VALUES (?, ?, ?, 0, ?, ?)").bind(id, f.kind, f.name, f.needs_consent, ts).run();
    const fid = r.meta.last_row_id;
    await env.DB.batch(f.steps.map((s, i) => env.DB.prepare("INSERT INTO steps (flow_id, pos, delay_hours, subject, preheader, html, enabled, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)").bind(fid, i, s.delay, s.subject, s.preheader, s.html, ts)));
  }
  return { id };
}

export const loadWs = (env, id) => env.DB.prepare("SELECT * FROM workspaces WHERE id = ?").bind(id).first();

/** The workspace as the browser may see it: no secrets. */
export function publicWs(ws) {
  const out = { ...ws };
  for (const k of ["resend_key", "hook_secret", "shop_secret", "shop_token", "shop_client_id", "orders_cursor", "customers_cursor", "stripe_customer", "stripe_sub"]) delete out[k];
  out.has_resend = !!ws.resend_key;
  out.has_hook = !!ws.hook_secret;
  out.shopify_connected = !!(ws.shop_domain && (ws.shop_secret || ws.shop_token));
  out.domain_records = ws.domain_records ? JSON.parse(ws.domain_records) : null;
  out.sending_domain = String(ws.from_email || "").split("@")[1] || null;
  out.subscribed = !!ws.stripe_sub;
  return out;
}

export async function saveBrand(env, ws, body) {
  const f = {};
  for (const k of ["name", "site", "from_name", "from_email", "reply_to", "company", "address", "accent"]) if (body[k] !== undefined) f[k] = String(body[k] == null ? "" : body[k]).trim().slice(0, 300);
  if (f.name !== undefined && !f.name) return json({ error: "The store name can't be empty." }, 400);
  if (f.site) { if (!/^https?:\/\//i.test(f.site)) f.site = "https://" + f.site; try { new URL(f.site); } catch { return json({ error: "The store web address doesn't look right." }, 400); } }
  if (f.from_email !== undefined) { f.from_email = f.from_email.toLowerCase(); if (!EMAIL_RE.test(f.from_email)) return json({ error: "The From address is not a valid email." }, 400); }
  if (f.reply_to && !EMAIL_RE.test(f.reply_to)) return json({ error: "The reply-to address is not a valid email." }, 400);
  if (f.accent !== undefined && !/^#[0-9a-f]{6}$/i.test(f.accent)) return json({ error: "The color must look like #1f4e8c." }, 400);
  if (body.daily_max !== undefined) f.daily_max = Math.max(10, Math.min(50000, parseInt(body.daily_max, 10) || 500));
  const keys = Object.keys(f);
  if (!keys.length) return json({ ok: true });
  const domainChanged = f.from_email !== undefined && f.from_email.split("@")[1] !== String(ws.from_email || "").split("@")[1];
  await env.DB.prepare(`UPDATE workspaces SET ${keys.map((k) => k + " = ?").join(", ")}${domainChanged ? ", domain_status = NULL, domain_records = NULL, domain_checked = NULL" : ""} WHERE id = ?`).bind(...keys.map((k) => f[k]), ws.id).run();
  if (domainChanged && ws.resend_key) {
    const fresh = await loadWs(env, ws.id);
    const d = await checkDomain(env, fresh);
    return json({ ok: true, domain: d });
  }
  return json({ ok: true });
}

/* ------------------------------- Resend ------------------------------- */
const HOOK_EVENTS = ["email.delivered", "email.bounced", "email.complained", "email.failed", "email.suppressed", "email.delivery_delayed"];
const HOOK_EVENTS_MIN = ["email.delivered", "email.bounced", "email.complained"];

/** Saves the customer's Resend key after checking it can manage domains, and registers Mailvyo's webhook in their account. */
export async function connectResend(env, ws, body) {
  const key = String(body.key || "").trim();
  if (!/^re_[A-Za-z0-9_]{10,}$/.test(key)) return json({ error: "That doesn't look like a Resend API key. It starts with re_." }, 400);
  const test = await resend(env, key, "GET", "/domains");
  if (!test.ok) {
    if (test.status === 401 && /restricted|permission|sending/i.test(resendErr(test))) return json({ error: "This key can only send. In Resend, create a key with Full access so Mailvyo can check your domain and add its webhook." }, 400);
    return json({ error: "Resend didn't accept this key: " + resendErr(test) }, 400);
  }
  const sealed = await seal(env, key);
  await env.DB.prepare("UPDATE workspaces SET resend_key = ?, resend_ok = 1, resend_note = NULL WHERE id = ?").bind(sealed, ws.id).run();
  // webhook: remove ours from the old setup if the key belongs to the same account, then add a fresh one
  if (ws.hook_id) await resend(env, key, "DELETE", `/webhooks/${ws.hook_id}`);
  const endpoint = `${base(env)}/hook/${ws.id}`;
  let hook = await resend(env, key, "POST", "/webhooks", { endpoint, events: HOOK_EVENTS });
  if (!hook.ok && hook.status === 422) hook = await resend(env, key, "POST", "/webhooks", { endpoint, events: HOOK_EVENTS_MIN });
  let hookNote = null;
  if (hook.ok && hook.data && hook.data.signing_secret) {
    await env.DB.prepare("UPDATE workspaces SET hook_id = ?, hook_secret = ? WHERE id = ?").bind(hook.data.id || null, await seal(env, hook.data.signing_secret), ws.id).run();
  } else {
    hookNote = "Mailvyo couldn't add its webhook to your Resend account (" + resendErr(hook) + "). Bounces and spam complaints won't be tracked until you add it by hand.";
    await env.DB.prepare("UPDATE workspaces SET resend_note = ? WHERE id = ?").bind(hookNote, ws.id).run();
  }
  await log(env, ws.id, "resend_connected", null, hookNote);
  const fresh = await loadWs(env, ws.id);
  const domain = fresh.from_email ? await checkDomain(env, fresh) : null;
  return json({ ok: true, hook: !hookNote, hook_note: hookNote, domain });
}

/** Saves a webhook signing secret pasted by hand (when the automatic setup failed). */
export async function saveHookSecret(env, ws, body) {
  const s = String(body.secret || "").trim();
  if (!/^whsec_[A-Za-z0-9+/=]{10,}$/.test(s)) return json({ error: "The signing secret starts with whsec_." }, 400);
  await env.DB.prepare("UPDATE workspaces SET hook_secret = ?, resend_note = NULL WHERE id = ?").bind(await seal(env, s), ws.id).run();
  return json({ ok: true });
}

export async function wsKey(env, ws) {
  return unseal(env, ws.resend_key);
}

/** Adds the sending domain to the customer's Resend if needed, asks Resend to verify it, stores the DNS records. */
export async function checkDomain(env, ws) {
  const key = await wsKey(env, ws);
  if (!key) return { error: "Connect Resend first." };
  if (!ws.from_email) return { error: "Set the From address first." };
  const name = String(ws.from_email).split("@")[1].toLowerCase();
  const fail = async (msg) => { await env.DB.prepare("UPDATE workspaces SET domain_status = ?, domain_checked = ? WHERE id = ?").bind("error: " + String(msg).slice(0, 200), now(), ws.id).run(); return { error: msg }; };
  const list = await resend(env, key, "GET", "/domains");
  if (!list.ok) return fail("Resend: " + resendErr(list));
  let dom = ((list.data && list.data.data) || []).find((d) => String(d.name).toLowerCase() === name);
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

/* ------------------------------- Shopify ------------------------------- */
const tokens = {}; // per isolate: ws id -> { token, exp }

function cleanShop(s) {
  let d = String(s || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (d && !d.includes(".")) d += ".myshopify.com";
  return /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(d) ? d : null;
}

async function adminToken(env, ws, fresh) {
  if (ws.shop_token && !ws.shop_secret) return unseal(env, ws.shop_token); // a permanent Admin API token
  const c = tokens[ws.id];
  if (!fresh && c && c.exp > Date.now() + 60000) return c.token;
  const id = await unseal(env, ws.shop_client_id);
  const secret = await unseal(env, ws.shop_secret);
  if (!id || !secret) throw Object.assign(new Error("Shopify is not connected."), { access: true });
  const r = await fetch(`https://${ws.shop_domain}/admin/oauth/access_token`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: id, client_secret: secret, grant_type: "client_credentials" }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) {
    const msg = d.error_description || d.error || d.errors || `status ${r.status}`;
    throw Object.assign(new Error("Shopify would not give an access token: " + String(typeof msg === "string" ? msg : JSON.stringify(msg)).slice(0, 200) + ". Check the client ID and secret, and that the app is installed on this store."), { access: true });
  }
  tokens[ws.id] = { token: d.access_token, exp: Date.now() + Math.max(60, (d.expires_in || 86400) - 300) * 1000 };
  return d.access_token;
}

export async function shopGql(env, ws, query, variables) {
  const token = await adminToken(env, ws);
  const r = await fetch(`https://${ws.shop_domain}/admin/api/${SHOPIFY_API}/graphql.json`, {
    method: "POST", headers: { "X-Shopify-Access-Token": token, "content-type": "application/json" },
    body: JSON.stringify({ query, variables: variables || {} }),
  });
  if (r.status === 401) { delete tokens[ws.id]; throw Object.assign(new Error("Shopify said the access token is not valid."), { access: true }); }
  const d = await r.json().catch(() => ({}));
  const errs = d.errors ? (Array.isArray(d.errors) ? d.errors.map((e) => e.message || String(e)).join("; ") : String(d.errors)) : "";
  if (errs) throw Object.assign(new Error(errs.slice(0, 400)), { access: /access denied|scope|permission/i.test(errs) });
  if (!d.data) throw new Error("Shopify answered " + r.status);
  return d.data;
}

export const NEEDED_SCOPES = ["read_customers", "read_orders"];

export async function connectShopify(env, ws, body) {
  const shop = cleanShop(body.shop_domain);
  if (!shop) return json({ error: "Enter your store's myshopify.com address, like your-store.myshopify.com." }, 400);
  const id = String(body.client_id || "").trim();
  const secret = String(body.client_secret || "").trim();
  const token = String(body.access_token || "").trim();
  if (!token && (!id || !secret)) return json({ error: "Paste the app's Client ID and Client secret." }, 400);
  const trial = { ...ws, id: ws.id + ":check", shop_domain: shop,
    shop_client_id: id ? await seal(env, id) : null, shop_secret: secret ? await seal(env, secret) : null, shop_token: token ? await seal(env, token) : null };
  let info;
  try {
    info = await shopGql(env, trial, "{ shop { name contactEmail primaryDomain { url } billingAddress { address1 address2 city provinceCode zip countryCodeV2 } } currentAppInstallation { accessScopes { handle } } }");
  } catch (e) {
    return json({ error: e.message }, 400);
  }
  const have = ((info.currentAppInstallation && info.currentAppInstallation.accessScopes) || []).map((s) => s.handle);
  const missing = NEEDED_SCOPES.filter((s) => !have.includes(s) && !have.includes(s.replace("read_", "write_")));
  if (missing.length) return json({ error: `The app is missing access: ${missing.join(", ")}. Add it in the app's settings in Shopify, release a new version, and try again.` }, 400);
  const a = info.shop.billingAddress || {};
  const addr = [a.address1, a.address2, a.city, [a.provinceCode, a.zip].filter(Boolean).join(" ")].filter(Boolean).join(", ");
  const site = (info.shop.primaryDomain && info.shop.primaryDomain.url) || null;
  await env.DB.prepare(`UPDATE workspaces SET shop_domain = ?, shop_client_id = ?, shop_secret = ?, shop_token = ?, shopify_ok = 1, shopify_note = NULL,
      site = COALESCE(site, ?), address = COALESCE(address, ?), reply_to = COALESCE(reply_to, ?), shop_info_at = ?, last_poll = NULL,
      orders_cursor = CASE WHEN shop_domain = ? THEN orders_cursor ELSE NULL END, customers_cursor = CASE WHEN shop_domain = ? THEN customers_cursor ELSE NULL END WHERE id = ?`)
    .bind(shop, trial.shop_client_id, trial.shop_secret, trial.shop_token, site, addr || null, info.shop.contactEmail || null, now(), shop, shop, ws.id).run();
  delete tokens[ws.id];
  await log(env, ws.id, "shopify_connected", null, shop);
  return json({ ok: true, shop: info.shop.name, scopes: have });
}

export async function disconnectShopify(env, ws) {
  await env.DB.batch([
    env.DB.prepare("UPDATE workspaces SET shop_client_id = NULL, shop_secret = NULL, shop_token = NULL, shopify_ok = 0, shopify_note = 'Disconnected' WHERE id = ?").bind(ws.id),
    env.DB.prepare("UPDATE flows SET enabled = 0 WHERE ws = ?").bind(ws.id),
  ]);
  delete tokens[ws.id];
  await log(env, ws.id, "shopify_disconnected", null, ws.shop_domain);
  return json({ ok: true });
}

export async function deleteWorkspaceData(env, ws) {
  // used when an account closes a workspace: everything about its customers goes
  const t = ["contacts", "events", "enrollments", "campaigns", "sends", "log"];
  await env.DB.batch([
    env.DB.prepare("DELETE FROM links WHERE owner IN (SELECT 's' || s.id FROM steps s JOIN flows f ON f.id = s.flow_id WHERE f.ws = ?1) OR owner IN (SELECT 'c' || id FROM campaigns WHERE ws = ?1)").bind(ws.id),
    ...t.map((x) => env.DB.prepare(`DELETE FROM ${x} WHERE ws = ?`).bind(ws.id)),
    env.DB.prepare("DELETE FROM steps WHERE flow_id IN (SELECT id FROM flows WHERE ws = ?)").bind(ws.id),
    env.DB.prepare("DELETE FROM flows WHERE ws = ?").bind(ws.id),
    env.DB.prepare("DELETE FROM workspaces WHERE id = ?").bind(ws.id),
  ]);
}
export async function listLog(env, ws) {
  return rows(env.DB.prepare("SELECT ts, type, email, detail FROM log WHERE ws = ? ORDER BY id DESC LIMIT 60").bind(ws.id));
}
