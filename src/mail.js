/* Building emails: {{variables}}, the branded shell, tracked links, the footer every marketing email needs. */
import { esc, base, extractLinks, firstName, money, toText, fromLine, rows } from "./util.js";

export function hostOf(site) {
  try { return new URL(site).hostname.replace(/^www\./, ""); } catch { return site || ""; }
}
export function lineItems(items) {
  if (!items || !items.length) return "";
  return `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:8px 0 4px;">${items.map((i) => `<tr><td style="padding:8px 0;border-bottom:1px solid #e6e0d6;">${esc(i.title)}</td><td style="padding:8px 0;border-bottom:1px solid #e6e0d6;text-align:right;white-space:nowrap;color:#5b5664;">x ${+i.quantity || 1}</td></tr>`).join("")}</table>`;
}
/** Values for one person (and, in flows, the event that started it). Escaped, except the prebuilt item tables. */
export function varsFor(ws, contact, ev) {
  const data = ev && ev.data ? (typeof ev.data === "string" ? JSON.parse(ev.data) : ev.data) : {};
  const items = lineItems(data.items || []);
  const site = ws.site || "";
  return {
    first_name: esc(firstName(contact && contact.first_name) || "there"),
    store_name: esc(ws.name), shop_url: site, accent: ws.accent || "#14233a",
    checkout_url: data.url || site,
    cart_items: ev && ev.type === "checkout" ? items : "", cart_total: ev && ev.amount != null ? money(ev.amount, data.currency) : "",
    order_name: esc(data.name || ""), order_items: ev && ev.type === "order" ? items : "",
    unsubscribe_url: "%%U%%",
  };
}
export function fill(text, vars) {
  return String(text || "").replace(/\{\{\s*([a-z_]+)\s*\}\}/gi, (m, k) => (vars[k.toLowerCase()] !== undefined ? vars[k.toLowerCase()] : m));
}
export const plainSubject = (s) => String(s || "").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s+/g, " ").trim();

/** Link numbers for one email (owner = s<stepId> or c<campaignId>), adding any new link. */
export async function linkIndex(env, owner, filled) {
  const urls = extractLinks(filled);
  const have = await rows(env.DB.prepare("SELECT idx, url FROM links WHERE owner = ?").bind(owner));
  const map = new Map(have.map((r) => [r.url, r.idx]));
  let next = have.reduce((m, r) => Math.max(m, r.idx + 1), 0);
  const add = [];
  for (const u of urls) if (!map.has(u)) { map.set(u, next); add.push(env.DB.prepare("INSERT OR IGNORE INTO links (owner, idx, url) VALUES (?, ?, ?)").bind(owner, next, u)); next++; }
  if (add.length) await env.DB.batch(add);
  return map;
}

function rewriteLinks(env, h, index) {
  const b = base(env);
  return h.replace(/href\s*=\s*(["'])(https?:\/\/[^"']+)\1/gi, (all, q, u) => {
    const idx = index.get(u.replace(/&amp;/g, "&"));
    return idx === undefined ? all : `href=${q}${b}/c/%%T%%/${idx}${q}`;
  });
}

function footer(env, ws, why, hasOwnUnsub) {
  const b = base(env);
  return `${esc(ws.company || ws.name)}${ws.address ? " &middot; " + esc(ws.address) : ""}<br>${esc(why)}${hasOwnUnsub ? "" : ` <a href="${b}/u/%%T%%" style="color:#8a8590;text-decoration:underline;">Unsubscribe</a>`}`;
}

/**
 * The finished HTML for one email, with %%T%% left for the tracking token.
 * A full HTML document (pasted newsletter) keeps its own design: only the footer, pixel and tracked links are added.
 */
export function render(env, ws, { subject, preheader, body, kind }, index) {
  const b = base(env);
  const host = hostOf(ws.site);
  const why = kind === "campaign" ? `You are getting this because you signed up at ${host || ws.name}.` : `You are getting this because of your account or order at ${host || ws.name}.`;
  const pixel = `<img src="${b}/o/%%T%%.gif" width="1" height="1" alt="" style="display:block;border:0;width:1px;height:1px;">`;
  const pre = preheader ? `<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">${esc(preheader)}&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;</div>` : "";
  let h = rewriteLinks(env, body, index);
  const ownUnsub = /%%U%%/.test(h);
  h = h.split("%%U%%").join(`${b}/u/%%T%%`);
  if (/<html[\s>]/i.test(h)) {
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

/** One message for Resend's API. */
export function message(env, ws, to, subject, htmlWithToken, token, tags, test) {
  return {
    from: fromLine(ws.from_name || ws.name, ws.from_email), to: [to], subject: (test ? "[TEST] " : "") + subject,
    reply_to: ws.reply_to || undefined, html: htmlWithToken, text: toText(htmlWithToken),
    headers: { "List-Unsubscribe": `<${base(env)}/u/${token}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
    tags,
  };
}
export const previewHtml = (h) => h.split("%%T%%").join("preview").replace(/<img src="[^"]*\/o\/preview\.gif"[^>]*>/, "");

/** What every send must have before anything goes out. Returns a list of what's missing. */
export function readiness(ws) {
  const miss = [];
  if (!ws.resend_key) miss.push("Connect your Resend account.");
  if (!ws.from_email) miss.push("Set the From address.");
  else if (ws.domain_status !== "verified") miss.push(`Verify ${String(ws.from_email).split("@")[1]} in Resend.`);
  if (!ws.address || ws.address.length < 10) miss.push("Add your postal address. Every marketing email must show it.");
  return miss;
}
