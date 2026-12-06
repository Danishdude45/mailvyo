// Local preview with sample data: node test/serve.mjs, then open http://localhost:8799/login (demo@shop.test / demopassword1).
import { Miniflare } from "miniflare";
import fs from "node:fs";
import crypto from "node:crypto";
import { shop, cust, domains, outbound, iso } from "./mocks.mjs";

const PORT = 8799, H = `http://localhost:${PORT}`;
const mf = new Miniflare({
  modules: true, script: fs.readFileSync(new URL("../dist/worker.js", import.meta.url), "utf8"), d1Databases: ["DB"], outboundService: outbound, compatibilityDate: "2025-09-01", port: PORT,
  bindings: { ENC_KEY: crypto.randomBytes(32).toString("base64"), PUBLIC_BASE: H, RESEND_BASE: "https://resend.mock", BATCH_PAUSE_MS: "0", ADMIN_KEY: "admin", STRIPE_SECRET_KEY: "sk_test", STRIPE_PRICE_BASE: "price_base" },
});
await mf.ready;
const db = await mf.getD1Database("DB");
let cookie = "";
const post = async (p, b, h) => { const r = await fetch(H + p, { method: "POST", headers: { "content-type": "application/json", cookie, origin: H, ...(h || {}) }, body: JSON.stringify(b || {}) }); const sc = r.headers.get("set-cookie"); if (sc) cookie = sc.split(";")[0]; return r.json(); };

await post("/api/auth/signup", { email: "demo@shop.test", password: "demopassword1", store_name: "Juniper & Oak", site: "juniperandoak.com" });
await post("/api/settings/brand", { from_email: "hello@juniperandoak.com", from_name: "Juniper & Oak", address: "214 Plant St, Winter Garden, FL 34787", accent: "#2f5d50" });
await post("/api/settings/resend", { key: "re_goodkey_1234567890" });
Object.values(domains).forEach((d) => { d.status = "verified"; d.records.forEach((r) => (r.status = "verified")); });
await post("/api/settings/domain", {});
const names = ["Maya", "Liam", "Sofia", "Noah", "Ava", "Ethan", "Isla", "Lucas", "Zoe", "Owen", "Nora", "Eli"];
shop.customers = names.map((n, i) => cust(i + 1, n.toLowerCase() + "@example.com", n, i % 3 === 2 ? "NOT_SUBSCRIBED" : "SUBSCRIBED", i % 4, 40 + i * 17, i % 4 ? 864e5 * (20 + i * 9) : null));
await post("/api/settings/shopify", { shop_domain: "juniper-oak", client_id: "cid", client_secret: "shpss_good" });
await post("/api/settings/poll", {});
const flows = await (await fetch(H + "/api/flows", { headers: { cookie } })).json();
for (const f of flows.flows) if (f.kind !== "welcome") await post(`/api/flows/${f.id}/toggle`, { enabled: true });
const ws = (await db.prepare("SELECT id FROM workspaces").first()).id;
// history: 1,840 subscribers, two sent campaigns, a draft, some flow sends with opens and orders
for (let i = 0; i < 1840; i += 1) await db.prepare("INSERT INTO contacts (ws, email, first_name, consent, status, source, created_at, updated_at, last_open_at) VALUES (?, ?, ?, 'subscribed', ?, 'import', ?, ?, ?)").bind(ws, `reader${i}@example.com`, names[i % 12], i % 97 === 0 ? "unsubscribed" : "active", iso(864e5 * 90), iso(864e5 * 90), i % 3 ? iso(864e5 * 10) : null).run();
const mkCamp = async (name, subject, daysAgo, n) => {
  const c = await post("/api/campaigns", {});
  await post("/api/campaigns/" + c.id, { name, subject, preheader: "This week in the shop", html: `<h1 style="font-family:Georgia,serif;font-size:30px;margin:0 0 16px">${subject}</h1><p>Hi {{first_name}},</p><p>Fresh this week: hand-thrown planters and the first winter herbs.</p><p><a href="https://juniperandoak.com/new" style="display:inline-block;background:#2f5d50;color:#fff;padding:13px 24px;border-radius:6px;text-decoration:none;font-weight:600">Shop new arrivals</a></p>` });
  if (!daysAgo) return c.id;
  const t = iso(864e5 * daysAgo);
  await db.prepare("UPDATE campaigns SET status = 'sent', started_at = ?, finished_at = ?, total = ? WHERE id = ?").bind(t, t, n, c.id).run();
  for (let i = 0; i < n; i += 50) await db.batch(Array.from({ length: Math.min(50, n - i) }, (_, k) => db.prepare("INSERT INTO sends (ws, kind, campaign_id, contact_id, email, status, sent_at, delivered_at, h_open_at, h_click_at, bounced_at) VALUES (?, 'campaign', ?, ?, ?, 'sent', ?, ?, ?, ?, ?)").bind(ws, c.id, 100000 + i + k, `r${i + k}@example.com`, t, (i + k) % 40 ? t : null, (i + k) % 5 < 2 ? t : null, (i + k) % 17 === 0 ? t : null, (i + k) % 40 === 0 ? t : null)));
  return c.id;
};
const c1 = await mkCamp("November roundup", "Winter herbs are here", 12, 1712);
await mkCamp("Black Friday", "Our only sale of the year", 9, 1790);
await mkCamp("December news", "Gifts that grow", 0, 0);
await db.prepare("INSERT INTO events (ws, type, ext_id, at, amount, attr_send_id, attr_campaign_id, created_at) SELECT ?, 'order', 'o' || id, sent_at, 64.0, id, campaign_id, sent_at FROM sends WHERE h_click_at IS NOT NULL LIMIT 40").bind(ws).run();
const fl = await db.prepare("SELECT f.id, s.id AS sid FROM flows f JOIN steps s ON s.flow_id = f.id AND s.pos = 0 WHERE f.kind = 'abandoned'").first();
for (let i = 0; i < 64; i++) { const t = iso(864e5 * (i % 25)); await db.prepare("INSERT INTO sends (ws, kind, flow_id, step_id, email, status, sent_at, delivered_at, h_open_at, h_click_at) VALUES (?, 'flow', ?, ?, ?, 'sent', ?, ?, ?, ?)").bind(ws, fl.id, fl.sid, `cart${i}@example.com`, t, t, i % 2 ? t : null, i % 5 === 0 ? t : null).run(); }
await db.prepare("INSERT INTO events (ws, type, ext_id, at, amount, attr_send_id, attr_flow_id, created_at) SELECT ?, 'order', 'f' || id, sent_at, 118.0, id, flow_id, sent_at FROM sends WHERE kind = 'flow' AND h_click_at IS NOT NULL").bind(ws).run();
console.log("ready " + H + "  cookie: " + cookie + "  campaign " + c1);
fs.writeFileSync(new URL("./.cookie", import.meta.url), cookie);
