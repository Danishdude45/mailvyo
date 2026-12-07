// End-to-end tests against the bundled Worker in Miniflare, with Resend, Shopify and Stripe mocked.
import { Miniflare } from "miniflare";
import fs from "node:fs";
import crypto from "node:crypto";

let pass = 0, fail = 0;
const ok = (cond, name, extra) => { if (cond) { pass++; console.log("  ok  " + name); } else { fail++; console.log("FAIL  " + name, extra !== undefined ? JSON.stringify(extra).slice(0, 500) : ""); } };

import { shop, cust, mail, batches, hooks, domains, stripeCalls, outbound, iso } from "./mocks.mjs";

const ENC = crypto.randomBytes(32).toString("base64");
const script = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
const mk = (vars) => new Miniflare({
  modules: true, script, d1Databases: ["DB"], outboundService: outbound, compatibilityDate: "2025-09-01",
  bindings: { ENC_KEY: ENC, PUBLIC_BASE: "https://mailvyo.test", RESEND_BASE: "https://resend.mock", BATCH_PAUSE_MS: "0", ADMIN_KEY: "admin-secret", STRIPE_SECRET_KEY: "sk_test_x", STRIPE_PRICE_BASE: "price_base", STRIPE_PRICE_PLUS: "price_plus", STRIPE_WEBHOOK_SECRET: "whsec_stripe", ...vars },
});
const mf = mk({ INVITE_ONLY: "1" });
const db = await mf.getD1Database("DB");
const H = "https://mailvyo.test";
const jar = {};
async function call(who, method, p, b, h) {
  const headers = { ...(h || {}) };
  if (who && jar[who]) headers.cookie = "mv=" + jar[who];
  if (b !== undefined) headers["content-type"] = headers["content-type"] || "application/json";
  const r = await mf.dispatchFetch(H + p, { method, headers, body: b === undefined ? undefined : typeof b === "string" ? b : JSON.stringify(b), redirect: "manual" });
  const sc = r.headers.get("set-cookie");
  if (who && sc) { const m = sc.match(/mv=([^;]*)/); if (m) jar[who] = m[1]; }
  const ct = r.headers.get("content-type") || "";
  return { status: r.status, body: ct.includes("json") ? await r.json() : await r.text(), headers: r.headers };
}
const get = (who, p, h) => call(who, "GET", p, undefined, h);
const post = (who, p, b, h) => call(who, "POST", p, b || {}, h);
const q1 = async (sql, ...a) => db.prepare(sql).bind(...a).first();
const qa = async (sql, ...a) => (await db.prepare(sql).bind(...a).all()).results;
const tick = () => post(null, "/admin/tick", {}, { "x-admin-key": "admin-secret" });
const HUMAN = { "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148" };
async function svix(secret, payload) {
  const id = "msg_" + crypto.randomBytes(6).toString("hex"), ts = String(Math.floor(Date.now() / 1000));
  const body = JSON.stringify(payload);
  const sig = crypto.createHmac("sha256", Buffer.from(secret.replace(/^whsec_/, ""), "base64")).update(`${id}.${ts}.${body}`).digest("base64");
  return { body, headers: { "svix-id": id, "svix-timestamp": ts, "svix-signature": "v1," + sig, "content-type": "application/json" } };
}

/* ---------------- pages ---------------- */
console.log("pages");
let r = await get(null, "/");
ok(r.status === 200 && r.body.includes("$9") && r.body.includes('"inviteOnly":true'), "home page with $9 pricing and config");
ok((await get(null, "/hero.webp")).status === 200 && (await get(null, "/icon-180.png")).status === 200, "hero and icon served");
r = await get(null, "/app");
ok(r.status === 302 && /\/login\?next=%2Fapp/.test(r.headers.get("location")), "signed-out /app goes to login");
ok((await get(null, "/signup")).body.includes("Invite code"), "signup page");

/* ---------------- accounts ---------------- */
console.log("accounts");
r = await post("a", "/api/auth/signup", { email: "owner@shop.test", password: "longenough1", store_name: "Test Shop" });
ok(r.status === 403 && /invite-only/.test(r.body.error), "invite-only blocks signup without code", r.body);
ok((await post(null, "/admin/invite", { email: "owner@shop.test" }, { "x-admin-key": "wrong" })).status === 404, "admin needs its key");
const inv = (await post(null, "/admin/invite", { email: "owner@shop.test" }, { "x-admin-key": "admin-secret" })).body;
ok(/^MV-/.test(inv.code) && inv.link.includes(inv.code), "admin makes invite", inv);
r = await post("a", "/api/auth/signup", { email: "other@shop.test", password: "longenough1", store_name: "Test Shop", invite: inv.code });
ok(r.status === 403 && /different email/.test(r.body.error), "invite tied to its email");
r = await post("a", "/api/auth/signup", { email: "owner@shop.test", password: "short", store_name: "Test Shop", invite: inv.code });
ok(r.status === 400, "short password refused");
r = await post("a", "/api/auth/signup", { email: "Owner@Shop.test", password: "longenough1", store_name: "Test Shop", site: "shop.test", invite: inv.code });
ok(r.status === 200 && jar.a, "signup with invite", r.body);
ok((await post("x", "/api/auth/signup", { email: "owner@shop.test", password: "longenough1", store_name: "X", invite: inv.code })).status === 403, "invite can't be reused");
r = await get("a", "/api/me");
ok(r.body.email === "owner@shop.test" && r.body.workspaces.length === 1, "me", r.body);
const WS = r.body.ws;
ok((await qa("SELECT * FROM flows WHERE ws = ?", WS)).length === 4 && (await q1("SELECT COUNT(*) AS n FROM steps")).n === 8, "4 flows, 8 emails seeded, all off");
ok((await post("b", "/api/auth/login", { email: "owner@shop.test", password: "wrongpass11" })).status === 401, "wrong password");
r = await post("b", "/api/auth/login", { email: "owner@shop.test", password: "longenough1" });
ok(r.status === 200 && jar.b && jar.b !== jar.a, "login gives a new session");
ok((await get(null, "/api/home")).status === 401, "API needs a session");
ok((await post("a", "/api/settings/brand", { name: "X" }, { origin: "https://evil.test" })).status === 403, "other origins refused");
ok((await call("a", "POST", "/api/settings/brand", "name=x", { "content-type": "application/x-www-form-urlencoded" })).status === 415, "form posts refused");
ok((await get("a", "/login")).status === 302, "signed-in /login goes to app");

/* ---------------- setup ---------------- */
console.log("setup");
r = await get("a", "/api/home");
ok(r.body.billing.state === "trial" && r.body.billing.days_left === 14 && r.body.missing.length >= 2, "trial with 14 days and a checklist", r.body.billing);
ok(!("resend_key" in r.body.ws) && !("shop_secret" in r.body.ws), "no secrets sent to the browser");
ok((await post("a", "/api/settings/resend", { key: "nope" })).status === 400, "bad key format refused");
r = await post("a", "/api/settings/resend", { key: "re_sendonly_1234567890" });
ok(r.status === 400 && /Full access/.test(r.body.error), "send-only key explained", r.body);
r = await post("a", "/api/settings/brand", { from_email: "hello@shop.test", from_name: "Test Shop", address: "1 Main St, Orlando, FL 32801", accent: "#1f4e8c" });
ok(r.status === 200, "brand saved");
ok((await post("a", "/api/settings/brand", { accent: "blue" })).status === 400, "bad color refused");
r = await post("a", "/api/settings/resend", { key: "re_goodkey_1234567890" });
ok(r.status === 200 && r.body.hook === true && r.body.domain.status === "not_started", "Resend connected, webhook added, domain added", r.body);
ok(hooks[0].endpoint === "https://mailvyo.test/hook/" + WS && hooks[0].events.includes("email.bounced"), "webhook points at this store", hooks[0]);
ok(domains.d1 && domains.d1.name === "shop.test", "sending domain added to their Resend");
const wsRow = await q1("SELECT resend_key, hook_secret FROM workspaces WHERE id = ?", WS);
ok(wsRow.resend_key && !wsRow.resend_key.includes("re_goodkey"), "key stored encrypted");
r = await get("a", "/api/settings");
ok(r.body.ws.domain_records.length === 1 && r.body.ws.has_resend && r.body.ws.has_hook, "settings show DNS records");
// shopify
r = await post("a", "/api/settings/shopify", { shop_domain: "nope", client_id: "x", client_secret: "y" });
ok(r.status === 400, "bad store address refused");
r = await post("a", "/api/settings/shopify", { shop_domain: "test-shop", client_id: "cid", client_secret: "wrong" });
ok(r.status === 400 && /access token/.test(r.body.error), "wrong secret explained", r.body);
shop.scopes = ["read_customers"];
r = await post("a", "/api/settings/shopify", { shop_domain: "test-shop", client_id: "cid", client_secret: "shpss_good" });
ok(r.status === 400 && /read_orders/.test(r.body.error), "missing scope named", r.body);
shop.scopes = ["read_customers", "read_orders"];
r = await post("a", "/api/settings/shopify", { shop_domain: "https://test-shop.myshopify.com/admin", client_id: "cid", client_secret: "shpss_good" });
ok(r.status === 200 && r.body.shop === "Test Shop", "Shopify connected", r.body);
// flows can't go on until the domain is verified
let flows = (await get("a", "/api/flows")).body.flows;
const F = Object.fromEntries(flows.map((f) => [f.kind, f]));
r = await post("a", `/api/flows/${F.abandoned.id}/toggle`, { enabled: true });
ok(r.status === 400 && /Verify shop.test/.test(r.body.error), "flow waits for a verified domain", r.body);
domains.d1.status = "verified"; domains.d1.records[0].status = "verified";
r = await post("a", "/api/settings/domain", {});
ok(r.body.status === "verified", "domain verified");
r = await get("a", "/api/home");
ok(r.body.missing.length === 0 && r.body.steps.filter((s) => s.done).length === 4, "checklist done except flows", r.body.steps);

/* ---------------- shopify ingest + flows ---------------- */
console.log("automations");
shop.customers = [
  cust(1, "subbed@buyer.test", "ANNA", "SUBSCRIBED", 2, 120, 864e5 * 120),
  cust(2, "nosub@buyer.test", "bob", "NOT_SUBSCRIBED", 1, 40, 864e5 * 10),
  cust(3, "left@buyer.test", "Cy", "UNSUBSCRIBED", 0, 0, null),
];
r = await post("a", "/api/settings/poll", {});
ok(r.body.customers === 3 && !r.body.error, "poll reads customers", r.body);
let people = (await get("a", "/api/contacts?filter=subscribed")).body;
ok(people.counts.all === 3 && people.counts.subscribed === 1 && people.contacts[0].first_name === "ANNA", "consent mapped from Shopify", people.counts);
for (const k of ["abandoned", "post_purchase", "winback", "welcome"]) { r = await post("a", `/api/flows/${F[k].id}/toggle`, { enabled: true }); ok(r.status === 200, k + " turned on", r.body); }
shop.checkouts = [{ id: "gid://shopify/AbandonedCheckout/9", createdAt: iso(-1000), updatedAt: iso(-1000), completedAt: null, abandonedCheckoutUrl: "https://shop.test/checkouts/abc/recover", totalPriceSet: { shopMoney: { amount: "84.50", currencyCode: "USD" } }, customer: cust(2, "nosub@buyer.test", "bob", "NOT_SUBSCRIBED", 1, 40, 864e5 * 10), lineItems: { nodes: [{ title: "Blue <Mug>", quantity: 2 }] } }];
r = await post("a", "/api/settings/poll", {});
ok(r.body.checkouts === 1 && r.body.winback === 1, "checkout and winback picked up", r.body);
let enr = await qa("SELECT e.*, f.kind FROM enrollments e JOIN flows f ON f.id = e.flow_id");
ok(enr.length === 2 && enr.some((e) => e.kind === "abandoned") && enr.some((e) => e.kind === "winback"), "two people in flows", enr.map((e) => e.kind));
await db.prepare("UPDATE enrollments SET next_at = ?").bind(iso(1000)).run();
r = await tick();
ok(r.body.sent === 2, "cron sends both", r.body);
const ab = mail.find((m) => /left something/.test(m.subject));
ok(ab && ab.to[0] === "nosub@buyer.test" && ab.from === "Test Shop <hello@shop.test>", "abandoned email to the right person, from the store", ab && { to: ab.to, from: ab.from });
ok(ab && ab.html.includes("Blue &lt;Mug&gt;") && ab.html.includes("$84.50") && ab.html.includes("1 Main St, Orlando") && /https:\/\/mailvyo\.test\/u\/\d+\.[\w-]+/.test(ab.html), "cart, total, address and unsubscribe in the email");
ok(ab && /https:\/\/mailvyo\.test\/c\/\d+\.[\w-]+\/0/.test(ab.html) && !ab.html.includes('href="https://shop.test/checkouts'), "links are tracked");
ok(ab && ab.headers["List-Unsubscribe-Post"] === "List-Unsubscribe=One-Click" && ab.key === "re_goodkey_1234567890", "one-click unsubscribe header, sent with their key");
ok(ab && ab.text.includes("Finish your order"), "plain text version");
r = await tick();
ok(r.body.sent === 0, "nothing sent twice");
const abSend = await q1("SELECT * FROM sends WHERE email = 'nosub@buyer.test'");
ok(abSend.resend_id && abSend.status === "sent", "send recorded");
const nextEnr = await q1("SELECT * FROM enrollments WHERE contact_id = ? ", abSend.contact_id);
ok(nextEnr.next_pos === 1 && nextEnr.status === "active", "moves to email 2");
// 16-hour gap
await db.prepare("UPDATE enrollments SET next_at = ? WHERE id = ?").bind(iso(1000), nextEnr.id).run();
r = await tick();
ok(r.body.sent === 0 && (await q1("SELECT next_at FROM enrollments WHERE id = ?", nextEnr.id)).next_at > iso(-15 * 3600e3), "16-hour gap between automation emails");
// order ends abandoned flow + attribution
const tokenOf = (h) => h.match(/\/c\/(\d+\.[\w-]+)\/0/)[1];
await db.prepare("UPDATE sends SET sent_at = ? WHERE id = ?").bind(iso(3600e3), abSend.id).run();
r = await get(null, "/c/" + tokenOf(ab.html) + "/0", HUMAN);
ok(r.status === 302 && r.headers.get("location") === "https://shop.test/checkouts/abc/recover", "click goes to the checkout, no UTM on checkout");
await new Promise((res) => setTimeout(res, 50));
ok((await q1("SELECT h_click_at FROM sends WHERE id = ?", abSend.id)).h_click_at, "human click counted");
// a second, different link within 3 seconds looks like a scanner; move the first click back so this one is a person too
await db.prepare("UPDATE hits SET ts = ? WHERE send_id = ?").bind(iso(60e3), abSend.id).run();
r = await get(null, "/c/" + tokenOf(ab.html) + "/h", HUMAN);
ok(r.status === 302 && /utm_source=mailvyo/.test(r.headers.get("location")), "store links get UTM tags", r.headers.get("location"));
ok((await get(null, "/c/1.forged/0")).status === 404, "forged link refused");
await new Promise((res) => setTimeout(res, 50));
ok((await q1("SELECT h_click_at FROM sends WHERE id = ?", abSend.id)).h_click_at, "still a person after two links a minute apart");
shop.orders = [{ id: "gid://shopify/Order/1", name: "#1001", createdAt: iso(-500), updatedAt: iso(-500), cancelledAt: null, email: "nosub@buyer.test", totalPriceSet: { shopMoney: { amount: "84.50", currencyCode: "USD" } }, customer: cust(2, "nosub@buyer.test", "bob", "NOT_SUBSCRIBED", 2, 124.5, 60000), lineItems: { nodes: [{ title: "Blue Mug", quantity: 2 }] } }];
await db.prepare("UPDATE workspaces SET last_poll = NULL").run();
r = await post("a", "/api/settings/poll", {});
ok(r.body.orders === 1, "order read");
ok((await q1("SELECT status, exit_reason FROM enrollments WHERE id = ?", nextEnr.id)).exit_reason === "placed an order", "order ends the abandoned flow");
const ord = await q1("SELECT * FROM events WHERE type = 'order'");
ok(ord.attr_send_id === abSend.id && ord.attr_flow_id === F.abandoned.id, "order credited to the email");
flows = (await get("a", "/api/flows")).body.flows;
ok(flows.find((f) => f.kind === "abandoned").revenue === 84.5, "flow revenue shown");
ok((await qa("SELECT * FROM enrollments WHERE flow_id = ?", F.post_purchase.id)).length === 1, "order starts post-purchase");
// step editing, preview, test
const step = flows.find((f) => f.kind === "welcome").steps[0];
r = await post("a", `/api/steps/${step.id}`, { subject: "Hi {{first_name}}", preheader: "p", html: "<p>Hello {{first_name}} <a href=\"https://shop.test/new\">new</a></p>", delay_hours: 2 });
ok(r.status === 200, "step saved");
r = await post("a", `/api/steps/${step.id}/preview`, {});
ok(r.body.subject === "Hi Alex" && r.body.html.includes("Hello Alex") && !r.body.html.includes("/o/preview.gif"), "preview fills sample values");
r = await post("a", `/api/steps/${step.id}/test`, { to: "me@shop.test" });
ok(r.status === 200 && mail[mail.length - 1].subject === "[TEST] Hi Alex", "test email", r.body);
// tenant isolation
const inv2 = (await post(null, "/admin/invite", {}, { "x-admin-key": "admin-secret" })).body;
await post("z", "/api/auth/signup", { email: "z@other.test", password: "longenough1", store_name: "Other", invite: inv2.code });
ok((await get("z", `/api/steps/${step.id}`)).status === 404, "another account can't see this store's emails");
ok((await post("z", `/api/flows/${F.welcome.id}/toggle`, { enabled: false })).status === 404, "or switch its flows");
ok((await post("z", "/api/switch", { id: WS })).status === 404, "or switch into the store");
ok((await get("z", "/api/contacts")).body.counts.all === 0, "or see its people");

/* ---------------- webhooks ---------------- */
console.log("webhooks");
const secret = hooks[0].secret;
let w = await svix(secret, { type: "email.delivered", data: { email_id: abSend.resend_id } });
r = await call(null, "POST", "/hook/" + WS, w.body, w.headers);
ok(r.status === 200 && (await q1("SELECT delivered_at FROM sends WHERE id = ?", abSend.id)).delivered_at, "delivered recorded");
w = await svix("whsec_" + Buffer.from("wrongwrongwrong").toString("base64"), { type: "email.bounced", data: { email_id: abSend.resend_id } });
ok((await call(null, "POST", "/hook/" + WS, w.body, w.headers)).status === 401, "bad signature refused");
const wb = mail.find((m) => /It's been a while/.test(m.subject));
const wbSend = await q1("SELECT * FROM sends WHERE email = 'subbed@buyer.test'");
w = await svix(secret, { type: "email.bounced", data: { email_id: wbSend.resend_id, bounce: { type: "Permanent", message: "mailbox does not exist" } } });
await call(null, "POST", "/hook/" + WS, w.body, w.headers);
ok((await q1("SELECT status FROM contacts WHERE email = 'subbed@buyer.test'")).status === "bounced", "hard bounce takes the person off");
ok((await q1("SELECT status FROM enrollments WHERE contact_id = ? AND status = 'active'", wbSend.contact_id)) === null, "and out of flows");

/* ---------------- unsubscribe + open ---------------- */
console.log("unsubscribe");
const tok = (h) => h.match(/\/u\/(\d+\.[\w-]+)/)[1];
r = await get(null, "/u/" + tok(ab.html));
ok(r.status === 200 && r.body.includes("Stop these emails?") && r.body.includes("Test Shop"), "unsubscribe page");
r = await call(null, "POST", "/u/" + tok(ab.html), "List-Unsubscribe=One-Click", { "content-type": "application/x-www-form-urlencoded" });
ok(r.status === 200 && (await q1("SELECT status, consent FROM contacts WHERE email = 'nosub@buyer.test'")).status === "unsubscribed", "one-click unsubscribe works");
r = await get(null, "/o/" + tok(ab.html) + ".gif", { "user-agent": "GoogleImageProxy" });
ok(r.status === 200 && r.headers.get("content-type") === "image/gif", "pixel served");
const tsend = await q1("SELECT * FROM sends WHERE test = 1 ORDER BY id DESC");
ok((await get(null, "/u/" + tok(mail[mail.length - 1].html))).body.includes("test email"), "test emails' unsubscribe does nothing");

/* ---------------- import + campaigns ---------------- */
console.log("campaigns");
r = await post("a", "/api/contacts/import", { csv: "email,first_name\nnew1@x.test,Dee" });
ok(r.status === 400 && /said yes/.test(r.body.error), "import needs consent confirmation");
const csv = 'Email;First Name;Last Name\nnew1@x.test;Dee;One\n"new2@x.test";"Eve, Jr";Two\nnosub@buyer.test;Bob;Test\nnot-an-email;x;y\nNEW1@x.test;dup;dup\n';
r = await post("a", "/api/contacts/import", { csv, confirm: true });
ok(r.body.added === 2 && r.body.kept_off === 1 && r.body.skipped === 2, "import: 2 added, unsubscribed kept off, bad and duplicate skipped", r.body);
for (let i = 0; i < 230; i++) await db.prepare("INSERT INTO contacts (ws, email, first_name, consent, status, source, created_at, updated_at) VALUES (?, ?, ?, 'subscribed', 'active', 'import', ?, ?)").bind(WS, `bulk${i}@x.test`, i % 2 ? "Fay" : null, iso(864e5 * 60), iso(864e5 * 60)).run();
r = await post("a", "/api/campaigns", {});
const CID = r.body.id;
r = await get("a", "/api/campaigns/" + CID);
ok(r.body.campaign.status === "draft" && r.body.audience.subscribed === 232, "campaign draft, audience counted", r.body.audience);
ok(r.body.audience.engaged === 2, "engaged audience is smaller");
r = await post("a", `/api/campaigns/${CID}/schedule`, {});
ok(r.status === 400 && /subject/.test(r.body.error), "no subject, no send");
r = await post("a", "/api/campaigns/" + CID, { name: "December news", subject: "News for {{first_name}}", preheader: "pre", html: '<h1>Hi {{first_name}}</h1><p><a href="https://shop.test/sale">Sale</a> <a href="{{unsubscribe_url}}">Leave</a></p>' });
ok(r.status === 200, "campaign saved");
r = await post("a", `/api/campaigns/${CID}/preview`, {});
ok(r.body.subject === "News for Alex" && r.body.html.includes("Hi Alex"), "campaign preview");
r = await post("a", `/api/campaigns/${CID}/test`, { to: "me@shop.test" });
ok(r.status === 200 && mail[mail.length - 1].subject === "[TEST] News for there", "campaign test", r.body);
r = await post("z", `/api/campaigns/${CID}/schedule`, {});
ok(r.status === 404, "other account can't send it");
r = await post("a", `/api/campaigns/${CID}/schedule`, { at: iso(-3600e3) });
ok(r.status === 200 && r.body.total === 232, "scheduled for later", r.body);
r = await tick();
ok(r.body.sent === 0 && batches.length === 0, "not sent before its time");
ok((await post("a", `/api/campaigns/${CID}/unschedule`, {})).status === 200 && (await q1("SELECT status FROM campaigns WHERE id = ?", CID)).status === "draft", "unscheduled");
r = await post("a", `/api/campaigns/${CID}/schedule`, {});
ok(r.status === 200, "send now");
r = await tick();
ok(r.body.sent === 232 && batches.length === 3 && batches.map((b) => b.n).join(",") === "100,100,32", "sent in batches of 100", { sent: r.body.sent, b: batches.map((b) => b.n) });
const c1 = batches[0].msgs.find((m) => m.to[0] === "new1@x.test");
ok(c1 && c1.subject === "News for Dee" && c1.html.includes("Hi Dee"), "first names filled per person");
ok(c1 && (c1.html.match(/mailvyo\.test\/u\//g) || []).length === 1 && c1.html.includes("You are getting this because you signed up at shop.test"), "own {{unsubscribe_url}} used, no second link");
const toks = new Set(batches.flatMap((b) => b.msgs.map((m) => m.headers["List-Unsubscribe"])));
ok(toks.size === 232, "every person has their own token");
ok((await q1("SELECT status FROM campaigns WHERE id = ?", CID)).status === "sent", "campaign finished");
r = await tick();
ok(batches.length === 3, "no repeat sends");
ok(!batches.flatMap((b) => b.msgs).some((m) => /nosub@|subbed@|left@/.test(m.to[0])), "unsubscribed, bounced and no-consent people skipped");
r = await get("a", "/api/campaigns");
ok(r.body.campaigns[0].stats.sent === 232, "campaign stats");
// one bad address fails the batch: falls back to one by one
await db.prepare("INSERT INTO contacts (ws, email, consent, status, source, created_at, updated_at) VALUES (?, 'bad@x.test', 'subscribed', 'active', 'import', ?, ?)").bind(WS, iso(0), iso(0)).run();
const C2 = (await post("a", "/api/campaigns", { copy_of: CID })).body.id;
await post("a", `/api/campaigns/${C2}/schedule`, {});
const before = mail.length;
r = await tick();
ok(r.body.sent === 233 && mail.length - before === 33, "the batch with a bad address is retried one by one, the rest go in batches", { sent: r.body.sent, singles: mail.length - before });

/* ---------------- brakes ---------------- */
console.log("brakes");
await db.prepare("UPDATE sends SET bounced_at = ? WHERE campaign_id = ? AND id % 4 = 0").bind(iso(0), C2).run();
const C3 = (await post("a", "/api/campaigns", { copy_of: CID })).body.id;
await post("a", `/api/campaigns/${C3}/schedule`, {});
r = await tick();
const wsp = await q1("SELECT paused FROM workspaces WHERE id = ?", WS);
ok(wsp.paused && /bounced/.test(wsp.paused), "store paused when bounces pass 5%", wsp);
ok((await post("a", `/api/campaigns/${C3}/resume`, {})).status === 400 || (await q1("SELECT status FROM campaigns WHERE id = ?", C3)).status !== "sending", "campaigns can't resume while paused");
ok((await post("a", "/api/settings/resume", {})).status === 200 && !(await q1("SELECT paused FROM workspaces WHERE id = ?", WS)).paused, "owner can resume");

/* ---------------- billing ---------------- */
console.log("billing");
await db.prepare("UPDATE workspaces SET trial_ends = ? WHERE id = ?").bind(iso(1000), WS).run();
r = await get("a", "/api/home");
ok(r.body.billing.can_send === false && r.body.billing.state === "trial_over", "trial over stops sending");
const C4 = (await post("a", "/api/campaigns", { copy_of: CID })).body.id;
ok((await post("a", `/api/campaigns/${C4}/schedule`, {})).status === 402, "campaign refused without a plan");
const sentBefore = mail.length;
await db.prepare("UPDATE enrollments SET next_at = ? WHERE status = 'active'").bind(iso(1000)).run();
await tick();
ok(mail.length === sentBefore, "automations stop without a plan");
r = await post("a", "/api/billing/checkout", { tier: "base" });
ok(r.body.url === "https://checkout.stripe.com/c/pay/cs_1", "checkout link", r.body);
const cs = stripeCalls.find((c) => c.path === "/v1/checkout/sessions");
ok(cs && cs.body.includes("price_base") && cs.body.includes("client_reference_id=" + WS), "checkout for the $9 price, tied to the store");
const sp = (payload) => { const body = JSON.stringify(payload); const t = Math.floor(Date.now() / 1000); const sig = crypto.createHmac("sha256", "whsec_stripe").update(`${t}.${body}`).digest("hex"); return { body, headers: { "stripe-signature": `t=${t},v1=${sig}`, "content-type": "application/json" } }; };
let s = sp({ type: "checkout.session.completed", data: { object: { mode: "subscription", client_reference_id: WS, customer: "cus_1", subscription: "sub_1" } } });
ok((await call(null, "POST", "/stripe/hook", s.body, { ...s.headers, "stripe-signature": "t=1,v1=bad" })).status === 400, "unsigned Stripe event refused");
ok((await call(null, "POST", "/stripe/hook", s.body, s.headers)).status === 200, "Stripe event accepted");
r = await get("a", "/api/home");
ok(r.body.billing.state === "active" && r.body.billing.can_send, "subscribed store can send");
s = sp({ type: "customer.subscription.updated", data: { object: { id: "sub_1", customer: "cus_1", status: "past_due", metadata: { ws: WS }, items: { data: [{ current_period_end: Math.floor(Date.now() / 1000) + 86400, price: { id: "price_plus" } }] } } } });
await call(null, "POST", "/stripe/hook", s.body, s.headers);
r = await q1("SELECT plan, tier FROM workspaces WHERE id = ?", WS);
ok(r.plan === "past_due" && r.tier === "plus", "subscription updates follow Stripe");
ok((await get("a", "/api/home")).body.billing.can_send === true, "7-day grace when a payment fails");
s = sp({ type: "customer.subscription.deleted", data: { object: { id: "sub_1", customer: "cus_1", status: "canceled", metadata: { ws: WS }, items: { data: [{ price: { id: "price_base" } }] } } } });
await call(null, "POST", "/stripe/hook", s.body, s.headers);
ok((await q1("SELECT plan FROM workspaces WHERE id = ?", WS)).plan === "canceled", "cancel stops the plan");

/* ---------------- misc ---------------- */
console.log("misc");
r = await get("a", "/api/contacts/export");
ok(r.status === 200 && r.body.startsWith("email,first_name") && r.body.includes("new2@x.test"), "export CSV");
const someone = await q1("SELECT id FROM contacts WHERE email = 'new2@x.test'");
ok((await post("a", `/api/contacts/${someone.id}/delete`, {})).status === 200 && !(await q1("SELECT id FROM contacts WHERE email = 'new2@x.test'")) && (await q1("SELECT COUNT(*) AS n FROM sends WHERE email = 'new2@x.test'")).n === 0, "privacy delete removes the person");
r = await post(null, "/join", { email: "wait@list.test" });
ok(r.status === 200 && (await q1("SELECT * FROM waitlist WHERE email = 'wait@list.test'")), "waitlist join");
ok((await post(null, "/join", { email: "bot@list.test", company: "x" })).status === 200 && !(await q1("SELECT * FROM waitlist WHERE email = 'bot@list.test'")), "honeypot");
r = await post("a", "/api/workspaces", { name: "Second Store" });
ok(r.status === 200 && (await get("a", "/api/me")).body.workspaces.length === 2 && (await get("a", "/api/home")).body.ws.name === "Second Store", "second store, switched to it");
ok((await post("a", "/api/password", { current: "wrong", password: "newpassword1" })).status === 400 && (await post("a", "/api/password", { current: "longenough1", password: "newpassword1" })).status === 200, "change password");
ok((await get("b", "/api/me")).status === 401, "other sessions signed out after password change");
for (let i = 0; i < 8; i++) await post(null, "/api/auth/login", { email: "z@other.test", password: "nope" + i });
ok((await post(null, "/api/auth/login", { email: "z@other.test", password: "longenough1" })).status === 429, "login rate limit");

/* ---------------- self-hosted ---------------- */
console.log("self-hosted");
const sh = mk({ SELF_HOSTED: "1" });
const s1 = await sh.dispatchFetch(H + "/api/auth/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "me@self.test", password: "longenough1", store_name: "Mine" }) });
ok(s1.status === 200, "first account on a self-hosted copy");
const s2 = await sh.dispatchFetch(H + "/api/auth/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "you@self.test", password: "longenough1", store_name: "Yours" }) });
ok(s2.status === 403, "second sign-up closed");
const ck = (s1.headers.get("set-cookie") || "").match(/mv=([^;]*)/)[1];
const hb = await (await sh.dispatchFetch(H + "/api/home", { headers: { cookie: "mv=" + ck } })).json();
ok(hb.billing.state === "self_hosted" && hb.billing.can_send, "self-hosted has no billing");
await sh.dispose();

/* one-click deploy: no ENC_KEY, no PUBLIC_BASE, OWNER_EMAIL set */
console.log("one-click deploy");
const oc = mk({ SELF_HOSTED: "1", ENC_KEY: "", PUBLIC_BASE: "", OWNER_EMAIL: "Boss@Self.test" });
const ocf = (p, b, c) => oc.dispatchFetch(H + p, { method: b ? "POST" : "GET", headers: { "content-type": "application/json", ...(c ? { cookie: "mv=" + c } : {}) }, body: b ? JSON.stringify(b) : undefined });
const r0 = await oc.dispatchFetch(H + "/", { redirect: "manual" });
ok(r0.status === 302 && r0.headers.get("location") === H + "/signup", "a fresh copy opens on sign-up, not the marketing page");
ok((await ocf("/api/auth/signup", { email: "first@self.test", password: "longenough1", store_name: "X" })).status === 403, "only OWNER_EMAIL can claim the owner account");
const o1 = await ocf("/api/auth/signup", { email: "boss@self.test", password: "longenough1", store_name: "Boss Shop" });
ok(o1.status === 200, "owner signs up");
const odb = await oc.getD1Database("DB");
const mk1 = await odb.prepare("SELECT v FROM meta WHERE k = 'enc_key'").first();
const og = await odb.prepare("SELECT v FROM meta WHERE k = 'origin'").first();
ok(mk1 && Buffer.from(mk1.v, "base64").length === 32, "encryption key made and kept when ENC_KEY is empty");
ok(og && og.v === H, "public address kept from the first visit");
const r1 = await oc.dispatchFetch(H + "/", { redirect: "manual" });
ok(r1.status === 302 && r1.headers.get("location") === H + "/login", "after that it opens on log-in");
const oca = (o1.headers.get("set-cookie") || "").match(/mv=([^;]*)/)[1];
const okey = await ocf("/api/settings/resend", { key: "re_goodkey_1234567890" }, oca);
const oset = await (await ocf("/api/settings", null, oca)).json();
ok(okey.status === 200 && oset.hook_url && oset.hook_url.startsWith(H + "/hook/"), "Resend key sealed with the made key; webhook on the kept address", { s: okey.status, h: oset.hook_url });
await oc.dispose();
const pw = mk({ SELF_HOSTED: "1", ENC_KEY: "correct horse battery staple, any length" });
const p1 = await pw.dispatchFetch(H + "/api/auth/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "me@self.test", password: "longenough1", store_name: "Mine" }) });
const pck = (p1.headers.get("set-cookie") || "").match(/mv=([^;]*)/)[1];
const pk = await pw.dispatchFetch(H + "/api/settings/resend", { method: "POST", headers: { "content-type": "application/json", cookie: "mv=" + pck }, body: JSON.stringify({ key: "re_goodkey_1234567890" }) });
ok(p1.status === 200 && pk.status === 200, "a plain-text ENC_KEY works too");
await pw.dispose();

/* ---------------- site traffic (owner only) ---------------- */
console.log("site traffic");
const st = mk({ OWNER_ACCOUNT: "1" });
const stf = (p, h, b, c) => st.dispatchFetch(H + p, { cf: { asOrganization: "Comcast Cable Communications", country: "US" }, method: b ? "POST" : "GET", headers: { ...(h || {}), ...(c ? { cookie: "mv=" + c } : {}) }, body: b ? JSON.stringify(b) : undefined, redirect: "manual" });
const so = await stf("/api/auth/signup", { "content-type": "application/json" }, { email: "owner@site.test", password: "longenough1", store_name: "Owner" });
const soc = (so.headers.get("set-cookie") || "").match(/mv=([^;]*)/)[1];
const hp = await (await stf("/", HUMAN)).text();
const vidm = hp.match(/"vid":"([^"]+)"/);
ok(vidm && hp.includes('navigator.sendBeacon("/t/v"'), "home page carries a visit id and the beacon");
await stf("/", { "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" });
await stf("/", { "user-agent": "curl/8.4.0" });
await stf("/", { "user-agent": "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)" });
await stf("/", HUMAN);  // a browser that never runs the page
await stf("/", HUMAN, null, soc);  // the owner, signed in
await new Promise((res) => setTimeout(res, 80));
ok((await stf("/t/v", { "content-type": "text/plain" }, { v: vidm[1], k: "engaged" })).status === 204, "beacon accepted");
await stf("/t/v", { "content-type": "text/plain" }, { v: vidm[1], k: "click", x: "buy" });
await stf("/t/v", { "content-type": "text/plain" }, { v: vidm[1], k: "click", x: "evil" });
const tr = await (await stf("/api/platform/traffic?days=7&tz=300", {}, null, soc)).json();
ok(tr.totals.people === 1 && tr.totals.people_u === 1 && tr.totals.engaged === 1, "one person counted", tr.totals);
ok(tr.totals.crawler === 1 && tr.totals.script === 1 && tr.totals.preview === 1 && tr.totals.nojs === 1 && tr.totals.signed_in === 1, "bots sorted: crawler, script, link preview, never ran the page; owner left out", tr.totals);
ok(tr.clicks.buy === 1 && tr.series.length === 7 && tr.bots.some((b) => b.name === "Google") && tr.bots.some((b) => b.name === "LinkedIn"), "clicks, days and bot names", { c: tr.clicks, b: tr.bots });
const vrow = await (await st.getD1Database("DB")).prepare("SELECT clicks FROM visits WHERE vid = ?").bind(vidm[1]).first();
ok(vrow.clicks === "buy", "only known clicks are stored");
ok((await stf("/api/platform/traffic", {}, null, soc + "x")).status === 401, "traffic needs a session");
await stf("/api/auth/logout", { "content-type": "application/json" }, {}, soc);
await st.dispose();
const sht = mk({ SELF_HOSTED: "1" });
const shh = await (await sht.dispatchFetch(H + "/login", { headers: HUMAN })).text();
ok(!shh.includes("sendBeacon"), "self-hosted copies do not track visits");
await sht.dispose();

await mf.dispose();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
