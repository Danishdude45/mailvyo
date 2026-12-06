/* The audience: people from Shopify plus anyone imported, with consent and status per person. */
import { json, now, rows, EMAIL_RE, log, esc } from "./util.js";
import { contactStmt } from "./shopify.js";

const FILTERS = {
  all: "1 = 1",
  subscribed: "status = 'active' AND consent = 'subscribed'",
  customers: "orders_count > 0",
  suppressed: "status != 'active'",
};

export async function apiContacts(env, ws, url) {
  const f = FILTERS[url.searchParams.get("filter")] ? url.searchParams.get("filter") : "all";
  const q = String(url.searchParams.get("q") || "").trim().toLowerCase().slice(0, 100);
  const before = parseInt(url.searchParams.get("before") || "0", 10) || 0;
  const params = [ws.id];
  let where = `ws = ?1 AND ${FILTERS[f]}`;
  if (q) { params.push("%" + q.replace(/[%_]/g, "") + "%"); where += ` AND (email LIKE ?${params.length} OR lower(COALESCE(first_name, '') || ' ' || COALESCE(last_name, '')) LIKE ?${params.length})`; }
  if (before) { params.push(before); where += ` AND id < ?${params.length}`; }
  const list = await rows(env.DB.prepare(`SELECT id, email, first_name, last_name, source, consent, status, reason, orders_count, total_spent, last_order_at, last_open_at, created_at FROM contacts WHERE ${where} ORDER BY id DESC LIMIT 50`).bind(...params));
  const counts = await env.DB.prepare(`SELECT COUNT(*) AS all_, SUM(status = 'active' AND consent = 'subscribed') AS subscribed, SUM(orders_count > 0) AS customers, SUM(status != 'active') AS suppressed FROM contacts WHERE ws = ?`).bind(ws.id).first();
  return json({ contacts: list, more: list.length === 50, counts: { all: counts.all_ || 0, subscribed: counts.subscribed || 0, customers: counts.customers || 0, suppressed: counts.suppressed || 0 } });
}

/** Very small CSV reader: quoted fields, commas, semicolons or tabs. */
function parseCsv(text) {
  const nl = text.indexOf("\n");
  const firstLine = nl < 0 ? text : text.slice(0, nl);
  const sep = (firstLine.match(/;/g) || []).length > (firstLine.match(/,/g) || []).length ? ";" : firstLine.includes("\t") && !firstLine.includes(",") ? "\t" : ",";
  const out = [];
  let row = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === sep) { row.push(cell); cell = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && text[i + 1] === "\n") i++; row.push(cell); out.push(row); row = []; cell = ""; }
    else cell += ch;
  }
  if (cell || row.length) { row.push(cell); out.push(row); }
  return out.filter((r) => r.some((c) => c.trim()));
}

export async function apiImport(env, ws, body) {
  if (body.confirm !== true) return json({ error: "Confirm that everyone on this list said yes to getting your emails." }, 400);
  const text = String(body.csv || "");
  if (text.length > 5_000_000) return json({ error: "That file is too large. Split it into files under 5 MB." }, 400);
  const table = parseCsv(text);
  if (!table.length) return json({ error: "The file is empty." }, 400);
  const head = table[0].map((h) => h.trim().toLowerCase().replace(/[^a-z]/g, ""));
  let ei = head.findIndex((h) => h === "email" || h === "emailaddress" || h === "mail");
  let start = 1;
  if (ei < 0) { if (EMAIL_RE.test((table[0][0] || "").trim())) { ei = 0; start = 0; } else return json({ error: "The first row needs a column called email." }, 400); }
  const fi = head.findIndex((h) => h === "firstname" || h === "first" || h === "name");
  const li = head.findIndex((h) => h === "lastname" || h === "last" || h === "surname");
  if (table.length - start > 25000) return json({ error: "That file has more than 25,000 people. Split it into smaller files." }, 400);
  let added = 0, updated = 0, skipped = 0, kept = 0;
  const have = new Map((await rows(env.DB.prepare("SELECT email, status, consent FROM contacts WHERE ws = ?").bind(ws.id))).map((r) => [r.email, r]));
  const seen = new Set();
  const ts = now();
  let stmts = [];
  for (let r = start; r < table.length; r++) {
    const email = String(table[r][ei] || "").trim().toLowerCase();
    if (!EMAIL_RE.test(email) || email.length > 254 || seen.has(email)) { skipped++; continue; }
    seen.add(email);
    const before = have.get(email);
    if (before && (before.status !== "active" || before.consent === "unsubscribed")) { kept++; continue; } // never re-add someone who left
    stmts.push(contactStmt(env, ws, { first_name: fi >= 0 ? String(table[r][fi] || "").trim().slice(0, 80) || null : null, last_name: li >= 0 ? String(table[r][li] || "").trim().slice(0, 80) || null : null, consent: "subscribed", consent_at: ts, source: "import" }, email, ts));
    before ? updated++ : added++;
    if (stmts.length >= 200) { await env.DB.batch(stmts); stmts = []; }
  }
  if (stmts.length) await env.DB.batch(stmts);
  await log(env, ws.id, "import", null, `${added} added, ${updated} updated, ${kept} kept off, ${skipped} skipped`);
  return json({ ok: true, added, updated, kept_off: kept, skipped });
}

export async function apiContactAction(env, ws, id, action) {
  const c = await env.DB.prepare("SELECT * FROM contacts WHERE id = ? AND ws = ?").bind(id, ws.id).first();
  if (!c) return json({ error: "Unknown person" }, 404);
  const ts = now();
  if (action === "unsubscribe") {
    await env.DB.batch([
      env.DB.prepare("UPDATE contacts SET status = 'unsubscribed', consent = 'unsubscribed', reason = 'removed by you', updated_at = ? WHERE id = ?").bind(ts, id),
      env.DB.prepare("UPDATE enrollments SET status = 'exited', exit_reason = 'unsubscribed', updated_at = ? WHERE contact_id = ? AND status = 'active'").bind(ts, id),
    ]);
  } else if (action === "delete") {
    // a privacy request: the person and their history go; sent counts stay, without the address
    await env.DB.batch([
      env.DB.prepare("UPDATE sends SET email = 'deleted', contact_id = NULL WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM enrollments WHERE contact_id = ?").bind(id),
      env.DB.prepare("UPDATE events SET contact_id = NULL, data = NULL WHERE contact_id = ?").bind(id),
      env.DB.prepare("DELETE FROM contacts WHERE id = ?").bind(id),
    ]);
  } else return json({ error: "Unknown action" }, 400);
  await log(env, ws.id, "contact_" + action, action === "delete" ? null : c.email, null);
  return json({ ok: true });
}

export async function apiExport(env, ws) {
  const list = await rows(env.DB.prepare("SELECT email, first_name, last_name, source, consent, status, orders_count, total_spent, last_order_at, created_at FROM contacts WHERE ws = ? ORDER BY id").bind(ws.id));
  const cell = (v) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const head = ["email", "first_name", "last_name", "source", "consent", "status", "orders_count", "total_spent", "last_order_at", "created_at"];
  const csv = [head.join(","), ...list.map((r) => head.map((h) => cell(r[h])).join(","))].join("\n");
  return new Response(csv, { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="${esc(ws.name).replace(/[^A-Za-z0-9 _-]/g, "")} contacts.csv"`, "cache-control": "no-store" } });
}
