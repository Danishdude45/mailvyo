/* Accounts, sessions, invites, password reset. Sessions are a random cookie; only its SHA-256 is stored. */
import { EMAIL_RE, json, now, sha256, randomId, hashPassword, safeEqual, log, resend, base, esc, rows } from "./util.js";
import { selfHosted } from "./db.js";
import { createWorkspace } from "./workspace.js";

const COOKIE = "mv";
const SESSION_DAYS = 30;

function cookieOf(request) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)mv=([A-Za-z0-9_-]{20,})/);
  return m ? m[1] : null;
}
export async function getSession(request, env) {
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
  const since = new Date(Date.now() - 15 * 60000).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM log WHERE type = 'login_failed' AND email = ? AND ts > ?").bind(email, since).first();
  return r.n >= 8;
}

export async function signup(request, env, body) {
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

export async function login(request, env, body) {
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!email || !password) return json({ error: "Enter your email and password." }, 400);
  if (await tooManyTries(env, email)) return json({ error: "Too many tries. Wait 15 minutes, or reset your password." }, 429);
  const a = await env.DB.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first();
  const check = await hashPassword(password, a ? a.pass_salt : undefined);
  if (!a || !safeEqual(check.hash, a.pass_hash)) {
    await log(env, null, "login_failed", email, null);
    return json({ error: "That email and password don't match." }, 401);
  }
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(a.id).first();
  return json({ ok: true }, 200, { "set-cookie": await startSession(env, a.id, ws && ws.id) });
}

export async function logout(request, env) {
  const raw = cookieOf(request);
  if (raw) await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(await sha256(raw)).run();
  return json({ ok: true }, 200, { "set-cookie": setCookie("x", 0) });
}

/** Mailvyo's own emails (password reset) go out through SYSTEM_RESEND_KEY from SYSTEM_FROM. */
async function systemEmail(env, to, subject, bodyHtml) {
  if (!env.SYSTEM_RESEND_KEY || !env.SYSTEM_FROM) return false;
  const r = await resend(env, env.SYSTEM_RESEND_KEY, "POST", "/emails", {
    from: env.SYSTEM_FROM, to: [to], subject,
    html: `<div style="font:16px/1.6 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#14233a;max-width:520px">${bodyHtml}<p style="color:#4c5566;font-size:13px;margin-top:28px">Mailvyo</p></div>`,
  });
  return r.ok;
}
export async function forgot(request, env, body) {
  const email = String(body.email || "").trim().toLowerCase();
  const a = EMAIL_RE.test(email) ? await env.DB.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first() : null;
  if (a && !(await tooManyTries(env, email))) {
    const code = randomId(24);
    await env.DB.prepare("INSERT INTO resets (id, account_id, expires_at) VALUES (?, ?, ?)").bind(await sha256(code), a.id, new Date(Date.now() + 3600e3).toISOString()).run();
    const link = `${base(env)}/reset?code=${code}`;
    const sent = await systemEmail(env, email, "Reset your Mailvyo password", `<p>Someone asked to reset the password for your Mailvyo account. If that was you, choose a new password here:</p><p><a href="${esc(link)}" style="color:#e2401c;font-weight:600">Choose a new password</a></p><p>The link works for one hour. If you didn't ask for this, ignore this email.</p>`);
    await log(env, null, sent ? "reset_sent" : "reset_unsent", email, sent ? null : "no system email configured");
  }
  if (email) await log(env, null, "login_failed", email, "reset request"); // counts toward the rate limit
  return json({ ok: true });
}
export async function reset(request, env, body) {
  const code = String(body.code || "");
  const password = String(body.password || "");
  if (password.length < 10) return json({ error: "Use a password of at least 10 characters." }, 400);
  const r = code ? await env.DB.prepare("SELECT * FROM resets WHERE id = ?").bind(await sha256(code)).first() : null;
  if (!r || r.used_at || Date.parse(r.expires_at) < Date.now()) return json({ error: "This reset link has expired. Ask for a new one." }, 400);
  const { hash, salt } = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare("UPDATE accounts SET pass_hash = ?, pass_salt = ? WHERE id = ?").bind(hash, salt, r.account_id),
    env.DB.prepare("UPDATE resets SET used_at = ? WHERE id = ?").bind(now(), r.id),
    env.DB.prepare("DELETE FROM sessions WHERE account_id = ?").bind(r.account_id),
  ]);
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE account_id = ? ORDER BY created_at LIMIT 1").bind(r.account_id).first();
  return json({ ok: true }, 200, { "set-cookie": await startSession(env, r.account_id, ws && ws.id) });
}

export async function me(env, session) {
  const list = await rows(env.DB.prepare("SELECT id, name, plan, shopify_ok, domain_status FROM workspaces WHERE account_id = ? ORDER BY created_at").bind(session.account_id));
  return { email: session.email, name: session.name, ws: session.ws, workspaces: list, self_hosted: selfHosted(env) };
}
export async function switchWorkspace(env, session, id) {
  const ws = await env.DB.prepare("SELECT id FROM workspaces WHERE id = ? AND account_id = ?").bind(String(id || ""), session.account_id).first();
  if (!ws) return json({ error: "Unknown workspace" }, 404);
  await env.DB.prepare("UPDATE sessions SET ws = ? WHERE id = ?").bind(ws.id, session.id).run();
  return json({ ok: true });
}
export async function changePassword(env, session, body) {
  const a = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(session.account_id).first();
  const check = await hashPassword(String(body.current || ""), a.pass_salt);
  if (!safeEqual(check.hash, a.pass_hash)) return json({ error: "Your current password is not right." }, 400);
  if (String(body.password || "").length < 10) return json({ error: "Use a new password of at least 10 characters." }, 400);
  const { hash, salt } = await hashPassword(String(body.password));
  await env.DB.batch([
    env.DB.prepare("UPDATE accounts SET pass_hash = ?, pass_salt = ? WHERE id = ?").bind(hash, salt, a.id),
    env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND id != ?").bind(a.id, session.id),
  ]);
  return json({ ok: true });
}
