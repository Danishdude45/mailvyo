import SCHEMA from "../schema.sql";

let ready = false;
/** Creates any missing table. Runs once per isolate; every statement is IF NOT EXISTS. */
export async function ensure(env) {
  if (ready) return;
  const stmts = SCHEMA.replace(/--[^\n]*/g, "").split(";").map((s) => s.trim()).filter(Boolean);
  await env.DB.batch(stmts.map((s) => env.DB.prepare(s)));
  ready = true;
}

export const selfHosted = (env) => env.SELF_HOSTED === "1" || env.SELF_HOSTED === "true";

/** Billing state of a workspace: whether it may send, and why not. */
export function billing(env, ws) {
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
export const TIER_LIMIT = { base: 10000, plus: Infinity };
