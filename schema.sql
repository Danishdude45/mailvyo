-- Mailvyo database (Cloudflare D1). Every customer table carries ws = the workspace it belongs to.
-- The worker also runs these statements on start-up, so a fresh database needs no manual step.

CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  name TEXT,
  pass_hash TEXT NOT NULL,
  pass_salt TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,               -- sha256 of the cookie value
  account_id INTEGER NOT NULL,
  ws TEXT,                           -- workspace in view
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resets (
  id TEXT PRIMARY KEY,               -- sha256 of the reset code
  account_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);
CREATE TABLE IF NOT EXISTS invites (
  code TEXT PRIMARY KEY,
  email TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  used_by INTEGER,
  used_at TEXT
);
CREATE TABLE IF NOT EXISTS waitlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  source TEXT,
  country TEXT,
  ip_hash TEXT,
  created_at TEXT NOT NULL,
  invited_at TEXT
);

CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  site TEXT,
  from_name TEXT, from_email TEXT, reply_to TEXT, company TEXT, address TEXT,
  accent TEXT NOT NULL DEFAULT '#14233a',
  -- Resend (the customer's own account)
  resend_key TEXT, resend_ok INTEGER NOT NULL DEFAULT 0, resend_note TEXT,
  hook_id TEXT, hook_secret TEXT, hook_seen_at TEXT,
  domain_status TEXT, domain_records TEXT, domain_checked TEXT,
  -- Shopify
  shop_domain TEXT, shop_client_id TEXT, shop_secret TEXT, shop_token TEXT, shop_token_exp TEXT,
  shopify_ok INTEGER NOT NULL DEFAULT 0, shopify_note TEXT, shop_info_at TEXT,
  last_poll TEXT, orders_cursor TEXT, customers_cursor TEXT, winback_at TEXT,
  -- sending limits and brakes
  daily_max INTEGER NOT NULL DEFAULT 500, warmup_start TEXT,
  paused TEXT, paused_at TEXT, brake_from TEXT,
  -- billing
  plan TEXT NOT NULL DEFAULT 'trial', trial_ends TEXT, tier TEXT NOT NULL DEFAULT 'base',
  stripe_customer TEXT, stripe_sub TEXT, period_end TEXT,
  tick_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ws_account ON workspaces (account_id);

CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL,
  email TEXT NOT NULL,
  first_name TEXT, last_name TEXT, shopify_id TEXT,
  source TEXT NOT NULL DEFAULT 'shopify',
  consent TEXT NOT NULL DEFAULT 'not_subscribed',   -- subscribed | not_subscribed | unsubscribed
  consent_at TEXT,
  status TEXT NOT NULL DEFAULT 'active',            -- active | unsubscribed | bounced | complained
  reason TEXT,
  orders_count INTEGER NOT NULL DEFAULT 0, total_spent REAL NOT NULL DEFAULT 0, last_order_at TEXT,
  last_open_at TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (ws, email)
);
CREATE INDEX IF NOT EXISTS contacts_send ON contacts (ws, status, consent, id);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, contact_id INTEGER, type TEXT NOT NULL, ext_id TEXT NOT NULL,
  at TEXT NOT NULL, amount REAL, data TEXT, cancelled INTEGER NOT NULL DEFAULT 0,
  attr_send_id INTEGER, attr_flow_id INTEGER, attr_campaign_id INTEGER,
  created_at TEXT NOT NULL,
  UNIQUE (ws, type, ext_id)
);
CREATE INDEX IF NOT EXISTS events_contact ON events (contact_id, type, at);

CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0, enabled_at TEXT, needs_consent INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE (ws, kind)
);
CREATE TABLE IF NOT EXISTS steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  flow_id INTEGER NOT NULL, pos INTEGER NOT NULL, delay_hours REAL NOT NULL DEFAULT 0,
  subject TEXT, preheader TEXT, html TEXT, enabled INTEGER NOT NULL DEFAULT 1, updated_at TEXT,
  UNIQUE (flow_id, pos)
);
CREATE TABLE IF NOT EXISTS enrollments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  flow_id INTEGER NOT NULL, ws TEXT NOT NULL, contact_id INTEGER NOT NULL, event_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', next_pos INTEGER NOT NULL DEFAULT 0, next_at TEXT NOT NULL,
  exit_reason TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (flow_id, event_id)
);
CREATE INDEX IF NOT EXISTS enr_due ON enrollments (ws, status, next_at);
CREATE INDEX IF NOT EXISTS enr_contact ON enrollments (contact_id, status);

CREATE TABLE IF NOT EXISTS campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, name TEXT NOT NULL,
  subject TEXT, preheader TEXT, html TEXT,
  audience TEXT NOT NULL DEFAULT 'subscribed',      -- subscribed | engaged
  status TEXT NOT NULL DEFAULT 'draft',             -- draft | scheduled | sending | paused | sent | canceled
  scheduled_at TEXT, started_at TEXT, finished_at TEXT,
  total INTEGER NOT NULL DEFAULT 0, cursor_id INTEGER NOT NULL DEFAULT 0, note TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS camp_due ON campaigns (status, scheduled_at);

CREATE TABLE IF NOT EXISTS sends (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, kind TEXT NOT NULL,             -- flow | campaign
  flow_id INTEGER, step_id INTEGER, enrollment_id INTEGER, campaign_id INTEGER,
  contact_id INTEGER, email TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'sending', test INTEGER NOT NULL DEFAULT 0,
  resend_id TEXT, sent_at TEXT, delivered_at TEXT,
  opened_at TEXT, h_open_at TEXT, clicked_at TEXT, h_click_at TEXT,
  bounced_at TEXT, complained_at TEXT, unsub_at TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS sends_resend ON sends (resend_id);
CREATE INDEX IF NOT EXISTS sends_contact ON sends (contact_id, sent_at);
CREATE INDEX IF NOT EXISTS sends_ws ON sends (ws, sent_at);
CREATE INDEX IF NOT EXISTS sends_campaign ON sends (campaign_id);
CREATE UNIQUE INDEX IF NOT EXISTS sends_campaign_contact ON sends (campaign_id, contact_id) WHERE campaign_id IS NOT NULL AND test = 0;

CREATE TABLE IF NOT EXISTS links (
  owner TEXT NOT NULL,                              -- s<stepId> or c<campaignId>
  idx INTEGER NOT NULL, url TEXT NOT NULL,
  PRIMARY KEY (owner, idx)
);

CREATE TABLE IF NOT EXISTS log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT, ts TEXT NOT NULL, type TEXT NOT NULL, email TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS log_ws ON log (ws, id);

-- Lists: named groups of people inside a workspace. A campaign can go to one list.
CREATE TABLE IF NOT EXISTS lists (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,
  UNIQUE (ws, name)
);
CREATE TABLE IF NOT EXISTS list_members (
  list_id INTEGER NOT NULL, contact_id INTEGER NOT NULL, added_at TEXT NOT NULL,
  PRIMARY KEY (list_id, contact_id)
);
CREATE INDEX IF NOT EXISTS list_members_contact ON list_members (contact_id);

-- Every open and click, with who answered it (people or scanners), for engagement scores and delivery checks.
CREATE TABLE IF NOT EXISTS hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ws TEXT NOT NULL, send_id INTEGER NOT NULL, kind TEXT NOT NULL,  -- open | click
  idx INTEGER, ts TEXT NOT NULL, secs REAL, org TEXT, country TEXT, ua TEXT,
  machine INTEGER NOT NULL DEFAULT 0, reason TEXT
);
CREATE INDEX IF NOT EXISTS hits_send ON hits (send_id);
CREATE INDEX IF NOT EXISTS hits_ws ON hits (ws, ts);

-- Your own follow-up with engaged people (Engagement page).
CREATE TABLE IF NOT EXISTS marks (
  ws TEXT NOT NULL, contact_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',               -- new | emailed | replied | meeting | not a fit
  note TEXT, first_emailed_at TEXT, last_emailed_at TEXT, email_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT,
  PRIMARY KEY (ws, contact_id)
);

-- Who runs the mailboxes of each email domain (from its MX records), for the delivery check.
CREATE TABLE IF NOT EXISTS mx_cache (
  domain TEXT PRIMARY KEY, kind TEXT, checked_at TEXT
);

-- Visits to the public pages (hosted mailvyo.com only), for the owner's Site traffic page.
CREATE TABLE IF NOT EXISTS visits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vid TEXT NOT NULL, ts TEXT NOT NULL, path TEXT NOT NULL,
  ref TEXT, utm TEXT, country TEXT, org TEXT, ua TEXT, who TEXT,
  kind TEXT NOT NULL, bot TEXT,                     -- browser | signed_in | crawler | preview | script | cloud
  js INTEGER NOT NULL DEFAULT 0, engaged INTEGER NOT NULL DEFAULT 0, clicks TEXT
);
CREATE INDEX IF NOT EXISTS visits_ts ON visits (ts);
CREATE INDEX IF NOT EXISTS visits_vid ON visits (vid);

-- Self-host settings kept by the app itself (a generated ENC_KEY, the public address).
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT
);
