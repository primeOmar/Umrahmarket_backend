-- WhatsApp: repeating campaigns, opt-outs for any number, and small settings.
-- Run after 2026-12-20_whatsapp_templates.sql. Safe to run more than once.

-- Small key/value settings set from the dashboard, e.g. sample_image (the
-- example picture WhatsApp's reviewers see when an image template is submitted).
create table if not exists public.whatsapp_settings (
  key         text primary key,
  value       text,
  updated_by  text,
  updated_at  timestamptz not null default now()
);
alter table public.whatsapp_settings enable row level security;

-- Every number that replied STOP (registered user or not). Broadcasts and
-- campaigns skip these. A START reply removes the row.
create table if not exists public.whatsapp_opt_outs (
  phone        text primary key,          -- E.164, e.g. +254712345678
  opted_out_at timestamptz not null default now(),
  last_message text
);
alter table public.whatsapp_opt_outs enable row level security;

-- A broadcast the server re-sends every interval_days until paused or ended.
-- Editing it (image, text, audience) changes what the next send uses.
create table if not exists public.whatsapp_campaigns (
  id               uuid primary key default gen_random_uuid(),
  name             text not null check (char_length(name) between 1 and 120),
  template_sid     text not null check (template_sid ~* '^HX[0-9a-f]{32}$'),
  template_name    text,                      -- catalog key when it is one of ours
  variables        jsonb not null default '{}'::jsonb,   -- {"1": "whatsapp/…jpg", "2": "{name}", …}
  audience         text not null check (audience in ('selected_agents', 'all_agents', 'clients', 'numbers_only')),
  agent_ids        jsonb not null default '[]'::jsonb,
  extra_numbers    text not null default '',
  interval_days    integer not null default 7 check (interval_days between 1 and 90),
  send_hour        integer not null default 10 check (send_hour between 0 and 23),  -- Nairobi time
  active           boolean not null default true,
  ends_at          timestamptz,
  next_run_at      timestamptz,
  last_run_at      timestamptz,
  last_broadcast_id uuid,
  last_result      jsonb,
  run_count        integer not null default 0,
  created_by       text,
  updated_by       text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create index if not exists whatsapp_campaigns_due_idx on public.whatsapp_campaigns (active, next_run_at);
alter table public.whatsapp_campaigns enable row level security;

-- Which campaign a broadcast came from (null for one-off sends).
alter table public.whatsapp_broadcasts add column if not exists campaign_id uuid;
