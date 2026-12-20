-- WhatsApp templates created from Superadmin → WhatsApp → Message templates.
-- One row per catalogued template (services/whatsappTemplates.catalog.js):
-- its Twilio Content SID (HX…) and WhatsApp's approval status.
--
-- The backend sends a template with the SID from its Render env var when that
-- is set, otherwise with the SID stored here once approval_status = 'approved'.
-- So no Render change or redeploy is needed after the dashboard sets one up.
-- Safe to run more than once.

create table if not exists public.whatsapp_templates (
  template_key      text primary key check (template_key ~ '^[a-z0-9_]+$'),
  content_sid       text not null check (content_sid ~* '^HX[0-9a-f]{32}$'),
  approval_name     text,                 -- name submitted to WhatsApp (key, or key_vN after a re-create)
  version           integer not null default 1,
  category          text check (category in ('UTILITY', 'MARKETING')),
  approval_status   text not null default 'not submitted',  -- approved | pending | received | rejected | paused | disabled | not submitted
  rejection_reason  text,
  submitted_at      timestamptz,
  approved_at       timestamptz,
  checked_at        timestamptz,
  created_by        text,
  updated_by        text,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create index if not exists whatsapp_templates_status_idx on public.whatsapp_templates (approval_status);

-- Only the backend (service role) reads/writes this table.
alter table public.whatsapp_templates enable row level security;
