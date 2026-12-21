-- WhatsApp templates built in Superadmin → WhatsApp → Template builder.
-- The wording and options live here; the Twilio Content SID and WhatsApp
-- approval status live in whatsapp_templates (same key), like built-in ones.
create table if not exists public.whatsapp_custom_templates (
  key         text primary key check (key ~ '^[a-z][a-z0-9_]{2,49}$'),
  definition  jsonb not null,             -- audience, category, kind, body, buttons, samples, trigger…
  active      boolean not null default true, -- off: automatic sending stops
  created_by  text,
  updated_by  text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

alter table public.whatsapp_custom_templates enable row level security;
-- No policies: only the backend (service role) reads and writes it.
