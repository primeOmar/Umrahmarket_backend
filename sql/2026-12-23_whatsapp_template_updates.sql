-- Change the wording of a WhatsApp template that is already live, safely:
-- the new wording is created in Twilio and sent for approval as the "next"
-- version, while the approved one keeps sending. Once WhatsApp approves the
-- new one, the backend switches over by itself (checked every 5 minutes).
-- Safe to run more than once.
alter table public.whatsapp_templates
  add column if not exists live_wording       text,        -- fingerprint of the wording that content_sid carries
  add column if not exists next_content_sid   text check (next_content_sid is null or next_content_sid ~* '^HX[0-9a-f]{32}$'),
  add column if not exists next_approval_name text,
  add column if not exists next_version       integer,
  add column if not exists next_status        text,        -- approval status of the new wording
  add column if not exists next_reason        text,
  add column if not exists next_wording       text,
  add column if not exists next_submitted_at  timestamptz;
