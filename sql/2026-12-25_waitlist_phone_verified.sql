-- Umrah waiting list: when a WhatsApp code proved the number  ·  2026-12-25
-- Run after 2026-12-24_umrah_waitlist.sql, in the Supabase SQL editor.
-- Additive and safe to run more than once. Run it before deploying the backend.
alter table public.umrah_waitlist add column if not exists phone_verified_at timestamptz;
