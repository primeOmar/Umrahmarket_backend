-- Umrah waiting list  ·  2026-12-24
-- Pilgrims who want to be told when Umrah reopens: when they want to go, who
-- is travelling, their budget and their passports. Not a booking: no package
-- and no payment. Written and read only by the backend (RLS on, no policies).
-- Additive and safe to run more than once. Run in the Supabase SQL editor.

create table if not exists public.umrah_waitlist (
  id                   uuid primary key default gen_random_uuid(),
  user_id              uuid not null unique references public.profiles(id) on delete cascade,
  travel_when          text not null,                 -- 'asap' | 'unsure' | 'YYYY-MM'
  adults               integer not null default 1 check (adults between 1 and 30),
  children             integer not null default 0 check (children between 0 and 30),
  infants              integer not null default 0 check (infants between 0 and 30),
  budget_amount        numeric(12,2) not null check (budget_amount > 0),   -- per adult, as typed
  budget_currency      text not null check (budget_currency in ('KES', 'USD')),
  budget_usd           numeric(12,2) not null,        -- same budget in USD, to match packages
  departure_city       text,
  notes                text,
  phone                text not null,                 -- WhatsApp number, E.164
  consent_at           timestamptz not null,          -- agreed to us keeping the passport
  received_notified_at timestamptz,                   -- "passport received" message sent
  reopen_tried_at      timestamptz,
  reopened_notified_at timestamptz,                   -- "Umrah is open" message sent
  reopen_result        jsonb,                         -- { email, whatsapp, packages }
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);

-- Joining opens an account without a password; true until they create one.
alter table public.umrah_waitlist add column if not exists needs_password boolean not null default false;

create table if not exists public.umrah_waitlist_passports (
  id                  uuid primary key default gen_random_uuid(),
  waitlist_id         uuid not null references public.umrah_waitlist(id) on delete cascade,
  user_id             uuid not null references public.profiles(id) on delete cascade,
  traveler_index      integer not null check (traveler_index between 0 and 29),
  -- draft: photo scanned, details not confirmed yet · verified: matches the scan
  -- manual_review: our team should look · rejected: a new photo was asked for
  verification_status text not null default 'draft'
                        check (verification_status in ('draft', 'verified', 'manual_review', 'rejected')),
  surname             text,
  given_names         text,
  passport_number     text,
  nationality         text,
  date_of_birth       date,
  passport_expiry     date,
  image_key           text,                           -- private bucket
  image_url           text,
  mrz_raw             text,
  ocr_confidence      numeric(5,2),
  match_details       jsonb,
  review_note         text,
  draft               jsonb,                          -- latest scan, until confirmed
  confirmed_at        timestamptz,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  unique (user_id, traveler_index)
);

create index if not exists umrah_waitlist_created_idx on public.umrah_waitlist (created_at desc);
create index if not exists umrah_waitlist_passports_list_idx on public.umrah_waitlist_passports (waitlist_id);

alter table public.umrah_waitlist enable row level security;
alter table public.umrah_waitlist_passports enable row level security;
