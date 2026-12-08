-- ─────────────────────────────────────────────────────────────────────────────
-- Agent-submitted payout details (bank / M-Pesa)  ·  2026-12-08
--
-- Agents enter their own payout destination from the agent dashboard. Nothing
-- in this table moves money: payouts still read only agency_payout_accounts,
-- and a row is copied there only when a superadmin approves it
-- (POST /api/superadmin/payout-details/:id/approve). An agent who edits
-- approved details goes back to 'pending', and the last approved
-- agency_payout_accounts row keeps being used until the change is approved.
--
-- Account / phone / paybill numbers are AES-256-GCM encrypted by the backend
-- (PAYOUT_DETAILS_ENC_KEY) before they reach the database; only the last 4
-- digits are stored in clear, for display.
--
-- Additive only: no existing table, column or PesaPal object is changed.
-- Run once in the Supabase SQL editor.
-- ─────────────────────────────────────────────────────────────────────────────

create table if not exists public.agent_payout_details (
  id                     uuid primary key default gen_random_uuid(),
  agent_id               uuid not null references public.profiles(id) on delete cascade,
  method                 text not null check (method in ('bank', 'mpesa')),
  status                 text not null default 'pending'
                           check (status in ('pending', 'approved', 'rejected')),

  -- bank (settled through a Paystack subaccount on approval)
  bank_code              text,
  bank_name              text,
  account_name           text,
  account_number_enc     text,
  account_number_last4   text,
  settlement_currency    text check (settlement_currency in ('KES', 'USD')),

  -- M-Pesa (paid out by Daraja B2B / B2C on approval)
  mpesa_channel          text check (mpesa_channel in ('PAYBILL', 'TILL', 'PHONE')),
  mpesa_number_enc       text,
  mpesa_number_last4     text,
  mpesa_account_ref_enc  text,

  -- review
  submitted_at           timestamptz not null default now(),
  updated_at             timestamptz not null default now(),
  reviewed_by            text,
  reviewed_at            timestamptz,
  rejection_reason       text,
  provider_error         text,

  constraint agent_payout_details_one_per_method unique (agent_id, method),
  constraint agent_payout_details_bank_complete check (
    method <> 'bank' or (bank_code is not null and account_name is not null
                         and account_number_enc is not null and settlement_currency is not null)
  ),
  constraint agent_payout_details_mpesa_complete check (
    method <> 'mpesa' or (mpesa_channel is not null and mpesa_number_enc is not null
                          and (mpesa_channel <> 'PAYBILL' or mpesa_account_ref_enc is not null))
  )
);

create index if not exists agent_payout_details_status_idx
  on public.agent_payout_details (status, updated_at desc);

-- Service-role access only. The backend uses the service key; no browser
-- client (anon / authenticated) may read or write these rows directly.
alter table public.agent_payout_details enable row level security;
revoke all on public.agent_payout_details from anon, authenticated;
