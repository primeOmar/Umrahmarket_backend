// services/payments/agentPayoutDetails.service.js
//
// Agent-submitted payout details (bank / M-Pesa) and their superadmin review.
//
// Security model
//  • Agents can only write their OWN row (agent id comes from the verified
//    token, never from the body) and can never mark anything verified.
//  • Submitted details sit in agent_payout_details. Payouts keep reading
//    agency_payout_accounts only; a submission reaches it only when a
//    superadmin approves it. Editing approved details puts the row back to
//    'pending' without touching the live payout account, so a stolen agent
//    session cannot redirect money on its own.
//  • Account / phone / paybill numbers are encrypted at rest (fieldCrypto);
//    agents only ever get the last 4 digits back. Full numbers are returned
//    only on the superadmin per-agent view, and each such read is audited.
//  • Approval is bound to the exact version the admin looked at
//    (expectedUpdatedAt), so a change made while they were reviewing is never
//    approved unseen.
import { supabaseAdmin } from '../../config/supabase.js';
import { encryptField, decryptField, last4 } from '../../utils/fieldCrypto.js';
import { createSubaccount, updateSubaccount, fetchSubaccount, listBanks, isTestMode } from './paystack.client.js';
import { AGENT_CUT_PCT } from './agentCutPolicy.js';

export class PayoutDetailsError extends Error {
  constructor(message, status = 400, code = undefined) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const TABLE = 'agent_payout_details';
const CURRENCIES = ['KES', 'USD'];
const CHANNELS = ['PAYBILL', 'TILL', 'PHONE'];
const nowIso = () => new Date().toISOString();

// ── Bank list (Paystack is the system's bank settlement rail) ───────────────
const BANK_CACHE_MS = 6 * 3600e3;
const bankCache = new Map(); // currency → { at, banks }

export async function listPayoutBanks(currency = 'KES') {
  const cur = String(currency || 'KES').toUpperCase();
  if (!CURRENCIES.includes(cur)) throw new PayoutDetailsError('currency must be KES or USD');
  const hit = bankCache.get(cur);
  if (hit && Date.now() - hit.at < BANK_CACHE_MS) return hit.banks;
  let raw;
  try {
    raw = await listBanks(cur);
  } catch {
    if (hit) return hit.banks; // stale beats nothing
    throw new PayoutDetailsError('The bank list is unavailable right now. Please try again shortly, or add M-Pesa instead.', 503, 'BANKS_UNAVAILABLE');
  }
  const banks = (raw || [])
    .filter((b) => b && b.code && b.name && b.active !== false && b.is_deleted !== true)
    .map((b) => ({ code: String(b.code), name: String(b.name) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  bankCache.set(cur, { at: Date.now(), banks });
  return banks;
}

// ── Validation ──────────────────────────────────────────────────────────────
const str = (v) => (typeof v === 'string' ? v : v == null ? '' : String(v));
const digitsOnly = (v) => str(v).replace(/[\s-]/g, '');

/** 07XXXXXXXX / 01XXXXXXXX / +2547… / 2547… → 2547XXXXXXXX (or null). */
export function normaliseKenyanPhone(v) {
  let d = digitsOnly(v).replace(/^\+/, '');
  if (/^0[17]\d{8}$/.test(d)) d = `254${d.slice(1)}`;
  else if (/^[17]\d{8}$/.test(d)) d = `254${d}`;
  return /^254[17]\d{8}$/.test(d) ? d : null;
}

const ACCOUNT_NAME_RE = /^[\p{L}\p{M}0-9 .,'&()\/-]{2,100}$/u;

export async function validateBank(body = {}) {
  const errors = {};
  const currency = str(body.currency || 'KES').toUpperCase();
  if (!CURRENCIES.includes(currency)) errors.currency = 'Choose KES or USD';

  const accountName = str(body.accountName).trim().replace(/\s+/g, ' ');
  if (!ACCOUNT_NAME_RE.test(accountName)) errors.accountName = 'Enter the account name exactly as the bank has it (2–100 characters)';

  const accountNumber = digitsOnly(body.accountNumber);
  if (!/^\d{6,20}$/.test(accountNumber)) errors.accountNumber = 'Account number must be 6–20 digits';

  const bankCode = str(body.bankCode).trim();
  if (!bankCode || bankCode.length > 20) errors.bankCode = 'Choose your bank';

  if (Object.keys(errors).length) throw Object.assign(new PayoutDetailsError('Please correct the highlighted fields', 422, 'VALIDATION'), { fields: errors });

  // The bank must be one our settlement provider actually supports; its name
  // comes from that list, never from the client.
  const bank = (await listPayoutBanks(currency)).find((b) => b.code === bankCode);
  if (!bank) throw Object.assign(new PayoutDetailsError('That bank is not supported for this currency', 422, 'VALIDATION'), { fields: { bankCode: 'Choose a bank from the list' } });

  return { currency, accountName, accountNumber, bankCode, bankName: bank.name };
}

export function validateMpesa(body = {}) {
  const errors = {};
  const channel = str(body.channel).toUpperCase();
  if (!CHANNELS.includes(channel)) errors.channel = 'Choose Paybill, Till or Phone';

  let number = null;
  if (channel === 'PHONE') {
    number = normaliseKenyanPhone(body.number);
    if (!number) errors.number = 'Enter a Safaricom number like 0712 345 678';
  } else if (channel) {
    number = digitsOnly(body.number);
    if (!/^\d{5,7}$/.test(number)) errors.number = `${channel === 'TILL' ? 'Till' : 'Paybill'} number must be 5–7 digits`;
  }

  let accountRef = null;
  if (channel === 'PAYBILL') {
    accountRef = str(body.accountRef).trim();
    // Daraja's AccountReference is at most 13 characters.
    if (!/^[A-Za-z0-9-]{1,13}$/.test(accountRef)) errors.accountRef = 'Account number for the Paybill: 1–13 letters or digits';
  }

  if (Object.keys(errors).length) throw Object.assign(new PayoutDetailsError('Please correct the highlighted fields', 422, 'VALIDATION'), { fields: errors });
  return { channel, number, accountRef };
}

// ── Views ───────────────────────────────────────────────────────────────────
const SELECT = 'id, agent_id, method, status, bank_code, bank_name, account_name, account_number_enc, account_number_last4, settlement_currency, mpesa_channel, mpesa_number_enc, mpesa_number_last4, mpesa_account_ref_enc, submitted_at, updated_at, reviewed_by, reviewed_at, rejection_reason, provider_error';
const mask = (l4) => (l4 ? `•••• ${l4}` : null);

/** Safe for the agent and for lists: never contains a full number. */
export function maskedView(r) {
  if (!r) return null;
  const base = {
    id: r.id, method: r.method, status: r.status,
    submittedAt: r.submitted_at, updatedAt: r.updated_at, reviewedAt: r.reviewed_at,
    rejectionReason: r.status === 'rejected' ? r.rejection_reason : null,
  };
  return r.method === 'bank'
    ? { ...base, bankCode: r.bank_code, bankName: r.bank_name, accountName: r.account_name, accountNumber: mask(r.account_number_last4), currency: r.settlement_currency }
    : { ...base, channel: r.mpesa_channel, number: mask(r.mpesa_number_last4), hasAccountRef: !!r.mpesa_account_ref_enc };
}

/** Superadmin only: decrypted numbers, for checking against the agency. */
function fullView(r) {
  const v = { ...maskedView(r), agentId: r.agent_id, reviewedBy: r.reviewed_by, providerError: r.provider_error, rejectionReason: r.rejection_reason };
  try {
    if (r.method === 'bank') v.accountNumber = decryptField(r.account_number_enc);
    else { v.number = decryptField(r.mpesa_number_enc); v.accountRef = decryptField(r.mpesa_account_ref_enc); }
  } catch (err) {
    if (err?.name === 'FieldCryptoUnavailableError') throw new PayoutDetailsError('Payout details are temporarily unavailable', 503, 'CRYPTO_UNAVAILABLE');
    v.decryptFailed = true;
  }
  return v;
}

async function rowsForAgent(agentId) {
  const { data, error } = await supabaseAdmin.from(TABLE).select(SELECT).eq('agent_id', agentId);
  if (error) throw new PayoutDetailsError('Could not load payout details', 500);
  return data || [];
}

const byMethod = (rows, view) => ({
  bank: view(rows.find((r) => r.method === 'bank')) ?? null,
  mpesa: view(rows.find((r) => r.method === 'mpesa')) ?? null,
});

// ── Agent side ──────────────────────────────────────────────────────────────
export async function getAgentPayoutDetails(agentId) {
  const rows = await rowsForAgent(agentId);
  const views = byMethod(rows, maskedView);
  return { ...views, hasAny: rows.length > 0, hasApproved: rows.some((r) => r.status === 'approved') };
}

/**
 * Save the agent's bank or M-Pesa details. Resubmitting identical approved
 * details is a no-op (stays approved); any real change goes back to review.
 * @returns {{ detail, changed: boolean }}
 */
export async function saveAgentPayoutDetail(agentId, method, input) {
  const { data: existing, error: lookupErr } = await supabaseAdmin
    .from(TABLE).select(SELECT).eq('agent_id', agentId).eq('method', method).maybeSingle();
  if (lookupErr) throw new PayoutDetailsError('Could not save payout details', 500);

  const fields = method === 'bank'
    ? {
      bank_code: input.bankCode, bank_name: input.bankName, account_name: input.accountName,
      account_number_enc: encryptField(input.accountNumber), account_number_last4: last4(input.accountNumber),
      settlement_currency: input.currency,
    }
    : {
      mpesa_channel: input.channel,
      mpesa_number_enc: encryptField(input.number), mpesa_number_last4: last4(input.number),
      mpesa_account_ref_enc: input.accountRef ? encryptField(input.accountRef) : null,
    };

  if (existing && existing.status !== 'rejected' && sameDetails(existing, method, input)) {
    return { detail: maskedView(existing), changed: false };
  }

  const now = nowIso();
  const row = {
    ...fields, status: 'pending', updated_at: now,
    reviewed_by: null, reviewed_at: null, rejection_reason: null, provider_error: null,
  };
  const q = existing
    ? supabaseAdmin.from(TABLE).update(row).eq('id', existing.id)
    : supabaseAdmin.from(TABLE).insert({ ...row, agent_id: agentId, method, submitted_at: now });
  const { data, error } = await q.select(SELECT).single();
  if (error) {
    // Two tabs inserting at once: the unique (agent_id, method) wins once; retry as an update.
    if (!existing && error.code === '23505') return saveAgentPayoutDetail(agentId, method, input);
    throw new PayoutDetailsError('Could not save payout details', 500);
  }
  return { detail: maskedView(data), changed: true };
}

function sameDetails(r, method, input) {
  try {
    if (method === 'bank') {
      return r.bank_code === input.bankCode && r.account_name === input.accountName
        && r.settlement_currency === input.currency && decryptField(r.account_number_enc) === input.accountNumber;
    }
    return r.mpesa_channel === input.channel && decryptField(r.mpesa_number_enc) === input.number
      && (decryptField(r.mpesa_account_ref_enc) || null) === (input.accountRef || null);
  } catch {
    return false;
  }
}

// ── Superadmin side ─────────────────────────────────────────────────────────
async function agentNames(ids) {
  if (!ids.length) return new Map();
  const { data } = await supabaseAdmin.from('profiles')
    .select('id, first_name, last_name, company_name, agent_number, email').in('id', ids);
  return new Map((data || []).map((p) => [p.id, {
    agentName: p.company_name || `${p.first_name ?? ''} ${p.last_name ?? ''}`.trim() || null,
    agentNumber: p.agent_number ?? null,
    agentEmail: p.email ?? null,
  }]));
}

/** Masked list for the review queue. status: pending | approved | rejected | all */
export async function listSubmissions(status = 'pending') {
  let q = supabaseAdmin.from(TABLE).select(SELECT).order('updated_at', { ascending: false }).limit(500);
  if (status !== 'all') {
    if (!['pending', 'approved', 'rejected'].includes(status)) throw new PayoutDetailsError('Invalid status filter');
    q = q.eq('status', status);
  }
  const { data, error } = await q;
  if (error) throw new PayoutDetailsError('Could not load payout submissions', 500);
  const names = await agentNames([...new Set((data || []).map((r) => r.agent_id))]);
  return (data || []).map((r) => ({ ...maskedView(r), agentId: r.agent_id, providerError: r.provider_error, ...names.get(r.agent_id) }));
}

/** Full (decrypted) details for one agent, plus what payouts currently use. */
export async function getAgentPayoutDetailsForAdmin(agentId) {
  const rows = await rowsForAgent(agentId);
  const { data: live } = await supabaseAdmin.from('agency_payout_accounts')
    .select('provider, mpesa_channel, mpesa_number, paystack_subaccount_code, settlement_currency, verified_at')
    .eq('agent_id', agentId);
  const names = await agentNames([agentId]);
  return {
    agentId, ...names.get(agentId),
    ...byMethod(rows, (r) => (r ? fullView(r) : null)),
    liveAccounts: (live || []).map((a) => ({
      provider: a.provider, verifiedAt: a.verified_at,
      ...(a.provider === 'safaricom'
        ? { channel: a.mpesa_channel, number: a.mpesa_number }
        : { subaccountCode: a.paystack_subaccount_code, currency: a.settlement_currency }),
    })),
  };
}

async function loadForReview(id, expectedUpdatedAt, allowed = ['pending']) {
  const { data: row, error } = await supabaseAdmin.from(TABLE).select(SELECT).eq('id', id).maybeSingle();
  if (error) throw new PayoutDetailsError('Could not load submission', 500);
  if (!row) throw new PayoutDetailsError('Submission not found', 404);
  if (!allowed.includes(row.status)) throw new PayoutDetailsError(`This submission is already ${row.status}`, 409, 'NOT_PENDING');
  if (!expectedUpdatedAt || new Date(expectedUpdatedAt).getTime() !== new Date(row.updated_at).getTime()) {
    throw new PayoutDetailsError('The agent changed these details while you were reviewing. Reload and check them again.', 409, 'STALE');
  }
  return row;
}

/** Mark reviewed only if nobody (agent or another admin) changed it meanwhile. */
async function finishReview(row, fields) {
  const { data, error } = await supabaseAdmin.from(TABLE)
    .update({ ...fields, reviewed_at: nowIso() })
    .eq('id', row.id).eq('status', row.status).eq('updated_at', row.updated_at)
    .select(SELECT);
  if (error) throw new PayoutDetailsError('Could not update submission', 500);
  if (!data?.length) throw new PayoutDetailsError('The submission changed during review. Reload and check it again.', 409, 'STALE');
  return data[0];
}

/**
 * Approve: push the details to the payout rail and mark the live payout
 * account verified. Bank → Paystack subaccount; M-Pesa → Daraja destination.
 */
export async function approveSubmission(id, superadminId, expectedUpdatedAt) {
  // Pending, or rejected/disapproved earlier (the superadmin can re-approve).
  const row = await loadForReview(id, expectedUpdatedAt, ['pending', 'rejected']);
  const reviewer = String(superadminId ?? '');
  const now = nowIso();

  try {
    if (row.method === 'mpesa') {
      const live = {
        agent_id: row.agent_id, provider: 'safaricom', mpesa_channel: row.mpesa_channel,
        mpesa_number: decryptField(row.mpesa_number_enc),
        mpesa_account_ref: row.mpesa_channel === 'PAYBILL' ? decryptField(row.mpesa_account_ref_enc) : null,
        verified_at: now, verified_by: reviewer, updated_at: now,
      };
      const { data: existing } = await supabaseAdmin.from('agency_payout_accounts')
        .select('id').eq('agent_id', row.agent_id).eq('provider', 'safaricom').limit(1);
      const { error } = existing?.[0]
        ? await supabaseAdmin.from('agency_payout_accounts').update(live).eq('id', existing[0].id)
        : await supabaseAdmin.from('agency_payout_accounts').insert(live);
      if (error) throw new Error('Could not save the M-Pesa payout account');
    } else {
      await pushBankToPaystack(row, reviewer);
    }
  } catch (err) {
    if (err?.name === 'FieldCryptoUnavailableError') throw new PayoutDetailsError('Payout details are temporarily unavailable', 503, 'CRYPTO_UNAVAILABLE');
    const message = String(err?.message || 'Provider error').slice(0, 300);
    await supabaseAdmin.from(TABLE).update({ provider_error: message }).eq('id', row.id).eq('updated_at', row.updated_at);
    throw new PayoutDetailsError(
      row.method === 'bank' ? `Paystack refused the bank details: ${message}` : message,
      502, 'PROVIDER_FAILED',
    );
  }

  const done = await finishReview(row, { status: 'approved', reviewed_by: reviewer, rejection_reason: null, provider_error: null });
  return maskedView(done);
}

const isNotFound = (err) => /not\s*found/i.test(String(err?.message || '')) || err?.details?.status === false && /not\s*found/i.test(String(err?.details?.message || ''));

/**
 * Create or update the agency's Paystack subaccount from an approved/approving
 * bank row and save it as their live payout account. Self-healing: if the
 * stored code doesn't exist for the current key (e.g. it was made with the
 * test key and the server now uses the live key), a new one is created.
 * Throws with Paystack's own message on failure.
 * @returns {Promise<{ code: string, created: boolean }>}
 */
export async function pushBankToPaystack(row, reviewer) {
  const now = nowIso();
  const currency = row.settlement_currency;
  const { data: existing } = await supabaseAdmin.from('agency_payout_accounts')
    .select('id, paystack_subaccount_code')
    .eq('agent_id', row.agent_id).eq('provider', 'paystack').eq('settlement_currency', currency)
    .maybeSingle();
  const { data: profile } = await supabaseAdmin.from('profiles')
    .select('company_name, email').eq('id', row.agent_id).maybeSingle();
  const payload = {
    business_name: (profile?.company_name || row.account_name).slice(0, 100),
    settlement_bank: row.bank_code,
    account_number: decryptField(row.account_number_enc),
    // Per-transaction transaction_charge (standard 6%) overrides this; it is a safety net.
    percentage_charge: AGENT_CUT_PCT,
    ...(profile?.email ? { primary_contact_email: profile.email } : {}),
  };

  let usable = existing?.paystack_subaccount_code || null;
  if (usable) {
    try {
      await fetchSubaccount(usable);
    } catch (err) {
      if (!isNotFound(err)) throw err;
      usable = null; // not in this Paystack mode: make a fresh one
    }
  }
  const sub = usable ? await updateSubaccount(usable, { ...payload, active: true }) : await createSubaccount(payload);
  const code = sub?.subaccount_code || usable;
  if (!code) throw new Error('Paystack did not return a subaccount code');
  const live = {
    agent_id: row.agent_id, provider: 'paystack', paystack_subaccount_code: code,
    settlement_currency: currency, verified_at: now, verified_by: String(reviewer ?? ''), updated_at: now,
  };
  const { error } = existing
    ? await supabaseAdmin.from('agency_payout_accounts').update(live).eq('id', existing.id)
    : await supabaseAdmin.from('agency_payout_accounts').insert(live);
  if (error) throw new Error(`Paystack subaccount ${code} was created but could not be saved (${error.message}). Use "Create in Paystack" again to retry.`);
  return { code, created: !usable };
}

/**
 * Superadmin: (re)create the Paystack subaccount from the agency's APPROVED
 * bank details, e.g. after switching from the test to the live key, or when
 * an earlier attempt failed. Records Paystack's error on the row.
 */
export async function resyncBankSubaccount(agentId, currency, superadminId) {
  const cur = String(currency || 'KES').toUpperCase();
  const { data: row, error } = await supabaseAdmin.from(TABLE).select(SELECT)
    .eq('agent_id', agentId).eq('method', 'bank').maybeSingle();
  if (error) throw new PayoutDetailsError('Could not load the bank details', 500);
  if (!row || row.status !== 'approved') {
    throw new PayoutDetailsError('This agency has no approved bank details. Approve their bank details under Agency payout details first.', 409, 'NOT_APPROVED');
  }
  if (row.settlement_currency !== cur) {
    throw new PayoutDetailsError(`The approved bank account settles in ${row.settlement_currency}, not ${cur}.`, 409, 'CURRENCY_MISMATCH');
  }
  try {
    const out = await pushBankToPaystack(row, superadminId);
    await supabaseAdmin.from(TABLE).update({ provider_error: null }).eq('id', row.id);
    return { ...out, mode: isTestMode() ? 'test' : 'live' };
  } catch (err) {
    if (err?.name === 'FieldCryptoUnavailableError') throw new PayoutDetailsError('Payout details are temporarily unavailable (encryption key missing on the server)', 503, 'CRYPTO_UNAVAILABLE');
    const message = String(err?.message || 'Provider error').slice(0, 300);
    await supabaseAdmin.from(TABLE).update({ provider_error: message }).eq('id', row.id);
    throw new PayoutDetailsError(`Paystack refused: ${message}`, 502, 'PROVIDER_FAILED');
  }
}

/** Approved bank details per agency+currency (masked), for the health view. */
export async function approvedBankRows() {
  const { data } = await supabaseAdmin.from(TABLE).select(SELECT).eq('method', 'bank').eq('status', 'approved');
  const names = await agentNames([...new Set((data || []).map((r) => r.agent_id))]);
  return (data || []).map((r) => ({ ...maskedView(r), agentId: r.agent_id, providerError: r.provider_error, ...names.get(r.agent_id) }));
}

/**
 * Disapprove details that were approved: the live payout account is removed
 * (bank → the Paystack link is deleted and the subaccount deactivated in
 * Paystack; M-Pesa → the Daraja destination is deleted), so nothing more is
 * paid there. The row becomes 'rejected' with the reason, which the agent
 * sees; the superadmin can approve it again later, or the agent can resubmit.
 * @returns {{ detail, paystackNote: string|null }}
 */
export async function revokeApproval(id, superadminId, reason, expectedUpdatedAt) {
  const text = str(reason).trim().replace(/\s+/g, ' ');
  if (text.length < 5 || text.length > 500) throw new PayoutDetailsError('Give the agent a reason (5–500 characters)', 422);
  const row = await loadForReview(id, expectedUpdatedAt, ['approved']);
  let paystackNote = null;

  if (row.method === 'bank') {
    const { data: links } = await supabaseAdmin.from('agency_payout_accounts')
      .select('id, paystack_subaccount_code')
      .eq('agent_id', row.agent_id).eq('provider', 'paystack').eq('settlement_currency', row.settlement_currency);
    for (const l of links || []) {
      if (!l.paystack_subaccount_code) continue;
      try {
        await updateSubaccount(l.paystack_subaccount_code, { active: false });
      } catch (err) {
        // Best effort (e.g. a test-mode code under the live key). The link is removed anyway.
        paystackNote = `Could not deactivate ${l.paystack_subaccount_code} in Paystack: ${String(err?.message || 'error').slice(0, 200)}`;
      }
    }
    const { error } = await supabaseAdmin.from('agency_payout_accounts').delete()
      .eq('agent_id', row.agent_id).eq('provider', 'paystack').eq('settlement_currency', row.settlement_currency);
    if (error) throw new PayoutDetailsError('Could not remove the Paystack payout account', 500);
  } else {
    const { error } = await supabaseAdmin.from('agency_payout_accounts').delete()
      .eq('agent_id', row.agent_id).eq('provider', 'safaricom');
    if (error) throw new PayoutDetailsError('Could not remove the M-Pesa payout account', 500);
  }

  const done = await finishReview(row, {
    status: 'rejected', reviewed_by: String(superadminId ?? ''), rejection_reason: text, provider_error: paystackNote,
  });
  return { detail: maskedView(done), paystackNote };
}

export async function rejectSubmission(id, superadminId, reason, expectedUpdatedAt) {
  const text = str(reason).trim().replace(/\s+/g, ' ');
  if (text.length < 5 || text.length > 500) throw new PayoutDetailsError('Give the agent a reason (5–500 characters)', 422);
  const row = await loadForReview(id, expectedUpdatedAt);
  const done = await finishReview(row, { status: 'rejected', reviewed_by: String(superadminId ?? ''), rejection_reason: text });
  return maskedView(done);
}
