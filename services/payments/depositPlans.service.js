// services/payments/depositPlans.service.js
// Package deposit plans: pay for a chosen Umrah package in bits ("Lipa Mdogo"
// for a specific package) before a deadline. Card deposits go through
// Paystack, M-Pesa deposits through Safaricom Daraja (STK push to the
// pilgrim's phone, paid into Umrah Market's paybill).
//
// Money flow
//   • Every deposit settles into Umrah Market's HOLDING account: for card the
//     Paystack main account's settlement bank, or the subaccount in
//     PAYSTACK_HOLDING_SUBACCOUNT (ACCT_…) if set; for M-Pesa our paybill
//     (MPESA_SHORTCODE). No split to the agency: the money is held until the
//     package is fully paid.
//   • Pilgrim-side charges: M-Pesa (Daraja) deposits pay the M-Pesa
//     transaction fee on top (Superadmin's collection tariff bands, the same
//     fee as direct M-Pesa checkout; mpesaTariffs.js). Kenyan cards: none.
//     International cards: +1.3% on top (told before paying; agentCut.js). Safaricom's own M-Pesa
//     charge is taken from the pilgrim's wallet by Safaricom, never by us.
//   • The agency receives the package price minus the standard 6% (2.9%
//     processing, 1.6% marketing, 1.5% platform). Every transaction and
//     transfer cost is paid out of the 6%. The 6% is stamped on the payment
//     (payments.agent_cut_pct) so Accounting shows the same figures.
//   • When the principal reaches the package price the plan COMPLETES: a
//     booking is created plus a SUCCESS payment with disbursed = false, so the
//     agency's share appears in Superadmin → Accounting for manual payout,
//     same 6% policy as Lipa Mdogo Mdogo redemptions.
//   • Deadline missed → OVERDUE. The money is kept and can be moved to another
//     package of the pilgrim's choice (transferPlan).
//
// Exactly once: a deposit is credited by the caller that moves its row from
// non-SUCCESS to SUCCESS (conditional update); a plan completes for the caller
// that moves it from ACTIVE/OVERDUE to COMPLETED. Totals are recomputed from
// the transaction ledger every time, never incremented.
//
// Env (all optional except the Paystack keys):
//   DEPOSIT_PLANS_ENABLED=true            show/allow new plans (existing plans always settle)
//   DEPOSIT_PLAN_DEADLINE_DAYS_BEFORE=30  deadline = departure date − N days
//   DEPOSIT_PLAN_MIN_LEAD_DAYS=7          a plan needs at least N days before its deadline
//   DEPOSIT_PLAN_MIN_FIRST_PCT=10         first deposit ≥ N% of the package price
//   DEPOSIT_PLAN_MIN_DEPOSIT_KES=1000     every later deposit ≥ this (or the balance)
//   PAYSTACK_HOLDING_SUBACCOUNT=ACCT_…    settle deposits to this subaccount
//   DEPOSIT_PLAN_CALLBACK_URL             default `${FRONTEND_URL}/payment-plans/callback`
//   DEPOSIT_PLAN_MPESA_CALLBACK_URL       Daraja result URL; default derived from MPESA_CALLBACK_URL
//                                         or BACKEND_PUBLIC_URL → /api/deposit-plans/mpesa/callback
//   MPESA_CONSUMER_KEY / MPESA_CONSUMER_SECRET / MPESA_SHORTCODE / MPESA_PASSKEY / MPESA_ENV
//                                         the existing Daraja settings (shared with Lipa Mdogo Mdogo)
import crypto from 'crypto';
import { supabaseAdmin } from '../../config/supabase.js';
import { prepareBookingCheckout, CheckoutError, isValidPackageId } from './bookingCheckout.js';
import { initializeTransaction, verifyTransaction } from './paystack.client.js';
import { stkPush, stkQuery } from '../Mpesaservice.js';
import { insertBookingOnce, BOOKING_SELECT_FULL } from './exactlyOnce.js';
import { INTL_CARD_SURCHARGE_PCT, AGENT_CUT_PCT, cutFinancials } from './agentCut.js';
import { isPackageExpired } from '../../utils/packageExpiry.js';
import { loadSafaricomTariffs, mpesaFeeFrom, hasCollectionTariff } from './mpesaTariffs.js';

// ── Configuration ────────────────────────────────────────────────────────────
const pos = (v, fallback) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
};

export function planConfig() {
  const frontend = (process.env.FRONTEND_URL || 'https://umrahmarket.net').replace(/\/$/, '');
  return {
    enabled: String(process.env.DEPOSIT_PLANS_ENABLED || '').toLowerCase() === 'true',
    // Pilgrim-side charges: Kenyan cards none; international cards +1.3%;
    // M-Pesa the transaction fee from the tariff bands (not a percentage).
    feeCardPct: 0,
    feeMpesaPct: 0,
    feeIntlCardPct: INTL_CARD_SURCHARGE_PCT,
    deadlineDaysBefore: Math.round(pos(process.env.DEPOSIT_PLAN_DEADLINE_DAYS_BEFORE, 30)),
    minLeadDays: Math.round(pos(process.env.DEPOSIT_PLAN_MIN_LEAD_DAYS, 7)),
    minFirstPct: pos(process.env.DEPOSIT_PLAN_MIN_FIRST_PCT, 10),
    minDepositKes: Math.max(1, Math.round(pos(process.env.DEPOSIT_PLAN_MIN_DEPOSIT_KES, 1000))),
    maxChargeKes: { mpesa: 250_000, card: 1_000_000 },   // Safaricom caps one M-Pesa payment at KES 250,000
    holdingSubaccount: (process.env.PAYSTACK_HOLDING_SUBACCOUNT || '').trim() || null,
    callbackUrl: (process.env.DEPOSIT_PLAN_CALLBACK_URL || `${frontend}/payment-plans/callback`).replace(/\/$/, ''),
    frontendUrl: frontend,
    mpesaCallbackUrl: mpesaCallbackUrl(),
  };
}

function mpesaCallbackUrl() {
  if (process.env.DEPOSIT_PLAN_MPESA_CALLBACK_URL) return process.env.DEPOSIT_PLAN_MPESA_CALLBACK_URL.trim();
  const base = process.env.MPESA_CALLBACK_URL || '';
  if (base.includes('/api/payments/mpesa/callback')) {
    return base.replace('/api/payments/mpesa/callback', '/api/deposit-plans/mpesa/callback');
  }
  if (process.env.BACKEND_PUBLIC_URL) {
    return `${process.env.BACKEND_PUBLIC_URL.replace(/\/$/, '')}/api/deposit-plans/mpesa/callback`;
  }
  return null;
}

const MPESA_KEYS = ['MPESA_CONSUMER_KEY', 'MPESA_CONSUMER_SECRET', 'MPESA_SHORTCODE', 'MPESA_PASSKEY'];

/** What the server is missing for each deposit channel (Render settings). */
export function channelReadiness(cfg = planConfig(), { mpesaTariff = true } = {}) {
  const cardMissing = process.env.PAYSTACK_SECRET_KEY ? [] : ['PAYSTACK_SECRET_KEY'];
  const mpesaMissing = MPESA_KEYS.filter((k) => !process.env[k]);
  if (!cfg.mpesaCallbackUrl) mpesaMissing.push('DEPOSIT_PLAN_MPESA_CALLBACK_URL (or MPESA_CALLBACK_URL)');
  if (!mpesaTariff) mpesaMissing.push('M-Pesa transaction fee bands (Superadmin → Payments → M-Pesa tariffs)');
  return {
    card: { ready: cardMissing.length === 0, missing: cardMissing },
    mpesa: { ready: mpesaMissing.length === 0, missing: mpesaMissing },
  };
}

/** Is a current M-Pesa collection tariff configured? (false if it can't be read). */
export async function mpesaTariffReady() {
  try { return hasCollectionTariff(await loadSafaricomTariffs()); } catch { return false; }
}

/** Which deposit channels the server is configured for (keys only, no switches). */
export function channelsAvailable(cfg = planConfig()) {
  const r = channelReadiness(cfg);
  return { card: r.card.ready, mpesa: r.mpesa.ready };
}

// ── Dashboard switches (deposit_plan_settings) ──────────────────────────────
// Superadmin turns "pay in bits" and each channel on from the dashboard.
// The migration seeds the row OFF. Before the migration (no table / no row)
// the old DEPOSIT_PLANS_ENABLED setting decides. DEPOSIT_PLANS_ENABLED=false
// is an emergency stop that overrides the dashboard.
const SETTINGS_CACHE_MS = 15_000;
let settingsCache = { at: 0, value: null };
export function invalidatePlanSettings() { settingsCache = { at: 0, value: null }; }

/** The settings row, or null when the table / row does not exist yet. */
export async function loadPlanSettings({ fresh = false } = {}) {
  if (!fresh && settingsCache.at && Date.now() - settingsCache.at < SETTINGS_CACHE_MS) return settingsCache.value;
  let value = null;
  try {
    const { data, error } = await supabaseAdmin.from('deposit_plan_settings')
      .select('enabled, card_enabled, mpesa_enabled, updated_by, updated_at').eq('id', 1).maybeSingle();
    if (!error && data) value = data;
  } catch { /* not migrated yet */ }
  settingsCache = { at: Date.now(), value };
  return value;
}

export const emergencyStopped = () => String(process.env.DEPOSIT_PLANS_ENABLED || '').trim().toLowerCase() === 'false';

/**
 * What pilgrims can do right now:
 *   channels.card / channels.mpesa → deposits by that channel (switch on AND keys present)
 *   newPlans                       → start a new plan (main switch on AND a channel live)
 */
export async function liveState(cfg = planConfig()) {
  const s = await loadPlanSettings();
  const ready = channelReadiness(cfg, { mpesaTariff: await mpesaTariffReady() });
  if (emergencyStopped()) return { newPlans: false, channels: { card: false, mpesa: false }, source: 'emergency_stop' };
  const channels = {
    card: ready.card.ready && (s ? !!s.card_enabled : true),
    mpesa: ready.mpesa.ready && (s ? !!s.mpesa_enabled : true),
  };
  const main = s ? !!s.enabled : cfg.enabled;
  return { newPlans: main && (channels.card || channels.mpesa), channels, source: s ? 'dashboard' : 'environment' };
}

const MPESA_PHONE_RE = /^254[17]\d{8}$/;
/** 07xx / 01xx / +2547xx / 7xx → 2547xxxxxxxx, or null. */
export function normaliseKenyanPhone(raw) {
  const d = String(raw || '').replace(/\D/g, '');
  let out = null;
  if (d.startsWith('254') && d.length === 12) out = d;
  else if (d.startsWith('0') && d.length === 10) out = `254${d.slice(1)}`;
  else if ((d.startsWith('7') || d.startsWith('1')) && d.length === 9) out = `254${d}`;
  return out && MPESA_PHONE_RE.test(out) ? out : null;
}

export const CHANNELS = Object.freeze(['card', 'mpesa']);
export const PROVIDER_FOR = Object.freeze({ card: 'paystack', mpesa: 'daraja' });
const OPEN = ['ACTIVE', 'OVERDUE'];

export class PlanError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// ── Pure helpers (unit-tested) ───────────────────────────────────────────────
const DAY = 86_400_000;
const round2 = (n) => Math.round(Number(n) * 100) / 100;

export const todayUTC = (now = new Date()) => new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
export const toDateOnly = (d) => d.toISOString().slice(0, 10);
export function parseDateOnly(s) {
  const m = String(s || '').match(/^(\d{4})-(\d{2})-(\d{2})/);
  return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])) : null;
}
export const daysUntil = (dateStr, now = new Date()) => {
  const d = parseDateOnly(dateStr);
  return d ? Math.round((d - todayUTC(now)) / DAY) : null;
};

/** Deadline date (YYYY-MM-DD) for a departure date, or null if there is none. */
export function deadlineFor(availableFrom, cfg = planConfig()) {
  const dep = parseDateOnly(availableFrom);
  if (!dep) return null;
  return toDateOnly(new Date(dep.getTime() - cfg.deadlineDaysBefore * DAY));
}

export const CARD_REGIONS = Object.freeze(['local', 'international']);

/**
 * What the pilgrim pays on top of a principal. Kenyan cards: nothing.
 * International cards: +1.3% (whole shillings, rounded up). M-Pesa: the
 * transaction fee from the collection tariff bands (`tariffs` required).
 */
export function feeFor(principalKes, channel, cfg = planConfig(), cardRegion = 'local', tariffs = null) {
  const principal = Math.round(Number(principalKes));
  if (channel === 'mpesa') {
    let fee;
    try {
      fee = mpesaFeeFrom(tariffs, principal);
    } catch (e) {
      if (e.code === 'TARIFF_NOT_CONFIGURED') {
        throw new PlanError(503, 'M-Pesa is temporarily unavailable. Please pay by card or try again later.', 'MPESA_FEES_NOT_CONFIGURED');
      }
      throw e;
    }
    return { principalKes: principal, feePct: 0, feeKes: fee, totalKes: principal + fee };
  }
  const pct = cardRegion === 'international' ? cfg.feeIntlCardPct : cfg.feeCardPct;
  const fee = Math.ceil((principal * pct) / 100);
  return { principalKes: principal, feePct: pct, feeKes: fee, totalKes: principal + fee };
}

/** Smallest deposit accepted now. Never more than what is left to pay. */
export function minDepositFor({ totalKes, paidKes, isFirst }, cfg = planConfig()) {
  const remaining = Math.max(0, Math.ceil(Number(totalKes) - Number(paidKes)));
  const floor = isFirst
    ? Math.max(cfg.minDepositKes, Math.ceil((Number(totalKes) * cfg.minFirstPct) / 100))
    : cfg.minDepositKes;
  return Math.min(floor, remaining);
}

/**
 * Which reminder (if any) is due today for an ACTIVE plan with a balance.
 * Countdown reminders at 30/14/7/3/1 days and on the deadline day; otherwise
 * a nudge every 14 days. Returns a key that is stored, so each fires once.
 */
export function reminderKeyFor(plan, now = new Date()) {
  const left = daysUntil(plan.deadline, now);
  if (left == null || left < 0) return null;
  if ([30, 14, 7, 3, 1, 0].includes(left)) return `D${left}`;
  const fortnight = Math.floor(todayUTC(now).getTime() / (14 * DAY));
  return `P${fortnight}`;
}

/** Public view of a plan (what the pilgrim's dashboard shows). */
export function planView(plan, { pkg, transactions } = {}) {
  const total = Number(plan.total_kes);
  const paid = Number(plan.paid_kes);
  return {
    id: plan.id,
    status: plan.status,
    packageId: plan.package_id,
    packageName: pkg?.name ?? null,
    agentName: pkg?.agent_name ?? null,
    departureDate: pkg?.available_from ?? null,
    currency: 'KES',
    totalKes: total,
    paidKes: paid,
    balanceKes: Math.max(0, round2(total - paid)),
    surplusKes: Math.max(0, round2(paid - total)),
    feesPaidKes: Number(plan.fees_paid_kes),
    percent: total > 0 ? Math.min(100, Math.floor((paid / total) * 100)) : 0,
    deadline: plan.deadline,
    daysToDeadline: daysUntil(plan.deadline),
    travelerCount: plan.traveler_count,
    travelers: plan.travelers ?? null,
    bookingId: plan.booking_id ?? null,
    transferredToPlanId: plan.transferred_to_plan_id ?? null,
    transferredFromPlanId: plan.transferred_from_plan_id ?? null,
    createdAt: plan.created_at,
    completedAt: plan.completed_at ?? null,
    ...(transactions ? { transactions: transactions.map(txView) } : {}),
  };
}

export function txView(tx) {
  return {
    id: tx.id,
    kind: tx.kind,
    status: tx.status,
    channel: tx.channel,
    cardRegion: tx.card_region ?? null,
    principalKes: Number(tx.principal_kes),
    feePct: Number(tx.fee_pct),
    feeKes: Number(tx.fee_kes),
    totalChargedKes: Number(tx.total_charged_kes),
    receiptNo: tx.receipt_no ?? null,
    mpesaReceipt: tx.mpesa_receipt ?? null,
    reference: tx.paystack_reference ?? null,
    paidAt: tx.paid_at ?? null,
    createdAt: tx.created_at,
  };
}

// ── Data access ──────────────────────────────────────────────────────────────
const nowIso = () => new Date().toISOString();
const newReference = (userId) =>
  `UMD-${String(userId).slice(-6).toUpperCase()}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
const newReceiptNo = () => {
  const d = new Date();
  const ymd = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}`;
  return `UMR-${ymd}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
};
export const isDepositReference = (ref) => /^UMD-[A-Za-z0-9-]{8,90}$/.test(String(ref || ''));

async function loadPackage(packageId) {
  const { data } = await supabaseAdmin
    .from('packages')
    .select('id, name, status, created_by, agent_name, available_from, profit_percentage, price')
    .eq('id', packageId)
    .maybeSingle();
  return data ?? null;
}

export async function getPlanForUser(planId, userId) {
  const { data, error } = await supabaseAdmin.from('deposit_plans').select('*').eq('id', planId).eq('user_id', userId).maybeSingle();
  if (error) throw error;
  return data ?? null;
}

export async function listTransactions(planId) {
  const { data, error } = await supabaseAdmin
    .from('deposit_plan_transactions')
    .select('*')
    .eq('plan_id', planId)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return data || [];
}

/** Recompute the plan's cached totals from its SUCCESS ledger rows. */
export async function refreshTotals(planId) {
  const { data, error } = await supabaseAdmin
    .from('deposit_plan_transactions')
    .select('kind, principal_kes, fee_kes')
    .eq('plan_id', planId)
    .eq('status', 'SUCCESS');
  if (error) throw error;
  let paid = 0;
  let fees = 0;
  for (const t of data || []) {
    const v = Number(t.principal_kes);
    paid += t.kind === 'TRANSFER_OUT' ? -v : v;
    if (t.kind === 'DEPOSIT') fees += Number(t.fee_kes);
  }
  const update = { paid_kes: round2(Math.max(0, paid)), fees_paid_kes: round2(fees), updated_at: nowIso() };
  const { data: plan, error: upErr } = await supabaseAdmin
    .from('deposit_plans').update(update).eq('id', planId).select('*').maybeSingle();
  if (upErr) throw upErr;
  return plan;
}

// ── Quote / create ───────────────────────────────────────────────────────────
/**
 * Price a plan for this pilgrim without saving anything. Uses the same
 * pre-checks and server-side pricing as a full Paystack checkout (package
 * bookable, not already booked, passports verified unless skipped).
 */
export async function quotePlan({ user, packageId, travelers, skipPassportCheck = false }) {
  const cfg = planConfig();
  let q;
  try {
    q = await prepareBookingCheckout({ user, packageId, currency: 'KES', travelers, allowedCurrencies: ['KES'], skipPassportCheck });
  } catch (err) {
    if (err instanceof CheckoutError) throw new PlanError(err.status, err.message, err.code);
    throw err;
  }
  const deadline = deadlineFor(q.pkg.available_from, cfg);
  const left = deadline ? daysUntil(deadline) : null;
  const eligible = !!deadline && left >= cfg.minLeadDays;
  const totalKes = Math.round(q.amountKes);
  return {
    pkg: q.pkg,
    travelers: q.travelers,
    totalTravelers: q.totalTravelers,
    sellRate: q.sellRate,
    amountUsd: q.amountUsd,
    totalKes,
    deadline,
    eligible,
    reason: eligible ? null
      : !deadline ? 'This package has no departure date, so it cannot be paid in bits.'
        : `This trip departs too soon to pay in bits. The last date to finish paying would be ${deadline}. Please pay in full instead.`,
    fees: { cardPct: cfg.feeCardPct, mpesaPct: cfg.feeMpesaPct, intlCardPct: cfg.feeIntlCardPct },
    minFirstDepositKes: minDepositFor({ totalKes, paidKes: 0, isFirst: true }, cfg),
    minDepositKes: cfg.minDepositKes,
  };
}

/** Open plan for this package, creating it if needed. Idempotent. */
export async function createOrGetPlan({ user, packageId, travelers }) {
  if (!isValidPackageId(packageId)) throw new PlanError(400, 'Invalid packageId');
  const existing = await findOpenPlan(user.id, packageId);
  if (existing) return { plan: existing, created: false };

  if (!(await liveState()).newPlans) throw new PlanError(403, 'Paying in bits is not available right now.', 'PLANS_DISABLED');
  const q = await quotePlan({ user, packageId, travelers });
  if (!q.eligible) throw new PlanError(400, q.reason, 'NOT_ELIGIBLE');

  const row = {
    user_id: user.id,
    package_id: q.pkg.id,
    agent_id: q.pkg.created_by ?? null,
    status: 'ACTIVE',
    currency: 'KES',
    total_kes: q.totalKes,
    amount_usd: q.amountUsd,
    fx_rate: q.sellRate,
    travelers: q.travelers,
    traveler_count: q.totalTravelers,
    deadline: q.deadline,
  };
  const { data, error } = await supabaseAdmin.from('deposit_plans').insert(row).select('*').single();
  if (error?.code === '23505') {
    const again = await findOpenPlan(user.id, packageId);
    if (again) return { plan: again, created: false };
  }
  if (error) throw error;
  return { plan: data, created: true };
}

async function findOpenPlan(userId, packageId) {
  const { data, error } = await supabaseAdmin
    .from('deposit_plans').select('*')
    .eq('user_id', userId).eq('package_id', packageId).in('status', OPEN)
    .limit(1);
  if (error) throw error;
  return data?.[0] ?? null;
}

// ── Deposits ─────────────────────────────────────────────────────────────────
/**
 * Start a deposit. The ledger row is written BEFORE the provider is called,
 * so a webhook / Daraja callback can never arrive for a payment we don't know.
 *   card  → Paystack checkout: { mode: 'card', authorizationUrl, reference, breakdown, resumed? }
 *           cardRegion 'local' (no fee) | 'international' (+1.3%, the pilgrim was told before paying)
 *   mpesa → Daraja STK push:   { mode: 'mpesa', reference, transactionId, message, breakdown, resumed? }
 */
export async function startDeposit({ user, planId, amountKes, channel, phone, cardRegion }) {
  const cfg = planConfig();
  if (!CHANNELS.includes(channel)) throw new PlanError(400, 'Choose card or M-Pesa.');
  const region = channel === 'card' ? (cardRegion == null ? 'local' : String(cardRegion)) : null;
  if (channel === 'card' && !CARD_REGIONS.includes(region)) throw new PlanError(400, 'Choose a Kenyan or an international card.');
  const available = (await liveState(cfg)).channels;
  if (!available[channel]) {
    throw new PlanError(503, `${channel === 'mpesa' ? 'M-Pesa' : 'Card'} payments are temporarily unavailable. Please try ${channel === 'mpesa' ? 'card' : 'M-Pesa'} or try again later.`, 'PROVIDER_UNAVAILABLE');
  }
  let mpesaPhone = null;
  if (channel === 'mpesa') {
    mpesaPhone = normaliseKenyanPhone(phone || user?.phone);
    if (!mpesaPhone) throw new PlanError(400, 'Enter a valid Safaricom M-Pesa number, e.g. 0712 345 678.', 'INVALID_PHONE');
  } else if (!user?.email) {
    throw new PlanError(400, 'An email address is required to pay by card. Please add one to your profile.');
  }

  const plan = await getPlanForUser(planId, user.id);
  if (!plan) throw new PlanError(404, 'Payment plan not found.');
  if (plan.status === 'OVERDUE') throw new PlanError(409, 'The deadline for this plan has passed. Move your money to another package instead.', 'PLAN_OVERDUE');
  if (plan.status !== 'ACTIVE') throw new PlanError(409, 'This plan is no longer open for payments.', 'PLAN_CLOSED');
  if (daysUntil(plan.deadline) < 0) throw new PlanError(409, 'The deadline for this plan has passed.', 'PLAN_OVERDUE');

  const pkg = await loadPackage(plan.package_id);
  if (pkg?.status === 'Suspended') {
    throw new PlanError(409, 'This package is temporarily paused by Umrah Market. You can pay again once it is back, or move your money to another package.', 'PACKAGE_SUSPENDED');
  }
  if (!pkg || !['active', 'published', 'approved'].includes(String(pkg.status || '').toLowerCase()) || isPackageExpired(pkg)) {
    throw new PlanError(409, 'This package is no longer available. You can move your money to another package.', 'PACKAGE_UNAVAILABLE');
  }

  const principal = Math.round(Number(amountKes));
  const fresh = await refreshTotals(plan.id) ?? plan;
  const remaining = Math.max(0, Math.ceil(Number(fresh.total_kes) - Number(fresh.paid_kes)));
  if (remaining <= 0) throw new PlanError(409, 'This plan is already fully paid.', 'PLAN_PAID');
  const isFirst = Number(fresh.paid_kes) <= 0;
  const min = minDepositFor({ totalKes: fresh.total_kes, paidKes: fresh.paid_kes, isFirst }, cfg);
  if (!Number.isFinite(principal) || principal < min) {
    throw new PlanError(400, `The ${isFirst ? 'first deposit' : 'minimum deposit'} is KES ${min.toLocaleString()}.`, 'AMOUNT_TOO_LOW');
  }
  if (principal > remaining) {
    throw new PlanError(400, `Your balance is KES ${remaining.toLocaleString()}. You cannot pay more than that.`, 'AMOUNT_TOO_HIGH');
  }
  const b = feeFor(principal, channel, cfg, region, channel === 'mpesa' ? await loadSafaricomTariffs() : null);
  if (b.totalKes > cfg.maxChargeKes[channel]) {
    throw new PlanError(400, `${channel === 'mpesa' ? 'M-Pesa' : 'Card'} payments are limited to KES ${cfg.maxChargeKes[channel].toLocaleString()} each including the fee. Pay in smaller deposits.`, 'AMOUNT_OVER_LIMIT');
  }

  if (channel === 'mpesa') return startMpesaDeposit({ user, plan, breakdown: b, phone: mpesaPhone, cfg });

  // Resume an identical checkout started in the last 10 minutes (double taps, back button).
  const tenMinAgo = new Date(Date.now() - 10 * 60_000).toISOString();
  const { data: recent } = await supabaseAdmin
    .from('deposit_plan_transactions').select('*')
    .eq('plan_id', plan.id).eq('status', 'PENDING').eq('channel', channel)
    .gte('created_at', tenMinAgo)
    .order('created_at', { ascending: false }).limit(1);
  const resume = recent?.[0];
  if (resume?.paystack_access_code && Number(resume.principal_kes) === b.principalKes && (resume.card_region || 'local') === region) {
    return {
      mode: 'card',
      resumed: true,
      reference: resume.paystack_reference,
      authorizationUrl: `https://checkout.paystack.com/${resume.paystack_access_code}`,
      breakdown: b,
    };
  }

  const reference = newReference(user.id);
  const { data: tx, error: insErr } = await supabaseAdmin.from('deposit_plan_transactions').insert({
    plan_id: plan.id,
    user_id: user.id,
    kind: 'DEPOSIT',
    channel,
    principal_kes: b.principalKes,
    fee_pct: b.feePct,
    fee_kes: b.feeKes,
    total_charged_kes: b.totalKes,
    status: 'PENDING',
    provider: 'paystack',
    card_region: region,
    paystack_reference: reference,
  }).select('*').single();
  if (insErr) throw insErr;

  let ps;
  try {
    ps = await initializeTransaction({
      email: user.email,
      amount: b.totalKes * 100,
      currency: 'KES',
      reference,
      channels: ['card'],
      callback_url: `${cfg.callbackUrl}?plan=${encodeURIComponent(plan.id)}`,
      ...(cfg.holdingSubaccount
        ? { subaccount: cfg.holdingSubaccount, transaction_charge: 0, bearer: 'subaccount' }
        : {}),
      metadata: {
        purpose: 'deposit_plan',
        plan_id: plan.id,
        package_id: plan.package_id,
        user_id: user.id,
        principal_kes: b.principalKes,
        fee_kes: b.feeKes,
        card_region: region,
      },
    });
  } catch (err) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({ status: 'FAILED', result_desc: `Initialize failed: ${String(err.message).slice(0, 200)}`, updated_at: nowIso() })
      .eq('id', tx.id).eq('status', 'PENDING');
    throw new PlanError(502, 'Could not start the payment. Please try again.', 'PROVIDER_ERROR');
  }
  if (!ps?.authorization_url || !ps?.access_code) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({ status: 'FAILED', result_desc: 'Invalid Paystack response', updated_at: nowIso() })
      .eq('id', tx.id).eq('status', 'PENDING');
    throw new PlanError(502, 'Could not start the payment. Please try again.', 'PROVIDER_ERROR');
  }
  await supabaseAdmin.from('deposit_plan_transactions')
    .update({ paystack_access_code: ps.access_code, updated_at: nowIso() })
    .eq('id', tx.id);

  return { mode: 'card', reference, authorizationUrl: ps.authorization_url, breakdown: b };
}

/**
 * M-Pesa via Daraja: send an STK push for principal + holding fee to the
 * pilgrim's phone. Safaricom charges its own transaction cost to the
 * pilgrim's wallet on top; that never reaches us and is not recorded here.
 */
async function startMpesaDeposit({ user, plan, breakdown: b, phone, cfg }) {
  // A second tap within 90 s for the same amount and phone re-uses the prompt
  // already on the phone instead of sending another one.
  const since = new Date(Date.now() - 90_000).toISOString();
  const { data: recent } = await supabaseAdmin
    .from('deposit_plan_transactions').select('*')
    .eq('plan_id', plan.id).eq('status', 'PENDING').eq('channel', 'mpesa')
    .eq('mpesa_phone', phone).gte('created_at', since)
    .order('created_at', { ascending: false }).limit(1);
  const resume = recent?.[0];
  if (resume?.checkout_request_id && Number(resume.principal_kes) === b.principalKes) {
    return {
      mode: 'mpesa', resumed: true, reference: resume.paystack_reference, transactionId: resume.id,
      message: 'An M-Pesa prompt was already sent to your phone. Enter your PIN to complete it.', breakdown: b,
    };
  }

  const reference = newReference(user.id);
  const { data: tx, error: insErr } = await supabaseAdmin.from('deposit_plan_transactions').insert({
    plan_id: plan.id,
    user_id: user.id,
    kind: 'DEPOSIT',
    channel: 'mpesa',
    provider: 'daraja',
    mpesa_phone: phone,
    principal_kes: b.principalKes,
    fee_pct: b.feePct,
    fee_kes: b.feeKes,
    total_charged_kes: b.totalKes,
    status: 'PENDING',
    paystack_reference: reference,
  }).select('*').single();
  if (insErr) throw insErr;

  let daraja;
  try {
    daraja = await stkPush({
      phone,
      amount: b.totalKes,
      accountRef: `UMD${reference.slice(-9).replace(/-/g, '')}`.slice(0, 12),
      description: 'Umrah deposit',
      callbackUrl: cfg.mpesaCallbackUrl,
    });
  } catch (err) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({ status: 'FAILED', result_desc: `STK push failed: ${String(err.message).slice(0, 200)}`, updated_at: nowIso() })
      .eq('id', tx.id).eq('status', 'PENDING');
    throw new PlanError(502, 'We could not send the M-Pesa prompt. Check the number and try again.', 'PROVIDER_ERROR');
  }
  const checkoutId = daraja?.CheckoutRequestID ?? daraja?.checkoutRequestId;
  if (!checkoutId) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({ status: 'FAILED', result_desc: 'Invalid Daraja response', updated_at: nowIso() })
      .eq('id', tx.id).eq('status', 'PENDING');
    throw new PlanError(502, 'We could not send the M-Pesa prompt. Please try again.', 'PROVIDER_ERROR');
  }
  await supabaseAdmin.from('deposit_plan_transactions').update({
    checkout_request_id: checkoutId,
    merchant_request_id: daraja.MerchantRequestID ?? daraja.merchantRequestId ?? null,
    updated_at: nowIso(),
  }).eq('id', tx.id);

  return {
    mode: 'mpesa',
    reference,
    transactionId: tx.id,
    message: daraja.CustomerMessage || 'Check your phone and enter your M-Pesa PIN.',
    breakdown: b,
  };
}

/**
 * Apply Paystack's answer for one deposit, exactly once.
 * Returns { outcome: 'SUCCESS'|'ALREADY'|'PENDING'|'FAILED', tx, plan? }.
 */
export async function applyDepositResult(tx, psTx, { hooks = defaultHooks } = {}) {
  const status = String(psTx?.status || '').toLowerCase();
  if (status !== 'success') {
    if (['failed', 'reversed'].includes(status)) {
      const { data } = await supabaseAdmin.from('deposit_plan_transactions')
        .update({ status: 'FAILED', result_desc: `Paystack: ${status}`, updated_at: nowIso() })
        .eq('id', tx.id).eq('status', 'PENDING').select('id');
      return { outcome: data?.length ? 'FAILED' : 'ALREADY', tx };
    }
    return { outcome: 'PENDING', tx };
  }

  // Integrity: compare with what WE recorded, never with the browser.
  const mismatch =
    psTx.reference !== tx.paystack_reference ? 'reference mismatch'
      : String(psTx.currency || '').toUpperCase() !== 'KES' ? 'currency mismatch'
        : Number(psTx.amount) !== Math.round(Number(tx.total_charged_kes) * 100) ? 'amount mismatch'
          : null;
  if (mismatch) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({ status: 'FAILED', result_desc: `Paystack: ${mismatch}`, updated_at: nowIso() })
      .eq('id', tx.id).neq('status', 'SUCCESS');
    hooks.alertOps?.(`Deposit ${tx.paystack_reference}: ${mismatch} (Paystack amount ${psTx.amount} ${psTx.currency})`);
    return { outcome: 'FAILED', tx, message: 'Payment details did not match. Contact support.' };
  }

  const country = String(psTx.authorization?.country_code || '').toUpperCase() || null;
  if (country && country !== 'KE' && (tx.card_region || 'local') === 'local') {
    // Money is taken, so it is credited in full; we absorb the higher card cost.
    hooks.alertOps?.(`Deposit ${tx.paystack_reference}: paid with a ${country} card but chosen as a Kenyan card, so the 1.3% international charge was not collected.`);
  }
  return creditDeposit(tx, {
    paid_at: psTx.paid_at || psTx.paidAt || nowIso(),
    paystack_tx_id: psTx.id != null ? String(psTx.id) : null,
    paystack_channel: psTx.channel || null,
    ...(country ? { card_country: country } : {}),
    result_desc: 'Paystack: success',
  }, hooks);
}

/**
 * Credit one deposit exactly once, whichever provider confirmed it.
 * Only one caller moves the row to SUCCESS. A late success after the
 * reconcile job gave up (ABANDONED/FAILED) still counts: the money was taken.
 */
async function creditDeposit(tx, fields, hooks) {
  const { data: claimed, error } = await supabaseAdmin.from('deposit_plan_transactions')
    .update({
      ...fields,
      status: 'SUCCESS',
      receipt_no: tx.receipt_no || newReceiptNo(),
      updated_at: nowIso(),
    })
    .eq('id', tx.id).neq('status', 'SUCCESS')
    .select('*');
  if (error) throw error;
  if (!claimed?.length) return { outcome: 'ALREADY', tx };
  const won = claimed[0];

  const plan = await refreshTotals(won.plan_id);
  hooks.notifyDeposit?.(won.id);

  if (plan && OPEN.includes(plan.status) && Number(plan.paid_kes) >= Number(plan.total_kes)) {
    await completePlan(plan.id, { hooks });
  }
  return { outcome: 'SUCCESS', tx: won, plan };
}

/**
 * Apply Safaricom's answer for one M-Pesa deposit (STK callback or query),
 * exactly once. `result` = { resultCode, resultDesc, amount?, mpesaReceipt? }.
 * Codes: 0 paid · 1032 cancelled by the pilgrim · anything else failed.
 */
export async function applyMpesaResult(tx, result, { hooks = defaultHooks } = {}) {
  const rc = String(result?.resultCode ?? '');
  const desc = result?.resultDesc ? String(result.resultDesc).slice(0, 300) : null;
  if (rc === '') return { outcome: 'PENDING', tx };

  if (rc !== '0') {
    const { data } = await supabaseAdmin.from('deposit_plan_transactions')
      .update({
        status: 'FAILED',
        result_code: rc,
        result_desc: rc === '1032' ? 'M-Pesa: cancelled by customer' : `M-Pesa: ${desc || 'failed'}`,
        updated_at: nowIso(),
      })
      .eq('id', tx.id).eq('status', 'PENDING').select('id');
    return {
      outcome: data?.length ? 'FAILED' : 'ALREADY',
      tx,
      message: rc === '1032' ? 'You cancelled the M-Pesa prompt. No money was taken.' : 'The M-Pesa payment was not completed. No money was taken.',
    };
  }

  // Integrity: Safaricom's amount must equal what WE asked for (principal + fee).
  const paid = result.amount != null ? Number(result.amount) : null;
  if (paid != null && Number.isFinite(paid) && Math.round(paid) !== Math.round(Number(tx.total_charged_kes))) {
    await supabaseAdmin.from('deposit_plan_transactions')
      .update({
        status: 'FAILED', result_code: rc, mpesa_receipt: result.mpesaReceipt || null,
        result_desc: `M-Pesa: amount mismatch (paid ${paid})`, updated_at: nowIso(),
      })
      .eq('id', tx.id).neq('status', 'SUCCESS');
    hooks.alertOps?.(`Deposit ${tx.paystack_reference}: M-Pesa amount mismatch: expected ${tx.total_charged_kes}, paid ${paid} (receipt ${result.mpesaReceipt || 'n/a'})`);
    return { outcome: 'FAILED', tx, message: 'Payment details did not match. Contact support.' };
  }

  return creditDeposit(tx, {
    paid_at: nowIso(),
    result_code: '0',
    ...(result.mpesaReceipt ? { mpesa_receipt: String(result.mpesaReceipt) } : {}),
    result_desc: `M-Pesa: ${desc || 'paid'}`,
  }, hooks);
}

/** Ask Safaricom about a pending STK push. Not final yet → PENDING. */
async function queryMpesa(tx, hooks) {
  if (!tx.checkout_request_id) return { outcome: 'PENDING', tx };
  let q;
  try {
    q = await stkQuery(tx.checkout_request_id);
  } catch {
    // Daraja answers "The transaction is being processed" with an HTTP error
    // while the pilgrim is still on the PIN prompt — not a failure.
    return { outcome: 'PENDING', tx };
  }
  return applyMpesaResult(tx, { resultCode: q?.ResultCode ?? q?.resultCode, resultDesc: q?.ResultDesc ?? q?.resultDesc }, { hooks });
}

/** Ask the provider about a deposit and apply the answer. */
export async function settleDepositByReference(reference, { userId, hooks } = {}) {
  let q = supabaseAdmin.from('deposit_plan_transactions').select('*').eq('paystack_reference', reference);
  if (userId) q = q.eq('user_id', userId);   // IDOR guard for the pilgrim-facing verify
  const { data: tx, error } = await q.maybeSingle();
  if (error) throw error;
  if (!tx) throw new PlanError(404, 'Payment not found.');
  if (tx.status === 'SUCCESS') return { outcome: 'ALREADY', tx };
  if (tx.provider === 'daraja') {
    if (tx.status !== 'PENDING') {
      return { outcome: 'FAILED', tx, message: 'The M-Pesa payment was not completed. No money was taken.' };
    }
    // Give the callback a moment before querying Safaricom.
    if (Date.now() - new Date(tx.created_at).getTime() < 15_000) return { outcome: 'PENDING', tx };
    return queryMpesa(tx, hooks || defaultHooks);
  }
  const psTx = await verifyTransaction(reference);
  return applyDepositResult(tx, psTx, hooks ? { hooks } : undefined);
}

/** Safaricom's STK result callback. Always resolves; the route acks 200. */
export async function handleMpesaCallback(body, { hooks = defaultHooks } = {}) {
  const cb = body?.Body?.stkCallback;
  if (!cb?.CheckoutRequestID) return { outcome: 'IGNORED' };
  const { data: tx, error } = await supabaseAdmin
    .from('deposit_plan_transactions').select('*')
    .eq('checkout_request_id', String(cb.CheckoutRequestID)).maybeSingle();
  if (error) throw error;
  if (!tx) return { outcome: 'UNKNOWN' };
  const meta = {};
  for (const i of cb.CallbackMetadata?.Item || []) meta[i.Name] = i.Value;
  return applyMpesaResult(tx, {
    resultCode: cb.ResultCode,
    resultDesc: cb.ResultDesc,
    amount: meta.Amount,
    mpesaReceipt: meta.MpesaReceiptNumber,
  }, { hooks });
}

// ── Completion ───────────────────────────────────────────────────────────────
/**
 * Fully paid: create the booking and the SUCCESS payment (disbursed = false,
 * so Superadmin pays the agency from Accounting). Exactly once per plan.
 */
export async function completePlan(planId, { hooks = defaultHooks } = {}) {
  const { data: claimed, error } = await supabaseAdmin
    .from('deposit_plans')
    .update({ status: 'COMPLETED', completed_at: nowIso(), updated_at: nowIso() })
    .eq('id', planId).in('status', OPEN)
    .select('*');
  if (error) throw error;
  if (!claimed?.length) return null;
  const plan = claimed[0];

  const pkg = await loadPackage(plan.package_id);
  const paidAt = nowIso();

  let paymentId = null;
  const paymentRow = {
    user_id: plan.user_id,
    package_id: plan.package_id,
    method: 'PAYSTACK',
    provider: 'paystack',
    status: 'SUCCESS',
    amount_kes: Number(plan.total_kes),
    amount_usd: plan.amount_usd,
    fx_rate_used: plan.fx_rate,
    currency: 'KES',
    travelers: plan.travelers,
    traveler_count: plan.traveler_count,
    phone: 'N/A',
    paid_at: paidAt,
    disbursed: false,
    result_desc: 'Deposit plan fully paid',
    deposit_plan_id: plan.id,
    agent_cut_pct: AGENT_CUT_PCT,   // standard 6%: Accounting shows what the agent was told
  };
  const ins = await supabaseAdmin.from('payments').insert(paymentRow).select('id').single();
  if (ins.error?.code === '23505') {
    const { data: ex } = await supabaseAdmin.from('payments').select('id').eq('deposit_plan_id', plan.id).maybeSingle();
    paymentId = ex?.id ?? null;
  } else if (ins.error) {
    hooks.alertOps?.(`Plan ${plan.id} is fully paid but the payment record failed: ${ins.error.message}`);
    throw ins.error;
  } else {
    paymentId = ins.data.id;
  }

  const { booking, error: bookErr } = await insertBookingOnce({
    user_id: plan.user_id,
    package_id: plan.package_id,
    payment_id: paymentId,
    payment_method: 'PAYSTACK',
    amount_paid: Number(plan.total_kes),
    currency: 'KES',
    travelers: plan.travelers ?? null,
    traveler_count: plan.traveler_count ?? null,
    status: 'confirmed',
    confirmed_at: paidAt,
  }, BOOKING_SELECT_FULL);
  if (bookErr || !booking) {
    hooks.alertOps?.(`Plan ${plan.id} is fully paid but the booking could not be created: ${bookErr?.message || 'unknown'}`);
  }

  await supabaseAdmin.from('deposit_plans')
    .update({ payment_id: paymentId, booking_id: booking?.id ?? null, updated_at: nowIso() })
    .eq('id', plan.id);

  if (booking?.id) {
    // Give the agent the passports collected before the first deposit.
    await supabaseAdmin.from('passport_verifications')
      .update({ booking_id: booking.id })
      .eq('user_id', plan.user_id).eq('package_id', plan.package_id).is('booking_id', null);
  }

  const fin = cutFinancials(Number(plan.total_kes));
  hooks.notifyCompleted?.({ plan: { ...plan, payment_id: paymentId, booking_id: booking?.id ?? null }, pkg, booking, paymentId, financials: fin });
  return { plan, booking, paymentId };
}

// ── Deadline missed / transfer ───────────────────────────────────────────────
/** ACTIVE plans whose deadline has passed become OVERDUE (money kept). */
export async function markOverdue({ now = new Date(), hooks = defaultHooks } = {}) {
  const today = toDateOnly(todayUTC(now));
  const { data, error } = await supabaseAdmin
    .from('deposit_plans').select('*').eq('status', 'ACTIVE').lt('deadline', today).limit(200);
  if (error) throw error;
  let n = 0;
  for (const p of data || []) {
    if (Number(p.paid_kes) >= Number(p.total_kes)) { await completePlan(p.id, { hooks }); continue; }
    const { data: won } = await supabaseAdmin.from('deposit_plans')
      .update({ status: 'OVERDUE', overdue_at: nowIso(), updated_at: nowIso() })
      .eq('id', p.id).eq('status', 'ACTIVE').select('*');
    if (won?.length) { n++; hooks.notifyOverdue?.(won[0]); }
  }
  return n;
}

/**
 * Move everything paid on a plan to a new plan for another package.
 * Allowed once the deadline has passed (OVERDUE), or while ACTIVE if the
 * package is no longer available. The money moved counts in full.
 */
export async function transferPlan({ user, planId, packageId, travelers, hooks = defaultHooks }) {
  if (!isValidPackageId(packageId)) throw new PlanError(400, 'Choose a valid package.');
  const plan = await getPlanForUser(planId, user.id);
  if (!plan) throw new PlanError(404, 'Payment plan not found.');
  if (plan.package_id === packageId) throw new PlanError(400, 'Choose a different package.');

  let allowed = plan.status === 'OVERDUE';
  if (plan.status === 'ACTIVE') {
    const pkg = await loadPackage(plan.package_id);
    allowed = !pkg || !['active', 'published', 'approved'].includes(String(pkg.status || '').toLowerCase()) || isPackageExpired(pkg);
  }
  if (!allowed) throw new PlanError(409, 'You can move your money once the deadline has passed or if the package is no longer available.', 'TRANSFER_NOT_ALLOWED');

  const { data: pending } = await supabaseAdmin.from('deposit_plan_transactions')
    .select('id').eq('plan_id', plan.id).eq('status', 'PENDING').limit(1);
  if (pending?.length) throw new PlanError(409, 'A payment on this plan is still being processed. Please try again in a few minutes.', 'PAYMENT_IN_PROGRESS');

  const fresh = await refreshTotals(plan.id);
  const carried = Number(fresh.paid_kes);
  if (!(carried > 0)) throw new PlanError(400, 'There is no money on this plan to move.');
  if (await findOpenPlan(user.id, packageId)) throw new PlanError(409, 'You already have a payment plan for that package.', 'PLAN_EXISTS');

  // Overdue money may go to a package that departs soon; no deadline lead time needed,
  // and passports for the new package are collected afterwards.
  const q = await quotePlan({ user, packageId, travelers, skipPassportCheck: true });
  if (!q.deadline) throw new PlanError(400, 'That package has no departure date. Choose another package.');

  // Claim the old plan first so two transfers cannot both move the money.
  const { data: claimed } = await supabaseAdmin.from('deposit_plans')
    .update({ status: 'TRANSFERRED', updated_at: nowIso() })
    .eq('id', plan.id).in('status', OPEN).select('*');
  if (!claimed?.length) throw new PlanError(409, 'This plan has already been moved or closed.', 'PLAN_CLOSED');

  const { data: next, error } = await supabaseAdmin.from('deposit_plans').insert({
    user_id: user.id,
    package_id: q.pkg.id,
    agent_id: q.pkg.created_by ?? null,
    status: 'ACTIVE',
    currency: 'KES',
    total_kes: q.totalKes,
    amount_usd: q.amountUsd,
    fx_rate: q.sellRate,
    travelers: q.travelers,
    traveler_count: q.totalTravelers,
    deadline: q.deadline,
    carried_in_kes: carried,
    transferred_from_plan_id: plan.id,
  }).select('*').single();
  if (error) {
    // Put the old plan back so the money is never stranded.
    await supabaseAdmin.from('deposit_plans').update({ status: plan.status, updated_at: nowIso() }).eq('id', plan.id).eq('status', 'TRANSFERRED');
    throw error;
  }

  const at = nowIso();
  await supabaseAdmin.from('deposit_plan_transactions').insert([
    { plan_id: plan.id, user_id: user.id, kind: 'TRANSFER_OUT', principal_kes: carried, total_charged_kes: 0, status: 'SUCCESS', paid_at: at, receipt_no: newReceiptNo(), result_desc: `Moved to plan ${next.id}` },
    { plan_id: next.id, user_id: user.id, kind: 'TRANSFER_IN', principal_kes: carried, total_charged_kes: 0, status: 'SUCCESS', paid_at: at, receipt_no: newReceiptNo(), result_desc: `Moved from plan ${plan.id}` },
  ]);
  await supabaseAdmin.from('deposit_plans').update({ transferred_to_plan_id: next.id, updated_at: at }).eq('id', plan.id);
  await refreshTotals(plan.id);
  const nextPlan = await refreshTotals(next.id);

  hooks.notifyTransferred?.({ from: plan, to: nextPlan, carriedKes: carried });
  if (Number(nextPlan.paid_kes) >= Number(nextPlan.total_kes)) await completePlan(nextPlan.id, { hooks });
  return { from: plan, to: nextPlan };
}

// ── Reconcile (safety net for missed webhooks / closed tabs) ────────────────
export async function reconcilePending({ now = Date.now(), hooks = defaultHooks } = {}) {
  const { data, error } = await supabaseAdmin
    .from('deposit_plan_transactions').select('*')
    .eq('status', 'PENDING').eq('kind', 'DEPOSIT')
    .lte('created_at', new Date(now - 2 * 60_000).toISOString())
    .order('created_at', { ascending: true }).limit(50);
  if (error) throw error;
  let settled = 0;
  for (const tx of data || []) {
    const age = now - new Date(tx.created_at).getTime();
    try {
      if (tx.provider === 'daraja') {
        // STK prompts expire on the phone after about a minute; a callback
        // that never came is settled by querying Safaricom.
        if (!tx.checkout_request_id) {
          if (age > 10 * 60_000) {
            await supabaseAdmin.from('deposit_plan_transactions')
              .update({ status: 'ABANDONED', result_desc: 'STK push never sent', updated_at: nowIso() })
              .eq('id', tx.id).eq('status', 'PENDING');
          }
          continue;
        }
        const r = await queryMpesa(tx, hooks);
        if (r.outcome === 'SUCCESS' || r.outcome === 'FAILED') settled++;
        else if (age > 2 * 3600e3) {
          await supabaseAdmin.from('deposit_plan_transactions')
            .update({ status: 'ABANDONED', result_desc: 'M-Pesa result never received', updated_at: nowIso() })
            .eq('id', tx.id).eq('status', 'PENDING');
          hooks.alertOps?.(`Deposit ${tx.paystack_reference}: no M-Pesa result after 2 hours (checkout ${tx.checkout_request_id}). Check the paybill statement.`);
        }
        continue;
      }
      if (!tx.paystack_access_code && age > 30 * 60_000) {
        await supabaseAdmin.from('deposit_plan_transactions')
          .update({ status: 'ABANDONED', result_desc: 'Checkout never opened', updated_at: nowIso() })
          .eq('id', tx.id).eq('status', 'PENDING');
        continue;
      }
      const psTx = await verifyTransaction(tx.paystack_reference);
      const r = await applyDepositResult(tx, psTx, { hooks });
      if (r.outcome === 'SUCCESS' || r.outcome === 'FAILED') settled++;
      else if (age > 48 * 3600e3) {
        await supabaseAdmin.from('deposit_plan_transactions')
          .update({ status: 'ABANDONED', result_desc: 'Checkout not completed', updated_at: nowIso() })
          .eq('id', tx.id).eq('status', 'PENDING');
      }
    } catch (err) {
      console.warn('[deposit-plans] reconcile failed', { txId: tx.id, error: err.message });
    }
  }
  return settled;
}

// ── Reminders ────────────────────────────────────────────────────────────────
export async function sendDueReminders({ now = new Date(), hooks = defaultHooks } = {}) {
  const { data, error } = await supabaseAdmin
    .from('deposit_plans').select('*').eq('status', 'ACTIVE')
    .gte('deadline', toDateOnly(todayUTC(now)))
    .limit(500);
  if (error) throw error;
  let sent = 0;
  for (const plan of data || []) {
    if (Number(plan.paid_kes) >= Number(plan.total_kes)) continue;
    const key = reminderKeyFor(plan, now);
    if (!key || key === plan.last_reminder_key) continue;
    // Periodic nudges skip anyone who paid or was reminded in the last 7 days.
    if (key.startsWith('P') && plan.last_reminder_at && now - new Date(plan.last_reminder_at) < 7 * DAY) continue;
    let q = supabaseAdmin.from('deposit_plans')
      .update({ last_reminder_key: key, last_reminder_at: now.toISOString() })
      .eq('id', plan.id);
    q = plan.last_reminder_key == null ? q.is('last_reminder_key', null) : q.eq('last_reminder_key', plan.last_reminder_key);
    const { data: won } = await q.select('id');
    if (!won?.length) continue;
    sent++;
    hooks.notifyReminder?.(plan, key);
  }
  return sent;
}

// ── Notification hooks (loaded lazily so the money logic has no mail/WhatsApp deps) ──
const lazy = (name) => (...args) => {
  import('../depositPlanNotify.service.js')
    .then((m) => m[name](...args))
    .catch((err) => console.error(`[deposit-plans] ${name} failed`, { error: err.message }));
};
export const defaultHooks = {
  notifyDeposit: lazy('notifyDeposit'),
  notifyCompleted: lazy('notifyCompleted'),
  notifyOverdue: lazy('notifyOverdue'),
  notifyReminder: lazy('notifyReminder'),
  notifyTransferred: lazy('notifyTransferred'),
  alertOps: lazy('alertOps'),
};
