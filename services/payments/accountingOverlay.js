// services/payments/accountingOverlay.js
// Provider-aware accounting (PAYMENTS_MASTER_PLAN.md, Phase 4).
//
// The accounting screens compute legacy figures (profit % of amount_kes) for every
// SUCCESS payment. Paystack and Safaricom (new-model) payments carry a frozen
// snapshot in payment_financials instead. The rule, in one place:
//
//   payment has a payment_financials row  →  figures come from the snapshot
//   no row (PesaPal, pre-cutover M-Pesa)   →  legacy formula, untouched
//
// Nothing here writes. Before the migration is run, the table does not exist:
// loadFinancials() then returns an empty map and every row stays legacy,
// which is exactly today's behaviour.
import { supabaseAdmin } from '../../config/supabase.js';
import { kesToUsd } from '../currency.service.js';

// PostgREST / Postgres codes for "relation does not exist".
const MISSING_TABLE_CODES = new Set(['42P01', 'PGRST205', 'PGRST200']);
const BATCH = 100;

const r2 = (n) => Math.round(Number(n) * 100) / 100;

/**
 * Who paid the provider fees in a snapshot. Current models (6% inclusive):
 * 'umrahmarket' (out of the 6%, never deducted from the agency). Older 3.5%
 * snapshots: Paystack fee 'agency'; Safaricom disbursement fee (bearer null)
 * deducted from the agency too.
 */
export const feesBorneBy = (fin) =>
  fin?.processing_fee_bearer === 'umrahmarket' ? 'umrahmarket' : 'agency';
const num = (v) => (v == null ? null : Number(v));

const isMissingTable = (error) =>
  MISSING_TABLE_CODES.has(error?.code)
  || (/payment_financials/.test(error?.message || '') && /does not exist|schema cache/i.test(error?.message || ''));

/**
 * Map<payment_id, payment_financials row> for the given payments.
 * Missing table → empty map (pre-migration). Any other error is thrown, so a
 * provider row is never silently shown with legacy figures.
 */
export async function loadFinancials(paymentIds) {
  const ids = [...new Set((paymentIds || []).filter(Boolean))];
  const out = new Map();
  for (let i = 0; i < ids.length; i += BATCH) {
    const { data, error } = await supabaseAdmin
      .from('payment_financials')
      .select('*')
      .in('payment_id', ids.slice(i, i + BATCH));
    if (error) {
      if (isMissingTable(error)) return new Map();
      throw error;
    }
    for (const f of data || []) out.set(f.payment_id, f);
  }
  return out;
}

/** The snapshot row for one payment, or null (legacy / pre-migration). */
export async function financialsFor(paymentId) {
  return (await loadFinancials([paymentId])).get(paymentId) ?? null;
}

const SETTLED_BY = { paystack: 'paystack_split', safaricom: 'safaricom_payout' };
const FIELDS = {
  gross: 'gross_amount',
  commission: 'commission_amount',
  processingFee: 'processing_fee',
  collectionFee: 'collection_fee',
  disbursementFee: 'disbursement_fee',
  totalDeductions: 'total_deductions',
  expectedSettlement: 'expected_settlement',
  actualSettlement: 'actual_settlement',
};

/**
 * Snapshot figures in three forms: the original currency, KES (for the KES
 * ledgers) and USD. USD Paystack payments convert with the payment's own
 * fx_rate_used, never today's rate.
 */
export function providerFigures(fin, payment = {}) {
  const usd = fin.currency === 'USD';
  const rate = Number(payment.fx_rate_used) || null;
  const original = Object.fromEntries(Object.entries(FIELDS).map(([k, col]) => [k, num(fin[col])]));

  const toKes = (v) => (v == null ? null : usd ? (rate ? r2(v * rate) : null) : r2(v));
  const toUsd = (v) => (v == null ? null : usd ? r2(v) : (rate ? kesToUsd(v, rate) : null));
  const kes = Object.fromEntries(Object.entries(original).map(([k, v]) => [k, toKes(v)]));
  const usdF = Object.fromEntries(Object.entries(original).map(([k, v]) => [k, toUsd(v)]));
  // The KES ledger uses the amount actually recorded for the payment when there is one.
  if (usd && payment.amount_kes != null) kes.gross = r2(payment.amount_kes);

  return {
    provider: fin.provider,
    currency: fin.currency,
    commissionRatePct: Number(fin.commission_rate_pct),
    feesBorneBy: feesBorneBy(fin),
    settlementStatus: fin.settlement_status,
    settlementReference: fin.settlement_reference ?? null,
    settledAt: fin.settled_at ?? null,
    settledBy: SETTLED_BY[fin.provider] ?? fin.provider,
    original,
    kes,
    usd: usdF,
    agentShareKes: kes.actualSettlement ?? kes.expectedSettlement,
    agentShareUsd: usdF.actualSettlement ?? usdF.expectedSettlement,
  };
}

/**
 * Extra API fields for a provider row (legacy rows get none, so their output is
 * unchanged). Top-level fee fields are KES; `breakdown` is in the payment currency.
 */
export function providerApiFields(pf) {
  return {
    provider: pf.provider,
    currency: pf.currency,
    processingFee: pf.kes.processingFee,
    collectionFee: pf.kes.collectionFee,
    disbursementFee: pf.kes.disbursementFee,
    totalDeductions: pf.kes.totalDeductions,
    expectedSettlement: pf.kes.expectedSettlement,
    actualSettlement: pf.kes.actualSettlement,
    settlementStatus: pf.settlementStatus,
    settlementReference: pf.settlementReference,
    settledAt: pf.settledAt,
    settledBy: pf.settledBy,
    feesBorneBy: pf.feesBorneBy,
    manualDisburseAllowed: false,
    breakdown: { currency: pf.currency, commissionRatePct: pf.commissionRatePct, ...pf.original },
  };
}

/** Why a provider-settled payment must not be marked disbursed by hand. */
export function manualDisburseRefusal(fin) {
  return fin.provider === 'paystack'
    ? 'This payment was split automatically by Paystack: the agency is paid directly by Paystack. Manual disbursement is not allowed.'
    : 'This payment is paid out automatically by Safaricom M-PESA. Use Payments → Safaricom payouts to review it; manual disbursement is not allowed.';
}

/** Breakdown lines for receipts (KES). */
export function receiptLines(pf) {
  const k = pf.kes;
  const lines = [
    { label: 'Package Price (Client Paid)', value: k.gross },
    { label: pf.feesBorneBy === 'umrahmarket'
      ? `Standard deduction (${pf.commissionRatePct}%, includes all transaction costs)`
      : `Platform Commission (${pf.commissionRatePct}%)`, value: k.commission },
  ];
  // Provider fees are listed as agency deductions only on old snapshots where the
  // agency paid them. Under the 6% they are Umrah Market's cost, inside the 6%.
  if (pf.feesBorneBy === 'agency') {
    if (k.processingFee) lines.push({ label: 'Payment Processing Fee (agency)', value: k.processingFee });
    if (k.disbursementFee) lines.push({ label: 'M-PESA Disbursement Fee (agency)', value: k.disbursementFee });
  }
  lines.push({ label: pf.provider === 'paystack' ? 'Agency Settlement (Paystack split)' : 'Agency Settlement (M-PESA payout)', value: pf.agentShareKes, bold: true });
  return lines;
}
