// services/payments/agentCut.js
// Helpers around the standard 6% (policy in agentCutPolicy.js).
//
//   Agent receives exactly package price − 6%, whatever way the pilgrim paid.
//   Transaction and transfer costs come out of the 6% (Umrah Market's cost).
//
// The rate is stamped on each payment (payments.agent_cut_pct, which defaults
// to 6 for every new payment row), so a later change never rewrites history:
// payments made before the 6% policy keep their package profit_percentage.
// Paystack / Safaricom payments additionally carry a frozen snapshot in
// payment_financials (financials.js), which Accounting prefers.
import { supabaseAdmin } from '../../config/supabase.js';
import {
  AGENT_CUT_PCT, INTL_CARD_SURCHARGE_PCT, UMRAH_MARKET_SHARE_PCT, AGENT_CUT_BREAKDOWN,
} from './agentCutPolicy.js';

export { AGENT_CUT_PCT, INTL_CARD_SURCHARGE_PCT, UMRAH_MARKET_SHARE_PCT, AGENT_CUT_BREAKDOWN };

const round2 = (n) => Math.round(Number(n) * 100) / 100;

/** Agent's figures for a package price: { pct, grossKes, cutKes, lines, shareKes }. */
export function agentCutFor(amountKes, { pct = AGENT_CUT_PCT } = {}) {
  const amount = round2(Number(amountKes) || 0);
  const cutKes = round2((amount * pct) / 100);
  const lines = pct === AGENT_CUT_PCT
    ? AGENT_CUT_BREAKDOWN.map((l) => ({ ...l, kes: round2((amount * l.pct) / 100) }))
    : [];
  // Keep the lines adding up to the total exactly (rounding goes to the last line).
  if (lines.length) {
    const drift = round2(cutKes - lines.reduce((s, l) => s + l.kes, 0));
    if (drift) lines[lines.length - 1].kes = round2(lines[lines.length - 1].kes + drift);
  }
  return { pct, grossKes: amount, cutKes, lines, shareKes: round2(amount - cutKes) };
}

/** The same figures in the shape notifyCompleted / accounting already use. */
export function cutFinancials(amountKes, opts) {
  const c = agentCutFor(amountKes, opts);
  return {
    modelVersion: 'umrahmarket_6pct_inclusive@1',
    currency: 'KES',
    grossAmount: c.grossKes,
    commissionRatePct: c.pct,
    commissionAmount: c.cutKes,
    expectedSettlement: c.shareKes,
    lines: c.lines,
  };
}

/** One-paragraph explanation for agents (emails, WhatsApp, dashboard). */
export function agentCutExplainer() {
  const parts = AGENT_CUT_BREAKDOWN.map((l) => `${l.pct}% ${l.label.toLowerCase()}`).join(', ');
  return `You receive the package price minus ${AGENT_CUT_PCT}% (${parts}), however the pilgrim pays. `
    + `Payment provider fees and the cost of sending the money to you come out of the ${AGENT_CUT_PCT}%, so nothing else is deducted.`;
}

// ── Accounting overlay ──────────────────────────────────────────────────────
const isMissingColumn = (error) =>
  error?.code === '42703' || /agent_cut_pct|payout_fee_kes/.test(error?.message || '');

/**
 * For payments stamped with agent_cut_pct, make the existing legacy formula
 * (profit % of amount_kes) use that rate, and expose payout_fee_kes (Umrah
 * Market's own transfer cost, for its records: never deducted from the agent).
 * Rows without a stamp are left exactly as they are. Mutates and returns
 * `payments`. Before the migration is run the columns don't exist: no change.
 */
export async function applyCutOverrides(payments) {
  const list = (payments || []).filter(Boolean);
  const ids = [...new Set(list.map((p) => p.id).filter(Boolean))];
  if (!ids.length) return payments;
  const map = new Map();
  for (let i = 0; i < ids.length; i += 100) {
    const { data, error } = await supabaseAdmin
      .from('payments').select('id, agent_cut_pct, payout_fee_kes').in('id', ids.slice(i, i + 100));
    if (error) {
      if (isMissingColumn(error)) return payments;
      throw error;
    }
    for (const r of data || []) if (r.agent_cut_pct != null) map.set(r.id, r);
  }
  for (const p of list) {
    const o = map.get(p.id);
    if (!o) continue;
    p.package = { ...(p.package || {}), profit_percentage: Number(o.agent_cut_pct) };
    p.agent_cut_pct = Number(o.agent_cut_pct);
    p.payout_fee_kes = o.payout_fee_kes == null ? null : Number(o.payout_fee_kes);
  }
  return payments;
}

/** Fields to add to an accounting row for a payment on the standard 6%. */
export function heldApiFields(p) {
  if (p?.agent_cut_pct == null) return {};
  return {
    heldByUmrahMarket: true,
    agentCutPct: p.agent_cut_pct,
    payoutFeeKes: p.payout_fee_kes ?? null,   // Umrah Market's cost, not the agent's
  };
}
