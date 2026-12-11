// services/payments/financials.js
// Per-provider commission / fee / settlement calculators (PAYMENTS_MASTER_PLAN.md §3).
//
// Each provider has its OWN rules; nothing here falls back to another provider's
// model. All functions are pure (no I/O) so they can be unit-tested exhaustively.
import { AGENT_CUT_PCT, INTL_CARD_SURCHARGE_PCT } from './agentCutPolicy.js';
//
//   pesapal (and pre-cutover M-Pesa) → LEGACY: packages.profit_percentage (default 10%),
//                                      fees not tracked, manual mark-disbursed.
//                                      Must reproduce today's reports exactly.
//                                      (New PesaPal payments are stamped
//                                      payments.agent_cut_pct = 6 by the DB default,
//                                      see agentCut.js applyCutOverrides.)
//   paystack                         → standard 6% of package price (KES or USD) as the
//                                      split's transaction_charge, bearer 'account':
//                                      Paystack's fee comes out of Umrah Market's 6%.
//                                      International cards pay +1.3% on top, which
//                                      also goes to Umrah Market's side of the split.
//                                      Agency receives exactly price − 6%.
//   safaricom (post-cutover M-Pesa)  → standard 6% of package price; the customer pays
//                                      the price + the M-Pesa transaction fee (from
//                                      the configured collection tariff) on top;
//                                      Umrah Market pays the B2B/B2C disbursement fee
//                                      out of the 6%. Agency receives exactly
//                                      price − 6% (whole KES).
//
// Snapshots made under the earlier 3.5% models keep their own figures
// (model_version + processing_fee_bearer tell them apart).

export const MODEL_VERSIONS = Object.freeze({
  legacy: 'legacy_package_profit_percentage@1',
  paystack: 'paystack_split_6pct_inclusive@2',
  safaricom: 'safaricom_6pct_customer_collection_fee@2',
});

export const NEW_MODEL_COMMISSION_PCT = AGENT_CUT_PCT;
/** Who pays provider fees under the current models (stored in processing_fee_bearer). */
export const FEES_BORNE_BY = 'umrahmarket';
export const CARD_REGIONS = Object.freeze(['local', 'international']);

const SUPPORTED = { paystack: ['KES', 'USD'], safaricom: ['KES'] };

export class FinancialsError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.status = 400;
  }
}

const round2 = (n) => Math.round(n * 100) / 100;
const toMinor = (major) => Math.round(Number(major) * 100);
const toMajor = (minor) => minor / 100;

function requirePositive(value, name) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new FinancialsError('INVALID_AMOUNT', `${name} must be a positive number`);
  return n;
}

function requireCurrency(provider, currency) {
  const c = String(currency || '').toUpperCase();
  if (!SUPPORTED[provider].includes(c)) {
    throw new FinancialsError('UNSUPPORTED_CURRENCY', `${provider} does not support ${currency}`);
  }
  return c;
}

// ── Legacy (PesaPal + pre-cutover M-Pesa) ───────────────────────────────────
// Byte-for-byte the formula used by the existing accounting routes
// (superadmin_routes.js /accounting/transactions, agent_accounting_route.js).
// Read the default at call time, exactly like the superadmin handler does.
export function legacyFinancials({ amountKes, profitPercentage }) {
  const defaultPct = Number(process.env.PLATFORM_PROFIT_PERCENTAGE ?? 10);
  const amount = Number(amountKes ?? 0);
  const pct = Number(profitPercentage ?? defaultPct);
  const commission = round2((amount * pct) / 100);
  const agentShare = round2(amount - commission);
  return {
    modelVersion: MODEL_VERSIONS.legacy,
    currency: 'KES',
    grossAmount: amount,
    commissionRatePct: pct,
    commissionAmount: commission,
    processingFee: null,            // not tracked for legacy payments
    processingFeeBearer: null,
    collectionFee: 0,
    disbursementFee: null,          // not tracked for legacy payments
    totalDeductions: commission,
    expectedSettlement: agentShare,
  };
}

// ── Paystack ────────────────────────────────────────────────────────────────
const normRegion = (r) => (r === 'international' ? 'international' : 'local');

/**
 * Amounts to send to Paystack's /transaction/initialize for a split payment.
 * The pilgrim pays the package price (+1.3% for an international card).
 * `transaction_charge` (subunits) = 6% of the price + that surcharge, and with
 * `bearer: 'account'` Paystack takes its fee from Umrah Market's share, so the
 * agency subaccount receives exactly price − 6%.
 */
export function paystackSplitParams({ packagePrice, currency, cardRegion }) {
  const cur = requireCurrency('paystack', currency);
  const priceMinor = toMinor(requirePositive(packagePrice, 'packagePrice'));
  const region = normRegion(cardRegion);
  const surchargeMinor = region === 'international' ? Math.round((priceMinor * INTL_CARD_SURCHARGE_PCT) / 100) : 0;
  const commissionMinor = Math.round((priceMinor * NEW_MODEL_COMMISSION_PCT) / 100);
  return {
    currency: cur,
    amount: priceMinor + surchargeMinor,
    transaction_charge: commissionMinor + surchargeMinor,
    bearer: 'account',
    // Not sent to Paystack: kept for the payment row / snapshot.
    priceMinor, commissionMinor, surchargeMinor, cardRegion: region,
  };
}

/** Surcharge in major units (payment currency) for a card region. */
export function cardSurcharge({ packagePrice, currency, cardRegion }) {
  return toMajor(paystackSplitParams({ packagePrice, currency, cardRegion }).surchargeMinor);
}

/**
 * Frozen snapshot once Paystack reports the actual fee (verify/webhook `data.fees`,
 * subunits). The fee is recorded as Umrah Market's cost, never the agency's.
 */
export function paystackFinancials({ packagePrice, currency, paystackFeeMinor, cardRegion }) {
  const p = paystackSplitParams({ packagePrice, currency, cardRegion });
  const fee = Math.max(0, Math.round(Number(paystackFeeMinor ?? 0)));
  const settlement = p.priceMinor - p.commissionMinor;
  return {
    modelVersion: MODEL_VERSIONS.paystack,
    currency: p.currency,
    grossAmount: toMajor(p.priceMinor),
    commissionRatePct: NEW_MODEL_COMMISSION_PCT,
    commissionAmount: toMajor(p.commissionMinor),
    processingFee: toMajor(fee),               // paid out of the 6% (+ surcharge)
    processingFeeBearer: FEES_BORNE_BY,
    collectionFee: toMajor(p.surchargeMinor),  // international card +1.3%, paid by the pilgrim
    disbursementFee: 0,
    totalDeductions: toMajor(p.commissionMinor),
    expectedSettlement: toMajor(settlement),
  };
}

// ── Safaricom M-PESA ────────────────────────────────────────────────────────
/**
 * Pick the fee band for `amount` from admin-configured tariff rows
 * (provider_tariffs). The newest band in effect at `at` wins.
 * Throws TARIFF_NOT_CONFIGURED rather than guessing a fee.
 */
export function findTariff(bands, kind, amount, at = new Date()) {
  const t = at.getTime();
  const match = (bands || [])
    .filter((b) => b.kind === kind
      && new Date(b.effective_from).getTime() <= t
      && Number(b.min_amount) <= amount && amount <= Number(b.max_amount))
    .sort((a, b) => new Date(b.effective_from) - new Date(a.effective_from))[0];
  if (!match) {
    throw new FinancialsError('TARIFF_NOT_CONFIGURED', `No Safaricom ${kind} tariff configured for KES ${amount}`);
  }
  return { fee: Number(match.fee), version: match.version };
}

/**
 * What the customer is asked to pay: package price + the M-Pesa transaction
 * fee from the collection tariff. Throws TARIFF_NOT_CONFIGURED rather than guess.
 */
export function safaricomQuote({ packagePriceKes, tariffs, at }) {
  const price = Math.round(requirePositive(packagePriceKes, 'packagePriceKes'));
  const { fee, version } = findTariff(tariffs, 'collection', price, at);
  const collectionFee = Math.round(fee);
  return { packagePrice: price, collectionFee, customerPays: price + collectionFee, tariffVersion: version };
}

/**
 * Frozen snapshot for a Safaricom booking payment. The 6% is rounded to the
 * nearest whole shilling (B2B/B2C cannot send cents); the agency receives
 * price − 6%. The disbursement fee (from the tariff, when configured) is
 * recorded as Umrah Market's cost; it is never deducted from the agency.
 */
export function safaricomFinancials({ packagePriceKes, collectionFee, channel, tariffs, at }) {
  const price = Math.round(requirePositive(packagePriceKes, 'packagePriceKes'));
  const kind = channel === 'B2C' ? 'disbursement_b2c' : 'disbursement_b2b';
  const commission = Math.round((price * NEW_MODEL_COMMISSION_PCT) / 100);
  let disbursementFee = 0;
  let version = null;
  try {
    const t = findTariff(tariffs, kind, price - commission, at);
    disbursementFee = Math.round(t.fee);
    version = t.version;
  } catch (e) {
    if (e.code !== 'TARIFF_NOT_CONFIGURED') throw e;   // unknown fee: recorded as 0
  }
  return {
    modelVersion: MODEL_VERSIONS.safaricom,
    currency: 'KES',
    grossAmount: price,
    commissionRatePct: NEW_MODEL_COMMISSION_PCT,
    commissionAmount: commission,
    processingFee: 0,
    processingFeeBearer: FEES_BORNE_BY,
    collectionFee: Math.round(Number(collectionFee ?? 0)),   // paid by the pilgrim on top, not deducted
    disbursementFee,                    // Umrah Market's cost, out of the 6%
    totalDeductions: commission,
    expectedSettlement: price - commission,
    tariffVersion: version,
  };
}

/** Row shape for the payment_financials table. */
export function toFinancialsRow(paymentId, provider, f) {
  return {
    payment_id: paymentId,
    provider,
    model_version: f.modelVersion,
    currency: f.currency,
    gross_amount: f.grossAmount,
    commission_rate_pct: f.commissionRatePct,
    commission_amount: f.commissionAmount,
    processing_fee: f.processingFee ?? 0,
    processing_fee_bearer: f.processingFeeBearer,
    collection_fee: f.collectionFee ?? 0,
    disbursement_fee: f.disbursementFee ?? 0,
    total_deductions: f.totalDeductions,
    expected_settlement: f.expectedSettlement,
    tariff_version: f.tariffVersion ?? null,
  };
}
