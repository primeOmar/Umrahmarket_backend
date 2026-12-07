// services/payments/financials.js
// Per-provider commission / fee / settlement calculators (PAYMENTS_MASTER_PLAN.md §3).
//
// Each provider has its OWN rules; nothing here falls back to another provider's
// model. All functions are pure (no I/O) so they can be unit-tested exhaustively.
//
//   pesapal (and pre-cutover M-Pesa) → LEGACY: packages.profit_percentage (default 10%),
//                                      fees not tracked, manual mark-disbursed.
//                                      Must reproduce today's reports exactly.
//   paystack                         → 3.5% of package price (KES or USD) as the
//                                      split's transaction_charge; Paystack's fee
//                                      is borne by the agency subaccount.
//   safaricom (post-cutover M-Pesa)  → 3.5% of package price; the customer pays the
//                                      collection fee ON TOP; the agency bears the
//                                      B2B/B2C disbursement fee. Whole shillings only.

export const MODEL_VERSIONS = Object.freeze({
  legacy: 'legacy_package_profit_percentage@1',
  paystack: 'paystack_split_3.5pct@1',
  safaricom: 'safaricom_3.5pct_customer_collection_fee@1',
});

export const NEW_MODEL_COMMISSION_PCT = 3.5;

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
/**
 * Amounts to send to Paystack's /transaction/initialize for a split payment.
 * `transaction_charge` is UmrahMarket's flat 3.5%, in subunits; with
 * `bearer: 'subaccount'` Paystack takes its own fee from the agency's share.
 */
export function paystackSplitParams({ packagePrice, currency }) {
  const cur = requireCurrency('paystack', currency);
  const amountMinor = toMinor(requirePositive(packagePrice, 'packagePrice'));
  const chargeMinor = Math.round((amountMinor * NEW_MODEL_COMMISSION_PCT) / 100);
  return { currency: cur, amount: amountMinor, transaction_charge: chargeMinor, bearer: 'subaccount' };
}

/** Frozen snapshot once Paystack reports the actual fee (verify/webhook `data.fees`, subunits). */
export function paystackFinancials({ packagePrice, currency, paystackFeeMinor }) {
  const { currency: cur, amount, transaction_charge: charge } = paystackSplitParams({ packagePrice, currency });
  const fee = Math.max(0, Math.round(Number(paystackFeeMinor ?? 0)));
  const deductions = charge + fee;
  if (deductions >= amount) throw new FinancialsError('NEGATIVE_SETTLEMENT', 'Fees exceed the package price');
  return {
    modelVersion: MODEL_VERSIONS.paystack,
    currency: cur,
    grossAmount: toMajor(amount),
    commissionRatePct: NEW_MODEL_COMMISSION_PCT,
    commissionAmount: toMajor(charge),
    processingFee: toMajor(fee),
    processingFeeBearer: 'agency',
    collectionFee: 0,
    disbursementFee: 0,
    totalDeductions: toMajor(deductions),
    expectedSettlement: toMajor(amount - deductions),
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

/** What the customer is asked to pay: package price + collection fee (D3). */
export function safaricomQuote({ packagePriceKes, tariffs, at }) {
  const price = Math.round(requirePositive(packagePriceKes, 'packagePriceKes'));
  const { fee, version } = findTariff(tariffs, 'collection', price, at);
  const collectionFee = Math.round(fee);
  return { packagePrice: price, collectionFee, customerPays: price + collectionFee, tariffVersion: version };
}

/**
 * Frozen snapshot for a Safaricom booking payment. Commission is 3.5% of the
 * package price rounded to the nearest whole shilling (B2B/B2C cannot send
 * cents); the agency receives the remainder minus the disbursement fee.
 */
export function safaricomFinancials({ packagePriceKes, collectionFee, channel, tariffs, at }) {
  const price = Math.round(requirePositive(packagePriceKes, 'packagePriceKes'));
  const kind = channel === 'B2C' ? 'disbursement_b2c' : 'disbursement_b2b';
  const commission = Math.round((price * NEW_MODEL_COMMISSION_PCT) / 100);
  const { fee, version } = findTariff(tariffs, kind, price - commission, at);
  const disbursementFee = Math.round(fee);
  const deductions = commission + disbursementFee;
  if (deductions >= price) throw new FinancialsError('NEGATIVE_SETTLEMENT', 'Fees exceed the package price');
  return {
    modelVersion: MODEL_VERSIONS.safaricom,
    currency: 'KES',
    grossAmount: price,
    commissionRatePct: NEW_MODEL_COMMISSION_PCT,
    commissionAmount: commission,
    processingFee: 0,
    processingFeeBearer: null,
    collectionFee: Math.round(Number(collectionFee ?? 0)),   // paid by the customer, not deducted
    disbursementFee,
    totalDeductions: deductions,
    expectedSettlement: price - deductions,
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
