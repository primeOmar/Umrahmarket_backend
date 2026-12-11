// Per-provider calculators (services/payments/financials.js). Pure functions: no mocks needed.
// Tariff values below are TEST FIXTURES, not real Safaricom charges.
import { test } from 'node:test';
import assert from 'node:assert/strict';

delete process.env.PLATFORM_PROFIT_PERCENTAGE;
const f = await import('../../services/payments/financials.js');

const TARIFFS = [
  { kind: 'collection',       min_amount: 1, max_amount: 500000, fee: 100, version: 'test-v1', effective_from: '2026-01-01T00:00:00Z' },
  { kind: 'disbursement_b2b', min_amount: 1, max_amount: 500000, fee: 50,  version: 'test-v1', effective_from: '2026-01-01T00:00:00Z' },
  { kind: 'disbursement_b2c', min_amount: 1, max_amount: 500000, fee: 30,  version: 'test-v1', effective_from: '2026-01-01T00:00:00Z' },
];

// ── Legacy: must equal the golden figures in tests/pesapal/legacy-commission.test.mjs ──
test('legacy model reproduces the existing accounting figures exactly', () => {
  const cases = [
    [{ amountKes: 300000, profitPercentage: 15 },   { pct: 15,   commission: 45000,   share: 255000 }],
    [{ amountKes: 123457, profitPercentage: null }, { pct: 10,   commission: 12345.7, share: 111111.3 }],
    [{ amountKes: 33333,  profitPercentage: 12.5 }, { pct: 12.5, commission: 4166.63, share: 29166.37 }],
    [{ amountKes: 50000,  profitPercentage: 20 },   { pct: 20,   commission: 10000,   share: 40000 }],
  ];
  for (const [input, want] of cases) {
    const r = f.legacyFinancials(input);
    assert.equal(r.commissionRatePct, want.pct);
    assert.equal(r.commissionAmount, want.commission);
    assert.equal(r.expectedSettlement, want.share);
    assert.equal(r.processingFee, null, 'legacy fees are not tracked');
    assert.equal(r.modelVersion, f.MODEL_VERSIONS.legacy);
  }
});

test('legacy default honours PLATFORM_PROFIT_PERCENTAGE at call time', () => {
  process.env.PLATFORM_PROFIT_PERCENTAGE = '12';
  try {
    assert.equal(f.legacyFinancials({ amountKes: 1000, profitPercentage: null }).commissionAmount, 120);
  } finally {
    delete process.env.PLATFORM_PROFIT_PERCENTAGE;
  }
});

// ── Paystack (standard 6%, all fees inside it) ─────────────────────────────
test('paystack split: 6% of the price as transaction_charge, Umrah Market bears Paystack fees', () => {
  const kes = f.paystackSplitParams({ packagePrice: 263900, currency: 'KES' });
  assert.equal(kes.currency, 'KES');
  assert.equal(kes.amount, 26390000);                // pilgrim pays the price only
  assert.equal(kes.transaction_charge, 1583400);     // 6%
  assert.equal(kes.bearer, 'account');               // Paystack's fee comes out of the 6%
  assert.equal(kes.surchargeMinor, 0);
  const usd = f.paystackSplitParams({ packagePrice: 2000, currency: 'usd' });
  assert.deepEqual([usd.currency, usd.amount, usd.transaction_charge, usd.bearer], ['USD', 200000, 12000, 'account']);
});

test('paystack international card: pilgrim pays +1.3%, agency still gets price − 6%', () => {
  const p = f.paystackSplitParams({ packagePrice: 263900, currency: 'KES', cardRegion: 'international' });
  assert.equal(p.surchargeMinor, 343070);
  assert.equal(p.amount, 26733070);
  assert.equal(p.transaction_charge, 1583400 + 343070);
  assert.equal(p.amount - p.transaction_charge, 26390000 - 1583400, 'subaccount gets price − 6%');
  assert.equal(f.cardSurcharge({ packagePrice: 263900, currency: 'KES', cardRegion: 'international' }), 3430.7);
  assert.equal(f.cardSurcharge({ packagePrice: 263900, currency: 'KES', cardRegion: 'local' }), 0);
});

test('paystack snapshot: actual fee recorded as Umrah Market\'s cost, never deducted from the agency', () => {
  const r = f.paystackFinancials({ packagePrice: 263900, currency: 'KES', paystackFeeMinor: 389000 });
  assert.equal(r.modelVersion, f.MODEL_VERSIONS.paystack);
  assert.equal(r.grossAmount, 263900);
  assert.equal(r.commissionRatePct, 6);
  assert.equal(r.commissionAmount, 15834);
  assert.equal(r.processingFee, 3890);
  assert.equal(r.processingFeeBearer, 'umrahmarket');
  assert.equal(r.totalDeductions, 15834);
  assert.equal(r.expectedSettlement, 248066);

  const intl = f.paystackFinancials({ packagePrice: 263900, currency: 'KES', paystackFeeMinor: 1015855, cardRegion: 'international' });
  assert.equal(intl.collectionFee, 3430.7, 'the +1.3% is recorded as paid by the pilgrim');
  assert.equal(intl.expectedSettlement, 248066);

  const usd = f.paystackFinancials({ packagePrice: 2000, currency: 'USD', paystackFeeMinor: 7900 });
  assert.equal(usd.commissionAmount, 120);
  assert.equal(usd.processingFee, 79);
  assert.equal(usd.expectedSettlement, 1880);
});

test('paystack rejects unsupported currency and invalid amounts', () => {
  assert.throws(() => f.paystackSplitParams({ packagePrice: 100, currency: 'EUR' }), { code: 'UNSUPPORTED_CURRENCY' });
  assert.throws(() => f.paystackSplitParams({ packagePrice: 0, currency: 'KES' }), { code: 'INVALID_AMOUNT' });
  assert.throws(() => f.paystackSplitParams({ packagePrice: 'abc', currency: 'KES' }), { code: 'INVALID_AMOUNT' });
});

// ── Safaricom (standard 6%, all fees inside it) ────────────────────────────
test('safaricom quote: the pilgrim pays package price + M-Pesa transaction fee on top', () => {
  assert.deepEqual(f.safaricomQuote({ packagePriceKes: 50000, tariffs: TARIFFS }),
    { packagePrice: 50000, collectionFee: 100, customerPays: 50100, tariffVersion: 'test-v1' });
});

test('safaricom refuses to quote without a configured tariff (never guesses a fee)', () => {
  assert.throws(() => f.safaricomQuote({ packagePriceKes: 50000, tariffs: [] }), { code: 'TARIFF_NOT_CONFIGURED' });
  assert.throws(() => f.safaricomQuote({ packagePriceKes: 900000, tariffs: TARIFFS }), { code: 'TARIFF_NOT_CONFIGURED' });
});

test('safaricom snapshot: 6%, disbursement fee recorded as Umrah Market\'s cost, whole shillings', () => {
  const r = f.safaricomFinancials({ packagePriceKes: 50000, collectionFee: 100, channel: 'B2B_PAYBILL', tariffs: TARIFFS });
  assert.equal(r.commissionAmount, 3000);
  assert.equal(r.collectionFee, 100, 'recorded: paid by the pilgrim on top, not deducted');
  assert.equal(r.disbursementFee, 50);
  assert.equal(r.processingFeeBearer, 'umrahmarket');
  assert.equal(r.totalDeductions, 3000);
  assert.equal(r.expectedSettlement, 47000);

  const b2c = f.safaricomFinancials({ packagePriceKes: 50000, channel: 'B2C', tariffs: TARIFFS });
  assert.equal(b2c.disbursementFee, 30);
  assert.equal(b2c.expectedSettlement, 47000);

  const odd = f.safaricomFinancials({ packagePriceKes: 33333, channel: 'B2B_TILL', tariffs: TARIFFS });
  assert.equal(odd.commissionAmount, 2000);    // 1999.98 → nearest shilling
  assert.equal(odd.expectedSettlement, 31333);
});

test('safaricom snapshot without a configured tariff: fee recorded as 0, agency amount unchanged', () => {
  const r = f.safaricomFinancials({ packagePriceKes: 50000, channel: 'B2B_PAYBILL', tariffs: [] });
  assert.equal(r.disbursementFee, 0);
  assert.equal(r.tariffVersion, null);
  assert.equal(r.expectedSettlement, 47000);
});

test('tariff lookup: newest band in effect wins, future bands are ignored', () => {
  const bands = [
    ...TARIFFS,
    { kind: 'collection', min_amount: 1, max_amount: 500000, fee: 120, version: 'test-v2', effective_from: '2026-06-01T00:00:00Z' },
    { kind: 'collection', min_amount: 1, max_amount: 500000, fee: 999, version: 'test-v3', effective_from: '2099-01-01T00:00:00Z' },
  ];
  const at = new Date('2026-12-07T00:00:00Z');
  assert.deepEqual(f.findTariff(bands, 'collection', 50000, at), { fee: 120, version: 'test-v2' });
  assert.deepEqual(f.findTariff(bands, 'collection', 50000, new Date('2026-03-01T00:00:00Z')), { fee: 100, version: 'test-v1' });
});

test('toFinancialsRow maps a snapshot to payment_financials columns', () => {
  const snap = f.safaricomFinancials({ packagePriceKes: 50000, collectionFee: 100, channel: 'B2B_PAYBILL', tariffs: TARIFFS });
  assert.deepEqual(f.toFinancialsRow('pay-1', 'safaricom', snap), {
    payment_id: 'pay-1', provider: 'safaricom', model_version: f.MODEL_VERSIONS.safaricom, currency: 'KES',
    gross_amount: 50000, commission_rate_pct: 6, commission_amount: 3000, processing_fee: 0,
    processing_fee_bearer: 'umrahmarket', collection_fee: 100, disbursement_fee: 50, total_deductions: 3000,
    expected_settlement: 47000, tariff_version: 'test-v1',
  });
});

test('PesaPal legacy formula is untouched; Paystack and Safaricom both use the standard 6%', () => {
  const legacy = f.legacyFinancials({ amountKes: 100000, profitPercentage: 15 });
  const paystack = f.paystackFinancials({ packagePrice: 100000, currency: 'KES', paystackFeeMinor: 0 });
  const safaricom = f.safaricomFinancials({ packagePriceKes: 100000, channel: 'B2B_PAYBILL', tariffs: TARIFFS });
  assert.equal(legacy.commissionAmount, 15000);
  assert.equal(paystack.commissionAmount, 6000);
  assert.equal(safaricom.commissionAmount, 6000);
  assert.equal(paystack.expectedSettlement, 94000);
  assert.equal(safaricom.expectedSettlement, 94000);
});
