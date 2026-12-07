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

// ── Paystack ────────────────────────────────────────────────────────────────
test('paystack split: 3.5% of package price as transaction_charge, agency bears fees', () => {
  assert.deepEqual(f.paystackSplitParams({ packagePrice: 263900, currency: 'KES' }),
    { currency: 'KES', amount: 26390000, transaction_charge: 923650, bearer: 'subaccount' });
  assert.deepEqual(f.paystackSplitParams({ packagePrice: 2000, currency: 'usd' }),
    { currency: 'USD', amount: 200000, transaction_charge: 7000, bearer: 'subaccount' });
});

test('paystack snapshot uses the ACTUAL fee reported by Paystack', () => {
  const r = f.paystackFinancials({ packagePrice: 263900, currency: 'KES', paystackFeeMinor: 389000 });
  assert.equal(r.grossAmount, 263900);
  assert.equal(r.commissionAmount, 9236.5);
  assert.equal(r.processingFee, 3890);
  assert.equal(r.processingFeeBearer, 'agency');
  assert.equal(r.totalDeductions, 13126.5);
  assert.equal(r.expectedSettlement, 250773.5);

  const usd = f.paystackFinancials({ packagePrice: 2000, currency: 'USD', paystackFeeMinor: 7900 });
  assert.equal(usd.commissionAmount, 70);
  assert.equal(usd.processingFee, 79);
  assert.equal(usd.expectedSettlement, 1851);
});

test('paystack rejects unsupported currency and invalid amounts', () => {
  assert.throws(() => f.paystackSplitParams({ packagePrice: 100, currency: 'EUR' }), { code: 'UNSUPPORTED_CURRENCY' });
  assert.throws(() => f.paystackSplitParams({ packagePrice: 0, currency: 'KES' }), { code: 'INVALID_AMOUNT' });
  assert.throws(() => f.paystackSplitParams({ packagePrice: 'abc', currency: 'KES' }), { code: 'INVALID_AMOUNT' });
});

// ── Safaricom ───────────────────────────────────────────────────────────────
test('safaricom quote: customer pays package price + collection fee on top (D3)', () => {
  assert.deepEqual(f.safaricomQuote({ packagePriceKes: 50000, tariffs: TARIFFS }),
    { packagePrice: 50000, collectionFee: 100, customerPays: 50100, tariffVersion: 'test-v1' });
});

test('safaricom snapshot: 3.5% commission, agency bears disbursement fee, whole shillings', () => {
  const r = f.safaricomFinancials({ packagePriceKes: 50000, collectionFee: 100, channel: 'B2B_PAYBILL', tariffs: TARIFFS });
  assert.equal(r.commissionAmount, 1750);
  assert.equal(r.collectionFee, 100);          // recorded, but not deducted from the agency
  assert.equal(r.disbursementFee, 50);
  assert.equal(r.totalDeductions, 1800);
  assert.equal(r.expectedSettlement, 48200);

  const b2c = f.safaricomFinancials({ packagePriceKes: 50000, collectionFee: 100, channel: 'B2C', tariffs: TARIFFS });
  assert.equal(b2c.disbursementFee, 30);
  assert.equal(b2c.expectedSettlement, 48220);

  const odd = f.safaricomFinancials({ packagePriceKes: 33333, channel: 'B2B_TILL', tariffs: TARIFFS });
  assert.equal(odd.commissionAmount, 1167);    // 1166.655 → nearest shilling
  assert.ok(Number.isInteger(odd.expectedSettlement));
});

test('safaricom refuses to quote without a configured tariff (never guesses a fee)', () => {
  assert.throws(() => f.safaricomQuote({ packagePriceKes: 50000, tariffs: [] }), { code: 'TARIFF_NOT_CONFIGURED' });
  assert.throws(() => f.safaricomQuote({ packagePriceKes: 900000, tariffs: TARIFFS }), { code: 'TARIFF_NOT_CONFIGURED' });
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
    gross_amount: 50000, commission_rate_pct: 3.5, commission_amount: 1750, processing_fee: 0,
    processing_fee_bearer: null, collection_fee: 100, disbursement_fee: 50, total_deductions: 1800,
    expected_settlement: 48200, tariff_version: 'test-v1',
  });
});

test('providers never share rules: PesaPal stays on legacy, new models stay at 3.5%', () => {
  const legacy = f.legacyFinancials({ amountKes: 100000, profitPercentage: 15 });
  const paystack = f.paystackFinancials({ packagePrice: 100000, currency: 'KES', paystackFeeMinor: 0 });
  const safaricom = f.safaricomFinancials({ packagePriceKes: 100000, channel: 'B2B_PAYBILL', tariffs: TARIFFS });
  assert.equal(legacy.commissionAmount, 15000);
  assert.equal(paystack.commissionAmount, 3500);
  assert.equal(safaricom.commissionAmount, 3500);
});
