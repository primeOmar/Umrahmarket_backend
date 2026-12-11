// Phase 4: provider-aware accounting.
// Paystack / Safaricom rows must show their frozen snapshot (old 3.5% snapshots:
// fees deducted from the agency; current 6% snapshots: fees are Umrah Market's),
// and must never be disbursed by hand. Legacy (PesaPal, pre-cutover M-Pesa)
// rows must come out exactly as before: same figures, same keys.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const superadmin = (await appModule('routes/superadmin_routes.js')).default;
const adminAccounting = (await appModule('routes/accounting.routes.js')).default;
const agentAccounting = (await appModule('routes/agent_accounting_route.js')).default;
const overlay = await appModule('services/payments/accountingOverlay.js');

const OTHER_AGENT = '99999999-2222-4333-8444-555555555555';
const near = (actual, expected, msg) => assert.ok(Math.abs(actual - expected) < 1e-6, `${msg}: ${actual} ≠ ${expected}`);

// Legacy ledger: identical to tests/pesapal/legacy-commission.test.mjs.
function seedLegacy() {
  db.table('profiles').push(
    { id: AGENT_ID, first_name: 'Amina', last_name: 'Agent', email: 'agent@test.invalid', agent_number: 'AG-001' },
    { id: 'client-1', first_name: 'Cli', last_name: 'Ent', email: 'client@test.invalid' },
  );
  db.table('packages').push(
    { id: 'pkg-A', name: 'Package A', price: 2000, profit_percentage: 15, created_by: AGENT_ID },
    { id: 'pkg-B', name: 'Package B', price: 900, profit_percentage: null, created_by: AGENT_ID },
    { id: 'pkg-C', name: 'Package C', price: 250, profit_percentage: 12.5, created_by: AGENT_ID },
    { id: 'pkg-D', name: 'Package D', price: 400, profit_percentage: 20, created_by: OTHER_AGENT },
  );
  db.table('payments').push(
    { id: 'P1', user_id: 'client-1', package_id: 'pkg-A', method: 'CARD', status: 'SUCCESS', amount_kes: 300000, amount_usd: 2273.59, fx_rate_used: 131.95, paid_at: '2026-03-01T00:00:00Z', disbursed: false, mpesa_ref: null },
    { id: 'P2', user_id: 'client-1', package_id: 'pkg-B', method: 'MPESA', status: 'SUCCESS', amount_kes: 123457, amount_usd: null, fx_rate_used: 131.95, paid_at: '2026-02-01T00:00:00Z', disbursed: true, disbursed_at: '2026-02-05T00:00:00Z', disbursed_by: '7', mpesa_ref: 'QWE123RTY' },
    { id: 'P3', user_id: 'client-1', package_id: 'pkg-C', method: 'CARD', status: 'SUCCESS', amount_kes: 33333, amount_usd: null, fx_rate_used: 130, paid_at: '2026-01-01T00:00:00Z', disbursed: false, mpesa_ref: null },
    { id: 'P4', user_id: 'client-1', package_id: 'pkg-A', method: 'CARD', status: 'FAILED', amount_kes: 999999, paid_at: null, disbursed: false },
    { id: 'P5', user_id: 'client-1', package_id: 'pkg-D', method: 'CARD', status: 'SUCCESS', amount_kes: 50000, amount_usd: null, fx_rate_used: 130, paid_at: '2025-12-01T00:00:00Z', disbursed: false },
  );
}

// New-model rows, all for AGENT_ID's packages.
//   X1 Paystack KES  263,900: 3.5% = 9,236.50; fee 3,890 → agency 250,773.50 (paid by the split)
//   X2 Paystack USD    2,000: 3.5% = 70; fee 78 → agency 1,852 USD (rate 131.95)
//   X3 Safaricom KES  50,000: 3.5% = 1,750; B2B fee 33 → agency 48,217 (payout queued)
function seedProviders() {
  db.table('payments').push(
    { id: 'X1', user_id: 'client-1', package_id: 'pkg-A', method: 'PAYSTACK', provider: 'paystack', status: 'SUCCESS', currency: 'KES', amount_kes: 263900, amount_usd: 2000, fx_rate_used: 131.95, paid_at: '2026-04-03T00:00:00Z', disbursed: true, disbursed_at: '2026-04-03T00:00:00Z', disbursed_by: 'auto:paystack-split', mpesa_ref: null },
    { id: 'X2', user_id: 'client-1', package_id: 'pkg-A', method: 'PAYSTACK', provider: 'paystack', status: 'SUCCESS', currency: 'USD', amount_kes: 263900, amount_usd: 2000, fx_rate_used: 131.95, paid_at: '2026-04-02T00:00:00Z', disbursed: true, disbursed_at: '2026-04-02T00:00:00Z', disbursed_by: 'auto:paystack-split', mpesa_ref: null },
    { id: 'X3', user_id: 'client-1', package_id: 'pkg-C', method: 'MPESA', provider: 'safaricom', status: 'SUCCESS', currency: 'KES', amount_kes: 50000, collection_fee_kes: 108, amount_usd: null, fx_rate_used: 131.95, paid_at: '2026-04-01T00:00:00Z', disbursed: false, mpesa_ref: 'TLK1AB2CD3' },
  );
  const base = { model_version: 'v1', commission_rate_pct: 3.5, processing_fee: 0, collection_fee: 0, disbursement_fee: 0, actual_settlement: null, settled_at: null };
  db.table('payment_financials').push(
    { ...base, payment_id: 'X1', provider: 'paystack', currency: 'KES', gross_amount: 263900, commission_amount: 9236.5, processing_fee: 3890, processing_fee_bearer: 'agency', total_deductions: 13126.5, expected_settlement: 250773.5, actual_settlement: 250773.5, settlement_status: 'SETTLED', settlement_reference: '4099260516', settled_at: '2026-04-03T00:00:00Z' },
    { ...base, payment_id: 'X2', provider: 'paystack', currency: 'USD', gross_amount: 2000, commission_amount: 70, processing_fee: 78, processing_fee_bearer: 'agency', total_deductions: 148, expected_settlement: 1852, actual_settlement: 1852, settlement_status: 'SETTLED', settlement_reference: '4099260517' },
    { ...base, payment_id: 'X3', provider: 'safaricom', currency: 'KES', gross_amount: 50000, commission_amount: 1750, collection_fee: 108, disbursement_fee: 33, total_deductions: 1783, expected_settlement: 48217, settlement_status: 'QUEUED', settlement_reference: null },
  );
}

beforeEach(() => { resetAll(); seedLegacy(); seedProviders(); });

const LEGACY_KEYS = ['id', 'packageId', 'packageName', 'clientId', 'clientName', 'clientEmail', 'agentId', 'agentName', 'agentEmail', 'agentNumber',
  'amount', 'percentage', 'profit', 'agentShare', 'mpesaRef', 'paidAt', 'disbursed', 'disbursedAt', 'disbursedBy', 'receiptGenerated', 'createdAt'];
const pick = ({ amount, percentage, profit, agentShare, disbursed }) => ({ amount, percentage, profit, agentShare, disbursed });

for (const [name, router, path] of [
  ['superadmin_routes', superadmin, '/accounting/transactions'],
  ['accounting.routes', adminAccounting, '/transactions'],
]) {
  test(`admin transactions (${name}): provider rows from the snapshot, legacy rows unchanged`, async () => {
    const res = await call(routeHandler(router, 'get', path), {});
    const byId = Object.fromEntries(res.body.data.map((r) => [r.id, r]));
    assert.deepEqual(res.body.data.map((r) => r.id), ['X1', 'X2', 'X3', 'P1', 'P2', 'P3', 'P5']);

    // Legacy: the golden figures, and no new keys.
    assert.deepEqual(pick(byId.P1), { amount: 300000, percentage: 15, profit: 45000, agentShare: 255000, disbursed: false });
    assert.deepEqual(pick(byId.P3), { amount: 33333, percentage: 12.5, profit: 4166.63, agentShare: 29166.37, disbursed: false });
    for (const id of ['P1', 'P2', 'P3', 'P5']) {
      assert.equal(byId[id].provider, undefined, `${id} has no provider fields`);
      if (name === 'superadmin_routes') assert.deepEqual(Object.keys(byId[id]), LEGACY_KEYS);
    }

    // Paystack KES: 3.5%, agency bears the fee, already paid by the split.
    assert.deepEqual(pick(byId.X1), { amount: 263900, percentage: 3.5, profit: 9236.5, agentShare: 250773.5, disbursed: true });
    assert.equal(byId.X1.provider, 'paystack');
    assert.equal(byId.X1.processingFee, 3890);
    assert.equal(byId.X1.totalDeductions, 13126.5);
    assert.equal(byId.X1.settlementStatus, 'SETTLED');
    assert.equal(byId.X1.settledBy, 'paystack_split');
    assert.equal(byId.X1.manualDisburseAllowed, false);

    // Paystack USD: KES ledger at the payment's own rate; breakdown kept in USD.
    assert.deepEqual(pick(byId.X2), { amount: 263900, percentage: 3.5, profit: 9236.5, agentShare: 244371.4, disbursed: true });
    assert.equal(byId.X2.processingFee, 10292.1);
    assert.deepEqual(byId.X2.breakdown, {
      currency: 'USD', commissionRatePct: 3.5, gross: 2000, commission: 70, processingFee: 78, collectionFee: 0,
      disbursementFee: 0, totalDeductions: 148, expectedSettlement: 1852, actualSettlement: 1852,
    });

    // Safaricom: package price is the base; the customer's collection fee is not revenue.
    assert.deepEqual(pick(byId.X3), { amount: 50000, percentage: 3.5, profit: 1750, agentShare: 48217, disbursed: false });
    assert.equal(byId.X3.collectionFee, 108);
    assert.equal(byId.X3.disbursementFee, 33);
    assert.equal(byId.X3.settlementStatus, 'QUEUED');
    assert.equal(byId.X3.settledBy, 'safaricom_payout');
  });

  test(`manual disburse (${name}) is refused for provider-settled payments; legacy still works`, async () => {
    const disburse = routeHandler(router, 'post', `${path}/:id/disburse`);
    const as = (id) => call(disburse, { params: { id }, superadmin: { id: 42 } });
    const auditBefore = db.table('superadmin_audit_logs').length;

    for (const id of ['X1', 'X2', 'X3']) {
      const before = structuredClone(db.table('payments').find((p) => p.id === id));
      const res = await as(id);
      assert.equal(res.statusCode, 409, id);
      assert.equal(res.body.code, 'PROVIDER_SETTLED');
      assert.deepEqual(db.table('payments').find((p) => p.id === id), before, `${id} untouched`);
    }
    assert.match((await as('X1')).body.message, /Paystack/);
    assert.match((await as('X3')).body.message, /Safaricom payouts/);
    assert.equal(db.table('superadmin_audit_logs').length, auditBefore, 'no disbursement logged');

    const ok = await as('P1');
    assert.equal(ok.statusCode, 200);
    assert.equal(ok.body.data.agentShare, 255000);
  });
}

test('admin summary: provider rows use the snapshot; legacy totals unchanged', async () => {
  const res = await call(routeHandler(adminAccounting, 'get', '/summary'), {});
  const d = res.body.data;
  near(d.totalRevenue, 506790 + 263900 + 263900 + 50000, 'totalRevenue');
  near(d.totalProfit, 71512.325 + 9236.5 + 9236.5 + 1750, 'totalProfit');
  near(d.pendingAmount, 324166.375 + 48217, 'pendingAmount');
  near(d.disbursedAmount, 111111.3 + 250773.5 + 244371.4, 'disbursedAmount');
  assert.equal(d.pendingCount, 4);
  assert.equal(d.disbursedCount, 3);
  assert.equal(d.transactionCount, 7);
});

test('agency transactions: full breakdown for provider rows, legacy rows unchanged', async () => {
  const res = await call(routeHandler(agentAccounting, 'get', '/transactions'), { userId: AGENT_ID });
  const byId = Object.fromEntries(res.body.data.map((r) => [r.id, r]));
  assert.deepEqual(Object.keys(byId), ['X1', 'X2', 'X3', 'P1', 'P2', 'P3']);

  assert.equal(byId.P1.agentShare, 255000);
  assert.equal(byId.P1.agentShareUsd, 1932.55);
  assert.equal(byId.P1.provider, undefined);

  const x2 = byId.X2;
  assert.equal(x2.provider, 'paystack');
  assert.equal(x2.currency, 'USD');
  assert.equal(x2.amountUsd, 2000);
  assert.equal(x2.platformFeeUsd, 70);
  assert.equal(x2.agentShareUsd, 1852);
  assert.equal(x2.agentShare, 244371.4);
  assert.equal(x2.commissionRatePct, 3.5);
  assert.equal(x2.settlementReference, '4099260517');

  const x3 = byId.X3;
  assert.equal(x3.provider, 'safaricom');
  assert.equal(x3.amount, 50000);
  assert.equal(x3.platformFee, 1750);
  assert.equal(x3.disbursementFee, 33);
  assert.equal(x3.expectedSettlement, 48217);
  assert.equal(x3.actualSettlement, null);
  assert.equal(x3.settlementStatus, 'QUEUED');
  assert.equal(x3.disbursed, false);
});

test('agency summary: provider settlements counted at their snapshot value', async () => {
  const res = await call(routeHandler(agentAccounting, 'get', '/summary'), { userId: AGENT_ID });
  const d = res.body.data;
  near(d.pendingAmount, 284166.375 + 48217, 'pendingAmount');
  assert.equal(d.pendingCount, 3);
  near(d.disbursedAmount, 111111.3 + 250773.5 + 244371.4, 'disbursedAmount');
  assert.equal(d.disbursedCount, 3);
  assert.equal(d.pendingAmountUsd, 2522.33);      // 2156.91 legacy + 365.42 (48,217 @ 131.95)
  assert.equal(d.disbursedAmountUsd, 4594.59);    // 842.07 legacy + 1900.52 + 1852
});

test('CSV export: legacy columns unchanged, provider columns appended', async () => {
  const res = await call(routeHandler(adminAccounting, 'get', '/export'), { superadmin: { id: 42 } });
  const [header, ...lines] = res.body.split('\n');
  assert.equal(header,
    'transaction_id,package_name,client_name,client_email,agent_name,agent_email,agent_number,revenue_kes,profit_pct,profit_kes,agent_share_kes,mpesa_ref,paid_at,disbursed,disbursed_at,'
    + 'provider,payment_currency,processing_fee_kes,collection_fee_kes,disbursement_fee_kes,total_deductions_kes,settlement_status,settlement_reference');
  const row = (id) => lines.find((l) => l.startsWith(`${id},`)).split(',');
  assert.deepEqual(row('P1').slice(7, 11), ['300000', '15', '45000', '255000']);
  assert.deepEqual(row('P1').slice(15), ['', '', '', '', '', '', '', '']);
  assert.deepEqual(row('X3').slice(7, 11), ['50000', '3.5', '1750', '48217']);
  assert.deepEqual(row('X3').slice(15), ['safaricom', 'KES', '0', '108', '33', '1783', 'QUEUED', '']);
});

test('before the migration (no payment_financials table) every row is legacy, nothing breaks', async () => {
  resetAll();
  seedLegacy();
  db.selectErrors.payment_financials = { code: 'PGRST205', message: "Could not find the table 'public.payment_financials' in the schema cache" };

  const tx = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), {});
  assert.equal(tx.statusCode, 200);
  assert.deepEqual(pick(tx.body.data.find((r) => r.id === 'P1')), { amount: 300000, percentage: 15, profit: 45000, agentShare: 255000, disbursed: false });

  const sum = await call(routeHandler(adminAccounting, 'get', '/summary'), {});
  assert.equal(sum.body.data.totalRevenue, 506790);

  const agent = await call(routeHandler(agentAccounting, 'get', '/summary'), { userId: AGENT_ID });
  assert.equal(agent.body.data.pendingAmountUsd, 2156.91);

  const d = await call(routeHandler(superadmin, 'post', '/accounting/transactions/:id/disburse'), { params: { id: 'P3' }, superadmin: { id: 42 } });
  assert.equal(d.statusCode, 200);
});

test('any other payment_financials error fails loudly instead of showing legacy figures', async () => {
  db.selectErrors.payment_financials = { code: '57014', message: 'canceling statement due to statement timeout' };
  const res = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), {});
  assert.equal(res.statusCode, 500);
  const dis = await call(routeHandler(superadmin, 'post', '/accounting/transactions/:id/disburse'), { params: { id: 'X1' }, superadmin: { id: 42 } });
  assert.equal(dis.statusCode, 500);
  assert.equal(db.table('payments').find((p) => p.id === 'X1').disbursed_by, 'auto:paystack-split');
});

// ── Standard 6% stamped on the payment (PesaPal, pay in bits, Lipa Mdogo) ──
test('payments stamped agent_cut_pct = 6 use 6%, not the package %; the transfer cost is Umrah Market\'s', async () => {
  // pkg-A is set to 15%: the stamp must win. Legacy rows stay as they were.
  db.table('payments').push({
    id: 'H1', user_id: 'client-1', package_id: 'pkg-A', method: 'PAYSTACK', status: 'SUCCESS', amount_kes: 150000,
    fx_rate_used: 130, paid_at: '2026-05-01T00:00:00Z', disbursed: false, agent_cut_pct: 6, deposit_plan_id: 'plan-1',
  });
  const list = routeHandler(superadmin, 'get', '/accounting/transactions');
  let row = (await call(list, {})).body.data.find((r) => r.id === 'H1');
  assert.deepEqual(pick(row), { amount: 150000, percentage: 6, profit: 9000, agentShare: 141000, disbursed: false });
  assert.equal(row.heldByUmrahMarket, true);
  assert.equal(row.payoutFeeKes, null);

  const disburse = routeHandler(superadmin, 'post', '/accounting/transactions/:id/disburse');
  const bad = await call(disburse, { params: { id: 'H1' }, body: { transferFeeKes: -5 }, superadmin: { id: 42 } });
  assert.equal(bad.statusCode, 422);
  const ok = await call(disburse, { params: { id: 'H1' }, body: { transferFeeKes: 105 }, superadmin: { id: 42 } });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.body.data.agentShare, 141000, 'the agent always gets price − 6%');
  assert.equal(db.table('payments').find((p) => p.id === 'H1').payout_fee_kes, 105, 'recorded for the books');

  row = (await call(list, {})).body.data.find((r) => r.id === 'H1');
  assert.equal(row.agentShare, 141000);
  assert.equal(row.payoutFeeKes, 105);

  const agentRow = (await call(routeHandler(agentAccounting, 'get', '/transactions'), { userId: AGENT_ID })).body.data.find((r) => r.id === 'H1');
  assert.equal(agentRow.platformFee, 9000);
  assert.equal(agentRow.agentShare, 141000);
  assert.equal(agentRow.commissionRatePct, 6);
  assert.equal(agentRow.payoutFeeKes, undefined, 'Umrah Market\'s transfer cost is not shown to agents');

  // A legacy payment ignores a transfer cost: its figures never change.
  const legacy = await call(disburse, { params: { id: 'P1' }, body: { transferFeeKes: 500 }, superadmin: { id: 42 } });
  assert.equal(legacy.body.data.agentShare, 255000);
  assert.equal(db.table('payments').find((p) => p.id === 'P1').payout_fee_kes, undefined);
});

test('receipts: 6% snapshots list no fee deductions for the agency; old 3.5% snapshots still do', () => {
  const base = { currency: 'KES', settlement_status: 'SETTLED', processing_fee: 3890, disbursement_fee: 0, collection_fee: 0 };
  const now = overlay.providerFigures({ ...base, provider: 'paystack', gross_amount: 263900, commission_rate_pct: 6, commission_amount: 15834,
    processing_fee_bearer: 'umrahmarket', total_deductions: 15834, expected_settlement: 248066, actual_settlement: 248066 }, {});
  const lines = overlay.receiptLines(now);
  assert.equal(now.feesBorneBy, 'umrahmarket');
  assert.deepEqual(lines.map((l) => l.value), [263900, 15834, 248066]);
  assert.match(lines[1].label, /Standard deduction \(6%, includes all transaction costs\)/);
  assert.equal(overlay.providerApiFields(now).feesBorneBy, 'umrahmarket');

  const old = overlay.providerFigures({ ...base, provider: 'paystack', gross_amount: 263900, commission_rate_pct: 3.5, commission_amount: 9236.5,
    processing_fee_bearer: 'agency', total_deductions: 13126.5, expected_settlement: 250773.5, actual_settlement: 250773.5 }, {});
  assert.deepEqual(overlay.receiptLines(old).map((l) => l.value), [263900, 9236.5, 3890, 250773.5]);
});
