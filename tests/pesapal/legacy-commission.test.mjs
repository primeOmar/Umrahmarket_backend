// Golden tests for the EXISTING (legacy) commission & settlement model, used today by
// PesaPal (CARD) and pre-cutover Daraja (MPESA) payments:
//   profit = amount_kes × (packages.profit_percentage ?? 10) / 100;  agentShare = amount_kes − profit
// Figures below were computed by hand from that formula. They must stay byte-identical
// through every phase of the multi-provider work: if one changes, history changed.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler, AGENT_ID } from './helpers/harness.mjs';

const superadmin = (await appModule('routes/superadmin_routes.js')).default;
const adminAccounting = (await appModule('routes/accounting.routes.js')).default;
const agentAccounting = (await appModule('routes/agent_accounting_route.js')).default;

const OTHER_AGENT = '99999999-2222-4333-8444-555555555555';
const near = (actual, expected, msg) => assert.ok(Math.abs(actual - expected) < 1e-6, `${msg}: ${actual} ≠ ${expected}`);

function seedLedger() {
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

beforeEach(() => { resetAll(); seedLedger(); });

test('admin summary (GET /api/superadmin/accounting/summary)', async () => {
  const res = await call(routeHandler(adminAccounting, 'get', '/summary'), {});
  const d = res.body.data;
  assert.equal(d.totalRevenue, 506790);
  near(d.totalProfit, 71512.325, 'totalProfit');
  near(d.pendingAmount, 324166.375, 'pendingAmount');            // unrounded in the summary
  assert.equal(d.pendingCount, 3);
  near(d.disbursedAmount, 111111.3, 'disbursedAmount');
  assert.equal(d.disbursedCount, 1);
  assert.equal(d.transactionCount, 4);
});

test('admin transactions (GET /api/superadmin/accounting/transactions)', async () => {
  const res = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), {});
  const byId = Object.fromEntries(res.body.data.map((r) => [r.id, r]));
  assert.deepEqual(res.body.data.map((r) => r.id), ['P1', 'P2', 'P3', 'P5']);   // SUCCESS only, newest first

  const pick = ({ amount, percentage, profit, agentShare, disbursed }) => ({ amount, percentage, profit, agentShare, disbursed });
  assert.deepEqual(pick(byId.P1), { amount: 300000, percentage: 15,   profit: 45000,   agentShare: 255000,   disbursed: false });
  assert.deepEqual(pick(byId.P2), { amount: 123457, percentage: 10,   profit: 12345.7, agentShare: 111111.3, disbursed: true });
  assert.deepEqual(pick(byId.P3), { amount: 33333,  percentage: 12.5, profit: 4166.63, agentShare: 29166.37, disbursed: false });
  assert.deepEqual(pick(byId.P5), { amount: 50000,  percentage: 20,   profit: 10000,   agentShare: 40000,    disbursed: false });

  assert.equal(byId.P1.agentName, 'Amina Agent');
  assert.equal(byId.P1.agentNumber, 'AG-001');
  assert.equal(byId.P1.clientName, 'Cli Ent');
  assert.equal(byId.P2.mpesaRef, 'QWE123RTY');

  const pending = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), { query: { status: 'pending' } });
  assert.deepEqual(pending.body.data.map((r) => r.id), ['P1', 'P3', 'P5']);
  const done = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), { query: { status: 'disbursed' } });
  assert.deepEqual(done.body.data.map((r) => r.id), ['P2']);
});

test('admin disburse (POST /api/superadmin/accounting/transactions/:id/disburse)', async () => {
  const disburse = routeHandler(superadmin, 'post', '/accounting/transactions/:id/disburse');
  const as = (id) => call(disburse, { params: { id }, superadmin: { id: 42 } });

  let res = await as('P1');
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.data.agentShare, 255000);
  const p1 = db.table('payments').find((p) => p.id === 'P1');
  assert.equal(p1.disbursed, true);
  assert.equal(p1.disbursed_by, '42');
  assert.ok(p1.disbursed_at);
  const audit = db.table('superadmin_audit_logs').at(-1);
  assert.equal(audit.action, 'DISBURSE_TRANSACTION');
  assert.equal(audit.resource_id, 'P1');

  res = await as('P3');
  assert.equal(res.body.data.agentShare, 29166.375);              // unrounded in the disburse response

  assert.equal((await as('P1')).statusCode, 409);                  // already disbursed
  assert.equal((await as('P4')).statusCode, 422);                  // not SUCCESS
  assert.equal((await as('nope')).statusCode, 404);
  assert.equal(db.table('payments').find((p) => p.id === 'P2').disbursed_by, '7');   // untouched
});

test('agency summary (GET /api/agent_accounting/summary)', async () => {
  const res = await call(routeHandler(agentAccounting, 'get', '/summary'), { userId: AGENT_ID });
  assert.deepEqual(res.body.data, {
    pendingAmount: 284166.375, pendingCount: 2,
    disbursedAmount: 111111.3, disbursedCount: 1,
    pendingAmountUsd: 2156.91, disbursedAmountUsd: 842.07,
  });
});

test('agency transactions (GET /api/agent_accounting/transactions)', async () => {
  const res = await call(routeHandler(agentAccounting, 'get', '/transactions'), { userId: AGENT_ID });
  const byId = Object.fromEntries(res.body.data.map((r) => [r.id, r]));
  assert.deepEqual(Object.keys(byId), ['P1', 'P2', 'P3']);        // other agency's P5 excluded

  const pick = ({ amount, amountUsd, platformFee, platformFeeUsd, agentShare, agentShareUsd, fxRateUsed, disbursed }) =>
    ({ amount, amountUsd, platformFee, platformFeeUsd, agentShare, agentShareUsd, fxRateUsed, disbursed });
  assert.deepEqual(pick(byId.P1), { amount: 300000, amountUsd: 2273.59, platformFee: 45000,   platformFeeUsd: 341.04, agentShare: 255000,   agentShareUsd: 1932.55, fxRateUsed: 131.95, disbursed: false });
  assert.deepEqual(pick(byId.P2), { amount: 123457, amountUsd: 935.63,  platformFee: 12345.7, platformFeeUsd: 93.56,  agentShare: 111111.3, agentShareUsd: 842.07,  fxRateUsed: 131.95, disbursed: true });
  assert.deepEqual(pick(byId.P3), { amount: 33333,  amountUsd: 256.41,  platformFee: 4166.63, platformFeeUsd: 32.05,  agentShare: 29166.37, agentShareUsd: 224.36,  fxRateUsed: 130,    disbursed: false });
  assert.equal(byId.P1.clientName, 'Cli Ent');
});

test('legacy figures follow the package\'s CURRENT profit_percentage (observation O1, see plan D2)', async () => {
  db.table('packages').find((p) => p.id === 'pkg-A').profit_percentage = 20;
  const res = await call(routeHandler(superadmin, 'get', '/accounting/transactions'), {});
  const p1 = res.body.data.find((r) => r.id === 'P1');
  assert.equal(p1.profit, 60000);   // was 45000: changing a package rewrites past commission today
});
