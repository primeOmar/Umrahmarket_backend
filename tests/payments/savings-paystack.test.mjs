// Lipa Mdogo Mdogo card savings through Paystack into the holding subaccount
// (PAYSTACK_HOLDING_SUBACCOUNT). Fully mocked: no real Paystack calls.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { db, pesapal, paystack, spies, resetAll, appModule, call, USER } from '../pesapal/helpers/harness.mjs';

const SECRET = 'sk_test_fake_paystack_secret';
process.env.PAYSTACK_SECRET_KEY = SECRET;
process.env.PAYSTACK_HOLDING_SUBACCOUNT = 'ACCT_holding123';

const savings = await appModule('controllers/savings.controller.js');
const ps = await appModule('controllers/paystack.controller.js');
const reconcile = await appModule('jobs/savingsReconcile.job.js');

let credits;
beforeEach(() => {
  resetAll();
  process.env.PAYSTACK_HOLDING_SUBACCOUNT = 'ACCT_holding123';
  credits = [];
  db.onRpc('savings_credit_deposit', (args) => {
    credits.push(args);
    const tx = db.table('savings_transactions').find((t) => t.id === args.p_tx_id);
    if (tx && tx.status !== 'SUCCESS') tx.status = 'SUCCESS';
    return { data: { credited: true }, error: null };
  });
});

const rows = () => db.table('savings_transactions');
const deposit = (body) => call(savings.depositCard, { user: USER, body });
const success = (amountKes, extra = {}) => ({ status: 'success', currency: 'KES', amount: amountKes * 100, authorization: { country_code: 'KE' }, ...extra });
const signed = (event) => {
  const rawBody = Buffer.from(JSON.stringify(event));
  return { rawBody, headers: { 'x-paystack-signature': crypto.createHmac('sha512', SECRET).update(rawBody).digest('hex') } };
};

test('provider: Paystack only once a valid holding subaccount is set, else Pesapal', () => {
  assert.equal(savings.savingsCardProvider(), 'paystack');
  process.env.PAYSTACK_HOLDING_SUBACCOUNT = '';
  assert.equal(savings.savingsCardProvider(), 'pesapal');
  process.env.PAYSTACK_HOLDING_SUBACCOUNT = 'not-a-code';
  assert.equal(savings.savingsCardProvider(), 'pesapal');
});

test('Kenyan card: charges the amount, everything to the holding subaccount, no Pesapal call', async () => {
  const res = await deposit({ amount: 5000 });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.provider, 'paystack');
  assert.match(res.body.reference, /^LMM-[A-Z0-9]+-\d+$/);
  assert.match(res.body.redirectUrl, /^https:\/\/checkout\.paystack\.com\//);
  assert.equal(pesapal.calls.length, 0);

  const init = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize')).body;
  assert.equal(init.amount, 500000);
  assert.equal(init.currency, 'KES');
  assert.equal(init.subaccount, 'ACCT_holding123');
  assert.equal(init.transaction_charge, 0);
  assert.equal(init.bearer, 'subaccount');
  assert.equal(init.callback_url, 'https://test.invalid/lipa-mdogo-mdogo/callback');

  const tx = rows()[0];
  assert.equal(tx.status, 'PENDING');
  assert.equal(tx.amount_kes, 5000);
  assert.equal(tx.metadata.provider, 'paystack');
  assert.equal(tx.metadata.charged_kes, 5000);
});

test('international card: pays +1.3% on top, saves the amount', async () => {
  const res = await deposit({ amount: 10000, cardRegion: 'international' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body.breakdown, { amountKes: 10000, feeKes: 130, totalKes: 10130 });
  assert.equal(paystack.calls.at(-1).body.amount, 1013000);
  assert.equal(rows()[0].amount_kes, 10000);

  assert.equal((await deposit({ amount: 10000, cardRegion: 'mars' })).statusCode, 400);
});

test('verify: success with matching amount credits once; repeat does not re-credit', async () => {
  const { body } = await deposit({ amount: 10000, cardRegion: 'international' });
  paystack.transactions[body.reference] = success(10130);
  const r1 = await call(savings.verifyCardDeposit, { user: USER, body: { reference: body.reference } });
  assert.equal(r1.body.status, 'SUCCESS');
  const r2 = await call(savings.verifyCardDeposit, { user: USER, body: { reference: body.reference } });
  assert.equal(r2.body.status, 'SUCCESS');
  assert.equal(credits.length, 1);
  assert.deepEqual(credits[0], { p_tx_id: rows()[0].id, p_mpesa_ref: body.reference, p_result_code: '0', p_result_desc: 'Paystack: success' });
});

test('verify: wrong amount or currency → FAILED, never credited', async () => {
  let { body } = await deposit({ amount: 5000 });
  paystack.transactions[body.reference] = success(4000);
  assert.equal((await call(savings.verifyCardDeposit, { user: USER, body: { reference: body.reference } })).body.status, 'FAILED');
  assert.match(rows()[0].result_desc, /Amount mismatch/);

  ({ body } = await deposit({ amount: 5000 }));
  paystack.transactions[body.reference] = success(5000, { currency: 'USD' });
  assert.equal((await call(savings.verifyCardDeposit, { user: USER, body: { reference: body.reference } })).body.status, 'FAILED');
  assert.equal(credits.length, 0);
});

test('verify: another user cannot settle or see someone else\'s deposit; bad refs refused', async () => {
  const { body } = await deposit({ amount: 5000 });
  const other = { ...USER, id: 'ffffffff-bbbb-4ccc-8ddd-eeeeee999999' };
  assert.equal((await call(savings.verifyCardDeposit, { user: other, body: { reference: body.reference } })).statusCode, 404);
  assert.equal((await call(savings.verifyCardDeposit, { user: USER, body: { reference: 'nope' } })).statusCode, 400);
});

test('unpaid: stays PENDING, then CANCELLED after 30 minutes; a late success still credits', async () => {
  const { body } = await deposit({ amount: 5000 });
  const tx = rows()[0];
  assert.equal(await savings.settleCardTx(tx), 'PENDING');          // abandoned (default)
  tx.created_at = new Date(Date.now() - 31 * 60_000).toISOString();
  assert.equal(await savings.settleCardTx({ ...tx }), 'CANCELLED');
  paystack.transactions[body.reference] = success(5000);
  assert.equal(await savings.settleCardTx({ ...rows()[0] }), 'SUCCESS');
  assert.equal(credits.length, 1);
});

test('webhook: LMM- reference settles the savings deposit (verified via API), not a booking', async () => {
  const { body } = await deposit({ amount: 5000 });
  paystack.transactions[body.reference] = success(5000);
  const res = await call(ps.webhook, signed({ event: 'charge.success', data: { reference: body.reference } }));
  assert.equal(res.statusCode, 200);
  assert.equal(credits.length, 1);
  assert.equal(db.table('payments').length, 0);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(spies.savingsNotified, [rows()[0].id]);
});

test('reconcile job settles pending Paystack deposits (they have no Pesapal tracking id)', async () => {
  const { body } = await deposit({ amount: 5000 });
  rows()[0].created_at = new Date(Date.now() - 5 * 60_000).toISOString();
  paystack.transactions[body.reference] = success(5000);
  await reconcile.runSavingsReconcile();
  assert.equal(rows()[0].status, 'SUCCESS');
  assert.equal(credits.length, 1);
});

test('without a holding subaccount, card savings still go through Pesapal', async () => {
  process.env.PAYSTACK_HOLDING_SUBACCOUNT = '';
  process.env.PESAPAL_CONSUMER_KEY ||= 'k'; process.env.PESAPAL_CONSUMER_SECRET ||= 's'; process.env.PESAPAL_IPN_URL ||= 'https://test.invalid/ipn';
  const res = await deposit({ amount: 5000 });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.ok(res.body.orderTrackingId);
  assert.equal(paystack.calls.length, 0);
});
