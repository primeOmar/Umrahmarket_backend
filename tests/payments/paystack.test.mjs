// Paystack provider (Phase 2): initialize / verify / webhook / subaccounts. Fully mocked.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  db, pesapal, paystack, spies, resetAll, appModule, call,
  USER, OTHER_USER_ID, AGENT_ID, PKG_ID, seedPackage, seedPassports,
} from '../pesapal/helpers/harness.mjs';

const SECRET = 'sk_test_fake_paystack_secret';
process.env.PAYSTACK_SECRET_KEY = SECRET;
process.env.PAYSTACK_CALLBACK_URL = 'https://test.invalid/payment/callback';

const ps = await appModule('controllers/paystack.controller.js');
const registry = await appModule('services/payments/providers.registry.js');

function setup({ enabled = true, account = true, currency = 'KES', verified = true } = {}) {
  resetAll();
  registry.invalidateProviderCache();
  seedPackage();
  seedPassports(1);
  db.table('profiles').push({ id: AGENT_ID, first_name: 'Amina', last_name: 'Agent' });
  if (enabled) db.table('payment_providers').push({ code: 'paystack', display_name: 'Paystack', enabled: true, checkout_priority: 3 });
  if (account) {
    db.table('agency_payout_accounts').push({
      id: 'acct-1', agent_id: AGENT_ID, provider: 'paystack', paystack_subaccount_code: 'ACCT_agency1',
      settlement_currency: currency, verified_at: verified ? '2026-12-01T00:00:00Z' : null,
    });
  }
}

const init = (body = {}, user = USER) => call(ps.initialize, { user, body: { packageId: PKG_ID, currency: 'KES', ...body } });
const verify = (reference, user = USER) => call(ps.verify, { user, body: { reference, packageId: PKG_ID } });
const signed = (event, secret = SECRET) => {
  const rawBody = Buffer.from(JSON.stringify(event));
  const sig = crypto.createHmac('sha512', secret).update(rawBody).digest('hex');
  return { rawBody, headers: { 'x-paystack-signature': sig } };
};
const webhook = (event, secret) => call(ps.webhook, signed(event, secret));
const payments = () => db.table('payments');
const bookings = () => db.table('bookings');
const successTx = (p, extra = {}) => ({
  id: 4099260516, status: 'success', reference: p.paystack_reference,
  amount: Math.round((p.currency === 'USD' ? p.amount_usd : p.amount_kes) * 100),
  currency: p.currency, fees: 389000, paid_at: '2026-12-07T10:00:00.000Z', ...extra,
});

async function initPayment(body) {
  const res = await init(body);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  return payments().find((p) => p.paystack_reference === res.body.reference);
}

beforeEach(() => setup());

// ── initialize ──────────────────────────────────────────────────────────────
test('initialize KES: standard 6% split, Umrah Market bears Paystack fees', async () => {
  const res = await init();
  assert.equal(res.body.success, true);
  assert.match(res.body.authorizationUrl, /^https:\/\/checkout\.paystack\.com\//);

  const call0 = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(call0.body.amount, 26390000);              // KES 263,900 in cents
  assert.equal(call0.body.currency, 'KES');
  assert.equal(call0.body.transaction_charge, 1583400);  // 6%
  assert.equal(call0.body.bearer, 'account');             // Paystack's fee comes out of the 6%
  assert.equal(call0.body.channels, undefined, 'local: every Paystack channel');
  assert.equal(call0.body.subaccount, 'ACCT_agency1');
  assert.equal(call0.body.email, USER.email);
  assert.equal(call0.body.callback_url, `https://test.invalid/payment/callback/${PKG_ID}`);
  assert.match(call0.body.reference, /^UMP-ABC123-\d{13}-[0-9a-f]{6}$/);

  const [row] = payments();
  assert.equal(row.method, 'PAYSTACK');
  assert.equal(row.provider, 'paystack');
  assert.equal(row.status, 'PENDING');
  assert.equal(row.amount_kes, 263900);
  assert.equal(row.paystack_reference, res.body.reference);
  assert.equal(row.paystack_access_code, res.body.accessCode);
  assert.equal(row.card_region, 'local');
  assert.equal(row.card_surcharge, 0);
  assert.equal(pesapal.calls.length, 0, 'PesaPal is never contacted');
});

test('international card: pilgrim pays +1.3% (card only), agency still receives price − 6%', async () => {
  const res = await init({ cardRegion: 'international' });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  const call0 = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(call0.body.amount, 26390000 + 343070);
  assert.equal(call0.body.transaction_charge, 1583400 + 343070);
  assert.deepEqual(call0.body.channels, ['card']);
  const p = payments()[0];
  assert.equal(p.card_region, 'international');
  assert.equal(p.card_surcharge, 3430.7);

  // Paid the price only → amount mismatch; paid price + 1.3% → success.
  paystack.transactions[p.paystack_reference] = successTx(p, { amount: 26733070, fees: 1015855 });
  const ok = await verify(p.paystack_reference);
  assert.equal(ok.body.status, 'SUCCESS');
  const [fin] = db.table('payment_financials');
  assert.equal(fin.expected_settlement, 248066);
  assert.equal(fin.collection_fee, 3430.7);
  assert.equal(fin.processing_fee_bearer, 'umrahmarket');

  assert.equal((await init({ cardRegion: 'mars' })).statusCode, 400);
});

test('international card: the price without the +1.3% is refused', async () => {
  const p = await initPayment({ cardRegion: 'international' });
  paystack.transactions[p.paystack_reference] = successTx(p);   // price only
  await verify(p.paystack_reference);
  assert.equal(p.status, 'FAILED');
  assert.equal(bookings().length, 0);
});

test('initialize USD charges the USD package price', async () => {
  setup({ currency: 'USD' });
  const res = await init({ currency: 'USD' });
  assert.equal(res.statusCode, 200);
  const call0 = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(call0.body.amount, 200000);
  assert.equal(call0.body.currency, 'USD');
  assert.equal(call0.body.transaction_charge, 12000);   // 6%
});

test('initialize refuses when Paystack is disabled, the agency is not onboarded, or no email', async () => {
  setup({ enabled: false });
  assert.equal((await init()).body.code, 'PROVIDER_UNAVAILABLE');

  setup({ account: false });
  assert.equal((await init()).body.code, 'AGENCY_NOT_ONBOARDED');

  setup({ verified: false });
  assert.equal((await init()).statusCode, 409);

  setup({ currency: 'KES' });
  assert.equal((await init({ currency: 'USD' })).body.code, 'AGENCY_NOT_ONBOARDED', 'no USD subaccount');

  setup();
  assert.equal((await init({}, { ...USER, email: '' })).statusCode, 400);
  assert.equal(payments().length, 0);
  assert.equal(paystack.calls.length, 0);
});

test('initialize applies the same booking checks as PesaPal (passport gate, duplicate booking)', async () => {
  const res = await init({ travelers: { adult: 2 } });
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, 'PASSPORT_NOT_VERIFIED');

  bookings().push({ id: 'b-old', user_id: USER.id, package_id: PKG_ID, status: 'confirmed', payment_id: 'x' });
  assert.equal((await init()).statusCode, 400);
});

test('initialize resumes a recent pending attempt instead of creating a new one', async () => {
  const first = await init();
  const again = await init();
  assert.equal(again.body.resumed, true);
  assert.equal(again.body.reference, first.body.reference);
  assert.equal(payments().length, 1);
  assert.equal(paystack.calls.filter((c) => c.url.endsWith('/transaction/initialize')).length, 1);
});

// ── verify ──────────────────────────────────────────────────────────────────
test('verify success: payment SUCCESS, PAYSTACK booking, frozen financials, message + receipt', async () => {
  const p = await initPayment();
  paystack.transactions[p.paystack_reference] = successTx(p);
  const res = await verify(p.paystack_reference);

  assert.equal(res.body.status, 'SUCCESS');
  assert.ok(res.body.booking?.id);
  assert.equal(p.status, 'SUCCESS');
  assert.equal(p.result_code, '4099260516');
  const [b] = bookings();
  assert.equal(b.payment_method, 'PAYSTACK');
  assert.equal(b.amount_paid, 263900);

  const [fin] = db.table('payment_financials');
  assert.equal(fin.payment_id, p.id);
  assert.equal(fin.provider, 'paystack');
  assert.equal(fin.gross_amount, 263900);
  assert.equal(fin.commission_rate_pct, 6);
  assert.equal(fin.commission_amount, 15834);
  assert.equal(fin.processing_fee, 3890);               // Umrah Market's cost
  assert.equal(fin.processing_fee_bearer, 'umrahmarket');
  assert.equal(fin.expected_settlement, 248066);        // price − 6%
  assert.equal(fin.settlement_status, 'SETTLED', 'split is final at payment time');
  assert.equal(fin.actual_settlement, 248066);
  assert.equal(fin.settlement_reference, '4099260516');

  // Paid by the split: out of the manual "pending disbursement" queue.
  assert.equal(p.disbursed, true);
  assert.equal(p.disbursed_by, 'auto:paystack-split');
  assert.equal(p.disbursed_at, p.paid_at);

  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
});

test('verify: non-final statuses stay PENDING; failed/reversed → FAILED', async () => {
  const p = await initPayment();
  for (const status of ['abandoned', 'ongoing', 'pending', 'processing']) {
    paystack.transactions[p.paystack_reference] = { status, reference: p.paystack_reference };
    assert.deepEqual((await verify(p.paystack_reference)).body, { success: true, status: 'PENDING' }, status);
    assert.equal(p.status, 'PENDING');
  }
  paystack.transactions[p.paystack_reference] = { status: 'failed', reference: p.paystack_reference };
  assert.equal((await verify(p.paystack_reference)).statusCode, 400);
  assert.equal(p.status, 'FAILED');
  assert.equal(bookings().length, 0);
});

test('verify: amount, currency or reference mismatch → FAILED, no booking', async () => {
  for (const extra of [{ amount: 100 }, { currency: 'USD' }, { reference: 'UMP-OTHER-1' }]) {
    setup();
    const p = await initPayment();
    paystack.transactions[p.paystack_reference] = successTx(p, extra);
    const res = await verify(p.paystack_reference);
    assert.equal(res.statusCode, 400, JSON.stringify(extra));
    assert.equal(p.status, 'FAILED');
    assert.equal(bookings().length, 0);
  }
});

test('verify: IDOR guard and Paystack outage', async () => {
  const p = await initPayment();
  assert.equal((await verify(p.paystack_reference, { ...USER, id: OTHER_USER_ID })).statusCode, 404);
  paystack.verifyError = new Error('ETIMEDOUT');
  assert.equal((await verify(p.paystack_reference)).statusCode, 502);
  assert.equal(p.status, 'PENDING');
});

// ── webhook ─────────────────────────────────────────────────────────────────
test('webhook: rejects a missing or forged signature without touching anything', async () => {
  const p = await initPayment();
  paystack.transactions[p.paystack_reference] = successTx(p);
  const event = { event: 'charge.success', data: { reference: p.paystack_reference } };
  assert.equal((await call(ps.webhook, { rawBody: Buffer.from(JSON.stringify(event)), headers: {} })).statusCode, 401);
  assert.equal((await webhook(event, 'sk_test_wrong')).statusCode, 401);
  assert.equal(p.status, 'PENDING');
});

test('webhook: charge.success confirms via Paystack API; duplicates create one booking', async () => {
  const p = await initPayment();
  paystack.transactions[p.paystack_reference] = successTx(p);
  const event = { event: 'charge.success', data: { reference: p.paystack_reference, amount: 1 } };
  for (let i = 0; i < 3; i++) assert.equal((await webhook(event)).statusCode, 200);
  assert.equal(p.status, 'SUCCESS');
  assert.equal(bookings().length, 1);
  assert.equal(spies.receipts.length, 1);
  assert.equal(db.table('payment_financials').length, 1);
  assert.equal(bookings()[0].amount_paid, 263900, 'the amount comes from our record, not the event body');
});

test('webhook + verify racing: exactly one booking and the customer gets it', async () => {
  db.unique.bookings = [];
  const p = await initPayment();
  paystack.transactions[p.paystack_reference] = successTx(p);
  const [vRes] = await Promise.all([
    verify(p.paystack_reference),
    webhook({ event: 'charge.success', data: { reference: p.paystack_reference } }),
  ]);
  assert.equal(bookings().length, 1);
  assert.equal(spies.receipts.length, 1);
  assert.equal(vRes.body.booking?.id, bookings()[0].id);
});

test('webhook: unknown references and other events are acknowledged and ignored', async () => {
  assert.equal((await webhook({ event: 'charge.success', data: { reference: 'UMP-UNKNOWN-1' } })).statusCode, 200);
  assert.equal((await webhook({ event: 'transfer.success', data: {} })).statusCode, 200);
  assert.equal(bookings().length, 0);
});

// ── admin subaccounts ───────────────────────────────────────────────────────
test('admin: create then update an agency subaccount, audited', async () => {
  resetAll();
  db.table('profiles').push({ id: AGENT_ID });
  const body = { agentId: AGENT_ID, currency: 'KES', businessName: 'Test Travel Agency', settlementBank: '68', accountNumber: '0000000000' };

  let res = await call(ps.adminUpsertSubaccount, { body, superadmin: { id: 7 } });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.data.subaccountCode, 'ACCT_test_new');
  const created = paystack.calls.find((c) => c.method === 'POST' && c.url.endsWith('/subaccount'));
  assert.equal(created.body.percentage_charge, 6);
  const [acct] = db.table('agency_payout_accounts');
  assert.equal(acct.paystack_subaccount_code, 'ACCT_test_new');
  assert.ok(acct.verified_at);

  res = await call(ps.adminUpsertSubaccount, { body: { ...body, accountNumber: '1111111111' }, superadmin: { id: 7 } });
  assert.equal(res.statusCode, 200);
  assert.ok(paystack.calls.some((c) => c.method === 'PUT' && c.url.endsWith('/subaccount/ACCT_test_new')));
  assert.equal(db.table('agency_payout_accounts').length, 1);
  assert.deepEqual(db.table('superadmin_audit_logs').map((a) => a.action), ['PAYSTACK_SUBACCOUNT_CREATED', 'PAYSTACK_SUBACCOUNT_UPDATED']);

  assert.equal((await call(ps.adminUpsertSubaccount, { body: { agentId: AGENT_ID } })).statusCode, 400);
});

test('admin: link a subaccount created in the Paystack dashboard', async () => {
  resetAll();
  db.table('profiles').push({ id: AGENT_ID });
  paystack.subaccounts = {
    ACCT_dash1: { subaccount_code: 'ACCT_dash1', active: true, currency: 'KES' },
    ACCT_usd1: { subaccount_code: 'ACCT_usd1', active: true, currency: 'USD' },
    ACCT_off1: { subaccount_code: 'ACCT_off1', active: false, currency: 'KES' },
  };
  const link = (subaccountCode, currency = 'KES') =>
    call(ps.adminUpsertSubaccount, { body: { agentId: AGENT_ID, currency, subaccountCode }, superadmin: { id: 7 } });

  // validation and refusals: nothing saved, nothing created at Paystack
  assert.equal((await link('not-a-code')).statusCode, 400);
  assert.equal((await link('ACCT_usd1')).statusCode, 409, 'currency mismatch');
  assert.equal((await link('ACCT_off1')).statusCode, 409, 'inactive');
  assert.equal((await link('ACCT_missing')).statusCode, 502, 'unknown at Paystack');
  assert.equal(db.table('agency_payout_accounts').length, 0);
  assert.ok(!paystack.calls.some((c) => c.method === 'POST' || c.method === 'PUT'));

  const res = await link('ACCT_dash1');
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  const [acct] = db.table('agency_payout_accounts');
  assert.equal(acct.paystack_subaccount_code, 'ACCT_dash1');
  assert.equal(acct.settlement_currency, 'KES');
  assert.ok(acct.verified_at);
  assert.ok(db.table('superadmin_audit_logs').some((a) => a.action === 'PAYSTACK_SUBACCOUNT_LINKED'));

  // the linked account is what checkout then uses
  db.table('payment_providers').push({ code: 'paystack', display_name: 'Paystack', enabled: true, checkout_priority: 3 });
  registry.invalidateProviderCache();
  seedPackage();
  seedPassports(1);
  const initRes = await init();
  assert.equal(initRes.statusCode, 200, JSON.stringify(initRes.body));
  assert.equal(paystack.calls.find((c) => c.url.endsWith('/transaction/initialize')).body.subaccount, 'ACCT_dash1');
});
