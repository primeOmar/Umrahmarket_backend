// Safaricom (Phase 3), standard 6%: the pilgrim pays the price + the M-Pesa
// transaction fee on top; the agency receives price − 6%; the payout cost is
// Umrah Market's. Fully mocked.
// Tariff values are TEST FIXTURES, not real Safaricom charges.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, pesapal, mpesa, spies, resetAll, appModule, call,
  USER, AGENT_ID, PKG_ID, seedPackage, seedPassports,
} from '../pesapal/helpers/harness.mjs';

Object.assign(process.env, {
  MPESA_CONSUMER_KEY: 'k', MPESA_CONSUMER_SECRET: 's', MPESA_SHORTCODE: '174379', MPESA_PASSKEY: 'p',
  MPESA_CALLBACK_URL: 'https://api.test.invalid/api/payments/mpesa/callback',
  MPESA_B2X_SHORTCODE: '600000', MPESA_INITIATOR_NAME: 'testapi', MPESA_SECURITY_CREDENTIAL: 'encrypted-test-credential',
  MPESA_B2X_RESULT_URL: 'https://api.test.invalid/api/payments/safaricom/payout/result',
  MPESA_B2X_TIMEOUT_URL: 'https://api.test.invalid/api/payments/safaricom/payout/timeout',
});

const sc = await appModule('controllers/safaricom.controller.js');
const payouts = await appModule('services/payments/payouts.service.js');
const registry = await appModule('services/payments/providers.registry.js');

const PHONE = '254712345678';
const PRICE = 131950;     // 1,000 USD × 131.95
const FEE = 108;          // test M-Pesa transaction fee, paid by the pilgrim on top
const COMMISSION = 7917;  // 6% of 131,950 = 7,917
const B2B_FEE = 50;       // recorded as Umrah Market's cost, not deducted
const SETTLEMENT = PRICE - COMMISSION;   // 124,033

function setup({ enabled = true, tariffs = true, account = 'PAYBILL', price = 1000 } = {}) {
  resetAll();
  registry.invalidateProviderCache();
  delete process.env.SAFARICOM_AUTO_PAYOUTS_ENABLED;
  seedPackage({ price, price_tiers: { adult: price, child: price, minor_child: price, infant: price } });
  seedPassports(1);
  db.table('profiles').push({ id: AGENT_ID });
  if (enabled) db.table('payment_providers').push({ code: 'safaricom', display_name: 'M-Pesa', enabled: true, checkout_priority: 2 });
  if (tariffs) {
    const band = (kind, fee) => ({ provider: 'safaricom', kind, min_amount: 1, max_amount: 500000, fee, version: 'test-v1', effective_from: '2026-01-01T00:00:00Z' });
    db.table('provider_tariffs').push(band('collection', FEE), band('disbursement_b2b', B2B_FEE), band('disbursement_b2c', 30));
  }
  if (account) {
    db.table('agency_payout_accounts').push({
      id: 'acct-m', agent_id: AGENT_ID, provider: 'safaricom', mpesa_channel: account,
      mpesa_number: account === 'PHONE' ? '254700000999' : '888880', mpesa_account_ref: account === 'PAYBILL' ? 'AGENCY001' : null,
      verified_at: '2026-12-01T00:00:00Z',
    });
  }
}

const initiate = (body = {}) => call(sc.initiate, { user: USER, body: { packageId: PKG_ID, phone: PHONE, ...body } });
// Staging: a callback is only a hint and the result is Safaricom's answer to our
// own STK query. By default Safaricom agrees with the callback; `confirm: false`
// models a forged callback (Safaricom still says "processing").
const stkCallback = (checkoutId, { rc = 0, amount = PRICE + FEE, receipt = 'TLK1AB2CD3', confirm = true } = {}) => {
  if (confirm) mpesa.queryResult[checkoutId] = { ResultCode: String(rc), ResultDesc: rc === 0 ? 'The service request is processed successfully.' : 'Request cancelled by user' };
  return stkCallbackOnly(checkoutId, { rc, amount, receipt });
};
const stkCallbackOnly = (checkoutId, { rc, amount, receipt }) => call(sc.callback, {
  body: { Body: { stkCallback: {
    MerchantRequestID: 'MR', CheckoutRequestID: checkoutId, ResultCode: rc, ResultDesc: rc === 0 ? 'The service request is processed successfully.' : 'Request cancelled by user',
    ...(rc === 0 ? { CallbackMetadata: { Item: [{ Name: 'Amount', Value: amount }, { Name: 'MpesaReceiptNumber', Value: receipt }, { Name: 'PhoneNumber', Value: Number(PHONE) }] } } : {}),
  } } },
});
const payment = () => db.table('payments')[0];
const payoutRow = () => db.table('payout_requests')[0];
const enablePayouts = () => { process.env.SAFARICOM_AUTO_PAYOUTS_ENABLED = 'true'; };
const later = (h) => new Date(Date.now() + h * 3600e3);

async function paidBooking(opts) {
  setup(opts);
  const res = await initiate();
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  await stkCallback(res.body.checkoutRequestId);
  return res.body.checkoutRequestId;
}

beforeEach(() => setup());

// ── Collection ──────────────────────────────────────────────────────────────
test('quote: package price + M-Pesa transaction fee on top', async () => {
  const res = await call(sc.quote, { user: USER, body: { packageId: PKG_ID } });
  assert.deepEqual(
    { p: res.body.packagePrice, f: res.body.collectionFee, t: res.body.total, o: res.body.overLimit },
    { p: PRICE, f: FEE, t: PRICE + FEE, o: false },
  );
});

test('initiate: STK push for price + fee, to the new callback URL; payment recorded as provider safaricom', async () => {
  const res = await initiate();
  assert.equal(res.body.success, true);
  assert.deepEqual(res.body.breakdown, { packagePrice: PRICE, collectionFee: FEE, total: PRICE + FEE });
  const [push] = mpesa.pushes;
  assert.equal(push.amount, PRICE + FEE);
  assert.equal(push.phone, PHONE);
  assert.equal(push.callbackUrl, 'https://api.test.invalid/api/payments/safaricom/callback');
  const p = payment();
  assert.equal(p.provider, 'safaricom');
  assert.equal(p.method, 'MPESA');
  assert.equal(p.amount_kes, PRICE);
  assert.equal(p.collection_fee_kes, FEE);
  assert.equal(p.checkout_request_id, res.body.checkoutRequestId);
  assert.equal(pesapal.calls.length, 0);
});

test('initiate refuses: provider disabled, fees not configured, over the M-Pesa limit, bad phone', async () => {
  setup({ enabled: false });
  assert.equal((await initiate()).body.code, 'PROVIDER_UNAVAILABLE');

  setup({ tariffs: false });
  assert.equal((await initiate()).body.code, 'MPESA_FEES_NOT_CONFIGURED', 'never guesses the fee');

  setup({ price: 2000 });   // KES 263,900 + fee > KES 250,000 per-transaction limit
  const over = await initiate();
  assert.equal(over.body.code, 'MPESA_LIMIT_EXCEEDED');

  setup();
  assert.equal((await initiate({ phone: '0712345678' })).statusCode, 400);
  assert.equal(mpesa.pushes.length, 0);
  assert.equal(db.table('payments').length, 0);
});

test('initiate resumes a recent pending push instead of sending another', async () => {
  const a = await initiate();
  const b = await initiate();
  assert.equal(b.body.resumed, true);
  assert.equal(b.body.checkoutRequestId, a.body.checkoutRequestId);
  assert.equal(mpesa.pushes.length, 1);
});

test('callback success: booking at package price, frozen 6% financials, payout queued with no hold', async () => {
  const id = await paidBooking();
  const p = payment();
  assert.equal(p.status, 'SUCCESS');
  assert.equal(p.mpesa_ref, 'TLK1AB2CD3');

  const [b] = db.table('bookings');
  assert.equal(b.payment_method, 'MPESA');
  assert.equal(b.amount_paid, PRICE);

  const [fin] = db.table('payment_financials');
  assert.equal(fin.provider, 'safaricom');
  assert.equal(fin.gross_amount, PRICE);
  assert.equal(fin.commission_amount, COMMISSION);
  assert.equal(fin.collection_fee, FEE);               // paid by the pilgrim, not deducted
  assert.equal(fin.disbursement_fee, B2B_FEE);          // Umrah Market's cost
  assert.equal(fin.processing_fee_bearer, 'umrahmarket');
  assert.equal(fin.total_deductions, COMMISSION);
  assert.equal(fin.expected_settlement, SETTLEMENT);
  assert.equal(fin.settlement_status, 'QUEUED');

  const po = payoutRow();
  assert.equal(po.status, 'QUEUED');
  assert.equal(po.channel, 'B2B_PAYBILL');
  assert.equal(po.amount, SETTLEMENT);
  assert.equal(po.idempotency_key, `payout:${p.id}`);
  const holdS = (new Date(po.not_before) - Date.now()) / 1000;
  assert.ok(holdS <= 0 && holdS > -60, `payout due now (not_before ${holdS}s from now)`);

  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
  assert.ok(id);
});

test('callback: cancelled by user → FAILED; forged success while Safaricom says processing → PENDING; no booking, no payout', async () => {
  let res = await initiate();
  await stkCallback(res.body.checkoutRequestId, { rc: 1032 });
  assert.equal(payment().status, 'FAILED');

  // Staging: the callback's amount and result are not trusted; Safaricom's answer is.
  setup();
  res = await initiate();
  await stkCallback(res.body.checkoutRequestId, { amount: PRICE, confirm: false });
  assert.equal(payment().status, 'PENDING');
  assert.equal(db.table('bookings').length, 0);
  assert.equal(db.table('payout_requests').length, 0);
});

test('a forged failure cannot cancel a payment Safaricom reports as made', async () => {
  const res = await initiate();
  mpesa.queryResult[res.body.checkoutRequestId] = { ResultCode: '0', ResultDesc: 'The service request is processed successfully.' };
  await stkCallbackOnly(res.body.checkoutRequestId, { rc: 1032 });
  assert.equal(payment().status, 'SUCCESS');
  assert.equal(db.table('bookings').length, 1);
});

test('duplicate callbacks: one booking, one payout, one receipt', async () => {
  const id = await paidBooking();
  await stkCallback(id);
  await stkCallback(id);
  assert.equal(db.table('bookings').length, 1);
  assert.equal(db.table('payout_requests').length, 1);
  assert.equal(spies.receipts.length, 1);
});

test('status polling confirms via STK query; a later callback fills in the receipt number', async () => {
  const res = await initiate();
  const id = res.body.checkoutRequestId;
  payment().created_at = new Date(Date.now() - 30_000).toISOString();
  mpesa.queryResult[id] = { ResultCode: '0', ResultDesc: 'The service request is processed successfully.' };

  const st = await call(sc.status, { user: USER, params: { checkoutRequestId: id } });
  assert.equal(st.body.status, 'SUCCESS');
  assert.ok(st.body.booking?.id);
  assert.equal(payment().mpesa_ref, null);

  await stkCallback(id, { receipt: 'LATE123REF' });
  assert.equal(payment().mpesa_ref, 'LATE123REF');
  assert.equal(db.table('bookings').length, 1);
});

test('status: still on the PIN prompt → PENDING', async () => {
  const res = await initiate();
  payment().created_at = new Date(Date.now() - 30_000).toISOString();
  const st = await call(sc.status, { user: USER, params: { checkoutRequestId: res.body.checkoutRequestId } });
  assert.equal(st.body.status, 'PENDING');
});

test('production: callbacks from non-Safaricom IPs are ignored', async () => {
  const res = await initiate();
  process.env.MPESA_ENV = 'production';
  try {
    await call(sc.callback, {
      headers: { 'x-forwarded-for': '203.0.113.9' },
      body: { Body: { stkCallback: { CheckoutRequestID: res.body.checkoutRequestId, ResultCode: 0, CallbackMetadata: { Item: [{ Name: 'Amount', Value: PRICE + FEE }] } } } },
    });
  } finally {
    process.env.MPESA_ENV = 'sandbox';
  }
  assert.equal(payment().status, 'PENDING');
});

test('production: a forged X-Forwarded-For naming a Safaricom IP is not believed', async () => {
  const res = await initiate();
  process.env.MPESA_ENV = 'production';
  try {
    await call(sc.callback, {
      ip: '203.0.113.9',
      headers: { 'x-forwarded-for': '196.201.214.200, 203.0.113.9' },
      body: { Body: { stkCallback: { CheckoutRequestID: res.body.checkoutRequestId, ResultCode: 0, CallbackMetadata: { Item: [{ Name: 'Amount', Value: PRICE + FEE }] } } } },
    });
  } finally {
    process.env.MPESA_ENV = 'sandbox';
  }
  assert.equal(payment().status, 'PENDING');
  assert.equal(mpesa.queries.length, 0);
});

// ── Automatic payouts ───────────────────────────────────────────────────────
test('payouts are OFF unless explicitly enabled', async () => {
  await paidBooking();
  const s = await payouts.runPayouts({ now: later(25) });
  assert.equal(s.enabled, false);
  assert.equal(mpesa.payouts.length, 0);
  assert.equal(payoutRow().status, 'QUEUED');
});

test('enabled but missing B2B credentials → nothing sent, reported as misconfigured', async () => {
  await paidBooking();
  enablePayouts();
  const saved = process.env.MPESA_SECURITY_CREDENTIAL;
  delete process.env.MPESA_SECURITY_CREDENTIAL;
  try {
    const s = await payouts.runPayouts({ now: later(25) });
    assert.deepEqual(s.misconfigured, ['MPESA_SECURITY_CREDENTIAL']);
    assert.equal(mpesa.payouts.length, 0);
  } finally {
    process.env.MPESA_SECURITY_CREDENTIAL = saved;
  }
});

test('payout lifecycle: no hold → B2B to the agency Paybill on the next run → result → SETTLED + disbursed', async () => {
  await paidBooking();
  enablePayouts();

  const s = await payouts.runPayouts({ now: new Date(Date.now() + 1000) });
  assert.equal(s.sent, 1);
  const [sent] = mpesa.payouts;
  assert.match(sent.url, /\/mpesa\/b2b\/v1\/paymentrequest$/);
  assert.equal(sent.body.CommandID, 'BusinessPayBill');
  assert.equal(sent.body.Amount, SETTLEMENT);
  assert.equal(sent.body.PartyA, '600000');
  assert.equal(sent.body.PartyB, '888880');
  assert.equal(sent.body.AccountReference, 'AGENCY001');
  assert.equal(payoutRow().status, 'SENT');

  const outcome = await payouts.handlePayoutResult({ Result: {
    ResultType: 0, ResultCode: 0, ResultDesc: 'The service request is processed successfully.',
    OriginatorConversationID: payoutRow().originator_conversation_id, ConversationID: 'AG_TEST_1', TransactionID: 'TLB0PAYOUT1',
    ResultParameters: { ResultParameter: [{ Key: 'Amount', Value: SETTLEMENT }] },
  } });
  assert.equal(outcome, 'SETTLED');
  assert.equal(payoutRow().status, 'SETTLED');
  assert.equal(payoutRow().transaction_receipt, 'TLB0PAYOUT1');
  const fin = db.table('payment_financials')[0];
  assert.equal(fin.settlement_status, 'SETTLED');
  assert.equal(fin.actual_settlement, SETTLEMENT);
  assert.equal(payment().disbursed, true);
  assert.equal(payment().disbursed_by, 'auto:safaricom');

  assert.equal(await payouts.handlePayoutResult({ Result: { ResultCode: 0, OriginatorConversationID: payoutRow().originator_conversation_id } }), 'DUPLICATE');
  assert.equal((await payouts.runPayouts({ now: later(48) })).sent, 0, 'never paid twice');
});

test('optional hold: SAFARICOM_PAYOUT_HOLD_HOURS=24 delays the payout', async () => {
  process.env.SAFARICOM_PAYOUT_HOLD_HOURS = '24';
  try {
    await paidBooking();
    enablePayouts();
    assert.equal((await payouts.runPayouts({ now: later(1) })).sent, 0, 'still in the hold window');
    assert.equal((await payouts.runPayouts({ now: later(25) })).sent, 1);
  } finally {
    delete process.env.SAFARICOM_PAYOUT_HOLD_HOURS;
  }
});

test('phone accounts are paid by B2C', async () => {
  await paidBooking({ account: 'PHONE' });
  enablePayouts();
  await payouts.runPayouts({ now: later(25) });
  const [sent] = mpesa.payouts;
  assert.match(sent.url, /\/mpesa\/b2c\/v3\/paymentrequest$/);
  assert.equal(sent.body.CommandID, 'BusinessPayment');
  assert.equal(sent.body.PartyB, '254700000999');
  assert.equal(sent.body.Amount, PRICE - COMMISSION);   // B2C fee (30) is Umrah Market's cost
});

test('no verified payout account → payout waits in ADMIN_REVIEW', async () => {
  await paidBooking({ account: null });
  assert.equal(payoutRow().status, 'ADMIN_REVIEW');
  assert.equal(payoutRow().review_reason, 'NO_VERIFIED_PAYOUT_ACCOUNT');
});

test('above the review limit → ADMIN_REVIEW; admin approval releases it', async () => {
  await paidBooking();
  enablePayouts();
  process.env.SAFARICOM_PAYOUT_REVIEW_ABOVE_KES = '100000';
  try {
    await payouts.runPayouts({ now: later(25) });
    assert.equal(payoutRow().status, 'ADMIN_REVIEW');
    assert.equal(payoutRow().review_reason, 'ABOVE_REVIEW_LIMIT_100000');
    assert.equal(mpesa.payouts.length, 0);

    assert.deepEqual(await payouts.approvePayout(payoutRow().id, 7), { ok: true });
    assert.equal((await payouts.runPayouts({ now: later(25) })).sent, 1);
  } finally {
    delete process.env.SAFARICOM_PAYOUT_REVIEW_ABOVE_KES;
  }
});

test('send error → ADMIN_REVIEW; re-approval requires confirming it was not paid', async () => {
  await paidBooking();
  enablePayouts();
  mpesa.payoutError = new Error('socket hang up');
  await payouts.runPayouts({ now: later(25) });
  assert.equal(payoutRow().status, 'ADMIN_REVIEW');
  assert.match(payoutRow().review_reason, /^SEND_ERROR/);

  mpesa.payoutError = null;
  assert.equal((await payouts.runPayouts({ now: later(26) })).sent, 0, 'never resent automatically');
  assert.deepEqual(await payouts.approvePayout(payoutRow().id, 7), { ok: false, reason: 'CONFIRM_NOT_PAID_REQUIRED' });
  assert.deepEqual(await payouts.approvePayout(payoutRow().id, 7, { confirmedNotPaid: true }), { ok: true });
  assert.equal((await payouts.runPayouts({ now: later(26) })).sent, 1);
});

test('timeout and failed results go to review, never auto-retried', async () => {
  await paidBooking();
  enablePayouts();
  await payouts.runPayouts({ now: later(25) });
  const oc = payoutRow().originator_conversation_id;
  assert.equal(await payouts.handlePayoutTimeout({ Result: { OriginatorConversationID: oc } }), 'REVIEW');
  assert.equal(payoutRow().review_reason, 'TIMEOUT_CHECK_TRANSACTION_STATUS');

  setup(); await paidBooking(); enablePayouts();
  await payouts.runPayouts({ now: later(25) });
  const r = await payouts.handlePayoutResult({ Result: { ResultCode: 2001, ResultDesc: 'The initiator information is invalid.', OriginatorConversationID: payoutRow().originator_conversation_id } });
  assert.equal(r, 'FAILED');
  assert.equal(payoutRow().status, 'ADMIN_REVIEW');
  assert.equal(db.table('payment_financials')[0].settlement_status, 'FAILED');
  assert.equal(payment().disbursed, false);
});

test('cancelled booking is never paid out', async () => {
  await paidBooking();
  enablePayouts();
  db.table('bookings')[0].status = 'cancelled';
  await payouts.runPayouts({ now: later(25) });
  assert.equal(payoutRow().review_reason, 'BOOKING_CANCELLED');
  assert.equal(mpesa.payouts.length, 0);
});

test('two payout workers running at once send exactly one payment', async () => {
  await paidBooking();
  enablePayouts();
  await Promise.all([payouts.runPayouts({ now: later(25) }), payouts.runPayouts({ now: later(25) })]);
  assert.equal(mpesa.payouts.length, 1);
});

// ── Admin ───────────────────────────────────────────────────────────────────
test('admin: tariff and payout-account validation', async () => {
  resetAll();
  db.table('profiles').push({ id: AGENT_ID });
  const admin = { superadmin: { id: 7 } };
  assert.equal((await call(sc.adminAddTariff, { ...admin, body: { kind: 'collection', minAmount: 10, maxAmount: 5, fee: 1, version: 'v' } })).statusCode, 400);
  assert.equal((await call(sc.adminAddTariff, { ...admin, body: { kind: 'collection', minAmount: 1, maxAmount: 100, fee: 0 } })).statusCode, 400);
  assert.equal((await call(sc.adminAddTariff, { ...admin, body: { kind: 'collection', minAmount: 1, maxAmount: 100, fee: 0, version: 'v1' } })).statusCode, 200);

  assert.equal((await call(sc.adminUpsertPayoutAccount, { ...admin, body: { agentId: AGENT_ID, channel: 'PAYBILL', number: '888880' } })).statusCode, 400, 'paybill needs accountRef');
  assert.equal((await call(sc.adminUpsertPayoutAccount, { ...admin, body: { agentId: AGENT_ID, channel: 'PHONE', number: '0712' } })).statusCode, 400);
  assert.equal((await call(sc.adminUpsertPayoutAccount, { ...admin, body: { agentId: AGENT_ID, channel: 'TILL', number: '5123456' } })).statusCode, 200);
  assert.equal((await call(sc.adminUpsertPayoutAccount, { ...admin, body: { agentId: AGENT_ID, channel: 'PAYBILL', number: '888880', accountRef: 'AG1' } })).statusCode, 200);
  assert.equal(db.table('agency_payout_accounts').length, 1, 'updated, not duplicated');
  assert.equal(db.table('agency_payout_accounts')[0].mpesa_channel, 'PAYBILL');
});
