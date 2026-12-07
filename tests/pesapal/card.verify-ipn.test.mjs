// PesaPal regression: POST /api/payments/card/verify and POST /api/payments/card/ipn.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, pesapal, spies, resetAll, appModule, call, completed,
  USER, OTHER_USER_ID, AGENT_ID, PKG_ID, seedPackage, seedPendingCardPayment,
} from './helpers/harness.mjs';

const card = await appModule('controllers/Cardcontroller.js');

const verify = (payment, user = USER) => call(card.verify, {
  user,
  body: { orderTrackingId: payment.pesapal_order_tracking_id, packageId: payment.package_id },
});
const ipn = (payment, extra = {}) => call(card.ipn, {
  body: {
    orderTrackingId: payment.pesapal_order_tracking_id,
    orderMerchantReference: payment.pesapal_merchant_ref,
    orderNotificationType: 'IPNCHANGE',
    ...extra,
  },
});
const paymentRow = (id) => db.table('payments').find((p) => p.id === id);
const bookingsFor = (id) => db.table('bookings').filter((b) => b.payment_id === id);
const statusQueries = () => pesapal.calls.filter((c) => c.url.includes('GetTransactionStatus')).length;

beforeEach(() => { resetAll(); seedPackage(); });

// ── verify ──────────────────────────────────────────────────────────────────

test('verify: input validation', async () => {
  const p = seedPendingCardPayment();
  assert.equal((await verify(p, null)).statusCode, 401);
  assert.equal((await call(card.verify, { user: USER, body: { packageId: PKG_ID } })).statusCode, 400);
  assert.equal((await call(card.verify, { user: USER, body: { orderTrackingId: 'bad id!', packageId: PKG_ID } })).statusCode, 400);
  assert.equal(statusQueries(), 0);
});

test('verify: another user cannot verify someone else\'s order (IDOR) → 404', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await verify(p, { ...USER, id: OTHER_USER_ID });
  assert.equal(res.statusCode, 404);
  assert.equal(paymentRow(p.id).status, 'PENDING');
  assert.equal(statusQueries(), 0);
});

test('verify: COMPLETED → payment SUCCESS, booking, message and receipt', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await verify(p);

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.success, true);
  assert.equal(res.body.status, 'SUCCESS');
  assert.ok(res.body.booking?.id);
  assert.equal(res.body.booking.package.id, PKG_ID);

  const row = paymentRow(p.id);
  assert.equal(row.status, 'SUCCESS');
  assert.equal(row.result_desc, 'Pesapal: COMPLETED');
  assert.equal(row.result_code, 'CONF123XYZ');
  assert.ok(row.paid_at);

  const [b] = bookingsFor(p.id);
  assert.equal(b.status, 'confirmed');
  assert.equal(b.payment_method, 'CARD');
  assert.equal(b.amount_paid, p.amount_kes);
  assert.equal(b.currency, 'KES');
  assert.equal(b.traveler_count, 1);
  assert.deepEqual(b.travelers, p.travelers);

  assert.deepEqual(spies.bookingMessages, [[b.id, USER.id, AGENT_ID, 'Ramadan Umrah 14 Nights', 'Test Travel Agency']]);
  assert.deepEqual(spies.receipts, [{ paymentId: p.id, bookingId: b.id }]);
});

test('verify: USD order records amount_paid in USD', async () => {
  const p = seedPendingCardPayment({ currency: 'USD' });
  pesapal.status[p.pesapal_order_tracking_id] = completed(2000, 'USD');
  const res = await verify(p);
  assert.equal(res.body.status, 'SUCCESS');
  const [b] = bookingsFor(p.id);
  assert.equal(b.amount_paid, 2000);
  assert.equal(b.currency, 'USD');
});

test('verify: non-final Pesapal status → PENDING and is never locked as FAILED', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = { payment_status_description: 'Pending' };
  const res = await verify(p);
  assert.deepEqual(res.body, { success: true, status: 'PENDING' });
  assert.equal(paymentRow(p.id).status, 'PENDING');
  assert.equal(bookingsFor(p.id).length, 0);
});

test('verify: FAILED / INVALID / REVERSED → payment FAILED, 400', async () => {
  for (const desc of ['Failed', 'Invalid', 'Reversed']) {
    resetAll(); seedPackage();
    const p = seedPendingCardPayment();
    pesapal.status[p.pesapal_order_tracking_id] = { payment_status_description: desc };
    const res = await verify(p);
    assert.equal(res.statusCode, 400, desc);
    assert.equal(paymentRow(p.id).status, 'FAILED', desc);
    assert.equal(paymentRow(p.id).result_desc, `Pesapal: ${desc.toUpperCase()}`);
    assert.equal(bookingsFor(p.id).length, 0);
  }
});

test('verify: a FAILED row recovers when Pesapal later reports COMPLETED', async () => {
  const p = seedPendingCardPayment({ status: 'FAILED', result_desc: 'Pesapal: INVALID' });
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await verify(p);
  assert.equal(res.body.status, 'SUCCESS');
  assert.equal(paymentRow(p.id).status, 'SUCCESS');
  assert.equal(bookingsFor(p.id).length, 1);
});

test('verify: Pesapal unreachable → 502, payment untouched', async () => {
  const p = seedPendingCardPayment();
  pesapal.statusError = new Error('ETIMEDOUT');
  const res = await verify(p);
  assert.equal(res.statusCode, 502);
  assert.equal(paymentRow(p.id).status, 'PENDING');
});

test('verify: currency mismatch → FAILED', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(2000, 'USD');
  const res = await verify(p);
  assert.equal(res.statusCode, 400);
  assert.equal(paymentRow(p.id).result_desc, 'Currency mismatch');
  assert.equal(bookingsFor(p.id).length, 0);
});

test('verify: amount tolerance is ±1 KES / ±0.02 USD', async () => {
  const cases = [
    { currency: 'KES', paid: 263901, ok: true },
    { currency: 'KES', paid: 263899, ok: true },
    { currency: 'KES', paid: 263902, ok: false },
    { currency: 'USD', paid: 2000.02, ok: true },
    { currency: 'USD', paid: 2000.03, ok: false },
  ];
  for (const c of cases) {
    resetAll(); seedPackage();
    const p = seedPendingCardPayment({ currency: c.currency });
    pesapal.status[p.pesapal_order_tracking_id] = completed(c.paid, c.currency);
    const res = await verify(p);
    const label = `${c.currency} ${c.paid}`;
    if (c.ok) {
      assert.equal(res.body.status, 'SUCCESS', label);
      assert.equal(bookingsFor(p.id)[0].amount_paid, c.paid, label);
    } else {
      assert.equal(res.statusCode, 400, label);
      assert.equal(paymentRow(p.id).result_desc, 'Amount mismatch', label);
    }
  }
});

test('verify: already SUCCESS → alreadyProcessed, no Pesapal query, no new booking, receipt re-sent', async () => {
  const p = seedPendingCardPayment({ status: 'SUCCESS' });
  db.table('bookings').push({ id: 'bk-existing', payment_id: p.id, package_id: PKG_ID, user_id: USER.id, status: 'confirmed' });
  const res = await verify(p);
  assert.equal(res.body.alreadyProcessed, true);
  assert.equal(res.body.booking.id, 'bk-existing');
  assert.equal(statusQueries(), 0);
  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.bookingMessages.length, 0);
  assert.deepEqual(spies.receipts, [{ paymentId: p.id, bookingId: 'bk-existing' }]);
});

test('verify: already SUCCESS but booking missing → booking restored with message + receipt', async () => {
  const p = seedPendingCardPayment({ status: 'SUCCESS', currency: 'USD' });
  const res = await verify(p);
  assert.equal(res.body.alreadyProcessed, true);
  const [b] = bookingsFor(p.id);
  assert.ok(b);
  assert.equal(b.amount_paid, 2000);
  assert.equal(res.body.booking.id, b.id);
  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
});

// D7 note: before the race fix this test used a unique(payment_id) collision. That
// case now reuses the existing booking (see card.race.test.mjs); a genuine DB
// error on insert still confirms the payment and returns the warning.
test('verify: booking insert failure still confirms payment and returns a warning', async () => {
  const p = seedPendingCardPayment();
  db.insertErrors.bookings = { code: 'XX000', message: 'simulated database error' };
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await verify(p);
  assert.equal(res.body.success, true);
  assert.equal(res.body.booking, null);
  assert.match(res.body.warning, /booking creation failed/);
  assert.equal(paymentRow(p.id).status, 'SUCCESS');
});

test('verify: receipt email failure does not fail the payment', async () => {
  const p = seedPendingCardPayment();
  spies.receiptResult = { success: false, reason: 'smtp down' };
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await verify(p);
  assert.equal(res.body.status, 'SUCCESS');
});

// ── IPN ─────────────────────────────────────────────────────────────────────

const IPN_ACK = (p) => ({
  orderNotificationType: 'IPNCHANGE',
  orderTrackingId: p.pesapal_order_tracking_id,
  orderMerchantReference: p.pesapal_merchant_ref,
  status: '200',
});

test('ipn: missing orderTrackingId → 200 with empty ack', async () => {
  const res = await call(card.ipn, { body: {} });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body, { orderNotificationType: 'IPNCHANGE', orderTrackingId: '', orderMerchantReference: '', status: '200' });
});

test('ipn: COMPLETED → payment SUCCESS, booking, message, receipt; acknowledges 200', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const res = await ipn(p);
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body, IPN_ACK(p));
  assert.equal(paymentRow(p.id).status, 'SUCCESS');
  assert.equal(paymentRow(p.id).result_desc, 'IPN: COMPLETED');
  const [b] = bookingsFor(p.id);
  assert.equal(b.payment_method, 'CARD');
  assert.equal(b.amount_paid, p.amount_kes);
  assert.equal(spies.bookingMessages.length, 1);
  assert.deepEqual(spies.receipts, [{ paymentId: p.id, bookingId: b.id }]);
});

test('ipn: duplicate notifications create exactly one booking, one message, one receipt', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  for (let i = 0; i < 3; i++) {
    const res = await ipn(p);
    assert.equal(res.statusCode, 200);
  }
  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
  assert.equal(statusQueries(), 1, 'later IPNs short-circuit on non-PENDING');
});

test('ipn: after verify already succeeded → no-op', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  await verify(p);
  const res = await ipn(p);
  assert.deepEqual(res.body, IPN_ACK(p));
  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.receipts.length, 1);
});

test('ipn: FAILED/INVALID/REVERSED → FAILED; other statuses leave it PENDING', async () => {
  for (const [desc, expected] of [['Failed', 'FAILED'], ['Invalid', 'FAILED'], ['Reversed', 'FAILED'], ['Pending', 'PENDING']]) {
    resetAll(); seedPackage();
    const p = seedPendingCardPayment();
    pesapal.status[p.pesapal_order_tracking_id] = { payment_status_description: desc };
    const res = await ipn(p);
    assert.equal(res.statusCode, 200, desc);
    assert.equal(paymentRow(p.id).status, expected, desc);
    assert.equal(bookingsFor(p.id).length, 0, desc);
  }
});

test('ipn: amount mismatch → FAILED, no booking', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes - 5000);
  const res = await ipn(p);
  assert.equal(res.statusCode, 200);
  assert.equal(paymentRow(p.id).status, 'FAILED');
  assert.equal(paymentRow(p.id).result_desc, 'IPN amount mismatch');
  assert.equal(bookingsFor(p.id).length, 0);
});

test('ipn: Pesapal unreachable → still 200, payment stays PENDING', async () => {
  const p = seedPendingCardPayment();
  pesapal.statusError = new Error('ECONNRESET');
  const res = await ipn(p);
  assert.equal(res.statusCode, 200);
  assert.equal(paymentRow(p.id).status, 'PENDING');
});

test('ipn: unknown tracking id is routed to the savings handler (shared IPN URL)', async () => {
  db.table('savings_transactions').push({
    id: 'stx-1', type: 'DEPOSIT', method: 'CARD', status: 'PENDING', amount_kes: 5000,
    pesapal_order_tracking_id: 'trk-savings-0000-0001', created_at: new Date().toISOString(),
  });
  const credits = [];
  db.onRpc('savings_credit_deposit', (args) => { credits.push(args); return { data: { ok: true }, error: null }; });
  pesapal.status['trk-savings-0000-0001'] = completed(5000);

  const res = await call(card.ipn, { body: { orderTrackingId: 'trk-savings-0000-0001', orderMerchantReference: 'SAV-1' } });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body, { orderNotificationType: 'IPNCHANGE', orderTrackingId: 'trk-savings-0000-0001', orderMerchantReference: 'SAV-1', status: '200' });
  assert.equal(credits.length, 1);
  assert.equal(credits[0].p_tx_id, 'stx-1');
  assert.equal(db.table('bookings').length, 0);
});

// ── Historical data ─────────────────────────────────────────────────────────

test('historical SUCCESS rows are never modified by verify/IPN traffic for other orders', async () => {
  const hist = seedPendingCardPayment({
    id: 'pay-historical', status: 'SUCCESS', pesapal_order_tracking_id: 'trk-hist-0000-0001',
    paid_at: '2026-01-15T10:00:00.000Z', disbursed: true, disbursed_at: '2026-01-20T10:00:00.000Z',
  });
  const before = structuredClone(hist);
  const p = seedPendingCardPayment({ id: 'pay-new', pesapal_order_tracking_id: 'trk-new-0000-0001' });
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  await verify(p);
  await ipn(p);
  await ipn(hist);
  assert.deepEqual(paymentRow('pay-historical'), before);
});
