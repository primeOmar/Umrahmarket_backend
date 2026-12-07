// D7: verify() and ipn() racing on the same PesaPal order (plan observation O2).
// Requirement: exactly one SUCCESS transition, one booking, one message and one
// receipt per payment, independent of whether the DB has a unique constraint on
// bookings.payment_id, and the customer's verify call always gets the booking.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, pesapal, spies, resetAll, appModule, call, completed,
  USER, PKG_ID, seedPackage, seedPendingCardPayment,
} from './helpers/harness.mjs';

const card = await appModule('controllers/Cardcontroller.js');

const verify = (p) => call(card.verify, { user: USER, body: { orderTrackingId: p.pesapal_order_tracking_id, packageId: PKG_ID } });
const ipn = (p) => call(card.ipn, { body: { orderTrackingId: p.pesapal_order_tracking_id, orderMerchantReference: p.pesapal_merchant_ref } });
const bookingsFor = (id) => db.table('bookings').filter((b) => b.payment_id === id);
const paymentRow = (id) => db.table('payments').find((r) => r.id === id);

function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

beforeEach(() => { resetAll(); seedPackage(); });

test('stale verify (IPN finished first) returns the booking, not a "booking creation failed" warning', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const hold = deferred();
  pesapal.statusHook = async (_id, n) => { if (n === 1) await hold.promise; };   // hold verify's query

  const verifying = verify(p);                 // reads PENDING, then waits on Pesapal
  await new Promise((r) => setImmediate(r));
  const ipnRes = await ipn(p);                 // IPN completes the whole order
  assert.equal(ipnRes.statusCode, 200);
  hold.resolve();
  const res = await verifying;

  assert.equal(res.body.success, true);
  assert.equal(res.body.warning, undefined);
  assert.ok(res.body.booking?.id, 'customer gets the booking');
  assert.equal(res.body.booking.id, bookingsFor(p.id)[0].id);
  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
});

test('stale IPN (verify finished first) does not overwrite the confirmed payment or notify again', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const hold = deferred();
  pesapal.statusHook = async (_id, n) => { if (n === 1) await hold.promise; };   // hold the IPN's query

  const notifying = ipn(p);
  await new Promise((r) => setImmediate(r));
  const res = await verify(p);
  assert.equal(res.body.status, 'SUCCESS');
  const confirmed = structuredClone(paymentRow(p.id));
  hold.resolve();
  await notifying;

  assert.deepEqual(paymentRow(p.id), confirmed, 'payment row unchanged by the late IPN');
  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
});

test('simultaneous verify + IPN: one booking even WITHOUT a DB unique constraint', async () => {
  db.unique.bookings = [];
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const gate = deferred();
  pesapal.statusGate = gate.promise;

  const both = Promise.all([verify(p), ipn(p)]);
  await new Promise((r) => setImmediate(r));
  gate.resolve();
  const [vRes] = await both;

  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.bookingMessages.length, 1);
  assert.equal(spies.receipts.length, 1);
  assert.equal(vRes.body.success, true);
  assert.equal(vRes.body.booking?.id, bookingsFor(p.id)[0].id);
});

test('double verify (poll + "I\'ve paid" click) creates one booking without a DB unique constraint', async () => {
  db.unique.bookings = [];
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  const gate = deferred();
  pesapal.statusGate = gate.promise;

  const both = Promise.all([verify(p), verify(p)]);
  await new Promise((r) => setImmediate(r));
  gate.resolve();
  const results = await both;

  assert.equal(bookingsFor(p.id).length, 1);
  assert.equal(spies.receipts.length, 1);
  for (const r of results) assert.equal(r.body.booking?.id, bookingsFor(p.id)[0].id);
});

test('a SUCCESS payment is never downgraded by a late FAILED/REVERSED status', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = { payment_status_description: 'Reversed' };
  const hold = deferred();
  pesapal.statusHook = async (_id, n) => { if (n === 1) await hold.promise; };

  const lateVerify = verify(p);                // will see REVERSED
  await new Promise((r) => setImmediate(r));
  // Meanwhile another path confirmed the payment (e.g. an IPN that saw COMPLETED).
  Object.assign(paymentRow(p.id), { status: 'SUCCESS', result_desc: 'IPN: COMPLETED' });
  hold.resolve();
  await lateVerify;

  assert.equal(paymentRow(p.id).status, 'SUCCESS');
});

test('booking created concurrently by another process (unique conflict) is reused and still notified', async () => {
  const p = seedPendingCardPayment();
  pesapal.status[p.pesapal_order_tracking_id] = completed(p.amount_kes);
  db.table('bookings').push({ id: 'bk-synced', payment_id: p.id, package_id: PKG_ID, user_id: USER.id, status: 'confirmed' });

  const res = await verify(p);
  assert.equal(res.body.success, true);
  assert.equal(res.body.warning, undefined);
  assert.equal(res.body.booking?.id, 'bk-synced');
  assert.equal(spies.bookingMessages.length, 1);
  assert.deepEqual(spies.receipts, [{ paymentId: p.id, bookingId: 'bk-synced' }]);
});
