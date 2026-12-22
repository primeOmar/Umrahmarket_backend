// PesaPal regression: POST /api/payments/card/initiate (+ token / IPN setup).
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, pesapal, fx, resetAll, appModule, call,
  USER, PKG_ID, seedPackage, seedPassports, seedPendingCardPayment,
} from './helpers/harness.mjs';

const card = await appModule('controllers/Cardcontroller.js');

const initiate = (body = {}, user = USER) =>
  call(card.initiate, { user, body: { packageId: PKG_ID, ...body } });

beforeEach(() => resetAll());

// Staging only (age-pricing rule): a child seat is accepted only when the passport's
// machine-readable lines show a child's birth date.
const mrzDigit = (field) => {
  const value = (c) => (c === '<' ? 0 : /\d/.test(c) ? Number(c) : c.charCodeAt(0) - 55);
  return [...field].reduce((sum, c, i) => sum + value(c) * [7, 3, 1][i % 3], 0) % 10;
};
const mrz = (dob, number) =>
  `P<KENTEST<<TRAVELER\n${number}${mrzDigit(number)}KEN${dob}${mrzDigit(dob)}F3001011`;
const giveBirthDates = (...dobs) => {
  db.table('passport_verifications').forEach((row, i) => {
    row.mrz_raw = mrz(dobs[i], `A1234567${i}`);
  });
};

test('KES order: server-side price × sell rate, Pesapal payload and PENDING row', async () => {
  seedPackage();
  seedPassports(1);
  const res = await initiate({ currency: 'KES' });

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.success, true);
  assert.match(res.body.redirectUrl, /^https:\/\/cybqa\.pesapal\.com\//);

  const submit = pesapal.calls.find((c) => c.url.endsWith('SubmitOrderRequest'));
  assert.ok(submit.url.startsWith('https://cybqa.pesapal.com/pesapalv3'), 'sandbox base URL');
  assert.equal(submit.body.currency, 'KES');
  assert.equal(submit.body.amount, 263900);                     // 2000 USD × (130 × 1.015)
  assert.match(submit.body.id, /^UMR-ABC123-\d{13}$/);           // UMR-<last6 userId>-<ts>
  assert.equal(submit.body.callback_url, `https://test.invalid/payment/callback/${PKG_ID}`);
  assert.ok(submit.body.notification_id);
  assert.match(submit.body.description, /\(1 traveler\)$/);

  const [row] = db.table('payments');
  assert.equal(row.method, 'CARD');
  assert.equal(row.status, 'PENDING');
  assert.equal(row.amount_kes, 263900);
  assert.equal(row.amount_usd, 2000);
  assert.equal(row.fx_rate_used, 131.95);
  assert.equal(row.currency, 'KES');
  assert.equal(row.traveler_count, 1);
  assert.equal(row.pesapal_order_tracking_id, res.body.orderTrackingId);
  assert.equal(row.pesapal_merchant_ref, submit.body.id);
  assert.equal(row.pesapal_redirect_url, res.body.redirectUrl);
});

test('USD order submits the USD list price with no FX margin', async () => {
  seedPackage();
  seedPassports(2);
  giveBirthDates('800101', '200101');   // an adult and a child
  const res = await initiate({ currency: 'usd', travelers: { adult: 1, child: 1 } });
  assert.equal(res.statusCode, 200);
  const submit = pesapal.calls.find((c) => c.url.endsWith('SubmitOrderRequest'));
  assert.equal(submit.body.currency, 'USD');
  assert.equal(submit.body.amount, 3500);                        // 2000 adult + 1500 child
  assert.match(submit.body.description, /\(2 travelers\)$/);
  const [row] = db.table('payments');
  assert.equal(row.currency, 'USD');
  assert.equal(row.amount_usd, 3500);
  assert.equal(row.amount_kes, 461825);                          // 3500 × 131.95
});

test('FX failure falls back to KES_PER_USD', async () => {
  seedPackage();
  seedPassports(1);
  fx.midRate = NaN;
  const res = await initiate();
  assert.equal(res.statusCode, 200);
  assert.equal(db.table('payments')[0].amount_kes, 263900);     // 130 fallback × 1.015
});

test('validation: auth, packageId, currency', async () => {
  assert.equal((await call(card.initiate, { user: undefined, body: { packageId: PKG_ID } })).statusCode, 401);
  assert.equal((await call(card.initiate, { user: USER, body: {} })).statusCode, 400);
  assert.equal((await initiate({ packageId: 'not a valid id!' })).statusCode, 400);
  assert.equal((await initiate({ currency: 'EUR' })).statusCode, 400);
  assert.equal(pesapal.calls.length, 0);
});

test('missing Pesapal env → 500 without calling Pesapal', async () => {
  const saved = process.env.PESAPAL_IPN_URL;
  delete process.env.PESAPAL_IPN_URL;
  try {
    const res = await initiate();
    assert.equal(res.statusCode, 500);
    assert.equal(pesapal.calls.length, 0);
  } finally {
    process.env.PESAPAL_IPN_URL = saved;
  }
});

test('package gates: missing, inactive, expired, zero price', async () => {
  assert.equal((await initiate()).statusCode, 404);

  resetAll(); seedPackage({ status: 'draft' });
  assert.equal((await initiate()).statusCode, 404);

  resetAll(); seedPackage({ available_from: new Date().toISOString().slice(0, 10) });
  assert.equal((await initiate()).statusCode, 410);

  resetAll(); seedPackage({ price: 0 });
  assert.equal((await initiate()).statusCode, 400);
  assert.equal(db.table('payments').length, 0);
});

test('duplicate confirmed booking is refused', async () => {
  seedPackage();
  seedPassports(1);
  db.table('bookings').push({ id: 'b-1', user_id: USER.id, package_id: PKG_ID, status: 'confirmed', payment_id: 'p-old' });
  const res = await initiate();
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /already booked/);
});

test('passport gate: every traveller must be verified or manual_review', async () => {
  seedPackage();
  seedPassports(1, 'verified');
  let res = await initiate({ travelers: { adult: 2 } });          // traveller #2 missing
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, 'PASSPORT_NOT_VERIFIED');

  resetAll(); seedPackage(); seedPassports(2, 'manual_review');
  res = await initiate({ travelers: { adult: 2 } });
  assert.equal(res.statusCode, 200);

  resetAll(); seedPackage(); seedPassports(1, 'pending');
  res = await initiate();
  assert.equal(res.statusCode, 403);
});

test('resumes a PENDING order (<10 min, same travellers + currency) without a new Pesapal order', async () => {
  seedPackage();
  seedPassports(1);
  const existing = seedPendingCardPayment();
  const res = await initiate({ currency: 'KES', travelers: { adult: 1 } });
  assert.equal(res.body.resumed, true);
  assert.equal(res.body.orderTrackingId, existing.pesapal_order_tracking_id);
  assert.equal(res.body.redirectUrl, existing.pesapal_redirect_url);
  assert.equal(pesapal.calls.length, 0);
  assert.equal(db.table('payments').length, 1);
});

test('does not resume when travellers or currency changed, or order is stale', async () => {
  seedPackage();
  seedPassports(2);
  seedPendingCardPayment();
  let res = await initiate({ travelers: { adult: 2 } });
  assert.notEqual(res.body.resumed, true);

  resetAll(); seedPackage(); seedPassports(1);
  seedPendingCardPayment({ currency: 'USD' });
  res = await initiate({ currency: 'KES' });
  assert.notEqual(res.body.resumed, true);

  resetAll(); seedPackage(); seedPassports(1);
  seedPendingCardPayment({ created_at: new Date(Date.now() - 11 * 60_000).toISOString() });
  res = await initiate();
  assert.notEqual(res.body.resumed, true);
});

test('invalid provider response → 502 and nothing recorded', async () => {
  seedPackage();
  seedPassports(1);
  pesapal.submitResponse = { error: { message: 'bad' } };
  const res = await initiate();
  assert.equal(res.statusCode, 502);
  assert.equal(db.table('payments').length, 0);
});

test('token is cached and an already-registered IPN URL is reused', async () => {
  const fresh = await appModule('controllers/Cardcontroller.js?fresh-token-test');
  pesapal.ipnList = [{ url: process.env.PESAPAL_IPN_URL, ipn_id: 'ipn-existing-9' }];

  const t1 = await fresh.getPesapalToken();
  const t2 = await fresh.getPesapalToken();
  assert.equal(t1, t2);
  assert.equal(pesapal.calls.filter((c) => c.url.endsWith('RequestToken')).length, 1);

  assert.equal(await fresh.getIpnId(t1), 'ipn-existing-9');
  assert.equal(await fresh.getIpnId(t1), 'ipn-existing-9');
  assert.equal(pesapal.calls.filter((c) => c.url.endsWith('RegisterIPN')).length, 0);
  assert.equal(pesapal.calls.filter((c) => c.url.endsWith('GetIpnList')).length, 1);
});

test('IPN URL is registered when not already listed', async () => {
  const fresh = await appModule('controllers/Cardcontroller.js?fresh-ipn-test');
  assert.equal(await fresh.getIpnId('tok'), 'ipn-registered-1');
  const reg = pesapal.calls.find((c) => c.url.endsWith('RegisterIPN'));
  assert.deepEqual(reg.body, { url: process.env.PESAPAL_IPN_URL, ipn_notification_type: 'POST' });
});
