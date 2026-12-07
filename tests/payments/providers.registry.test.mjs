// Provider registry + GET /api/payments/providers.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call } from '../pesapal/helpers/harness.mjs';

const registry = await appModule('services/payments/providers.registry.js');
const { providersHandler } = await appModule('routes/payments.providers.routes.js');

const MPESA_ENV = {
  MPESA_CONSUMER_KEY: 'k', MPESA_CONSUMER_SECRET: 's', MPESA_SHORTCODE: '174379',
  MPESA_PASSKEY: 'p', MPESA_CALLBACK_URL: 'https://test.invalid/api/payments/mpesa/callback',
};
const PAYSTACK_ENV = { PAYSTACK_SECRET_KEY: 'sk_test_x', PAYSTACK_CALLBACK_URL: 'https://test.invalid/payment/callback' };

beforeEach(() => {
  resetAll();
  registry.invalidateProviderCache();
  Object.assign(process.env, MPESA_ENV);
  delete process.env.PAYSTACK_SECRET_KEY;
  delete process.env.PAYSTACK_CALLBACK_URL;
});

const codes = (r) => r.options.map((o) => o.code);
const kes = async () => { registry.invalidateProviderCache(); return codes(await registry.checkoutOptions({ currency: 'KES' })); };
const usd = async () => { registry.invalidateProviderCache(); return codes(await registry.checkoutOptions({ currency: 'USD' })); };
const enable = (code, priority) => db.table('payment_providers').push({ code, display_name: code, enabled: true, checkout_priority: priority });

test('before the migration (no table rows): exactly today\'s checkout, PesaPal card only', async () => {
  const r = await registry.checkoutOptions({ currency: 'KES' });
  assert.equal(r.source, 'defaults');
  assert.deepEqual(codes(r), ['pesapal']);
  assert.deepEqual(r.options.map((o) => o.method), ['card']);
  assert.deepEqual(await usd(), ['pesapal']);
});

test('admin settings control availability and priority', async () => {
  db.table('payment_providers').push(
    { code: 'pesapal', display_name: 'Card (Pesapal)', enabled: true, checkout_priority: 5 },
    { code: 'safaricom', display_name: 'M-Pesa', enabled: true, checkout_priority: 1 },
    { code: 'paystack', display_name: 'Paystack', enabled: false, checkout_priority: 3 },
  );
  const r = await registry.checkoutOptions({ currency: 'KES' });
  assert.equal(r.source, 'database');
  assert.deepEqual(codes(r), ['safaricom', 'pesapal']);
  assert.deepEqual(await usd(), ['pesapal'], 'M-Pesa is KES-only');
});

test('a provider missing from the table keeps its default, so PesaPal is never silently dropped', async () => {
  enable('safaricom', 2);
  assert.deepEqual(await kes(), ['pesapal', 'safaricom']);
});

test('a provider with missing credentials is hidden from checkout', async () => {
  enable('safaricom', 2);
  delete process.env.MPESA_PASSKEY;
  assert.deepEqual(await kes(), ['pesapal']);
});

test('Paystack is off by default, even with keys present', async () => {
  Object.assign(process.env, PAYSTACK_ENV);
  assert.deepEqual(await kes(), ['pesapal']);
});

test('Paystack is offered (KES and USD) only when an admin enables it AND keys are set', async () => {
  enable('paystack', 3);
  assert.deepEqual(await kes(), ['pesapal'], 'no keys yet');
  Object.assign(process.env, PAYSTACK_ENV);
  assert.deepEqual(await kes(), ['pesapal', 'paystack']);
  assert.deepEqual(await usd(), ['pesapal', 'paystack']);
});

test('settings are cached for 30 s', async () => {
  await registry.listProviders();
  db.table('payment_providers').push({ code: 'pesapal', display_name: 'x', enabled: false, checkout_priority: 1 });
  assert.equal((await registry.listProviders()).source, 'defaults');
  registry.invalidateProviderCache();
  assert.equal((await registry.listProviders()).source, 'database');
});

test('GET /api/payments/providers: validates currency, returns options', async () => {
  assert.equal((await call(providersHandler, { query: { currency: 'EUR' } })).statusCode, 400);
  const res = await call(providersHandler, { query: { currency: 'kes' } });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.success, true);
  assert.deepEqual(res.body.options.map((o) => o.code), ['pesapal']);
});
