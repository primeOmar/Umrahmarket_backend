// Superadmin provider switches: /api/superadmin/payments/providers.
// PesaPal can never be disabled from here (owner amendment); new providers can only
// be enabled once their credentials (and, for M-Pesa, tariffs) exist. Every change is audited.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler } from '../pesapal/helpers/harness.mjs';

const registry = await appModule('services/payments/providers.registry.js');
const { providersAdminRouter } = await appModule('routes/payments.providers.routes.js');

const list = routeHandler(providersAdminRouter, 'get', '/');
const patch = routeHandler(providersAdminRouter, 'patch', '/:code');
const as = (code, body) => call(patch, { params: { code }, body, superadmin: { id: 42 } });

const MPESA_ENV = {
  MPESA_CONSUMER_KEY: 'k', MPESA_CONSUMER_SECRET: 's', MPESA_SHORTCODE: '174379',
  MPESA_PASSKEY: 'p', MPESA_CALLBACK_URL: 'https://test.invalid/api/payments/mpesa/callback',
};

beforeEach(() => {
  resetAll();
  registry.invalidateProviderCache();
  Object.assign(process.env, MPESA_ENV);
  delete process.env.PAYSTACK_SECRET_KEY;
  delete process.env.PAYSTACK_CALLBACK_URL;
});

const audits = () => db.table('superadmin_audit_logs').filter((a) => a.resource_type === 'payment_provider');
const kesOptions = async () => {
  registry.invalidateProviderCache();
  return (await registry.checkoutOptions({ currency: 'KES' })).options.map((o) => o.code);
};

test('list: defaults before the migration, PesaPal marked protected, missing env reported', async () => {
  const res = await call(list, {});
  assert.equal(res.body.source, 'defaults');
  const by = Object.fromEntries(res.body.data.map((p) => [p.code, p]));
  assert.equal(by.pesapal.enabled, true);
  assert.equal(by.pesapal.protected, true);
  assert.equal(by.safaricom.enabled, false);
  assert.equal(by.paystack.enabled, false);
  assert.deepEqual(by.paystack.missingEnv, ['PAYSTACK_SECRET_KEY', 'PAYSTACK_CALLBACK_URL']);
  assert.equal(by.paystack.settlementMode, 'provider_split');
});

test('PesaPal cannot be disabled: 403, nothing written, nothing audited', async () => {
  const res = await as('pesapal', { enabled: false });
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, 'PESAPAL_PROTECTED');
  assert.equal(db.table('payment_providers').length, 0);
  assert.equal(audits().length, 0);
  assert.deepEqual(await kesOptions(), ['pesapal']);
});

test('PesaPal order and label can change (audited); it stays enabled', async () => {
  const res = await as('pesapal', { checkoutPriority: 3, displayName: 'Card / M-Pesa (Pesapal)' });
  assert.equal(res.statusCode, 200);
  const [row] = db.table('payment_providers');
  assert.equal(row.code, 'pesapal');
  assert.equal(row.enabled, true);
  assert.equal(row.checkout_priority, 3);
  assert.equal(row.updated_by, '42');
  assert.equal(audits().length, 1);
  assert.match(audits()[0].reason, /checkout_priority=3/);
});

test('Safaricom: refused without M-Pesa fee bands (the pilgrim pays the fee on top), enabled once they exist', async () => {
  let res = await as('safaricom', { enabled: true });
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'NO_TARIFF');
  assert.deepEqual(await kesOptions(), ['pesapal']);

  db.table('provider_tariffs').push({ provider: 'safaricom', kind: 'collection', min_amount: 1, max_amount: 250000, fee: 108, version: 't1', effective_from: '2026-01-01T00:00:00Z' });
  res = await as('safaricom', { enabled: true });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(await kesOptions(), ['pesapal', 'safaricom']);

  res = await as('safaricom', { enabled: false });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(await kesOptions(), ['pesapal']);
  assert.equal(audits().length, 2);
});

test('Paystack: refused while its env is missing, with the missing names', async () => {
  const res = await as('paystack', { enabled: true });
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'MISSING_ENV');
  assert.deepEqual(res.body.missingEnv, ['PAYSTACK_SECRET_KEY', 'PAYSTACK_CALLBACK_URL']);

  process.env.PAYSTACK_SECRET_KEY = 'sk_test_x';
  process.env.PAYSTACK_CALLBACK_URL = 'https://test.invalid/payment/callback';
  assert.equal((await as('paystack', { enabled: true })).statusCode, 200);
  assert.deepEqual(await kesOptions(), ['pesapal', 'paystack']);
});

test('bad input is rejected', async () => {
  assert.equal((await as('nope', { enabled: true })).statusCode, 404);
  assert.equal((await as('safaricom', { enabled: 'yes' })).statusCode, 400);
  assert.equal((await as('safaricom', { checkoutPriority: 0 })).statusCode, 400);
  assert.equal((await as('safaricom', { displayName: '' })).statusCode, 400);
  assert.equal((await as('safaricom', {})).statusCode, 400);
  assert.equal(db.table('payment_providers').length, 0);
});
