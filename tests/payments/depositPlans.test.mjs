// Package deposit plans (pay in bits: card via Paystack, M-Pesa via Daraja). Fully mocked: no network, no DB.
import { mock, test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  db, paystack, mpesa, resetAll, appModule, call, routeHandler, USER, OTHER_USER_ID, AGENT_ID, PKG_ID, seedPackage, seedPassports, futureDate,
} from '../pesapal/helpers/harness.mjs';

const SECRET = 'sk_test_fake_paystack_secret';
process.env.PAYSTACK_SECRET_KEY = SECRET;
process.env.PAYSTACK_CALLBACK_URL = 'https://test.invalid/payment/callback';
process.env.FRONTEND_URL = 'https://test.invalid';
process.env.MPESA_CONSUMER_KEY = 'ck_fake';
process.env.MPESA_CONSUMER_SECRET = 'cs_fake';
process.env.MPESA_SHORTCODE = '174379';
process.env.MPESA_PASSKEY = 'pk_fake';
process.env.MPESA_CALLBACK_URL = 'https://api.test.invalid/api/payments/mpesa/callback';
delete process.env.DEPOSIT_FEE_MPESA_PCT;
delete process.env.DEPOSIT_FEE_CARD_PCT;

// Record notifications instead of sending them.
const sent = [];
const here = (rel) => new URL(rel, import.meta.url).href;
mock.module(here('../../services/depositPlanNotify.service.js'), {
  namedExports: Object.fromEntries(
    ['notifyDeposit', 'notifyCompleted', 'notifyOverdue', 'notifyReminder', 'notifyTransferred', 'alertOps']
      .map((n) => [n, async (...args) => { sent.push({ n, args }); }]),
  ),
});

const svc = await appModule('services/payments/depositPlans.service.js');
const tariffs = await appModule('services/payments/mpesaTariffs.js');
const MPESA_FEE = 108;   // test M-Pesa transaction fee band (pilgrim pays it on top)
const TARIFF = { provider: 'safaricom', kind: 'collection', min_amount: 1, max_amount: 500000, fee: MPESA_FEE, version: 'test-v1', effective_from: '2026-01-01T00:00:00Z' };
const cut = await appModule('services/payments/agentCut.js');
const ps = await appModule('controllers/paystack.controller.js');

const PKG2 = '33333333-4444-4555-8666-777777777777';
const hooks = Object.fromEntries(['notifyDeposit', 'notifyCompleted', 'notifyOverdue', 'notifyReminder', 'notifyTransferred', 'alertOps']
  .map((n) => [n, (...args) => { sent.push({ n, args }); }]));
const count = (n) => sent.filter((s) => s.n === n).length;
const plans = () => db.table('deposit_plans');
const txs = () => db.table('deposit_plan_transactions');
const flush = () => new Promise((r) => setTimeout(r, 20));

function setup({ enabled = true, departsInDays = 90 } = {}) {
  resetAll();
  sent.length = 0;
  process.env.DEPOSIT_PLANS_ENABLED = enabled ? 'true' : '';
  delete process.env.PAYSTACK_HOLDING_SUBACCOUNT;
  svc.invalidatePlanSettings();
  tariffs.invalidateTariffCache();
  db.table('provider_tariffs').push({ ...TARIFF });
  seedPackage({ available_from: futureDate(departsInDays) });
  seedPassports(1);
  db.table('profiles').push({ id: AGENT_ID, first_name: 'Amina', last_name: 'Agent', email: 'agent@test.invalid' });
  db.unique.deposit_plan_transactions = ['paystack_reference', 'receipt_no'];
  db.unique.payments = ['deposit_plan_id'];
  db.unique.bookings = ['payment_id'];
}
beforeEach(() => setup());

const user = USER;
async function newPlan() {
  const { plan } = await svc.createOrGetPlan({ user, packageId: PKG_ID });
  return plan;
}
async function deposit(plan, amountKes, channel = 'card', phone = '0712 345 678', cardRegion) {
  const out = await svc.startDeposit({ user, planId: plan.id, amountKes, channel, phone, cardRegion });
  return { out, tx: txs().find((t) => t.paystack_reference === out.reference) };
}
const success = (tx, extra = {}) => ({
  id: 555, status: 'success', reference: tx.paystack_reference, currency: 'KES',
  amount: Math.round(Number(tx.total_charged_kes) * 100), paid_at: '2026-12-10T10:00:00Z', channel: tx.channel === 'mpesa' ? 'mobile_money' : 'card', ...extra,
});
const signed = (event) => {
  const rawBody = Buffer.from(JSON.stringify(event));
  return { rawBody, headers: { 'x-paystack-signature': crypto.createHmac('sha512', SECRET).update(rawBody).digest('hex') } };
};
const webhook = (reference) => call(ps.webhook, signed({ event: 'charge.success', data: { reference } }));

// ── Pure rules ──────────────────────────────────────────────────────────────
test('M-Pesa deposits pay the M-Pesa transaction fee on top; Kenyan cards nothing; international cards +1.3%', () => {
  const cfg = svc.planConfig();
  assert.deepEqual(svc.feeFor(10_000, 'mpesa', cfg, null, [TARIFF]), { principalKes: 10_000, feePct: 0, feeKes: MPESA_FEE, totalKes: 10_000 + MPESA_FEE });
  assert.throws(() => svc.feeFor(10_000, 'mpesa', cfg, null, []), { code: 'MPESA_FEES_NOT_CONFIGURED' });
  assert.deepEqual(svc.feeFor(10_000, 'card', cfg, 'local'), { principalKes: 10_000, feePct: 0, feeKes: 0, totalKes: 10_000 });
  assert.deepEqual(svc.feeFor(10_001, 'card', cfg, 'international'), { principalKes: 10_001, feePct: 1.3, feeKes: 131, totalKes: 10_132 });
});

test('agent receives exactly the price minus 6% (2.9 + 1.6 + 1.5); transfer costs are inside the 6%', () => {
  const c = cut.agentCutFor(150_000);
  assert.equal(c.pct, 6);
  assert.equal(c.cutKes, 9000);
  assert.equal(c.shareKes, 141_000);
  assert.deepEqual(c.lines.map((l) => [l.pct, l.kes]), [[2.9, 4350], [1.6, 2400], [1.5, 2250]]);
  assert.equal(c.netKes, undefined, 'nothing else is deducted');
  assert.match(cut.agentCutExplainer(), /nothing else is deducted/);
  // Odd amounts: the lines still add up to the total exactly.
  const odd = cut.agentCutFor(123_457);
  assert.equal(Math.round(odd.lines.reduce((a, l) => a + l.kes, 0) * 100) / 100, odd.cutKes);
  assert.equal(cut.UMRAH_MARKET_SHARE_PCT, 3.1);
});

test('Kenyan M-Pesa numbers are normalised; others are refused', () => {
  assert.equal(svc.normaliseKenyanPhone('0712 345 678'), '254712345678');
  assert.equal(svc.normaliseKenyanPhone('+254 112 345 678'), '254112345678');
  assert.equal(svc.normaliseKenyanPhone('712345678'), '254712345678');
  assert.equal(svc.normaliseKenyanPhone('0812345678'), null);
  assert.equal(svc.normaliseKenyanPhone('12345'), null);
});

test('deadline is N days before departure; minimum deposits never exceed the balance', () => {
  const cfg = { ...svc.planConfig(), deadlineDaysBefore: 30, minFirstPct: 10, minDepositKes: 1000 };
  assert.equal(svc.deadlineFor('2027-03-01', cfg), '2027-01-30');
  assert.equal(svc.deadlineFor(null, cfg), null);
  assert.equal(svc.minDepositFor({ totalKes: 300_000, paidKes: 0, isFirst: true }, cfg), 30_000);
  assert.equal(svc.minDepositFor({ totalKes: 300_000, paidKes: 100_000, isFirst: false }, cfg), 1000);
  assert.equal(svc.minDepositFor({ totalKes: 300_000, paidKes: 299_600, isFirst: false }, cfg), 400);
});

test('reminder keys: countdown days, otherwise one fortnightly key', () => {
  const now = new Date('2027-01-01T08:00:00Z');
  assert.equal(svc.reminderKeyFor({ deadline: '2027-01-08' }, now), 'D7');
  assert.equal(svc.reminderKeyFor({ deadline: '2027-01-01' }, now), 'D0');
  assert.match(svc.reminderKeyFor({ deadline: '2027-01-20' }, now), /^P\d+$/);
  assert.equal(svc.reminderKeyFor({ deadline: '2026-12-31' }, now), null);
});

// ── Plans ───────────────────────────────────────────────────────────────────
test('creating a plan locks the KES price and deadline; second call returns the same plan', async () => {
  const a = await svc.createOrGetPlan({ user, packageId: PKG_ID });
  const b = await svc.createOrGetPlan({ user, packageId: PKG_ID });
  assert.equal(a.created, true);
  assert.equal(b.created, false);
  assert.equal(b.plan.id, a.plan.id);
  assert.ok(a.plan.total_kes > 200_000, `KES total from USD 2000, got ${a.plan.total_kes}`);
  assert.equal(a.plan.deadline, svc.deadlineFor(futureDate(90)));
  assert.equal(a.plan.agent_id, AGENT_ID);
});

test('plans are refused when disabled, when departure is too close, or without verified passports', async () => {
  setup({ enabled: false });
  await assert.rejects(svc.createOrGetPlan({ user, packageId: PKG_ID }), { code: 'PLANS_DISABLED' });
  setup({ departsInDays: 33 });   // deadline in 3 days < 7-day minimum
  await assert.rejects(svc.createOrGetPlan({ user, packageId: PKG_ID }), { code: 'NOT_ELIGIBLE' });
  setup();
  db.tables.passport_verifications.length = 0;
  await assert.rejects(svc.createOrGetPlan({ user, packageId: PKG_ID }), { code: 'PASSPORT_NOT_VERIFIED' });
});

// ── Deposits ────────────────────────────────────────────────────────────────
test('deposit: Paystack is asked for principal + fee, card channel only, no agency split', async () => {
  const plan = await newPlan();
  const first = Math.ceil(plan.total_kes * 0.1);
  const { out, tx } = await deposit(plan, first, 'card');
  const init = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(init.body.amount, first * 100, 'a Kenyan card pays the price only');
  assert.deepEqual(init.body.channels, ['card']);
  assert.equal(init.body.subaccount, undefined);
  assert.match(init.body.callback_url, /\/payment-plans\/callback\?plan=/);
  assert.equal(tx.status, 'PENDING');
  assert.equal(tx.fee_kes, 0);
  assert.equal(tx.card_region, 'local');
  assert.match(out.authorizationUrl, /^https:\/\/checkout\.paystack\.com\//);
});

test('international card: +1.3% charged and recorded; a foreign card paid as "Kenyan" is credited and flagged', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 50_000, 'card', undefined, 'international');
  const init = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(init.body.amount, 50_650 * 100);
  assert.equal(tx.fee_kes, 650);
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 50_000, channel: 'card', cardRegion: 'mars' }), { status: 400 });

  const b = await deposit(plan, 30_000, 'card', undefined, 'local');
  const r = await svc.applyDepositResult(b.tx, success(b.tx, { authorization: { country_code: 'GB' } }), { hooks });
  assert.equal(r.outcome, 'SUCCESS');
  assert.equal(txs().find((t) => t.id === b.tx.id).card_country, 'GB');
  assert.equal(count('alertOps'), 1);
});

test('card deposits settle to the holding subaccount when configured', async () => {
  process.env.PAYSTACK_HOLDING_SUBACCOUNT = 'ACCT_holding1';
  const plan = await newPlan();
  await deposit(plan, Math.ceil(plan.total_kes * 0.1), 'card');
  const init = paystack.calls.find((c) => c.url.endsWith('/transaction/initialize'));
  assert.equal(init.body.subaccount, 'ACCT_holding1');
  assert.equal(init.body.transaction_charge, 0);
  assert.deepEqual(init.body.channels, ['card']);
});

// ── M-Pesa via Daraja ───────────────────────────────────────────────────────
const stkCallback = (tx, { code = 0, amount = Number(tx.total_charged_kes), receipt = 'SKL1ABC2DE' } = {}) => ({
  Body: { stkCallback: {
    MerchantRequestID: tx.merchant_request_id, CheckoutRequestID: tx.checkout_request_id, ResultCode: code,
    ResultDesc: code === 0 ? 'The service request is processed successfully.' : 'Request cancelled by user',
    ...(code === 0 ? { CallbackMetadata: { Item: [
      { Name: 'Amount', Value: amount }, { Name: 'MpesaReceiptNumber', Value: receipt }, { Name: 'PhoneNumber', Value: 254712345678 },
    ] } } : {}),
  } },
});

test('M-Pesa deposit: STK push for the amount + M-Pesa fee, nothing sent to Paystack', async () => {
  const plan = await newPlan();
  const first = Math.ceil(plan.total_kes * 0.1);
  const { out, tx } = await deposit(plan, first, 'mpesa', '0712 345 678');
  assert.equal(out.mode, 'mpesa');
  assert.equal(mpesa.pushes.length, 1);
  assert.equal(mpesa.pushes[0].phone, '254712345678');
  assert.equal(mpesa.pushes[0].amount, first + MPESA_FEE);
  assert.equal(tx.fee_kes, MPESA_FEE);
  assert.equal(tx.principal_kes, first, 'the fee does not count toward the package');
  assert.equal(mpesa.pushes[0].callbackUrl, 'https://api.test.invalid/api/deposit-plans/mpesa/callback');
  assert.ok(mpesa.pushes[0].accountRef.length <= 12);
  assert.equal(paystack.calls.filter((c) => c.url.endsWith('/transaction/initialize')).length, 0);
  assert.equal(tx.provider, 'daraja');
  assert.equal(tx.checkout_request_id, 'ws_CO_TEST_1');
  assert.equal(tx.status, 'PENDING');
  // A double tap re-uses the prompt already on the phone.
  const again = await deposit(plan, first, 'mpesa', '0712345678');
  assert.equal(again.out.resumed, true);
  assert.equal(mpesa.pushes.length, 1);
});

test('M-Pesa: invalid number refused; unavailable without Daraja keys; failed push marks the row FAILED', async () => {
  const plan = await newPlan();
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 50_000, channel: 'mpesa', phone: '0812' }), { code: 'INVALID_PHONE' });
  const key = process.env.MPESA_PASSKEY;
  delete process.env.MPESA_PASSKEY;
  try {
    await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 50_000, channel: 'mpesa', phone: '0712345678' }), { code: 'PROVIDER_UNAVAILABLE' });
  } finally { process.env.MPESA_PASSKEY = key; }
  mpesa.pushError = new Error('STK push rejected by Daraja');
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 50_000, channel: 'mpesa', phone: '0712345678' }), { code: 'PROVIDER_ERROR' });
  assert.equal(txs().at(-1).status, 'FAILED');
});

test('M-Pesa callback credits once, keeps the M-Pesa code, and notifies once', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 50_000, 'mpesa');
  await svc.handleMpesaCallback(stkCallback(tx), { hooks });
  await svc.handleMpesaCallback(stkCallback(tx), { hooks });
  const r = await svc.settleDepositByReference(tx.paystack_reference, { userId: user.id, hooks });
  assert.equal(r.outcome, 'ALREADY');
  const row = txs().find((t) => t.id === tx.id);
  assert.equal(row.status, 'SUCCESS');
  assert.equal(row.mpesa_receipt, 'SKL1ABC2DE');
  assert.match(row.receipt_no, /^UMR-/);
  assert.equal(plans()[0].paid_kes, 50_000, 'only the principal counts toward the package');
  assert.equal(plans()[0].fees_paid_kes, MPESA_FEE, 'M-Pesa fee recorded as paid by the pilgrim');
  assert.equal(count('notifyDeposit'), 1);
});

test('M-Pesa: cancelled prompt credits nothing; wrong amount is refused with an ops alert', async () => {
  const plan = await newPlan();
  const a = await deposit(plan, 50_000, 'mpesa');
  await svc.handleMpesaCallback(stkCallback(a.tx, { code: 1032 }), { hooks });
  assert.equal(txs().find((t) => t.id === a.tx.id).status, 'FAILED');
  assert.equal(plans()[0].paid_kes, 0);

  const b = await deposit(plan, 50_000, 'mpesa', '0722000111');
  await svc.handleMpesaCallback(stkCallback(b.tx, { amount: 10 }), { hooks });
  assert.equal(txs().find((t) => t.id === b.tx.id).status, 'FAILED');
  assert.equal(plans()[0].paid_kes, 0);
  assert.equal(count('alertOps'), 1);
  assert.equal(count('notifyDeposit'), 0);
});

test('M-Pesa: a lost callback is settled by STK query (verify endpoint and reconcile job)', async () => {
  const plan = await newPlan();
  const a = await deposit(plan, 50_000, 'mpesa');
  // Too fresh: wait for the callback instead of querying.
  assert.equal((await svc.settleDepositByReference(a.tx.paystack_reference, { userId: user.id, hooks })).outcome, 'PENDING');
  assert.equal(mpesa.queries.length, 0);
  a.tx.created_at = new Date(Date.now() - 60_000).toISOString();
  // No answer scripted yet = Daraja says "still being processed".
  assert.equal((await svc.settleDepositByReference(a.tx.paystack_reference, { userId: user.id, hooks })).outcome, 'PENDING');
  mpesa.queryResult[a.tx.checkout_request_id] = { ResultCode: '0', ResultDesc: 'The service request is processed successfully.' };
  assert.equal((await svc.settleDepositByReference(a.tx.paystack_reference, { userId: user.id, hooks })).outcome, 'SUCCESS');
  assert.equal(plans()[0].paid_kes, 50_000);

  const b = await deposit(plan, 40_000, 'mpesa', '0722000111');
  b.tx.created_at = new Date(Date.now() - 5 * 60_000).toISOString();
  mpesa.queryResult[b.tx.checkout_request_id] = { ResultCode: '1032', ResultDesc: 'Request cancelled by user' };
  assert.equal(await svc.reconcilePending({ hooks }), 1);
  assert.equal(txs().find((t) => t.id === b.tx.id).status, 'FAILED');
  assert.equal(plans()[0].paid_kes, 50_000);
});

test('deposit amount rules: first deposit minimum, never above the balance, valid channel', async () => {
  const plan = await newPlan();
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 500, channel: 'card' }), { code: 'AMOUNT_TOO_LOW' });
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: plan.total_kes + 1, channel: 'card' }), { code: 'AMOUNT_TOO_HIGH' });
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 50_000, channel: 'bank' }), { status: 400 });
  await assert.rejects(svc.startDeposit({ user: { ...user, id: OTHER_USER_ID }, planId: plan.id, amountKes: 50_000, channel: 'card' }), { status: 404 });
});

test('webhook credits a deposit exactly once and notifies once', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 50_000);
  paystack.transactions[tx.paystack_reference] = success(tx);
  await webhook(tx.paystack_reference);
  assert.equal(txs().find((t) => t.id === tx.id).status, 'SUCCESS', 'webhook alone credits it');
  await webhook(tx.paystack_reference);
  await svc.settleDepositByReference(tx.paystack_reference, { userId: user.id, hooks });
  await flush();
  const row = txs().find((t) => t.id === tx.id);
  assert.equal(row.status, 'SUCCESS');
  assert.match(row.receipt_no, /^UMR-\d{8}-[0-9A-F]{6}$/);
  assert.equal(plans()[0].paid_kes, 50_000);
  assert.equal(plans()[0].fees_paid_kes, 0);
  assert.equal(count('notifyDeposit'), 1);
});

test('amount mismatch is refused and raises an ops alert', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 50_000);
  const r = await svc.applyDepositResult(tx, success(tx, { amount: 100 }), { hooks });
  assert.equal(r.outcome, 'FAILED');
  assert.equal(plans()[0].paid_kes, 0);
  assert.equal(count('alertOps'), 1);
});

test('the pilgrim verify endpoint cannot settle another user\'s deposit', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 50_000);
  paystack.transactions[tx.paystack_reference] = success(tx);
  await assert.rejects(svc.settleDepositByReference(tx.paystack_reference, { userId: OTHER_USER_ID, hooks }), { status: 404 });
});

// ── Completion ──────────────────────────────────────────────────────────────
test('final deposit completes the plan once: booking + SUCCESS payment awaiting manual disbursement', async () => {
  const plan = await newPlan();
  const half = Math.floor(plan.total_kes / 2);
  const a = await deposit(plan, half);
  paystack.transactions[a.tx.paystack_reference] = success(a.tx);
  await svc.settleDepositByReference(a.tx.paystack_reference, { hooks });

  const b = await deposit(plan, plan.total_kes - half);
  paystack.transactions[b.tx.paystack_reference] = success(b.tx);
  // Webhook and the pilgrim's return page race.
  await Promise.all([
    svc.settleDepositByReference(b.tx.paystack_reference, { hooks }),
    svc.settleDepositByReference(b.tx.paystack_reference, { userId: user.id, hooks }),
  ]);

  const p = plans()[0];
  assert.equal(p.status, 'COMPLETED');
  const pays = db.table('payments').filter((x) => x.deposit_plan_id === p.id);
  assert.equal(pays.length, 1);
  assert.equal(pays[0].status, 'SUCCESS');
  assert.equal(pays[0].disbursed, false);
  assert.equal(pays[0].amount_kes, Number(p.total_kes));
  assert.equal(db.table('payment_financials').length, 0, 'manual payout from Accounting');
  assert.equal(pays[0].agent_cut_pct, 6, 'the standard 6% is stamped on the payment');
  assert.equal(db.table('bookings').length, 1);
  assert.equal(p.booking_id, db.table('bookings')[0].id);
  assert.equal(db.table('passport_verifications')[0].booking_id, p.booking_id);
  assert.equal(count('notifyCompleted'), 1);
  const fin = sent.find((s) => s.n === 'notifyCompleted').args[0].financials;
  assert.equal(fin.commissionRatePct, 6, 'pay in bits ignores the package profit_percentage (15%)');
  assert.equal(fin.expectedSettlement, Math.round(Number(p.total_kes) * 0.94 * 100) / 100);
});

test('no more deposits once fully paid', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, plan.total_kes);
  paystack.transactions[tx.paystack_reference] = success(tx);
  await svc.settleDepositByReference(tx.paystack_reference, { hooks });
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 1000, channel: 'card' }), { code: 'PLAN_CLOSED' });
});

// ── Deadline, transfer, reminders ───────────────────────────────────────────
test('missed deadline → OVERDUE, no deposits, money moves in full to another package', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 60_000);
  paystack.transactions[tx.paystack_reference] = success(tx);
  await svc.settleDepositByReference(tx.paystack_reference, { hooks });

  plans()[0].deadline = '2020-01-01';
  assert.equal(await svc.markOverdue({ hooks }), 1);
  assert.equal(plans()[0].status, 'OVERDUE');
  assert.equal(count('notifyOverdue'), 1);
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: 5000, channel: 'card' }), { code: 'PLAN_OVERDUE' });

  seedPackage({ id: PKG2, name: 'Winter Umrah', price: 1500, price_tiers: { adult: 1500 }, available_from: futureDate(20) });
  const { to } = await svc.transferPlan({ user, planId: plan.id, packageId: PKG2, hooks });
  assert.equal(plans().find((p) => p.id === plan.id).status, 'TRANSFERRED');
  assert.equal(to.status, 'ACTIVE');
  assert.equal(to.paid_kes, 60_000);
  assert.equal(to.carried_in_kes, 60_000);
  assert.equal(plans().find((p) => p.id === plan.id).paid_kes, 0);
  assert.deepEqual(txs().filter((t) => t.kind !== 'DEPOSIT').map((t) => t.kind).sort(), ['TRANSFER_IN', 'TRANSFER_OUT']);
  await assert.rejects(svc.transferPlan({ user, planId: plan.id, packageId: PKG2, hooks }), { status: 409 });
});

test('an active plan cannot be moved while its package is still on sale', async () => {
  const plan = await newPlan();
  const { tx } = await deposit(plan, 60_000);
  paystack.transactions[tx.paystack_reference] = success(tx);
  await svc.settleDepositByReference(tx.paystack_reference, { hooks });
  seedPackage({ id: PKG2, price: 1500, price_tiers: { adult: 1500 } });
  await assert.rejects(svc.transferPlan({ user, planId: plan.id, packageId: PKG2, hooks }), { code: 'TRANSFER_NOT_ALLOWED' });
});

test('reminders fire once per key', async () => {
  const plan = await newPlan();
  plans()[0].deadline = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
  assert.equal(await svc.sendDueReminders({ hooks }), 1);
  assert.equal(await svc.sendDueReminders({ hooks }), 0);
  assert.equal(sent.find((s) => s.n === 'notifyReminder').args[1], 'D7');
  assert.ok(plan);
});

test('reconcile confirms a deposit whose webhook never came, and abandons stale ones', async () => {
  const plan = await newPlan();
  const a = await deposit(plan, 50_000);
  a.tx.created_at = new Date(Date.now() - 5 * 60_000).toISOString();
  paystack.transactions[a.tx.paystack_reference] = success(a.tx);
  const b = await deposit(plan, 40_000, 'card');
  b.tx.created_at = new Date(Date.now() - 49 * 3600e3).toISOString();
  const n = await svc.reconcilePending({ hooks });
  assert.equal(n, 1);
  assert.equal(txs().find((t) => t.id === a.tx.id).status, 'SUCCESS');
  assert.equal(txs().find((t) => t.id === b.tx.id).status, 'ABANDONED');
});

// ── Dashboard switches (Superadmin → Payments → Payment plans) ──────────────
const routes = await appModule('routes/depositPlans.routes.js');
const adminGet = routeHandler(routes.depositPlansAdminRouter, 'get', '/settings');
const adminPatch = routeHandler(routes.depositPlansAdminRouter, 'patch', '/settings');
const pilgrimConfig = routeHandler(routes.default, 'get', '/config');
const ENC = 'a'.repeat(64);
const asAdmin = (body) => call(adminPatch, { body, superadmin: { id: 42 } });
function seedSettings(row = {}) {
  db.table('deposit_plan_settings').push({ id: 1, enabled: false, card_enabled: false, mpesa_enabled: false, ...row });
  svc.invalidatePlanSettings();
}

test('migrated: pay in bits starts OFF and is turned on from the dashboard, not by DEPOSIT_PLANS_ENABLED', async () => {
  process.env.PAYOUT_DETAILS_ENC_KEY = ENC;
  seedSettings();
  // DEPOSIT_PLANS_ENABLED=true (from setup) no longer turns it on once the switch row exists.
  await assert.rejects(svc.createOrGetPlan({ user, packageId: PKG_ID }), { code: 'PLANS_DISABLED' });
  let cfg = (await call(pilgrimConfig, { user, query: {} })).body.data;
  assert.equal(cfg.enabled, false);
  assert.deepEqual(cfg.channels, { card: false, mpesa: false });

  // Main switch first → refused: no channel is on.
  let res = await asAdmin({ enabled: true });
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'NO_CHANNEL');

  res = await asAdmin({ cardEnabled: true, mpesaEnabled: true });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  res = await asAdmin({ enabled: true });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body.data.live, { newPlans: true, card: true, mpesa: true, source: 'dashboard' });
  assert.equal(db.table('superadmin_audit_logs').length, 2);
  assert.match(db.table('superadmin_audit_logs')[1].reason, /enabled=true/);

  const plan = await newPlan();
  assert.ok(plan.id);
  cfg = (await call(pilgrimConfig, { user, query: {} })).body.data;
  assert.equal(cfg.enabled, true);

  // Card off: card deposits refused, M-Pesa still works.
  await asAdmin({ cardEnabled: false });
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: Math.ceil(plan.total_kes * 0.1), channel: 'card' }), { code: 'PROVIDER_UNAVAILABLE' });

  // Main switch off: no NEW plans, but existing plans can still pay by M-Pesa.
  await asAdmin({ enabled: false });
  cfg = (await call(pilgrimConfig, { user, query: {} })).body.data;
  assert.equal(cfg.enabled, false);
  assert.equal(cfg.depositsOpen, true);
  const { out } = await deposit(plan, Math.ceil(plan.total_kes * 0.1), 'mpesa');
  assert.equal(out.mode, 'mpesa');
});

test('dashboard refuses to switch on what the server is not configured for', async () => {
  seedSettings();
  const saved = process.env.MPESA_PASSKEY;
  delete process.env.MPESA_PASSKEY;
  delete process.env.PAYOUT_DETAILS_ENC_KEY;
  try {
    let res = await asAdmin({ mpesaEnabled: true });
    assert.equal(res.statusCode, 409);
    assert.deepEqual(res.body.missingEnv, ['MPESA_PASSKEY']);

    await asAdmin({ cardEnabled: true });
    res = await asAdmin({ enabled: true });
    assert.equal(res.statusCode, 409);
    assert.deepEqual(res.body.missingEnv, ['PAYOUT_DETAILS_ENC_KEY']);

    const view = (await call(adminGet, {})).body.data;
    assert.equal(view.migrated, true);
    assert.equal(view.readiness.encryptionKey, false);
    assert.deepEqual(view.readiness.mpesa.missing, ['MPESA_PASSKEY']);
    assert.equal(view.readiness.card.ready, true);
    assert.equal(view.urls.paystackWebhook, 'https://api.test.invalid/api/payments/paystack/webhook');
    assert.equal(view.urls.mpesaCallback, 'https://api.test.invalid/api/deposit-plans/mpesa/callback');

    assert.equal((await asAdmin({ enabled: 'yes' })).statusCode, 400);
    assert.equal((await asAdmin({})).statusCode, 400);
  } finally {
    process.env.MPESA_PASSKEY = saved;
  }
});

test('dashboard before the migration: switching is refused with a clear message', async () => {
  const res = await asAdmin({ cardEnabled: true });
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, 'MIGRATION_REQUIRED');
});

test('DEPOSIT_PLANS_ENABLED=false is an emergency stop over the dashboard', async () => {
  seedSettings({ enabled: true, card_enabled: true, mpesa_enabled: true });
  process.env.DEPOSIT_PLANS_ENABLED = 'false';
  const live = await svc.liveState();
  assert.deepEqual(live, { newPlans: false, channels: { card: false, mpesa: false }, source: 'emergency_stop' });
  await assert.rejects(svc.createOrGetPlan({ user, packageId: PKG_ID }), { code: 'PLANS_DISABLED' });
});

test('M-Pesa deposits need the M-Pesa fee bands: refused by the dashboard and at payment without them', async () => {
  seedSettings();
  db.tables.provider_tariffs.length = 0;
  tariffs.invalidateTariffCache();
  const res = await asAdmin({ mpesaEnabled: true });
  assert.equal(res.statusCode, 409);
  assert.match(res.body.missingEnv.join(' '), /M-Pesa transaction fee bands/);
  const view = (await call(adminGet, {})).body.data;
  assert.equal(view.readiness.mpesaTariff, false);

  // Before the migration (env-controlled), a missing tariff still blocks M-Pesa, never guesses a fee.
  db.tables.deposit_plan_settings.length = 0;
  svc.invalidatePlanSettings();
  const plan = await newPlan();
  await assert.rejects(svc.startDeposit({ user, planId: plan.id, amountKes: Math.ceil(plan.total_kes * 0.1), channel: 'mpesa', phone: '0712345678' }), { code: 'PROVIDER_UNAVAILABLE' });
  const cfg = (await call(pilgrimConfig, { user, query: {} })).body.data;
  assert.equal(cfg.channels.mpesa, false);
  assert.equal(cfg.channels.card, true);
});
