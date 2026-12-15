// Agent-submitted payout details (bank / M-Pesa) and superadmin review.
// Agents write only their own row, numbers are encrypted at rest and masked on
// the way out, and nothing reaches agency_payout_accounts until approval.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { db, resetAll, appModule, call, routeHandler, paystack, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const KEY = crypto.randomBytes(32).toString('hex');
process.env.PAYOUT_DETAILS_ENC_KEY = KEY;
process.env.PAYSTACK_SECRET_KEY = 'sk_test_fake';

const fieldCrypto = await appModule('utils/fieldCrypto.js');
const svc = await appModule('services/payments/agentPayoutDetails.service.js');
const routes = await appModule('routes/agentPayoutDetails.routes.js');
const agentRouter = routes.default;
const adminRouter = routes.payoutDetailsAdminRouter;

const getMine = routeHandler(agentRouter, 'get', '/');
const putBank = routeHandler(agentRouter, 'put', '/bank');
const putMpesa = routeHandler(agentRouter, 'put', '/mpesa');
const adminGetAgent = routeHandler(adminRouter, 'get', '/agent/:agentId');
const adminList = routeHandler(adminRouter, 'get', '/');
const approve = routeHandler(adminRouter, 'post', '/:id/approve');
const reject = routeHandler(adminRouter, 'post', '/:id/reject');

const agent = { id: AGENT_ID, role: 'agent', userType: 'agent' };
const asAgent = (handler, body) => call(handler, { user: agent, body });
const asAdmin = (handler, req) => call(handler, { superadmin: { id: 7 }, ...req });

const BANK = { bankCode: '68', accountName: 'Al Noor Travel Ltd', accountNumber: '0123 4567 8901', currency: 'KES' };
const PAYBILL = { channel: 'PAYBILL', number: '522522', accountRef: 'ALNOOR01' };

const rows = () => db.table('agent_payout_details');
const live = () => db.table('agency_payout_accounts');
const audits = () => db.table('superadmin_audit_logs').filter((a) => a.resource_type === 'agent_payout_details');

beforeEach(() => {
  resetAll();
  process.env.PAYOUT_DETAILS_ENC_KEY = KEY;
  db.unique.agent_payout_details = [];
  db.table('profiles').push({ id: AGENT_ID, role: 'agent', company_name: 'Al Noor Travel', email: 'agency@test.invalid', first_name: 'A', last_name: 'N' });
});

// ── crypto ──────────────────────────────────────────────────────────────────
test('fieldCrypto: round-trips, uses a fresh IV, detects tampering', () => {
  const a = fieldCrypto.encryptField('012345678901');
  const b = fieldCrypto.encryptField('012345678901');
  assert.notEqual(a, b);
  assert.ok(!a.includes('012345678901'));
  assert.equal(fieldCrypto.decryptField(a), '012345678901');
  const parts = a.split(':');
  const ct = Buffer.from(parts[3], 'base64'); ct[0] ^= 1; parts[3] = ct.toString('base64');
  assert.throws(() => fieldCrypto.decryptField(parts.join(':')));
});

test('fieldCrypto: fails closed with no key (no random fallback)', () => {
  delete process.env.PAYOUT_DETAILS_ENC_KEY;
  assert.throws(() => fieldCrypto.encryptField('x'), { name: 'FieldCryptoUnavailableError' });
  process.env.PAYOUT_DETAILS_ENC_KEY = 'short';
  assert.equal(fieldCrypto.fieldCryptoReady(), false);
});

test('normaliseKenyanPhone accepts local and international forms only', () => {
  for (const v of ['0712345678', '0712 345 678', '+254712345678', '254712345678', '712345678', '0112345678']) {
    assert.match(svc.normaliseKenyanPhone(v), /^254[17]\d{8}$/, v);
  }
  for (const v of ['0812345678', '25471234567', '12345', '', null, '+1 202 555 0100']) {
    assert.equal(svc.normaliseKenyanPhone(v), null, String(v));
  }
});

// ── role gate ───────────────────────────────────────────────────────────────
test('requireAgent: clients and anonymous callers are refused', async () => {
  let passed = false;
  const res1 = await call((req, res) => routes.requireAgent(req, res, () => { passed = true; }), { user: { id: 'c1', role: 'client' } });
  assert.equal(res1.statusCode, 403);
  const res2 = await call((req, res) => routes.requireAgent(req, res, () => { passed = true; }), {});
  assert.equal(res2.statusCode, 401);
  assert.equal(passed, false);
});

// ── agent submits ───────────────────────────────────────────────────────────
test('bank: validation errors come back per field, nothing stored', async () => {
  const res = await asAgent(putBank, { bankCode: '', accountName: 'x', accountNumber: '12ab', currency: 'EUR' });
  assert.equal(res.statusCode, 422);
  assert.deepEqual(Object.keys(res.body.fields).sort(), ['accountName', 'accountNumber', 'bankCode', 'currency']);
  assert.equal(rows().length, 0);
});

test('bank: a bank outside the settlement list is refused', async () => {
  const res = await asAgent(putBank, { ...BANK, bankCode: '999' });
  assert.equal(res.statusCode, 422);
  assert.ok(res.body.fields.bankCode);
  assert.equal(rows().length, 0);
});

test('bank: saved encrypted, pending, masked in the response, live account untouched', async () => {
  const res = await asAgent(putBank, { ...BANK, bankName: 'Spoofed Bank', status: 'approved', agent_id: 'someone-else' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.changed, true);
  assert.equal(res.body.data.accountNumber, '•••• 8901');
  assert.equal(res.body.data.bankName, 'Test Bank Kenya'); // from the provider list, not the client
  const [row] = rows();
  assert.equal(row.agent_id, AGENT_ID);
  assert.equal(row.status, 'pending');
  assert.ok(!JSON.stringify(row).includes('012345678901'));
  assert.equal(fieldCrypto.decryptField(row.account_number_enc), '012345678901');
  assert.equal(live().length, 0);
});

test('GET mine never contains a full number', async () => {
  await asAgent(putBank, BANK);
  await asAgent(putMpesa, { channel: 'PHONE', number: '0712345678' });
  const res = await call(getMine, { user: agent });
  const json = JSON.stringify(res.body);
  assert.ok(!json.includes('012345678901'));
  assert.ok(!json.includes('254712345678'));
  assert.equal(res.body.data.hasAny, true);
  assert.equal(res.body.data.hasApproved, false);
  assert.equal(res.body.data.mpesa.number, '•••• 5678');
});

test('mpesa: Paybill needs an account ref; Till does not', async () => {
  const bad = await asAgent(putMpesa, { channel: 'PAYBILL', number: '522522' });
  assert.equal(bad.statusCode, 422);
  assert.ok(bad.body.fields.accountRef);
  const ok = await asAgent(putMpesa, { channel: 'TILL', number: '123456', accountRef: 'ignored' });
  assert.equal(ok.statusCode, 200);
  assert.equal(rows()[0].mpesa_account_ref_enc, null);
});

test('no encryption key: 503, nothing stored', async () => {
  delete process.env.PAYOUT_DETAILS_ENC_KEY;
  const res = await asAgent(putMpesa, PAYBILL);
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, 'CRYPTO_UNAVAILABLE');
  assert.equal(rows().length, 0);
});

// ── superadmin review ───────────────────────────────────────────────────────
async function submitAndLoad(handler, body) {
  await asAgent(handler, body);
  const view = await asAdmin(adminGetAgent, { params: { agentId: AGENT_ID } });
  return view.body.data;
}

test('admin view: full numbers decrypted and the read is audited', async () => {
  const data = await submitAndLoad(putMpesa, PAYBILL);
  assert.equal(data.mpesa.number, '522522');
  assert.equal(data.mpesa.accountRef, 'ALNOOR01');
  assert.equal(data.agentName, 'Al Noor Travel');
  assert.equal(audits().at(-1).action, 'PAYOUT_DETAILS_VIEWED');
  const list = await asAdmin(adminList, { query: { status: 'pending' } });
  assert.ok(!JSON.stringify(list.body).includes('522522')); // queue stays masked
});

test('approve M-Pesa: becomes the verified Safaricom payout account', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  const res = await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });
  assert.equal(res.statusCode, 200);
  const [acct] = live();
  assert.equal(acct.provider, 'safaricom');
  assert.equal(acct.mpesa_channel, 'PAYBILL');
  assert.equal(acct.mpesa_number, '522522');
  assert.equal(acct.mpesa_account_ref, 'ALNOOR01');
  assert.ok(acct.verified_at);
  assert.equal(acct.verified_by, '7');
  assert.equal(rows()[0].status, 'approved');
  assert.equal(audits().at(-1).action, 'PAYOUT_DETAILS_APPROVED');
});

test('approve bank: creates a Paystack subaccount with the decrypted number', async () => {
  const { bank } = await submitAndLoad(putBank, BANK);
  const res = await asAdmin(approve, { params: { id: bank.id }, body: { expectedUpdatedAt: bank.updatedAt } });
  assert.equal(res.statusCode, 200);
  const sub = paystack.calls.find((c) => c.method === 'POST' && c.url.endsWith('/subaccount'));
  assert.equal(sub.body.account_number, '012345678901');
  assert.equal(sub.body.settlement_bank, '68');
  assert.equal(sub.body.business_name, 'Al Noor Travel');
  const [acct] = live();
  assert.equal(acct.provider, 'paystack');
  assert.equal(acct.paystack_subaccount_code, 'ACCT_test_new');
  assert.equal(acct.settlement_currency, 'KES');
});

test('approve is bound to the version reviewed: a later agent edit → 409, nothing goes live', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  await new Promise((r) => setTimeout(r, 5));
  await asAgent(putMpesa, { channel: 'PAYBILL', number: '400200', accountRef: 'ATTACKER' });
  const res = await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'STALE');
  assert.equal(live().length, 0);
});

test('editing approved details goes back to review; the approved account keeps paying', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });

  const same = await asAgent(putMpesa, PAYBILL);
  assert.equal(same.body.changed, false);
  assert.equal(rows()[0].status, 'approved');

  const changed = await asAgent(putMpesa, { channel: 'PHONE', number: '0799999999' });
  assert.equal(changed.body.changed, true);
  assert.equal(rows()[0].status, 'pending');
  assert.equal(live()[0].mpesa_number, '522522'); // untouched until re-approved
});

test('reject needs a reason; the agent sees it and can resubmit', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  const noReason = await asAdmin(reject, { params: { id: mpesa.id }, body: { reason: '', expectedUpdatedAt: mpesa.updatedAt } });
  assert.equal(noReason.statusCode, 422);
  const res = await asAdmin(reject, { params: { id: mpesa.id }, body: { reason: 'Paybill is registered to another business', expectedUpdatedAt: mpesa.updatedAt } });
  assert.equal(res.statusCode, 200);
  const mine = await call(getMine, { user: agent });
  assert.equal(mine.body.data.mpesa.status, 'rejected');
  assert.equal(mine.body.data.mpesa.rejectionReason, 'Paybill is registered to another business');
  const again = await asAgent(putMpesa, PAYBILL);
  assert.equal(again.body.changed, true);
  assert.equal(rows()[0].status, 'pending');
  assert.equal(live().length, 0);
});

test('approving twice is refused', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });
  const res = await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'NOT_PENDING');
});

test('admin endpoints reject malformed ids', async () => {
  const res = await asAdmin(approve, { params: { id: "1' or 1=1" }, body: {} });
  assert.equal(res.statusCode, 400);
});

// ── Paystack subaccount health / resync (test → live key, failed attempts) ──
const ps = await appModule('controllers/paystack.controller.js');
const approveBank = async () => {
  await asAgent(putBank, BANK);
  const row = rows().find((r) => r.method === 'bank');
  return asAdmin(approve, { params: { id: row.id }, body: { expectedUpdatedAt: row.updated_at } });
};

test('approve bank: a stored code unknown to the current key is replaced by a new subaccount', async () => {
  live().push({ id: 'old', agent_id: AGENT_ID, provider: 'paystack', paystack_subaccount_code: 'ACCT_from_test_mode', settlement_currency: 'KES', verified_at: '2026-12-01T00:00:00Z' });
  const res = await approveBank();
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.ok(paystack.calls.some((c) => c.method === 'POST' && c.url.endsWith('/subaccount')));
  assert.equal(live().find((a) => a.provider === 'paystack').paystack_subaccount_code, 'ACCT_test_new');
});

test('approve bank: Paystack\'s refusal reaches the superadmin and is stored on the submission', async () => {
  paystack.verifyError = null;
  await asAgent(putBank, BANK);
  const row = rows().find((r) => r.method === 'bank');
  const realPost = paystack.calls.push.bind(paystack.calls);
  paystack.calls.push = (c) => {
    realPost(c);
    if (c.method === 'POST' && c.url.endsWith('/subaccount')) {
      const e = new Error('Request failed'); e.response = { status: 400, data: { status: false, message: 'Account number is invalid' } }; throw e;
    }
    return 0;
  };
  try {
    const res = await asAdmin(approve, { params: { id: row.id }, body: { expectedUpdatedAt: row.updated_at } });
    assert.equal(res.statusCode, 502);
    assert.match(res.body.message, /Account number is invalid/);
    assert.equal(rows().find((r) => r.method === 'bank').status, 'pending');
    assert.match(rows().find((r) => r.method === 'bank').provider_error, /Account number is invalid/);
  } finally { paystack.calls.push = realPost; }
});

test('subaccount list: reports key mode, Paystack status and approved banks without a subaccount', async () => {
  await approveBank();
  // A second agency approved earlier whose live row is gone (e.g. never saved).
  live().length = 0;
  let res = await call(ps.adminListSubaccounts, { superadmin: { id: 7 }, query: {} });
  assert.equal(res.body.mode, 'test');
  assert.equal(res.body.approvedWithoutSubaccount.length, 1);
  assert.equal(res.body.approvedWithoutSubaccount[0].agentId, AGENT_ID);

  live().push({ id: 'x', agent_id: AGENT_ID, provider: 'paystack', paystack_subaccount_code: 'ACCT_gone', settlement_currency: 'KES', verified_at: '2026-12-01T00:00:00Z' });
  res = await call(ps.adminListSubaccounts, { superadmin: { id: 7 }, query: { check: '1' } });
  assert.equal(res.body.checked, true);
  assert.equal(res.body.data[0].paystackStatus, 'missing');
  assert.equal(res.body.approvedWithoutSubaccount.length, 0);
});

test('resync: creates the subaccount from approved bank details; refuses unapproved ones', async () => {
  let res = await call(ps.adminResyncSubaccount, { superadmin: { id: 7 }, body: { agentId: AGENT_ID, currency: 'KES' } });
  assert.equal(res.statusCode, 409);
  assert.match(res.body.message, /no approved bank details/);

  await approveBank();
  live().length = 0;
  res = await call(ps.adminResyncSubaccount, { superadmin: { id: 7 }, body: { agentId: AGENT_ID, currency: 'KES' } });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.match(res.body.message, /Created Paystack subaccount ACCT_test_new \(test mode\)/);
  assert.equal(live()[0].paystack_subaccount_code, 'ACCT_test_new');

  res = await call(ps.adminResyncSubaccount, { superadmin: { id: 7 }, body: { agentId: AGENT_ID, currency: 'USD' } });
  assert.equal(res.statusCode, 409);
});

// ── Disapprove approved details / approve rejected ones ─────────────────────
const revoke = routeHandler(adminRouter, 'post', '/:id/revoke');
const bankRow = () => rows().find((r) => r.method === 'bank');

test('disapprove bank: unlinks and deactivates the Paystack subaccount; agent sees the reason', async () => {
  await approveBank();
  assert.equal(live().filter((a) => a.provider === 'paystack').length, 1);
  const before = bankRow();
  assert.equal((await asAdmin(revoke, { params: { id: before.id }, body: { reason: 'no', expectedUpdatedAt: before.updated_at } })).statusCode, 422);

  const res = await asAdmin(revoke, { params: { id: before.id }, body: { reason: 'Account name does not match', expectedUpdatedAt: before.updated_at } });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(bankRow().status, 'rejected');
  assert.equal(bankRow().rejection_reason, 'Account name does not match');
  assert.equal(live().filter((a) => a.provider === 'paystack').length, 0);
  const deact = paystack.calls.find((c) => c.method === 'PUT' && c.body?.active === false);
  assert.ok(deact, 'subaccount deactivated in Paystack');
  const mine = await asAgent(getMine);
  assert.equal(mine.body.data.bank.status, 'rejected');
  assert.equal(mine.body.data.bank.rejectionReason, 'Account name does not match');
});

test('disapproved bank details can be approved again → Paystack subaccount back', async () => {
  await approveBank();
  let r = bankRow();
  await asAdmin(revoke, { params: { id: r.id }, body: { reason: 'Checking the account', expectedUpdatedAt: r.updated_at } });
  r = bankRow();
  const res = await asAdmin(approve, { params: { id: r.id }, body: { expectedUpdatedAt: r.updated_at } });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(bankRow().status, 'approved');
  assert.equal(bankRow().rejection_reason, null);
  assert.equal(live().filter((a) => a.provider === 'paystack').length, 1);
});

test('disapprove M-Pesa removes the Daraja destination; only approved details can be disapproved', async () => {
  const { mpesa } = await submitAndLoad(putMpesa, PAYBILL);
  assert.equal((await asAdmin(revoke, { params: { id: mpesa.id }, body: { reason: 'Not approved yet', expectedUpdatedAt: mpesa.updatedAt } })).statusCode, 409);
  await asAdmin(approve, { params: { id: mpesa.id }, body: { expectedUpdatedAt: mpesa.updatedAt } });
  const r = rows().find((x) => x.method === 'mpesa');
  const res = await asAdmin(revoke, { params: { id: r.id }, body: { reason: 'Wrong paybill', expectedUpdatedAt: r.updated_at } });
  assert.equal(res.statusCode, 200);
  assert.equal(live().filter((a) => a.provider === 'safaricom').length, 0);
});
