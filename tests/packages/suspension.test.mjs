// Package suspension: superadmin suspends with a reason → hidden + unbookable,
// agent emailed and shown a pop-up; agent edits → review notice; lift → restored.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, spies, resetAll, appModule, call, routeHandler, USER, AGENT_ID, PKG_ID, seedPackage, seedPassports,
} from '../pesapal/helpers/harness.mjs';

const superadmin = (await appModule('routes/superadmin_routes.js')).default;
const agentCtl = await appModule('controllers/packages/suspension.controller.js');
const svc = await appModule('services/packageSuspension.service.js');
const { prepareBookingCheckout } = await appModule('services/payments/bookingCheckout.js');

const suspend = routeHandler(superadmin, 'post', '/packages/:packageId/suspend');
const unsuspend = routeHandler(superadmin, 'post', '/packages/:packageId/unsuspend');
const list = routeHandler(superadmin, 'get', '/packages');
const AGENT = { id: AGENT_ID, role: 'agent' };
const REASON = 'Hotel photos show a phone number. Please remove it and re-upload clean photos.';
const pkg = () => db.table('packages').find((p) => p.id === PKG_ID);
const audits = () => db.table('superadmin_audit_logs');
const asAdmin = (handler, body = {}) => call(handler, { params: { packageId: PKG_ID }, body, superadmin: { id: 42 } });

beforeEach(() => {
  resetAll();
  seedPackage({ status: 'Active' });
  seedPassports(1);
  db.table('profiles').push({ id: AGENT_ID, first_name: 'Amina', last_name: 'Agent', email: 'agent@test.invalid', agent_number: 'AG-001' });
});

test('suspend needs a real reason', async () => {
  for (const reason of [undefined, '', '   ', 'too short']) {
    const res = await asAdmin(suspend, { reason });
    assert.equal(res.statusCode, 422, String(reason));
  }
  assert.equal(pkg().status, 'Active');
  assert.equal(spies.emails.length, 0);
});

test('suspend: status Suspended, reason stored, agent emailed, audited; booking refused', async () => {
  const res = await asAdmin(suspend, { reason: `  <b>${REASON}</b>  ` });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.data.emailed, true);
  const p = pkg();
  assert.equal(p.status, 'Suspended');
  assert.equal(p.suspended_prev_status, 'Active');
  assert.equal(p.suspension_reason, REASON, 'HTML stripped, trimmed');
  assert.equal(p.suspended_by, '42');
  assert.equal(p.suspension_seen_at, null);

  const [mail] = spies.emails;
  assert.equal(mail.to, 'agent@test.invalid');
  assert.match(mail.subject, /suspended/);
  assert.ok(mail.text.includes(REASON));
  assert.ok(mail.bodyHtml.includes('Hotel photos show a phone number'));
  assert.equal(audits().at(-1).action, 'SUSPEND_PACKAGE');

  // Every checkout path goes through this check (Paystack, M-Pesa, pay in bits).
  await assert.rejects(prepareBookingCheckout({ user: USER, packageId: PKG_ID, currency: 'KES' }), (e) => e.status >= 400);

  // Twice → refused, nothing re-sent.
  const again = await asAdmin(suspend, { reason: REASON });
  assert.equal(again.statusCode, 409);
  assert.equal(spies.emails.length, 1);

  const row = (await call(list, {})).body.data.find((r) => r.id === PKG_ID);
  assert.equal(row.suspended, true);
  assert.equal(row.suspensionReason, REASON);
  assert.equal(row.agentSawSuspension, false);
});

test('email failure does not undo the suspension (agent still sees it on login)', async () => {
  spies.emailError = new Error('SMTP down');
  const res = await asAdmin(suspend, { reason: REASON });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.data.emailed, false);
  assert.equal(pkg().status, 'Suspended');
});

test('agent: login pop-up lists the suspension until acknowledged; banner data stays', async () => {
  await asAdmin(suspend, { reason: REASON });
  let res = await call(agentCtl.getMySuspensions, { user: AGENT });
  assert.equal(res.body.data.length, 1);
  assert.deepEqual([res.body.data[0].name, res.body.data[0].reason, res.body.data[0].seen], ['Ramadan Umrah 14 Nights', REASON, false]);

  // Another agent sees nothing and cannot acknowledge it.
  assert.equal((await call(agentCtl.getMySuspensions, { user: { id: USER.id } })).body.data.length, 0);
  await call(agentCtl.acknowledgeSuspensions, { user: { id: USER.id }, body: { packageIds: [PKG_ID] } });
  assert.equal(pkg().suspension_seen_at, null);

  res = await call(agentCtl.acknowledgeSuspensions, { user: AGENT, body: { packageIds: [PKG_ID, 'not-a-uuid'] } });
  assert.equal(res.body.data.updated, 1);
  res = await call(agentCtl.getMySuspensions, { user: AGENT });
  assert.equal(res.body.data[0].seen, true, 'no pop-up again, still listed for the banner');
});

test('agent edits → ready for review in the dashboard (no email); superadmin can ask for more changes', async () => {
  await asAdmin(suspend, { reason: REASON });
  spies.emails.length = 0;

  const notMine = await call(agentCtl.reportChangesMade, { user: { id: USER.id }, params: { id: PKG_ID } });
  assert.equal(notMine.statusCode, 403);

  const res = await call(agentCtl.reportChangesMade, { user: AGENT, params: { id: PKG_ID } });
  assert.equal(res.statusCode, 200);
  assert.ok(pkg().suspension_changes_at);
  assert.equal(pkg().status, 'Suspended', 'stays suspended until a superadmin accepts');
  assert.equal(spies.emails.length, 0, 'no email: it shows in the superadmin dashboard');

  let row = (await call(list, {})).body.data.find((r) => r.id === PKG_ID);
  assert.ok(row.agentUpdatedAt, 'ready for review');

  // Not enough yet: new reason → review flag cleared, agent emailed + pop-up again.
  await call(agentCtl.acknowledgeSuspensions, { user: AGENT, body: { packageIds: [PKG_ID] } });
  const requestChanges = routeHandler(superadmin, 'post', '/packages/:packageId/request-changes');
  assert.equal((await asAdmin(requestChanges, { reason: 'short' })).statusCode, 422);
  const more = await asAdmin(requestChanges, { reason: 'Two photos still show the office phone number. Please replace them.' });
  assert.equal(more.statusCode, 200, JSON.stringify(more.body));
  assert.equal(pkg().status, 'Suspended');
  assert.equal(pkg().suspension_changes_at, null);
  assert.equal(pkg().suspension_seen_at, null);
  assert.match(pkg().suspension_reason, /Two photos/);
  assert.equal(spies.emails.length, 1);
  assert.equal(spies.emails[0].to, 'agent@test.invalid');
  assert.match(spies.emails[0].subject, /More changes needed/);
  assert.equal(audits().at(-1).action, 'PACKAGE_CHANGES_REQUESTED');
  row = (await call(list, {})).body.data.find((r) => r.id === PKG_ID);
  assert.equal(row.agentUpdatedAt, null);
  const mine = (await call(agentCtl.getMySuspensions, { user: AGENT })).body.data[0];
  assert.equal(mine.seen, false, 'pop-up shows again');
});

test('lift: previous status restored, suspension cleared, agent emailed', async () => {
  db.table('packages')[0].status = 'Scheduled';
  await asAdmin(suspend, { reason: REASON });
  spies.emails.length = 0;
  const res = await asAdmin(unsuspend);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.data.status, 'Scheduled');
  const p = pkg();
  assert.equal(p.status, 'Scheduled');
  assert.equal(p.suspension_reason, null);
  assert.equal(p.suspended_prev_status, null);
  assert.equal(spies.emails.length, 1);
  assert.match(spies.emails[0].subject, /no longer suspended/);
  assert.equal(audits().at(-1).action, 'UNSUSPEND_PACKAGE');

  assert.equal((await asAdmin(unsuspend)).statusCode, 409, 'not suspended any more');
  assert.equal((await call(agentCtl.getMySuspensions, { user: AGENT })).body.data.length, 0);
});

test('bad package ids are refused', async () => {
  const res = await call(suspend, { params: { packageId: 'abc' }, body: { reason: REASON }, superadmin: { id: 42 } });
  assert.equal(res.statusCode, 400);
  const missing = await call(suspend, { params: { packageId: '99999999-9999-4999-8999-999999999999' }, body: { reason: REASON }, superadmin: { id: 42 } });
  assert.equal(missing.statusCode, 404);
});

test('cleanReason keeps line breaks, strips tags and control characters', () => {
  assert.equal(svc.cleanReason('Line one is long enough\r\n\r\n\r\nLine <i>two</i>\u0007'), 'Line one is long enough\n\nLine two');
});
