// Custom requests: every new request is emailed to the superadmins with the
// client's details, and the superadmin dashboard lists requests with the
// client, the full details and every agent reply.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, spies, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const svc = await appModule('services/customRequestAdmin.service.js');
const ctrl = await appModule('controllers/inquiries.controller.js');
const adminRoutes = (await appModule('routes/customRequestsAdmin.routes.js')).default;

const nextMonth = () => {
  const d = new Date(); d.setUTCMonth(d.getUTCMonth() + 2);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
};
const settle = () => new Promise((r) => setTimeout(r, 20));

function seed() {
  db.table('profiles').push(
    { id: USER.id, first_name: 'Amina', last_name: 'Hassan', email: USER.email, phone: '+254700000001', role: 'client' },
    { id: AGENT_ID, company_name: 'Test Travel Agency', role: 'agent', approved: true, agent_number: 'A-001' },
  );
  db.table('superadmin_credentials').push(
    { id: 'sa-1', email: 'Boss@Example.test', status: 'active' },
    { id: 'sa-2', email: 'old@example.test', status: 'disabled' },
  );
}

beforeEach(() => { resetAll(); delete process.env.SUPERADMIN_ALERT_EMAILS; });

test('a new request is emailed to every active superadmin and the personal alert list', async () => {
  seed();
  process.env.SUPERADMIN_ALERT_EMAILS = 'me@personal.test, boss@example.test, not-an-email';
  const res = await call(ctrl.createRequest, {
    user: { id: USER.id },
    body: { audience: 'all', details: { travel_month: nextMonth(), adults: 2, children: 1, route: 'makkah_madinah', nights: 10, budget: 1500, budget_currency: 'USD', notes: 'Near the Haram please' } },
  });
  assert.equal(res.statusCode, 201);
  await settle();

  const to = spies.emails.map((m) => m.to).sort();
  assert.deepEqual(to, ['boss@example.test', 'me@personal.test'], 'active superadmins + personal list, de-duplicated, disabled skipped');
  const mail = spies.emails[0];
  assert.match(mail.subject, /New custom request #[A-Z0-9]{6} from Amina Hassan/);
  for (const s of ['Test Travel Agency', 'Amina Hassan', USER.email, '+254700000001', '2 adults, 1 child', 'Makkah &amp; Madinah', 'USD 1,500 per person', 'Near the Haram please', 'All approved agents (1)']) {
    assert.ok(mail.bodyHtml.includes(s), `email shows ${s}`);
  }
  assert.match(mail.text, /Phone: \+254700000001/);
});

test('an email failure never fails the client request', async () => {
  seed();
  spies.emailError = new Error('SMTP down');
  const res = await call(ctrl.createRequest, { user: { id: USER.id }, body: { audience: 'all', details: { adults: 1 } } });
  assert.equal(res.statusCode, 201);
  await settle();
});

test('superadmin list shows the client, the details and agent replies', async () => {
  seed();
  db.table('custom_package_requests').push({ id: 'req-abcdef-1', client_id: USER.id, audience: 'selected', details: { adults: 3, nights: 7 }, status: 'open', created_at: new Date().toISOString() });
  db.table('custom_request_recipients').push({
    id: 'rcp-1', request_id: 'req-abcdef-1', agent_id: AGENT_ID, status: 'responded',
    message: 'We can do this', price: 1200, offer: { adult_price: 1200 }, responded_at: new Date().toISOString(),
  });

  const r = await svc.listCustomRequestsForAdmin({ status: 'open' });
  assert.equal(r.counts.open, 1);
  const row = r.data[0];
  assert.equal(row.ref, 'REQ-AB');
  assert.deepEqual({ name: row.client.name, email: row.client.email, phone: row.client.phone }, { name: 'Amina Hassan', email: USER.email, phone: '+254700000001' });
  assert.deepEqual(row.stats, { sentTo: 1, viewed: 1, responded: 1, declined: 0 });
  assert.equal(row.responses[0].agentName, 'Test Travel Agency');
  assert.equal(row.responses[0].price, 1200);
  assert.ok(row.detailRows.some(([k, v]) => k === 'Travellers' && v === '3 adults'));
  assert.deepEqual(row.recipients.map((x) => [x.agentName, x.status]), [['Test Travel Agency', 'responded']]);
});

test('the list names every agent a request went to, past the 1000-row page size', async () => {
  seed();
  db.table('custom_package_requests').push({ id: 'req-big', client_id: USER.id, audience: 'all', details: {}, status: 'open', created_at: new Date().toISOString() });
  for (let i = 0; i < 1203; i += 1) {
    const id = `agent-${String(i).padStart(4, '0')}`;
    db.table('profiles').push({ id, company_name: `Agency ${String(i).padStart(4, '0')}`, role: 'agent', approved: true });
    db.table('custom_request_recipients').push({ id: `rcp-${String(i).padStart(4, '0')}`, request_id: 'req-big', agent_id: id, status: i === 7 ? 'viewed' : 'new' });
  }
  const r = await svc.listCustomRequestsForAdmin({ status: 'open' });
  const row = r.data[0];
  assert.equal(row.recipients.length, 1203);
  assert.equal(row.stats.sentTo, 1203);
  assert.deepEqual([row.recipients[0].agentName, row.recipients[0].status], ['Agency 0007', 'viewed'], 'agents who opened it come first');
  assert.ok(row.recipients.every((x) => x.agentName.startsWith('Agency ')), 'every agent has a name');

  await svc.notifySuperadminsNewCustomRequest('req-big');
  const mail = spies.emails.at(-1);
  assert.match(mail.text, /Agency 0000, Agency 0001, .* and 1163 more/);
});

test('resend-alert route re-sends and says when no addresses are set up', async () => {
  seed();
  db.table('custom_package_requests').push({ id: 'req-1', client_id: USER.id, audience: 'all', details: {}, status: 'open', created_at: new Date().toISOString() });
  const handler = adminRoutes.stack.find((l) => l.route?.path === '/:id/resend-alert').route.stack.at(-1).handle;

  const ok = await call(handler, { params: { id: 'req-1' }, superadmin: { id: 'sa-1' }, headers: {} });
  assert.equal(ok.statusCode, 200);
  assert.equal(spies.emails.length, 1);

  db.table('superadmin_credentials').length = 0;
  const none = await call(handler, { params: { id: 'req-1' }, superadmin: { id: 'sa-1' }, headers: {} });
  assert.equal(none.statusCode, 502);
  assert.match(none.body.message, /SUPERADMIN_ALERT_EMAILS/);

  const missing = await call(handler, { params: { id: 'nope' }, superadmin: { id: 'sa-1' }, headers: {} });
  assert.equal(missing.statusCode, 404);
});
