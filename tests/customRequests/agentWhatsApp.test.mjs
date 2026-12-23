// Custom requests → agents on WhatsApp: the automatic message carries the
// reference and a link that opens that request; superadmins can send it again
// to one agent and see who got it.
import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { db, resetAll, appModule, call } from '../pesapal/helpers/harness.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const sent = [];
mock.module(pathToFileURL(path.join(ROOT, 'services/whatsappService.js')).href, {
  namedExports: {
    sendWhatsAppTemplate: async ({ to, templateName, variables, meta }) => {
      sent.push({ to, templateName, variables });
      db.table('whatsapp_messages').push({ template_name: templateName, recipient_profile_id: meta?.recipientId, status: 'sent', created_at: new Date().toISOString() });
      return { ok: true };
    },
    toE164Kenya: (p) => p,
    getWhatsAppConfigStatus: () => ({ ready: true, problems: [] }),
    sendWhatsAppBroadcast: async () => ({ sentCount: 0, failedCount: 0, failed: [] }),
  },
});

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const auto = await appModule('services/whatsappAutoNotify.service.js');
const svc = await appModule('services/customRequestAdmin.service.js');
const routes = (await appModule('routes/customRequestsAdmin.routes.js')).default;
const sendRoute = routes.stack.find((l) => l.route?.path === '/:id/agents/:recipientId/whatsapp').route.stack.at(-1).handle;

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const A1 = 'a0000000-0000-4000-8000-000000000001';
const A2 = 'a0000000-0000-4000-8000-000000000002';
const CLIENT = 'c0000000-0000-4000-8000-000000000001';
const REQ = 'abc123ef-0000-4000-8000-000000000001';
const DETAILS = { adults: 2, travel_month: '2027-03', nights: 10 };

beforeEach(() => {
  resetAll(); sent.length = 0;
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  db.table('profiles').push(
    { id: A1, role: 'agent', company_name: 'Safa Travel', phone: '+254712000001', email: 'safa@test.invalid', agent_number: 'UMRH1' },
    { id: A2, role: 'agent', first_name: 'Hassan', phone: null, email: 'hassan@test.invalid' },
    { id: CLIENT, role: 'client', first_name: 'Amina', email: 'amina@test.invalid' },
  );
  db.table('custom_package_requests').push({ id: REQ, client_id: CLIENT, audience: 'all', details: DETAILS, status: 'open', created_at: new Date(Date.now() - 60_000).toISOString() });
  db.table('custom_request_recipients').push(
    { id: 'r1', request_id: REQ, agent_id: A1, status: 'new' },
    { id: 'r2', request_id: REQ, agent_id: A2, status: 'new' },
  );
});

test('the new template follows WhatsApp rules', () => {
  assert.deepEqual(catalog.lintTemplate(catalog.TEMPLATE_BY_KEY.get('agent_custom_request')), []);
});

test('automatic message: reference, summary and a link to that request', async () => {
  process.env.WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST = HX(1);
  process.env.WHATSAPP_TEMPLATE_AGENT_NEW_REQUEST = HX(2);
  await auto.notifyNewCustomRequest([A1, A2], DETAILS, REQ);
  assert.equal(sent.length, 1, 'agent without a phone is skipped');
  assert.equal(sent[0].templateName, 'agent_custom_request');
  assert.deepEqual(sent[0].variables, { 1: 'Safa Travel', 2: 'ABC123', 3: '2 adults, March 2027, 10 nights', 4: 'agent/dashboard?tab=custom&request=ABC123' });
});

test('falls back to the older template until the new one is live', async () => {
  process.env.WHATSAPP_TEMPLATE_AGENT_NEW_REQUEST = HX(2);
  await auto.notifyNewCustomRequest([A1], DETAILS, REQ);
  assert.equal(sent[0].templateName, 'agent_new_request');
});

test('superadmin sends one agent the request, at most once per 6 hours', async () => {
  process.env.WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST = HX(1);
  const req = (recipientId) => ({ params: { id: REQ, recipientId }, superadmin: { id: 'sa' }, headers: {} });

  const ok = await call(sendRoute, req('r1'));
  assert.equal(ok.statusCode, 200);
  assert.equal(sent.length, 1);

  const again = await call(sendRoute, req('r1'));
  assert.equal(again.statusCode, 429);

  const noPhone = await call(sendRoute, req('r2'));
  assert.equal(noPhone.statusCode, 409);
  assert.equal(noPhone.body.code, 'no_phone');

  const wrong = await call(sendRoute, { ...req('r1'), params: { id: 'other-req', recipientId: 'r1' } });
  assert.equal(wrong.statusCode, 404);
});

test('without a live template the superadmin is told to chat directly', async () => {
  const r = await call(sendRoute, { params: { id: REQ, recipientId: 'r1' }, superadmin: { id: 'sa' }, headers: {} });
  assert.equal(r.statusCode, 409);
  assert.equal(r.body.code, 'template');
});

test('the list shows each agent\'s contact details and whether the WhatsApp went out', async () => {
  process.env.WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST = HX(1);
  await auto.notifyNewCustomRequest([A1, A2], DETAILS, REQ);
  const { data } = await svc.listCustomRequestsForAdmin({ status: 'open' });
  const byName = Object.fromEntries(data[0].recipients.map((x) => [x.agentName, x]));
  assert.equal(byName['Safa Travel'].agentPhone, '+254712000001');
  assert.equal(byName['Safa Travel'].agentEmail, 'safa@test.invalid');
  assert.equal(byName['Safa Travel'].whatsapp.status, 'sent');
  assert.equal(byName.Hassan.whatsapp, null);
});
