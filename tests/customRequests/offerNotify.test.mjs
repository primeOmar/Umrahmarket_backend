// Every offer reaches the client by WhatsApp and email. One failing never
// stops the other, and a template WhatsApp refuses is not used again.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, spies, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const { listCustomRequestsForAdmin } = await appModule('services/customRequestAdmin.service.js');
const { handleStatusWebhook } = await appModule('services/whatsappService.js');
const sids = await appModule('services/whatsappTemplateSids.js');
const routes = (await appModule('routes/customRequestsAdmin.routes.js')).default;

const REQ = 'abcdef12-0000-4000-8000-000000000001';
const HX = (c) => `HX${c.repeat(32)}`;
const OLD = 'TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID';
const NEW = 'WHATSAPP_TEMPLATE_CLIENT_CUSTOM_OFFER';
const settle = () => new Promise((r) => setTimeout(r, 30));
const wa = () => db.table('whatsapp_messages');
const reply = async () => (await listCustomRequestsForAdmin()).data[0].responses[0];
const respond = async (body = { offer: { adult_price: 1200, makkah_hotel: 'Hilton' }, message: 'Call me on 0712345678 <b>now</b>' }) => {
  const res = await call(ctrl.respond, { user: { id: AGENT_ID, role: 'agent', approved: true }, params: { recipientId: 'r1' }, body });
  await settle();
  return res;
};
const resend = (id = REQ) => call(routes.stack.find((l) => l.route?.path === '/:id/offers/:recipientId/notify-client').route.stack.at(-1).handle,
  { params: { id, recipientId: 'r1' }, superadmin: { id: 'sa' }, headers: {} });

beforeEach(() => {
  resetAll(); sids._clearUnusableForTest(); sids._setRowsForTest([]);
  db.table('profiles').push(
    { id: USER.id, first_name: 'Amina', email: 'amina@example.test', phone: '+254700000001', role: 'client' },
    { id: AGENT_ID, company_name: 'Al Noor', role: 'agent', approved: true },
  );
  db.table('custom_package_requests').push({ id: REQ, client_id: USER.id, audience: 'all', details: { adults: 2, children: 1 }, status: 'open', created_at: new Date(Date.now() - 3600e3).toISOString() });
  db.table('custom_request_recipients').push({ id: 'r1', request_id: REQ, agent_id: AGENT_ID, status: 'new' });
});
afterEach(() => { delete process.env[OLD]; delete process.env[NEW]; });

test('an offer is emailed to the client in full, with contact details hidden', async () => {
  assert.equal((await respond()).statusCode, 200);
  const mail = spies.emails.find((m) => m.to === 'amina@example.test');
  assert.match(mail.subject, /Al Noor sent you an offer .* #ABCDEF/);
  for (const s of ['$1,200', '$1,140', '$3,540 for 3 travellers', 'Hilton', `/client/dashboard?tab=custom&request=${REQ}`]) assert.ok(mail.text.includes(s), s);
  assert.ok(!mail.bodyHtml.includes('0712345678') && !mail.text.includes('0712345678'));
  assert.ok((await reply()).clientEmail.at);
});

test('the new WhatsApp template is used when live, otherwise the old one', async () => {
  process.env[OLD] = HX('a');
  await respond();
  assert.equal(wa()[0].template_name, 'custom_request_reply');
  process.env[NEW] = HX('b');
  await respond();
  assert.equal(wa()[1].template_name, 'client_custom_offer');
  assert.deepEqual(wa()[1].variables, { 1: 'Amina', 2: 'ABCDEF', 3: 'Al Noor', 4: '$1,200 per adult', 5: `client/dashboard?tab=custom&request=${REQ}` });
  assert.equal((await reply()).clientWhatsapp.count, 2, 'both are matched to the offer');
});

test('an email failure is shown to admin and does not fail the offer', async () => {
  spies.emailError = new Error('SMTP down');
  assert.equal((await respond()).statusCode, 200);
  assert.equal((await reply()).clientEmail.error, 'SMTP down');
  spies.emailError = null;
});

test('declining sends no email', async () => {
  await respond({ decline: true });
  assert.equal(spies.emails.length, 0);
});

test('a template WhatsApp cannot find is reported plainly and replaced by the approved copy', async () => {
  process.env[OLD] = HX('a');
  sids._setRowsForTest([{ template_key: 'custom_request_reply', content_sid: HX('c'), approval_status: 'approved' }]);
  await respond();
  Object.assign(wa()[0], { twilio_sid: 'SM1', status: 'sent' });
  await handleStatusWebhook({ MessageSid: 'SM1', MessageStatus: 'undelivered', ErrorCode: '63027' });
  assert.match((await reply()).clientWhatsapp.error, /cannot find this template/);
  await respond();
  assert.equal(wa()[1].template_sid, HX('c'), 'the broken Render SID is skipped');
});

test('admin can send it again, and is told what went out', async () => {
  await respond();
  spies.emails.length = 0;
  const res = await resend();
  assert.equal(res.statusCode, 200);
  assert.match(res.body.message, /WhatsApp not sent: the WhatsApp template is not live\. Email sent\./);
  assert.equal(spies.emails.length, 1);
  assert.equal((await resend('other')).statusCode, 404);
});

test('a client who turned WhatsApp off still gets the email', async () => {
  process.env[OLD] = HX('a');
  db.table('profiles')[0].whatsapp_opt_in = false;
  await respond();
  assert.equal(wa().length, 0);
  assert.equal(spies.emails.length, 1);
  assert.equal((await reply()).clientWhatsapp.reason, 'opted_out');
});
