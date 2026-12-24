// Superadmins see each full offer, whether the client has viewed it, and what
// happened to the WhatsApp that told the client about it.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const { listCustomRequestsForAdmin } = await appModule('services/customRequestAdmin.service.js');

const AGENT_2 = '11111111-2222-4333-8444-666666666666';
const REQ = 'abcdef12-0000-4000-8000-000000000001';
const ago = (min) => new Date(Date.now() - min * 60_000).toISOString();
const rcp = (id = 'r1') => db.table('custom_request_recipients').find((r) => r.id === id);
const openPage = () => call(ctrl.listMyRequests, { user: { id: USER.id } });
const reply = async (id = 'r1') => (await listCustomRequestsForAdmin()).data[0].responses.find((x) => x.id === id);
const whatsapp = (agent, extra = {}) => db.table('whatsapp_messages').push({
  id: `m${db.table('whatsapp_messages').length}`, template_name: 'custom_request_reply', recipient_profile_id: USER.id,
  variables: { 1: 'ABCDEF', 2: `${agent} sent an offer from $1,200 per adult. Log in` }, status: 'read', created_at: ago(9), ...extra,
});

beforeEach(() => {
  resetAll();
  db.table('profiles').push(
    { id: USER.id, first_name: 'Amina', phone: '+254700000001', role: 'client' },
    { id: AGENT_ID, company_name: 'Al Noor', role: 'agent', approved: true },
    { id: AGENT_2, company_name: 'Al Noor Travel', role: 'agent', approved: true },
  );
  db.table('packages').push({ id: 'p1', name: '10 Days Umrah', created_by: AGENT_ID });
  db.table('custom_package_requests').push({ id: REQ, client_id: USER.id, audience: 'selected', details: { adults: 1 }, status: 'open', created_at: ago(60) });
  db.table('custom_request_recipients').push(
    { id: 'r1', request_id: REQ, agent_id: AGENT_ID, status: 'responded', price: 1200, message: 'Near the Haram', package_id: 'p1', offer: { adult_price: 1200, makkah_hotel: 'Hilton' }, responded_at: ago(10) },
    { id: 'r2', request_id: REQ, agent_id: AGENT_2, status: 'new' },
  );
});

test('the full offer is listed, with the linked package by name', async () => {
  const x = await reply();
  assert.deepEqual([x.price, x.message, x.offer.makkah_hotel, x.packageName], [1200, 'Near the Haram', 'Hilton', '10 Days Umrah']);
});

test('child and infant prices are saved, free is kept, and blank is filled in', async () => {
  const send = (offer) => call(ctrl.respond, { user: { id: AGENT_ID, role: 'agent', approved: true }, params: { recipientId: 'r1' }, body: { offer } });
  await send({ adult_price: '1000', child_price: '950', infant_price: '0' });
  assert.deepEqual([rcp().offer.adult_price, rcp().offer.child_price, rcp().offer.infant_price], [1000, 950, 0]);
  await send({ adult_price: '1000', child_price: '', infant_price: '-5' });
  assert.deepEqual([rcp().offer.child_price, rcp().offer.infant_price], [950, 450]);
});

test('an offer is not viewed until the client opens their requests', async () => {
  assert.equal((await reply()).clientView.state, 'not_viewed');
  await openPage();
  const v = (await reply()).clientView;
  assert.equal(v.state, 'viewed');
  assert.ok(v.at);
  assert.ok(!rcp('r2').client_viewed_at, 'only offers are marked');
});

test('an offer updated after the client looked shows as an earlier view', async () => {
  await openPage();
  rcp().client_viewed_at = ago(5);
  const res = await call(ctrl.respond, { user: { id: AGENT_ID, role: 'agent', approved: true }, params: { recipientId: 'r1' }, body: { offer: { adult_price: 1100 } } });
  assert.equal(res.statusCode, 200);
  assert.equal((await reply()).clientView.state, 'earlier');
  await openPage();
  assert.equal((await reply()).clientView.state, 'viewed');
});

test('a decided offer counts as viewed', async () => {
  Object.assign(rcp(), { client_decision: 'declined', decided_at: ago(2) });
  const v = (await reply()).clientView;
  assert.deepEqual([v.state, v.at], ['viewed', rcp().decided_at]);
});

test('without the new column everything still loads and views are unknown', async () => {
  const from = db.client?.from ? db.client : db;
  const original = from.from;
  from.from = function patched(name) {
    const q = original.call(this, name);
    if (name !== 'custom_request_recipients') return q;
    const run = q.execute.bind(q);
    q.execute = () => (JSON.stringify([q.cols, q.payload ?? null]).includes('client_viewed_at')
      ? { data: null, error: { code: '42703', message: 'column does not exist' } } : run());
    return q;
  };
  try {
    assert.equal((await openPage()).statusCode, 200);
    assert.equal((await reply()).clientView.state, 'unknown');
  } finally { from.from = original; }
});

test('the client WhatsApp is matched to the right agent and request', async () => {
  whatsapp('Al Noor Travel', { status: 'failed' });
  whatsapp('Al Noor', { variables: { 1: 'OTHER1', 2: 'Al Noor sent an offer' } });
  assert.equal((await reply()).clientWhatsapp.status, 'none');
  whatsapp('Al Noor');
  const w = (await reply()).clientWhatsapp;
  assert.deepEqual([w.status, w.count], ['read', 1]);
});

test('when no WhatsApp went out, the reason is given', async () => {
  assert.equal((await reply()).clientWhatsapp.reason, 'template');
  process.env.TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID = `HX${'a'.repeat(32)}`;
  try { assert.equal((await reply()).clientWhatsapp.reason, 'not_sent'); }
  finally { delete process.env.TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID; }
  db.table('profiles')[0].phone = null;
  assert.equal((await reply()).clientWhatsapp.reason, 'no_phone');
  db.selectErrors.whatsapp_messages = { message: 'timeout' };
  assert.equal((await reply()).clientWhatsapp.reason, 'unknown');
});
