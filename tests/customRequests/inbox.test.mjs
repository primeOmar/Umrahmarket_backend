// The website bell: sending a request, replying to it and deciding on an offer
// each notify the other side.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const settle = () => new Promise((r) => setTimeout(r, 30));
const notes = (user, type) => db.table('user_notifications').filter((n) => n.user_id === user && (!type || n.type === type));
const run = async (fn, user, params, body) => { const r = await call(ctrl[fn], { user, params, body }); await settle(); return r; };
const client = { id: USER.id, role: 'client' };
const agent = { id: AGENT_ID, role: 'agent', approved: true };
const send = () => run('createRequest', client, {}, { audience: 'all', details: { adults: 2, children: 1 } });
const rcp = () => db.table('custom_request_recipients').find((r) => r.agent_id === AGENT_ID);

beforeEach(() => {
  resetAll();
  db.table('profiles').push({ id: USER.id, role: 'client', first_name: 'Amina' },
    { id: AGENT_ID, role: 'agent', approved: true, company_name: 'Al Noor 0712345678' }, { id: 'agent-9', role: 'agent', approved: true });
});

test('sending a request notifies the client and every agent', async () => {
  const { body } = await send();
  assert.match(notes(USER.id, 'custom_request_sent')[0].body, /sent to 2 agents/);
  for (const id of [AGENT_ID, 'agent-9']) {
    const [n] = notes(id);
    assert.equal(n.type, 'custom_request_new');
    assert.match(n.body, /2 adults, 1 child/);
    assert.equal(n.data.ref, body.request_id.slice(0, 6).toUpperCase());
    assert.ok(!JSON.stringify(n).includes('Amina'), 'agents never learn who sent it');
  }
});

test('a reply, an updated offer and a decision reach the other side', async () => {
  await send();
  await run('respond', agent, { recipientId: rcp().id }, { offer: { adult_price: 1200 } });
  const [first] = notes(USER.id, 'custom_offer_received');
  assert.match(first.body, /Al Noor .*sent you an offer from \$1,200 per adult/);
  assert.ok(!first.body.includes('0712345678'));
  await run('respond', agent, { recipientId: rcp().id }, { offer: { adult_price: 1100 } });
  assert.match(notes(USER.id, 'custom_offer_received')[1].title, /updated/);
  await run('decideOffer', client, { id: rcp().request_id, recipientId: rcp().id }, { decision: 'accept' });
  assert.equal(notes(AGENT_ID, 'custom_offer_accepted').length, 1);
});

test('an agent declining tells the client', async () => {
  await send();
  await run('respond', agent, { recipientId: rcp().id }, { decline: true });
  assert.equal(notes(USER.id, 'custom_offer_unavailable').length, 1);
});
