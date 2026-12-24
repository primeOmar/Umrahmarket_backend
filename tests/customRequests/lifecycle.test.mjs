// One open custom request per client. Agents see it until the client accepts
// an offer or books any package; until then the client can only edit it.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const { listCustomRequestsForAdmin } = await appModule('services/customRequestAdmin.service.js');

const AGENT_2 = '11111111-2222-4333-8444-666666666666';
const agent = (id, approved = true) => ({ user: { id, role: 'agent', approved } });
const client = (extra = {}) => ({ user: { id: USER.id }, ...extra });
const ago = (min) => new Date(Date.now() - min * 60_000).toISOString();
const requests = () => db.table('custom_package_requests');
const rcp = (agentId = AGENT_ID) => db.table('custom_request_recipients').find((r) => r.agent_id === agentId);

const create = (body = {}) => call(ctrl.createRequest, client({ body: { audience: 'all', details: { adults: 2, nights: 10 }, ...body } }));
const edit = (id, body) => call(ctrl.updateRequest, client({ params: { id }, body }));
const inbox = async (id = AGENT_ID, approved = true) => (await call(ctrl.listIncoming, agent(id, approved))).body;
const unread = async (id = AGENT_ID) => (await call(ctrl.unreadCount, agent(id))).body.unread;
const offer = (agentId = AGENT_ID) => call(ctrl.respond, { ...agent(agentId), params: { recipientId: rcp(agentId).id }, body: { offer: { adult_price: 1200 } } });
const decide = (agentId, decision) => call(ctrl.decideOffer, client({ params: { id: requests()[0].id, recipientId: rcp(agentId).id }, body: { decision } }));

/** A request sent an hour ago, so bookings and edits are clearly later. */
async function sent(body) {
  const res = await create(body);
  assert.equal(res.statusCode, 201);
  requests()[0].created_at = ago(60);
  return res.body.request_id;
}

beforeEach(() => {
  resetAll();
  db.table('profiles').push(
    { id: USER.id, first_name: 'Amina', role: 'client' },
    { id: AGENT_ID, company_name: 'Safa Travel', role: 'agent', approved: true },
    { id: AGENT_2, company_name: 'Marwa Travel', role: 'agent', approved: true },
  );
});

test('agents see a request as soon as it is sent, and the badge agrees with the list', async () => {
  await sent();
  const box = await inbox();
  assert.equal(box.requests.length, 1);
  assert.equal(box.requests[0].request_status, 'open');
  assert.equal(box.unread, 1);
  assert.equal(await unread(), 1);
  assert.ok(!JSON.stringify(box).includes(USER.id), 'the client stays anonymous');
});

test('a second request is refused and points to the open one', async () => {
  const id = await sent();
  const res = await create();
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.code, 'ACTIVE_REQUEST');
  assert.equal(res.body.request_id, id);
  assert.equal(requests().length, 1);
});

test('two requests sent at the same moment leave exactly one', async () => {
  const codes = (await Promise.all([create(), create()])).map((r) => r.statusCode).sort();
  assert.deepEqual(codes, [201, 409]);
  assert.equal(requests().length, 1);
  assert.equal(db.table('custom_request_recipients').length, 2);
});

test('an old request is not pushed out of the list by newer finished ones', async () => {
  await sent();
  for (let i = 0; i < 150; i += 1) {
    requests().push({ id: `done-${i}`, client_id: `c-${i}`, audience: 'all', details: {}, status: 'closed', created_at: ago(1) });
    db.table('custom_request_recipients').push({ id: `r-${i}`, request_id: `done-${i}`, agent_id: AGENT_ID, status: 'new', created_at: ago(1) });
  }
  const box = await inbox();
  assert.equal(box.requests.length, 1);
  assert.equal(await unread(), 1, 'finished requests are not counted');
});

test('an agent approved later gets open "all agents" requests; an unapproved one is told why not', async () => {
  await sent();
  const late = '11111111-2222-4333-8444-777777777777';
  const before = await inbox(late, false);
  assert.deepEqual([before.approved, before.requests.length], [false, 0]);
  assert.equal(await unread(late), 1, 'the badge finds it too');
  assert.equal((await inbox(late)).requests.length, 1);
});

test('requests sent to chosen agents stay with those agents', async () => {
  await sent({ audience: 'selected', agent_ids: [AGENT_ID] });
  assert.equal((await inbox()).requests.length, 1);
  assert.equal((await inbox(AGENT_2)).requests.length, 0);
});

test('accepting an offer removes it for other agents; the chosen agent keeps it', async () => {
  await sent();
  await offer(AGENT_ID); await offer(AGENT_2);
  assert.equal((await decide(AGENT_ID, 'accept')).statusCode, 200);
  assert.equal((await inbox(AGENT_ID)).requests[0].client_decision, 'accepted');
  assert.equal((await inbox(AGENT_2)).requests.length, 0);
  assert.equal((await decide(AGENT_2, 'accept')).statusCode, 409);
  assert.equal((await create()).statusCode, 201, 'a new request is possible afterwards');
});

test('declining an offer keeps the request open', async () => {
  await sent();
  await offer();
  await decide(AGENT_ID, 'decline');
  assert.equal((await inbox()).requests.length, 1);
  assert.equal((await inbox(AGENT_2)).requests.length, 1);
});

test('booking any package closes the request everywhere', async () => {
  await sent();
  db.table('bookings').push({ id: 'b1', user_id: USER.id, status: 'confirmed', created_at: ago(5) });
  assert.equal((await offer()).statusCode, 409, 'no offers on a finished request');
  assert.equal((await inbox()).requests.length, 0);
  assert.equal(await unread(), 0);
  assert.equal(requests()[0].status, 'closed');
  assert.equal((await listCustomRequestsForAdmin({ status: 'open' })).counts.closed, 1);
  assert.equal((await create()).statusCode, 201);
});

test('earlier, unconfirmed and other people\'s bookings do not close it', async () => {
  await sent();
  db.table('bookings').push(
    { id: 'b1', user_id: USER.id, status: 'confirmed', created_at: ago(600) },
    { id: 'b2', user_id: USER.id, status: 'cancelled', created_at: ago(5) },
    { id: 'b3', user_id: 'someone-else', status: 'confirmed', created_at: ago(5) },
  );
  assert.equal((await inbox()).requests.length, 1);
});

test('a failed booking check never hides a request', async () => {
  await sent();
  db.selectErrors.bookings = { message: 'timeout' };
  assert.equal((await inbox()).requests.length, 1);
});

test('the client cannot close a request', async () => {
  const id = await sent();
  assert.equal((await call(ctrl.closeRequest, client({ params: { id } }))).statusCode, 409);
  assert.equal(requests()[0].status, 'open');
});

test('an edit reaches agents as new and keeps offers that are waiting', async () => {
  const id = await sent();
  await offer(AGENT_ID);
  await call(ctrl.markViewed, { ...agent(AGENT_2), params: { recipientId: rcp(AGENT_2).id } });
  assert.equal(await unread(AGENT_2), 0);

  const res = await edit(id, { details: { adults: 4, nights: 10 } });
  assert.deepEqual([res.statusCode, res.body.changed], [200, true]);
  const second = await inbox(AGENT_2);
  assert.equal(second.requests[0].details.adults, 4);
  assert.ok(second.requests[0].edited_at);
  assert.equal(second.unread, 1);
  const mine = (await call(ctrl.listMyRequests, client())).body.requests[0];
  assert.equal(mine.responses.length, 1, 'the offer is still there');
  assert.equal(mine.viewed_by, 2);
});

test('after an edit, an agent whose offer was declined can offer again', async () => {
  const id = await sent();
  await offer(); await decide(AGENT_ID, 'decline');
  assert.equal((await offer()).statusCode, 409);
  await edit(id, { details: { adults: 3 } });
  assert.equal((await offer()).statusCode, 200);
});

test('saving without changes does nothing', async () => {
  const id = await sent();
  const res = await edit(id, { details: { nights: 10, adults: 2 } });
  assert.equal(res.body.changed, false);
  assert.ok(!requests()[0].updated_at);
});

test('an edit can add agents or open the request to all, but never removes anyone', async () => {
  const id = await sent({ audience: 'selected', agent_ids: [AGENT_ID] });
  const details = { adults: 2, nights: 10 };
  await edit(id, { details, audience: 'selected', agent_ids: [AGENT_2] });
  assert.equal((await inbox(AGENT_ID)).requests.length, 1);
  assert.equal((await inbox(AGENT_2)).requests.length, 1);
  await edit(id, { details, audience: 'all' });
  assert.equal(requests()[0].audience, 'all');
  assert.equal(db.table('custom_request_recipients').length, 2, 'no duplicates');
});

test('only the owner can edit, and only while it is open', async () => {
  const id = await sent();
  const other = await call(ctrl.updateRequest, { user: { id: 'x' }, params: { id }, body: { details: {} } });
  assert.equal(other.statusCode, 404);
  requests()[0].status = 'accepted';
  assert.equal((await edit(id, { details: { adults: 9 } })).statusCode, 409);
});
