// What the client's offer card receives: the agent's name and approval, no
// contact, the package photo, and whether the offer can really be booked.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const day = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
const offer = async () => (await call(ctrl.listMyRequests, { user: { id: USER.id } })).body.requests[0].responses[0];
let pkg;
let agent;

beforeEach(() => {
  resetAll();
  agent = { id: AGENT_ID, role: 'agent', approved: true, company_name: 'Al Noor', phone: '+254712345678', email: 'agent@example.test', agent_number: 'A-77' };
  pkg = { id: 'p1', status: 'Active', price: 1000, available_from: day(60), image_urls: [{ url: 'https://img.test/a.jpg' }], highlights: ['Near Haram', 'Call 0712345678'] };
  db.table('profiles').push(agent);
  db.table('packages').push(pkg);
  db.table('custom_package_requests').push({ id: 'req-1', client_id: USER.id, audience: 'all', details: { adults: 1 }, status: 'open', created_at: new Date().toISOString() });
  db.table('custom_request_recipients').push({ id: 'r1', request_id: 'req-1', agent_id: AGENT_ID, status: 'responded', package_id: 'p1', offer: { adult_price: 1000 }, responded_at: new Date().toISOString() });
});

test('name, approval and photo, but no agent contact', async () => {
  const o = await offer();
  assert.equal(o.agent_name, 'Al Noor');
  assert.equal(o.agent_approved, true);
  assert.equal(o.bookable, true);
  assert.equal(o.package.image, 'https://img.test/a.jpg');
  for (const s of ['712345678', 'agent@example.test', 'A-77']) assert.ok(!JSON.stringify(o).includes(s), s);
});

test('an agent who is not approved gets no badge and cannot be booked', async () => {
  agent.approved = false;
  const o = await offer();
  assert.equal(o.agent_approved, false);
  assert.equal(o.bookable, false);
});

test('expired, withdrawn and deleted packages cannot be booked', async () => {
  pkg.available_from = day(1);
  assert.equal((await offer()).bookable, false);
  Object.assign(pkg, { available_from: day(60), status: 'Inactive' });
  assert.equal((await offer()).bookable, false);
  pkg.status = 'Approved';
  assert.equal((await offer()).bookable, true, 'a private offer package');
  db.table('packages').length = 0;
  assert.equal((await offer()).bookable, false);
});
