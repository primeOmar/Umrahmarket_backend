// The price the client is offered is the price checkout charges: linked
// packages keep their own price, offer prices and custom packages are stored
// as a private package, and a custom package can be made public.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const pkgs = await appModule('controllers/packages/getpackages.controller.js');
const edit = await appModule('controllers/packages/createpackages.controller.js');
const { computeBookingAmount } = await appModule('services/pricing.service.js');
const { prepareBookingCheckout } = await appModule('services/payments/bookingCheckout.js');

const REQ = 'abcdef12-0000-4000-8000-000000000001';
const PKG = 'aaaaaaaa-0000-4000-8000-000000000001';
const inDays = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const agent = { id: AGENT_ID, role: 'agent', approved: true, agentName: 'Safa Travel', agentNumber: 'A-1', firstName: 'S', lastName: 'T' };
const rcp = () => db.table('custom_request_recipients')[0];
const row = (id) => db.table('packages').find((p) => p.id === id);
const privates = () => db.table('packages').filter((p) => p.custom_recipient_id);
const respond = (body) => call(ctrl.respond, { user: agent, params: { recipientId: 'r1' }, body });
const mine = async () => (await call(ctrl.listMyRequests, { user: { id: USER.id } })).body.requests[0].responses[0];
const inbox = async () => (await call(ctrl.listIncoming, { user: agent })).body.requests[0];
const open = (id, user) => call(pkgs.getPackageById, { params: { id }, user, headers: {} });
const trip = { route: 'makkah', departure_date: inDays(60), return_date: inDays(70), makkah_hotel: 'Hilton', makkah_stars: 5, adult_price: 1000 };

beforeEach(() => {
  resetAll();
  db.table('profiles').push({ id: USER.id, first_name: 'Amina', phone: '+254700000001', role: 'client' }, { id: AGENT_ID, company_name: 'Safa Travel', role: 'agent', approved: true });
  db.table('packages').push({
    id: PKG, name: 'Gold Umrah', type: 'umrah', location: 'makkah', price: 2000, price_tiers: { adult: 2000, child: 1800, minor_child: 1600, infant: 500 },
    country_pricing: { TZ: { adult: 2500 } }, duration: 10, available_from: inDays(60), available_to: inDays(70), makkah_hotel_name: 'Swissotel', makkah_hotel_rating: '5',
    inclusions: ['Visa'], profit_percentage: 6, created_by: AGENT_ID, agent_name: 'Safa Travel', agent_number: 'A-1', status: 'Active',
  });
  db.table('custom_package_requests').push({ id: REQ, client_id: USER.id, audience: 'all', details: { adults: 2, children: 1 }, status: 'open', created_at: new Date(Date.now() - 3600e3).toISOString() });
  db.table('custom_request_recipients').push({ id: 'r1', request_id: REQ, agent_id: AGENT_ID, status: 'new', created_at: new Date().toISOString() });
});

test('linking a package needs no price: the client gets the package at its own price', async () => {
  const res = await respond({ package_id: PKG });
  assert.equal(res.statusCode, 200);
  assert.equal(rcp().package_id, PKG);
  const o = await mine();
  assert.deepEqual([o.price, o.offer.adult_price, o.offer.child_price, o.offer.infant_price], [2000, 2000, 1800, 500]);
  assert.deepEqual([o.offer.makkah_hotel, o.offer.package_name, o.offer.inclusions], ['Swissotel', 'Gold Umrah', ['Visa']]);
  assert.equal(privates().length, 0);
});

test('a linked package that changes price later shows the client the current price', async () => {
  await respond({ package_id: PKG });
  row(PKG).price_tiers.adult = 2100;
  assert.equal((await mine()).price, 2100);
});

test('an offer price is what checkout charges, and the package keeps its own price', async () => {
  const res = await respond({ package_id: PKG, offer: { adult_price: 1500 } });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.package_id, PKG);
  const o = await mine();
  assert.deepEqual([o.offer.adult_price, o.offer.child_price, o.offer.infant_price], [1500, 1350, 375], 'same cut for everyone');
  assert.equal(o.offer.package_price.adult, 2000);
  const p = row(o.package_id);
  assert.notEqual(p.id, PKG);
  for (const country of ['KE', 'TZ', 'SO']) assert.equal(computeBookingAmount(p, { adult: 2, child: 1 }, country).totalUSD, 4350);
  const checkout = await prepareBookingCheckout({ user: { id: USER.id, phone: '+254700000001' }, packageId: p.id, travelers: { adult: 2, child: 1 }, skipPassportCheck: true });
  assert.equal(checkout.priceUSD, 4350);
  assert.equal(p.profit_percentage, 6, 'commission follows the package');
  assert.equal(row(PKG).price, 2000);
  assert.equal((await inbox()).my_package_id, PKG, 'the agent still sees their own package');
});

test('an offer price above the package price is refused', async () => {
  const res = await respond({ package_id: PKG, offer: { adult_price: 2200 } });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /lower than your package price \(\$2,000\)/);
  assert.equal(rcp().status, 'new');
});

test('updating an offer price reuses the private package; switching it off removes it', async () => {
  await respond({ package_id: PKG, offer: { adult_price: 1500 } });
  const first = rcp().package_id;
  await respond({ package_id: PKG, offer: { adult_price: 1400 } });
  assert.equal(rcp().package_id, first);
  assert.equal(row(first).price, 1400);
  await respond({ package_id: PKG });
  assert.equal(rcp().package_id, PKG);
  assert.equal(privates().length, 0);
});

test('packages that are not live, or not the agent\'s, cannot be linked', async () => {
  row(PKG).status = 'Draft';
  assert.equal((await respond({ package_id: PKG })).statusCode, 409);
  Object.assign(row(PKG), { status: 'Active', created_by: 'someone' });
  assert.equal((await respond({ package_id: PKG })).statusCode, 404);
});

test('a complete custom package is private, bookable by its client, hidden from everyone else', async () => {
  const res = await respond({ offer: trip });
  assert.deepEqual([res.statusCode, res.body.bookable, res.body.package_id], [200, true, null]);
  const id = rcp().package_id;
  assert.deepEqual([row(id).price_tiers.child, row(id).price_tiers.infant, row(id).duration], [950, 450, 10]);
  assert.equal((await open(id, { id: USER.id, role: 'client' })).statusCode, 200);
  assert.equal((await open(id, agent)).statusCode, 200);
  assert.equal((await open(id, { id: 'other', role: 'client' })).statusCode, 404);
  assert.equal((await open(id, undefined)).statusCode, 404);
  const list = (await call(pkgs.getAllActivePackages, {})).body.packages.map((p) => p.id);
  assert.deepEqual(list, [PKG]);
  assert.ok(!(await call(pkgs.getAgentPackages, { user: agent })).body.packages.some((p) => p.id === id));
  assert.equal((await call(edit.updatePackage, { user: agent, params: { id }, body: {} })).statusCode, 409, 'the agreed price cannot be edited');
});

test('a custom offer without dates or hotels is still sent, just not bookable yet', async () => {
  const res = await respond({ offer: { adult_price: 1000 } });
  assert.deepEqual([res.statusCode, res.body.bookable], [200, false]);
  assert.equal(rcp().package_id, null);
});

test('making it public creates a normal package the offer is linked to', async () => {
  const bad = await respond({ make_public: true, offer: { adult_price: 1000, route: 'makkah' } });
  assert.equal(bad.statusCode, 400);
  assert.match(bad.body.message, /departure and return dates, the Makkah hotel name and stars/);

  const res = await respond({ make_public: true, offer: trip });
  assert.deepEqual([res.statusCode, res.body.made_public], [200, true]);
  const p = row(rcp().package_id);
  assert.deepEqual([p.status, p.price, p.agent_name], ['Active', 1000, 'Safa Travel']);
  assert.equal(privates().length, 0);
  assert.equal((await open(p.id, undefined)).statusCode, 200);
  await respond({ package_id: res.body.package_id });
  assert.equal(db.table('packages').length, 2, 'updating does not list it twice');
});

test('declining removes the private package', async () => {
  await respond({ offer: trip });
  await respond({ decline: true });
  assert.equal(privates().length, 0);
});

test('before the SQL is run: custom offers still send, offer prices are refused instead of misquoted', async () => {
  const original = db.client?.from ? db.client : db;
  const from = original.from;
  original.from = function patched(name) {
    const q = from.call(this, name);
    const run = q.execute.bind(q);
    q.execute = () => (name === 'packages' && JSON.stringify([q.cols, q.filters, q.payload ?? null]).includes('custom_recipient_id')
      ? { data: null, error: { code: '42703', message: 'no column' } } : run());
    return q;
  };
  try {
    assert.equal((await respond({ package_id: PKG })).statusCode, 200);
    assert.equal((await respond({ offer: trip })).body.bookable, false);
    assert.equal((await respond({ package_id: PKG, offer: { adult_price: 1500 } })).statusCode, 503);
  } finally { original.from = from; }
});
