// Tanzanian, Somali and other clients: the agent sees which country they are
// from (never the number), can quote a package that has no price for them, and
// checkout charges exactly that quote.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const { clientCountry, countryOfPhone, priceCountry } = await appModule('services/customRequestCountry.service.js');
const { requestSummary } = await appModule('services/whatsappAutoNotify.service.js');
const { listCustomRequestsForAdmin } = await appModule('services/customRequestAdmin.service.js');
const { prepareBookingCheckout } = await appModule('services/payments/bookingCheckout.js');

const PKG = 'aaaaaaaa-0000-4000-8000-000000000001';
const REQ = 'abcdef12-0000-4000-8000-000000000001';
const inDays = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
const agent = { id: AGENT_ID, role: 'agent', approved: true, agentName: 'Safa Travel', agentNumber: 'A-1' };
const pkg = () => db.table('packages').find((p) => p.id === PKG);
const rcp = () => db.table('custom_request_recipients').find((r) => r.agent_id === AGENT_ID);
let client;
const me = () => ({ id: USER.id, phone: client.phone });
const request = (details = {}) => {
  db.table('custom_package_requests').push({ id: REQ, client_id: USER.id, audience: 'all', details: { adults: 2, ...details }, status: 'open', created_at: new Date(Date.now() - 3600e3).toISOString() });
  db.table('custom_request_recipients').push({ id: 'r1', request_id: REQ, agent_id: AGENT_ID, status: 'new', created_at: new Date().toISOString() });
};
const respond = (body) => call(ctrl.respond, { user: agent, params: { recipientId: 'r1' }, body });
const mine = async () => (await call(ctrl.listMyRequests, { user: me() })).body.requests[0];
const incoming = async (user = agent) => (await call(ctrl.listIncoming, { user })).body.requests[0];
const pay = (travelers = { adult: 2 }) => prepareBookingCheckout({ user: me(), packageId: rcp().package_id, travelers, skipPassportCheck: true });

beforeEach(() => {
  resetAll();
  client = { id: USER.id, first_name: 'Amina', phone: '+255712345678', role: 'client' };
  db.table('profiles').push(client, { id: AGENT_ID, company_name: 'Safa Travel', role: 'agent', approved: true }, { id: 'agent-b', company_name: 'Marwa', role: 'agent', approved: true });
  db.table('packages').push({
    id: PKG, name: 'Gold Umrah', type: 'umrah', location: 'makkah', price: 2000, price_tiers: { adult: 2000, child: 1800, minor_child: 1600, infant: 500 },
    country_pricing: {}, duration: 10, available_from: inDays(60), available_to: inDays(70), created_by: AGENT_ID, agent_name: 'Safa Travel', agent_number: 'A-1', status: 'Active',
  });
});

test('country of a phone number', () => {
  assert.deepEqual(['+254712345678', '255 712 345 678', '00252612345678', '+256712345678', '0712345678', '', null].map(countryOfPhone), ['KE', 'TZ', 'SO', 'UG', null, null, null]);
});

test('the chosen passport comes before the phone number, and a mismatch is spelled out', () => {
  assert.equal(clientCountry({}, '+255712345678').label, 'Tanzania phone number');
  assert.equal(clientCountry({ passport_country: 'SO' }, '+254712345678').label, 'Somali passport, Kenya phone number');
  assert.equal(clientCountry({ passport_country: 'KE' }, '+254712345678').label, 'Kenyan passport');
  assert.equal(clientCountry({}, null), null);
  assert.equal(priceCountry({}, '+447911123456'), null, 'a foreign number alone does not decide the price');
  assert.match(requestSummary({ adults: 2, client_country: 'Somali passport' }), /^2 adults, Somali passport/);
});

test('agents see the country but never the phone number', async () => {
  request();
  const r = await incoming();
  assert.deepEqual(r.client_country, { code: 'TZ', source: 'phone', label: 'Tanzania phone number' });
  assert.equal(r.price_country, 'TZ');
  assert.ok(!JSON.stringify(r).includes('712345678'));
  assert.deepEqual((await listCustomRequestsForAdmin()).data[0].detailRows[0], ['Client from', 'Tanzania phone number']);
});

test('a quote for a package goes to its agent, who alone sees which package', async () => {
  const res = await call(ctrl.createRequest, { user: me(), body: { audience: 'selected', agent_ids: ['agent-b'], details: { passport_country: 'TZ', about_package: { id: PKG, name: 'forged' } } } });
  assert.equal(res.statusCode, 201);
  assert.equal(res.body.notified_agents, 2);
  assert.deepEqual((await incoming()).details.about_package, { id: PKG, name: 'Gold Umrah' });
  assert.equal((await incoming({ ...agent, id: 'agent-b' })).details.about_package, undefined);
  assert.match(db.table('user_notifications').find((n) => n.user_id === AGENT_ID).body, /Tanzanian passport/);
});

test('a quote for a package that is gone is refused', async () => {
  pkg().status = 'Inactive';
  const res = await call(ctrl.createRequest, { user: me(), body: { audience: 'all', details: { about_package: { id: PKG } } } });
  assert.equal(res.statusCode, 409);
  assert.equal(db.table('custom_package_requests').length, 0);
});

test('editing from an app without these fields keeps them; the website can clear them', async () => {
  request({ passport_country: 'SO', about_package: { id: PKG, name: 'Gold Umrah', agent_id: AGENT_ID } });
  const edit = (details) => call(ctrl.updateRequest, { user: me(), params: { id: REQ }, body: { audience: 'all', details } });
  await edit({ adults: 3 });
  let d = db.table('custom_package_requests')[0].details;
  assert.deepEqual([d.adults, d.passport_country, d.about_package.id], [3, 'SO', PKG]);
  await edit({ adults: 3, passport_country: '', about_package: null });
  d = db.table('custom_package_requests')[0].details;
  assert.deepEqual([d.passport_country, d.about_package], [undefined, undefined]);
});

test('a package with no Tanzanian price needs one from the agent; it may be higher, and is what is charged', async () => {
  request();
  const no = await respond({ package_id: PKG });
  assert.equal(no.statusCode, 400);
  assert.match(no.body.message, /no price for a Tanzanian passport/);
  assert.equal((await respond({ package_id: PKG, offer: { adult_price: 2300 } })).statusCode, 200);
  const o = (await mine()).responses[0];
  assert.deepEqual([o.price, o.bookable, o.offer.package_price], [2300, true, undefined]);
  assert.equal((await pay()).priceUSD, 4600);
  assert.equal(pkg().price, 2000);
  assert.deepEqual(pkg().country_pricing, {}, 'the public package is untouched');
});

test('a package that has a Tanzanian price is linked at that price', async () => {
  pkg().country_pricing = { TZ: { adult: 2500, child: 2400, minor_child: 2300, infant: 600 } };
  request();
  assert.equal((await respond({ package_id: PKG })).statusCode, 200);
  assert.equal(rcp().package_id, PKG);
  assert.equal((await mine()).responses[0].price, 2500);
  assert.equal((await pay()).priceUSD, 5000);
});

test('Somali passport with a Kenyan number is charged the Somali price it was quoted', async () => {
  client.phone = '+254712345678';
  pkg().country_pricing = { SO: { adult: 2700, child: 2600, minor_child: 2600, infant: 700 } };
  request({ passport_country: 'SO' });
  assert.equal((await respond({ package_id: PKG })).statusCode, 200);
  assert.equal((await mine()).responses[0].price, 2700);
  assert.equal((await pay()).priceUSD, 5400);
});

test('a Ugandan passport can be quoted and booked too', async () => {
  client.phone = '+256712345678';
  request({ passport_country: 'UG' });
  assert.equal((await respond({ package_id: PKG })).statusCode, 400);
  await respond({ package_id: PKG, offer: { adult_price: 2100 } });
  assert.equal((await mine()).responses[0].bookable, true);
  assert.equal(db.table('packages').find((p) => p.id === rcp().package_id).country_pricing.UG.adult, 2100);
});

test('a public package made for a Tanzanian client can be booked by them', async () => {
  request();
  const offer = { route: 'makkah', departure_date: inDays(60), return_date: inDays(70), makkah_hotel: 'Hilton', makkah_stars: 5, adult_price: 1000 };
  assert.equal((await respond({ offer, make_public: true })).statusCode, 200);
  assert.equal((await mine()).responses[0].bookable, true);
  assert.equal((await pay()).priceUSD, 2000);
});
