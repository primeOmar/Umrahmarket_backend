// Custom offers with a hotel and exact dates per city, or a reason why a hotel
// is not named yet.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, spies, USER, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const ctrl = await appModule('controllers/inquiries.controller.js');
const REQ = 'abcdef12-0000-4000-8000-000000000001';
const day = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
const agent = { id: AGENT_ID, role: 'agent', approved: true, agentName: 'Safa Travel', agentNumber: 'A-1' };
const pkg = () => db.table('packages')[0];
const offer = () => db.table('custom_request_recipients')[0].offer;
const respond = async (o, extra = {}) => {
  const res = await call(ctrl.respond, { user: agent, params: { recipientId: 'r1' }, body: { offer: { adult_price: 1000, ...o }, ...extra } });
  await new Promise((r) => setTimeout(r, 30));
  return res;
};
const makkah = { makkah_hotel: 'Hilton', makkah_stars: 5, makkah_distance: '200m', makkah_check_in: day(60), makkah_check_out: day(65) };
const madinah = { madinah_hotel: 'Pullman', madinah_stars: 4, madinah_check_in: day(65), madinah_check_out: day(69) };
const both = { route: 'makkah_madinah', ...makkah, ...madinah };
const why = { unconfirmed_hotels: ['madinah'], hotel_note: 'Rates are not out yet. Call 0712345678' };

beforeEach(() => {
  resetAll();
  db.table('profiles').push({ id: USER.id, first_name: 'Amina', email: 'a@example.test', role: 'client' }, { id: AGENT_ID, company_name: 'Safa Travel', role: 'agent', approved: true });
  db.table('custom_package_requests').push({ id: REQ, client_id: USER.id, audience: 'all', details: { adults: 1 }, status: 'open', created_at: new Date(Date.now() - 3600e3).toISOString() });
  db.table('custom_request_recipients').push({ id: 'r1', request_id: REQ, agent_id: AGENT_ID, status: 'new' });
});

test('each stay is kept exactly, and the trip dates come from them', async () => {
  const res = await respond({ ...both, highlights: ['5L Zamzam water'] });
  assert.equal(res.body.bookable, true);
  assert.deepEqual([offer().departure_date, offer().return_date, offer().nights], [day(60), day(69), 9]);
  const p = pkg();
  assert.deepEqual([p.makkah_check_in_date, p.makkah_check_out_date, p.madinah_check_in_date, p.madinah_check_out_date], [day(60), day(65), day(65), day(69)]);
  assert.deepEqual([p.available_from, p.available_to, p.duration, p.makkah_hotel_distance, p.highlights], [day(60), day(69), 9, '200m', ['5L Zamzam water']]);
  assert.match(spies.emails[0].text, new RegExp(`Makkah hotel: Hilton \\(5★\\), 200m, ${day(60)} to ${day(65)} \\(5 nights\\)`));
});

test('overlapping stays are refused', async () => {
  const res = await respond({ ...both, madinah_check_in: day(63) });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /Makkah and Madinah stays overlap/);
});

test('one stay without the other cannot be booked as the whole trip', async () => {
  const res = await respond({ ...both, madinah_check_in: undefined });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.bookable, false);
});

test('a hotel can be left out with a reason, which the client reads', async () => {
  const o = { ...both, madinah_hotel: '', ...why };
  assert.equal((await respond({ ...o, hotel_note: '' })).body.bookable, false, 'no reason given');
  assert.equal((await respond(o)).body.bookable, true);
  assert.deepEqual([pkg().madinah_hotel_name, pkg().madinah_hotel_rating], ['Hotel to be confirmed', '4']);
  assert.match(offer().hotel_note, /Rates are not out yet/);
  assert.ok(!offer().hotel_note.includes('0712345678'));
  assert.match(spies.emails.at(-1).text, /Madinah hotel: To be confirmed.*\nWhy not confirmed: Rates/);
});

test('a public package must name its hotels', async () => {
  const res = await respond({ ...both, madinah_hotel: '', ...why }, { make_public: true });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /Madinah hotel name and stars/);
});

test('Jeddah is optional, and cities off the route are ignored', async () => {
  await respond({ ...both, route: 'makkah_madinah_jeddah', jeddah_hotel: 'Ibis', jeddah_stars: 3, jeddah_check_in: day(69), jeddah_check_out: day(70) });
  assert.equal(pkg().city_hotels.jeddah.hotel_name, 'Ibis');
  assert.equal(pkg().duration, 10);
  await respond({ ...both, route: 'makkah' });
  assert.equal(offer().madinah_hotel, undefined);
  assert.equal(pkg().madinah_hotel_name, null);
});
