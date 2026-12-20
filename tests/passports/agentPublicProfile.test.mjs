// Agents may not show their own website or contact details publicly.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler, AGENT_ID } from '../pesapal/helpers/harness.mjs';

const rules = await appModule('lib/agentPublicProfile.js');
const profileRoutes = (await appModule('routes/agent_profile.routes.js')).default;
const agentsRoutes = (await appModule('routes/agents.routes.js')).default;
const putProfile = routeHandler(profileRoutes, 'put', '/me/profile');
const getAgent = routeHandler(agentsRoutes, 'get', '/:id');

beforeEach(() => {
  resetAll();
  db.table('profiles').push({
    id: AGENT_ID, role: 'agent', company_name: 'Al-Huda Travels', bio: 'Book at www.alhuda.co.ke or call 0712 345 678',
    website_url: 'https://alhuda.co.ke', office_maps_url: 'https://alhuda.co.ke/?google.com/maps', specialties: ['VIP Umrah'],
  });
});

test('only real https Google Maps links count as an office location', () => {
  for (const ok of ['https://maps.app.goo.gl/AbC123', 'https://www.google.com/maps/place/Nairobi', 'https://goo.gl/maps/x', 'https://maps.google.co.ke/?q=1']) {
    assert.equal(rules.isGoogleMapsUrl(ok), true, ok);
  }
  for (const bad of ['https://alhuda.co.ke/?google.com/maps', 'http://www.google.com/maps/x', 'https://google.com.evil.co/maps', 'https://www.google.com/search?q=x', 'javascript:alert(1)']) {
    assert.equal(rules.isGoogleMapsUrl(bad), false, bad);
  }
});

test('ordinary agency text passes; contact details are found', () => {
  assert.deepEqual(rules.contactDetailsIn('15 years of Umrah experience. 5-star hotels from KES 450,000.'), []);
  assert.ok(rules.contactDetailsIn('Visit alhudatravel.com').includes('a website'));
  assert.ok(rules.contactDetailsIn('WhatsApp 0712345678').includes('a phone number'));
  assert.ok(rules.contactDetailsIn('info@alhuda.com').includes('an email address'));
});

test('saving a bio with a website is refused with a clear reason', async () => {
  const res = await call(putProfile, { user: { id: AGENT_ID }, body: { bio: 'See our site www.alhuda.co.ke' } });
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /bio can't include a website/i);
  assert.equal(db.table('profiles')[0].bio, 'Book at www.alhuda.co.ke or call 0712 345 678');
});

test('a website can no longer be saved, and a non-Maps office link is refused', async () => {
  await call(putProfile, { user: { id: AGENT_ID }, body: { websiteUrl: 'https://new-site.com', bio: 'Trusted since 2010.' } });
  assert.equal(db.table('profiles')[0].website_url, 'https://alhuda.co.ke', 'websiteUrl is ignored');
  const bad = await call(putProfile, { user: { id: AGENT_ID }, body: { officeMapsUrl: 'https://alhuda.co.ke' } });
  assert.equal(bad.statusCode, 400);
  assert.match(bad.body.message, /Google Maps/);
});

test('the public profile never shows the website and masks contact details', async () => {
  const res = await call(getAgent, { params: { id: AGENT_ID } });
  assert.equal(res.statusCode, 200);
  const a = res.body.agent;
  assert.equal('websiteUrl' in a, false);
  assert.equal(a.officeMapsUrl, null, 'fake Maps link hidden');
  assert.doesNotMatch(a.bio, /alhuda|0712/);
  assert.match(a.bio, /••••/);
  assert.equal(a.businessName, 'Al-Huda Travels');
});
