// Automatic WhatsApp: payouts, custom requests, bank details, passports. whatsappService is mocked.
import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const sent = [];
let clock = Date.now();
mock.module(pathToFileURL(path.join(ROOT, 'services/whatsappService.js')).href, {
  namedExports: {
    sendWhatsAppTemplate: async ({ to, templateName, variables, meta }) => {
      sent.push({ to, templateName, variables });
      db.table('whatsapp_messages').push({ template_name: templateName, recipient_profile_id: meta?.recipientId, status: 'sent', created_at: new Date(clock).toISOString() });
      return { ok: true };
    },
    toE164Kenya: (p) => p,
    getWhatsAppConfigStatus: () => ({ ready: true, problems: [] }),
    sendWhatsAppBroadcast: async () => ({ sentCount: 0, failedCount: 0, failed: [] }),
  },
});

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const auto = await appModule('services/whatsappAutoNotify.service.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const DAY = 24 * 3600 * 1000;
const AGENT = 'a0000000-0000-4000-8000-000000000001';
const AGENT2 = 'a0000000-0000-4000-8000-000000000002';
const CLIENT = 'c0000000-0000-4000-8000-000000000001';
const PKG = 'p0000000-0000-4000-8000-000000000001';
const NEW = ['agent_bank_details_request', 'agent_payout_sent', 'agent_new_request', 'agent_offer_accepted', 'agent_package_restored', 'booking_passport_reminder'];

beforeEach(() => {
  resetAll(); sent.length = 0; clock = Date.now();
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  NEW.forEach((k, i) => { process.env[catalog.TEMPLATE_BY_KEY.get(k).envVar] = HX(i + 1); });
  const old = new Date(Date.now() - 30 * DAY).toISOString();
  db.table('profiles').push(
    { id: AGENT, role: 'agent', first_name: 'Hassan', phone: '+254712000001', approved: true, verification_status: 'approved', updated_at: old },
    { id: AGENT2, role: 'agent', company_name: 'Safa Travel', phone: '+254712000002', approved: true, verification_status: 'approved', updated_at: old },
    { id: CLIENT, role: 'client', first_name: 'Amina', last_name: 'Yusuf', phone: '+254712000009' },
  );
  db.table('packages').push({ id: PKG, name: '10 Days Ramadan Umrah', created_by: AGENT });
});

test('the new templates follow WhatsApp rules', () => {
  for (const k of NEW) assert.deepEqual(catalog.lintTemplate(catalog.TEMPLATE_BY_KEY.get(k)), [], k);
});

test('payout sent: agent gets amount, package and client', async () => {
  db.table('payments').push({ id: 'pay1', user_id: CLIENT, package_id: PKG, status: 'SUCCESS' });
  await auto.notifyPayoutSent('pay1', 230300);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, '+254712000001');
  assert.deepEqual(sent[0].variables, { 1: 'Hassan', 2: 'KES 230,300', 3: '10 Days Ramadan Umrah', 4: 'Amina Yusuf' });
});

test('custom request: every recipient agent gets a readable summary; accepted offer reaches the agent', async () => {
  await auto.notifyNewCustomRequest([AGENT, AGENT2], {
    adults: 4, children: 1, travel_month: '2027-03', flexible_dates: true, nights: 14, makkah_stars: 5, budget: 2000, budget_currency: 'USD', budget_per_person: true,
  });
  assert.equal(sent.length, 2);
  assert.equal(sent[0].variables['2'], '4 adults, 1 child, March 2027 (flexible), 14 nights, 5-star hotels, budget USD 2,000 per person');
  assert.equal(sent[1].variables['1'], 'Safa Travel');
  assert.equal(auto.requestSummary({}), 'see the details in your dashboard');

  db.table('custom_request_recipients').push({ id: 'r1', agent_id: AGENT2, request_id: 'abcdef12-0000' });
  await auto.notifyOfferAccepted('r1');
  assert.equal(sent.at(-1).templateName, 'agent_offer_accepted');
  assert.deepEqual(sent.at(-1).variables, { 1: 'Safa Travel', 2: 'ABCDEF' });
});

test('bank details reminder: only agencies with no (or a rejected) bank account, at most 3, every 3 days', async () => {
  db.table('agent_payout_details').push({ agent_id: AGENT2, method: 'bank', status: 'pending' });
  const t0 = Date.now();
  assert.equal((await auto.runBankDetailsReminders(clock = t0)).sent, 1);
  assert.equal(sent[0].to, '+254712000001');
  assert.equal((await auto.runBankDetailsReminders(clock = t0 + 1 * DAY)).sent, 0);
  for (const d of [3, 6, 9, 12]) await auto.runBankDetailsReminders(clock = t0 + d * DAY);
  assert.equal(sent.length, 3);

  db.table('agent_payout_details')[0].status = 'rejected';
  assert.equal((await auto.runBankDetailsReminders(clock = t0 + 13 * DAY)).sent, 1);
  assert.equal(sent.at(-1).to, '+254712000002');
});

test('a just-verified agency gets a day to add bank details first', async () => {
  db.table('profiles')[0].updated_at = new Date().toISOString();
  db.table('profiles')[1].verification_status = 'pending';
  assert.equal((await auto.runBankDetailsReminders(Date.now())).sent, 0);
  assert.equal((await auto.runBankDetailsReminders(Date.now() + 1.5 * DAY)).sent, 1);
});

test('passport reminder: paid booking missing passports, from 2 days after booking', async () => {
  const booked = Date.now() - 3 * DAY;
  db.table('bookings').push({ id: 'b1', user_id: CLIENT, package_id: PKG, status: 'confirmed', traveler_count: 3, created_at: new Date(booked).toISOString() });
  db.table('passport_verifications').push({ user_id: CLIENT, package_id: PKG, booking_id: 'b1', traveler_index: 0 });
  assert.equal((await auto.runBookingPassportReminders(clock = Date.now())).sent, 1);
  assert.deepEqual(sent[0].variables, { 1: 'Amina', 2: '10 Days Ramadan Umrah', 3: '2 passports' });

  // all uploaded → nothing more
  db.table('passport_verifications').push({ user_id: CLIENT, package_id: PKG, booking_id: 'b1', traveler_index: 1 }, { user_id: CLIENT, package_id: PKG, booking_id: 'b1', traveler_index: 2 });
  assert.equal((await auto.runBookingPassportReminders(clock = Date.now() + 4 * DAY)).sent, 0);
});

test('nothing is sent while a template is not live', async () => {
  for (const k of NEW) delete process.env[catalog.TEMPLATE_BY_KEY.get(k).envVar];
  db.table('payments').push({ id: 'pay1', user_id: CLIENT, package_id: PKG });
  await auto.notifyPayoutSent('pay1', 1000);
  await auto.notifyNewCustomRequest([AGENT], { adults: 1 });
  assert.equal((await auto.runBankDetailsReminders()).sent, 0);
  assert.equal(sent.length, 0);
});
