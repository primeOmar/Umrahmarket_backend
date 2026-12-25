// Which WhatsApp template each person on the waiting list gets. Nothing is sent.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, seedPackage } from '../pesapal/helpers/harness.mjs';

const sent = [];
const noop = () => {};
mock.module(new URL('../../services/whatsappService.js', import.meta.url).href, { namedExports: {
  sendWhatsAppTemplate: async (m) => { sent.push(m); return { ok: true }; }, sendWhatsAppBroadcast: noop,
  getWhatsAppConfigStatus: () => ({}), toE164Kenya: (p) => p,
} });
const { announceOne } = await appModule('services/umrahWaitlistNotify.service.js');
const { openLink } = await appModule('services/umrahWaitlistLink.service.js');
const SID = (n) => `HX${String(n).padStart(32, '0')}`;

test('reopening: the one-tap link goes to people who need it, once its template is live', async () => {
  resetAll();
  seedPackage({ price: 1400, price_tiers: { adult: 1400 }, status: 'Active' });
  const add = (id, profile, entry) => {
    db.table('profiles').push({ id, role: 'client', first_name: id, email: `${id}@test.invalid`, phone: '+254712345678', ...profile });
    const row = { id: `w-${id}`, user_id: id, travel_when: 'asap', adults: 1, budget_usd: 1500, phone: '+254712345678', phone_verified_at: '2026-12-25T00:00:00Z', ...entry };
    db.table('umrah_waitlist').push(row);
    return row;
  };
  const never = add('never', { email_verified: false }, { needs_password: true });
  const google = add('google', { email_verified: true }, { needs_password: false });
  process.env.WHATSAPP_TEMPLATE_WAITLIST_UMRAH_OPEN = SID(1);
  await announceOne(never);
  assert.deepEqual([sent[0].templateSid, sent[0].variables[3]], [SID(1), undefined], 'older template until the new one is approved');

  process.env.WHATSAPP_TEMPLATE_WAITLIST_OPEN_LINK = SID(2);
  await announceOne(never);
  await announceOne(google);
  // Never proven with a code: no sign-in link to that number.
  await announceOne({ ...never, phone_verified_at: null });
  assert.equal(sent.pop().templateSid, SID(1));
  assert.deepEqual(sent.slice(1).map((m) => m.templateSid), [SID(2), SID(1)]);
  assert.match(sent[1].variables[2], /1 package within your budget/);
  const user = await openLink(sent[1].variables[3]);
  assert.deepEqual([user.id, db.table('profiles').find((p) => p.id === 'never').email_verified], ['never', true]);
});
