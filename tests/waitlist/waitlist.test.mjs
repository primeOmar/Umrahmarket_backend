// The Umrah waiting list: joining, passport scan, messages, the reopening
// announcement, and using a saved passport when booking.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler, spies, USER, OTHER_USER_ID, seedPackage, futureDate, PKG_ID } from '../pesapal/helpers/harness.mjs';

const routes = await appModule('routes/umrahWaitlist.routes.js');
const svc = await appModule('services/umrahWaitlist.service.js');
const passport = await appModule('controllers/passport.controller.js');
const settle = () => new Promise((r) => setTimeout(r, 30));

const client = { id: USER.id, role: 'client', phone: '+254712345678' };
const list = () => db.table('umrah_waitlist');
const saved = () => db.table('umrah_waitlist_passports');
const hit = async (method, path, { user = client, params = {}, body = {}, query = {}, router = routes.default, ...rest } = {}) => {
  const r = await call(routeHandler(router, method, path), { user, userId: user?.id, params, body, query, ...rest });
  await settle();
  return r;
};
const admin = (method, path, req = {}) => hit(method, path, { router: routes.waitlistAdminRouter, superadmin: { id: 'sa-1' }, ...req });
const FORM = { travelWhen: 'asap', adults: 2, children: 1, infants: 0, budgetAmount: 195000, budgetCurrency: 'KES', phone: '0712 345 678', departureCity: 'Mombasa', consent: true };
const join = (over = {}, user = client) => hit('put', '/', { user, body: { ...FORM, ...over } });

const EXPIRY = futureDate(1500);
const DETAILS = { surname: 'Ali', givenNames: 'Amina', passportNumber: 'AK1234567', nationality: 'KEN', dateOfBirth: '1990-04-02', passportExpiry: EXPIRY };
let photo = 0;
async function scan(index = 0, { number = DETAILS.passportNumber, ok = true, checks = {}, user = client } = {}) {
  spies.stored = { key: `passports/${user.id}/waitlist/${++photo}.jpg`, url: 'x' };
  spies.ocr = ok ? {
    ok: true, confidence: 90, mrz: 'MRZ', checks: { passportNumber: true, expiry: true, dob: true, ...checks },
    fields: { surname: 'ALI', givenNames: 'AMINA', passportNumber: number, nationality: 'KEN', dateOfBirth: new Date('1990-04-02'), expiry: new Date(EXPIRY) },
  } : { ok: false, confidence: 0, fields: null };
  return hit('post', '/passports/:index/scan', { user, params: { index: String(index) }, passportFile: { buffer: Buffer.from('x'), mime: 'image/jpeg', ext: 'jpg' } });
}
const confirm = (index = 0, over = {}, user = client) => hit('put', '/passports/:index', { user, params: { index: String(index) }, body: { ...DETAILS, ...over } });

beforeEach(() => {
  resetAll();
  db.unique.umrah_waitlist = ['user_id'];
  db.table('profiles').push({ id: USER.id, role: 'client', first_name: 'Amina', last_name: 'Ali', email: 'amina@test.invalid', phone: null, email_verified: true },
    { id: OTHER_USER_ID, role: 'client', first_name: 'Yusuf', email: 'yusuf@test.invalid', phone: '+255712345678', email_verified: true });
});

test('joining saves the details, the budget in USD, and the WhatsApp number of a Google sign-up', async () => {
  const r = await join();
  assert.equal(r.statusCode, 200, JSON.stringify(r.body));
  assert.equal(list()[0].budget_usd, 1500);
  assert.equal(list()[0].phone, '+254712345678');
  assert.equal(db.table('profiles')[0].phone, '+254712345678');
  assert.ok(list()[0].consent_at);
  // Saving again changes the same entry; an existing phone is never replaced.
  await join({ budgetAmount: 1200, budgetCurrency: 'USD', phone: '+255712345678' });
  assert.equal(list().length, 1);
  assert.equal(list()[0].budget_usd, 1200);
  assert.equal(db.table('profiles')[0].phone, '+254712345678');
});

test('bad details are refused with a reason', async () => {
  for (const [over, re] of [
    [{ travelWhen: '2020-01' }, /not passed/], [{ travelWhen: 'x' }, /when you would like/], [{ adults: 0 }, /adults/], [{ children: 1.5 }, /children/],
    [{ budgetAmount: 0 }, /budget/], [{ budgetAmount: 195000, budgetCurrency: 'USD' }, /right currency/], [{ phone: '12345' }, /WhatsApp number/], [{ consent: false }, /agree/],
  ]) {
    const r = await join(over);
    assert.equal(r.statusCode, 400);
    assert.match(r.body.message, re);
  }
  assert.equal(list().length, 0);
});

test('a scan fills in the details; confirming saves it and sends one email', async () => {
  await join();
  const s = await scan();
  assert.equal(s.body.readable, true);
  assert.deepEqual([s.body.fields.passportNumber, s.body.fields.dateOfBirth, s.body.fields.passportExpiry], ['AK1234567', '1990-04-02', EXPIRY]);
  assert.equal((await hit('get', '/')).body.passports.length, 0, 'not saved until confirmed');
  assert.equal(spies.emails.length, 0);

  const c = await confirm();
  assert.equal(c.body.passports[0].status, 'verified');
  assert.ok(!JSON.stringify(c.body).includes('AK1234567'), 'number is masked');
  assert.equal(spies.emails.length, 1);
  assert.match(spies.emails[0].text, /received the passport for AMINA ALI/);
  assert.match(spies.emails[0].text, /not a booking/);

  await scan(1, { number: 'AK7654321' });
  await confirm(1, { passportNumber: 'AK7654321', givenNames: 'Omar' });
  assert.equal(spies.emails.length, 1, 'one email per person, not per passport');
  assert.equal(db.table('user_notifications').filter((n) => n.type === 'waitlist_passport').length, 2);
});

test('an unreadable or changed passport goes to our team', async () => {
  await join();
  assert.equal((await scan(0, { ok: false })).body.readable, false);
  assert.equal((await confirm()).body.passports[0].status, 'manual_review');
  await scan(0);
  assert.equal((await confirm(0, { passportNumber: 'AK1234560' })).body.passports[0].status, 'manual_review');
  assert.deepEqual((await scan(0, { checks: { dob: false } })).body.checkAgain, ['dateOfBirth']);
});

test('a new photo never replaces a saved passport until it is confirmed', async () => {
  await join(); await scan(); await confirm();
  const key = saved()[0].image_key;
  await scan(0, { number: 'AK9999999' });
  assert.equal(saved()[0].passport_number, 'AK1234567');
  assert.equal(saved()[0].image_key, key);
  assert.deepEqual(spies.deletedPassports, []);
  await confirm(0, { passportNumber: 'AK9999999' });
  assert.deepEqual(spies.deletedPassports, [key]);
});

test('expired, duplicate and out-of-range passports are refused; one expiring soon is flagged', async () => {
  await join();
  assert.equal((await confirm()).statusCode, 409, 'no photo yet');
  assert.equal((await scan(3)).statusCode, 400, 'only 3 travellers');
  await scan();
  assert.match((await confirm(0, { passportExpiry: '2020-01-01' })).body.message, /expired/);
  assert.equal((await confirm(0, { passportExpiry: futureDate(60) })).body.passports[0].renewSoon, true);
  await scan(1);
  assert.match((await confirm(1)).body.message, /another traveller/);
});

test('people only ever reach their own entry, and an entry is needed first', async () => {
  await join(); await scan(); await confirm();
  const other = { id: OTHER_USER_ID, role: 'client' };
  assert.equal((await hit('get', '/', { user: other })).body.entry, null);
  assert.equal((await scan(0, { user: other })).statusCode, 409);
  await hit('delete', '/', { user: other });
  assert.equal(list().length, 1);
});

test('leaving deletes everything, but keeps a photo a booking uses', async () => {
  await join(); await scan(); await confirm(); await scan(1, { number: 'B1234567' });
  await confirm(1, { passportNumber: 'B1234567' });
  const [used, free] = saved().map((p) => p.image_key);
  db.table('passport_verifications').push({ user_id: USER.id, image_key: used });
  await hit('delete', '/');
  assert.equal(list().length + saved().length, 0);
  assert.deepEqual(spies.deletedPassports, [free]);
});

test('packages: within budget first, the month they asked for first, only ones they can book', () => {
  const p = (id, price, days, extra = {}) => ({ id, name: id, price, price_tiers: { adult: price }, available_from: futureDate(days), ...extra });
  const month = futureDate(120).slice(0, 7);
  const entry = { budget_usd: 1500, travel_when: month, phone: '+254712345678' };
  const pk = [p('early', 1400, 20), p('month', 1500, 120), p('dear', 2500, 30)];
  assert.deepEqual(svc.matchPackages(pk, entry).map((m) => m.id), ['month', 'early']);
  const none = svc.matchPackages(pk, { ...entry, budget_usd: 900 });
  assert.equal(none[0].inBudget, false);
  // Tanzanian phone or passport: only packages with a Tanzanian price.
  const tz = [p('ke-only', 1000, 20), p('tz', 1000, 20, { country_pricing: { TZ: { adult: 1300 } } })];
  assert.deepEqual(svc.matchPackages(tz, { ...entry, phone: '+255712345678' }).map((m) => [m.id, m.priceUsd]), [['tz', 1300]]);
  assert.deepEqual(svc.matchPackages(tz, entry, { passports: [{ nationality: 'TZA' }] }).map((m) => m.id), ['tz']);
});

test('reopening: everyone is told once, with packages for their budget', async () => {
  seedPackage({ price: 1400, price_tiers: { adult: 1400 }, status: 'Active' });
  await join();
  await join({ budgetAmount: 800, budgetCurrency: 'USD', phone: '+254722000000' }, { id: OTHER_USER_ID, role: 'client' });
  db.table('profiles')[1].phone = '+254722000000';
  assert.deepEqual((await hit('get', '/')).body.packages, []);
  const r = await admin('post', '/announce');
  assert.deepEqual([r.body.sent, r.body.failed, r.body.remaining], [2, 0, 0]);
  const mail = (to) => spies.emails.find((m) => m.to === to);
  assert.match(mail('amina@test.invalid').text, /within the budget[^]*Ramadan Umrah 14 Nights: \$1,400/);
  assert.match(mail('yusuf@test.invalid').text, /Nothing is within your budget yet/);
  assert.equal((await hit('get', '/')).body.packages.length, 1);
  const again = await admin('post', '/announce');
  assert.equal(again.body.sent, 0);
  assert.equal(spies.emails.length, 2);
});

test('reopening: a failed message is not marked as sent, not looped, and tried again next run', async () => {
  await join();
  spies.emailError = new Error('smtp down');
  const r = await admin('post', '/announce');
  assert.deepEqual([r.body.sent, r.body.failed], [0, 1]);
  assert.equal(list()[0].reopened_notified_at, null);
  assert.equal((await admin('post', '/announce', { body: { since: r.body.since } })).body.failed, 0);
  spies.emailError = null;
  await new Promise((ok) => setTimeout(ok, 5));
  assert.equal((await admin('post', '/announce')).body.sent, 1);
});

test('reopening goes out in batches', async () => {
  for (let i = 0; i < 23; i++) {
    db.table('profiles').push({ id: `u${i}`, role: 'client', email: `u${i}@test.invalid` });
    list().push({ id: `w${i}`, user_id: `u${i}`, travel_when: 'asap', adults: 1, budget_usd: 1000, phone: '+254712345678', created_at: new Date().toISOString() });
  }
  let r = (await admin('post', '/announce')).body; let sent = r.sent; const left = [r.remaining];
  while (r.remaining) { r = (await admin('post', '/announce', { body: { since: r.since } })).body; sent += r.sent; left.push(r.remaining); }
  assert.deepEqual([sent, left], [23, [13, 3, 0]]);
});

test('admin: list, search, counts, viewing a passport and asking for a new photo', async () => {
  await join(); await scan(0, { ok: false }); await confirm();
  await join({}, { id: OTHER_USER_ID, role: 'client' });
  const r = (await admin('get', '/')).body;
  assert.deepEqual(r.counts, { all: 2, with_passport: 1, no_passport: 1, to_check: 1, not_told: 2 });
  assert.deepEqual([r.summary.travellers, r.summary.passports, r.summary.medianBudgetUsd], [6, 1, 1500]);
  assert.deepEqual((await admin('get', '/', { query: { search: 'yusuf' } })).body.data.map((d) => d.email), ['yusuf@test.invalid']);
  const id = saved()[0].id;
  assert.match((await admin('get', '/passports/:id/image', { params: { id } })).body.url, /signed/);
  assert.equal(db.table('superadmin_audit_logs')[0].action, 'PASSPORT_VIEWED');
  assert.equal((await admin('post', '/passports/:id/ask-again', { params: { id }, body: {} })).statusCode, 400);
  await admin('post', '/passports/:id/ask-again', { params: { id }, body: { reason: 'The photo is blurry' } });
  const mine = (await hit('get', '/')).body.passports[0];
  assert.deepEqual([mine.status, mine.note], ['rejected', 'The photo is blurry']);
  await scan(); assert.equal((await confirm()).body.passports[0].status, 'verified');
  await admin('post', '/passports/:id/ok', { params: { id } });
  assert.equal((await admin('get', '/', { query: { filter: 'to_check' } })).body.data.length, 0);
});

test('before the SQL is run, admins and pilgrims get a clear message', async () => {
  db.selectErrors.umrah_waitlist = { code: 'PGRST205', message: 'missing' };
  const r = await admin('get', '/');
  assert.equal(r.statusCode, 503);
  assert.match(r.body.message, /2026-12-24_umrah_waitlist\.sql/);
  db.selectErrors.umrah_waitlist_passports = { code: 'PGRST205', message: 'missing' };
  const b = await call(passport.getSavedPassports, { userId: USER.id, query: { packageId: PKG_ID } });
  assert.deepEqual(b.body, { success: true, data: [] });
});

test('booking: a saved passport is used in one tap, then still needs our approval', async () => {
  seedPackage({ status: 'Active' });
  await join(); await scan(); await confirm();
  const offer = (travelerIndex) => call(passport.getSavedPassports, { userId: USER.id, query: { packageId: PKG_ID, travelerIndex } });
  const use = (travelerIndex, savedId = saved()[0].id, userId = USER.id) => call(passport.useSavedPassport, { userId, body: { packageId: PKG_ID, travelerIndex, savedId } });
  assert.equal((await offer(0)).body.data[0].validForTrip, true);
  assert.equal((await use(0, saved()[0].id, OTHER_USER_ID)).statusCode, 404, 'only the owner');
  const r = await use(0);
  assert.deepEqual([r.body.status, r.body.canProceed, r.body.nationality], ['verified', true, 'KEN']);
  const row = db.table('passport_verifications')[0];
  assert.deepEqual([row.admin_review_status, row.passport_number, row.image_key], ['pending', 'AK1234567', saved()[0].image_key]);
  assert.ok(!row.released_to_agent_at);
  // The same passport cannot be used for a second traveller.
  assert.equal((await offer(1)).body.data.length, 0);
  assert.equal((await use(1)).statusCode, 409);
  // Refused by our team: not offered again.
  row.admin_review_status = 'rejected';
  assert.equal((await use(0)).statusCode, 409);
});

test('booking: a passport too close to expiry is refused for that trip', async () => {
  seedPackage({ status: 'Active', available_from: futureDate(100) });
  await join(); await scan(); await confirm(0, { passportExpiry: futureDate(200) });
  const r = await call(passport.useSavedPassport, { userId: USER.id, body: { packageId: PKG_ID, travelerIndex: 0, savedId: saved()[0].id } });
  assert.deepEqual([r.body.status, r.body.canProceed], ['rejected', false]);
  assert.equal(db.table('passport_verifications').length, 0);
});

// ── Joining opens an account ────────────────────────────────────────────────
const NEW = { ...FORM, firstName: 'Hawa', lastName: 'Musa', email: 'Hawa@Test.invalid' };
const joinNew = (over = {}) => hit('post', '/join', { user: undefined, body: { ...NEW, ...over } });
const profile = (id) => db.table('profiles').find((p) => p.id === id);

test('joining opens an account and signs in; the confirmation email waits for the passport', async () => {
  const r = await joinNew();
  assert.equal(r.statusCode, 201, JSON.stringify(r.body));
  const { user } = r.body;
  assert.ok(r.body.accessToken && r.cookies.access_token);
  assert.deepEqual([user.role, user.emailVerified, user.phone], ['client', false, '+254712345678']);
  const p = profile(user.id);
  assert.deepEqual([p.email, p.first_name, p.phone, p.role, p.email_verified], ['hawa@test.invalid', 'Hawa', '+254712345678', 'client', false]);
  assert.equal(list()[0].needs_password, true);
  assert.equal(spies.emails.length + spies.verifyEmails.length, 0, 'nothing sent before the passport');

  await scan(0, { user }); await confirm(0, {}, user);
  assert.equal(spies.emails.length, 1, 'one email: passport received + confirm');
  assert.equal(spies.emails[0].to, 'hawa@test.invalid');
  assert.match(spies.emails[0].subject, /confirm your account/);
  const [, token] = spies.emails[0].text.match(/\/verify-email\?token=([0-9a-f]{64})&next=waitlist/);
  const { hashToken } = await appModule('services/emailVerification.service.js');
  assert.equal(p.email_verify_token_hash, hashToken(token));
  assert.ok(spies.emails[0].bodyHtml.includes(token));
  assert.ok(!JSON.stringify(r.body).includes('password'));
});

test('a confirmed account (Google) gets no confirmation link', async () => {
  await join(); await scan(); await confirm();
  assert.equal(spies.emails[0].subject, 'We have received your passport');
  assert.doesNotMatch(spies.emails[0].text, /verify-email/);
});

test('an email that has an account never gets a session or changes', async () => {
  const known = await joinNew({ email: 'amina@test.invalid' });
  assert.deepEqual([known.statusCode, known.body.code, known.body.accessToken], [409, 'EMAIL_EXISTS', undefined]);
  profile(USER.id).email_verified = false;
  const waiting = await joinNew({ email: 'AMINA@test.invalid' });
  assert.deepEqual([waiting.statusCode, waiting.body.code, waiting.body.accessToken], [409, 'CONFIRM_SENT', undefined]);
  await joinNew({ email: 'amina@test.invalid' });
  assert.equal(spies.verifyEmails.length, 1, 'not again within a minute');
  assert.match(spies.verifyEmails[0].verifyUrl, /next=waitlist$/);
  profile(USER.id).role = 'agent';
  assert.equal((await joinNew({ email: 'amina@test.invalid' })).body.code, 'EMAIL_EXISTS');
  assert.equal(list().length + spies.authCalls.length, 0);
});

test('a mistake in the form opens no account', async () => {
  for (const [over, re] of [[{ firstName: ' ' }, /name/], [{ email: 'x@' }, /email/], [{ phone: '1' }, /WhatsApp/], [{ consent: false }, /agree/]]) {
    const r = await joinNew(over);
    assert.equal(r.statusCode, 400);
    assert.match(r.body.message, re);
  }
  assert.equal(spies.authCalls.length, 0);
});

test('a password is created once, and only after the email is confirmed', async () => {
  const { user } = (await joinNew()).body;
  const set = (password) => hit('post', '/password', { user, body: { password } });
  assert.match((await set('Strong#Pass123')).body.message, /Confirm your email/);
  profile(user.id).email_verified = true;
  assert.equal((await set('short')).statusCode, 400);
  assert.deepEqual((await hit('get', '/', { user })).body.account, { email: 'hawa@test.invalid', confirmed: true, needsPassword: true });
  assert.equal((await set('Strong#Pass123')).statusCode, 200);
  assert.deepEqual(spies.authCalls.at(-1), ['update', { id: user.id, password: 'Strong#Pass123' }]);
  assert.equal((await set('Another#Pass123')).statusCode, 409);
  await join();
  assert.equal((await hit('post', '/password', { body: { password: 'Strong#Pass123' } })).statusCode, 409, 'not for accounts that have one');
});
