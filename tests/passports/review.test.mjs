// Passport review: a passport reaches the agent only after BOTH the automatic
// check and a superadmin's approval; failures and rejections are shown to the
// pilgrim, and the agent never sees details before release.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  db, resetAll, appModule, call, routeHandler, seedPackage, spies, USER, AGENT_ID, PKG_ID,
} from '../pesapal/helpers/harness.mjs';

const svc = await appModule('services/passportReview.service.js');
const bookings = (await appModule('routes/bookings.routes.js')).default;
const agentClients = routeHandler(bookings, 'get', '/agent-clients');
const agentImage = routeHandler(bookings, 'get', '/agent-clients/passports/:passportId/image');

const PID = 'pv-0001';
const AGENT = { id: AGENT_ID, role: 'agent' };

function seed(overrides = {}) {
  seedPackage();
  db.table('profiles').push(
    { id: USER.id, first_name: 'Amina', last_name: 'Hassan', email: USER.email, phone: USER.phone, role: 'client' },
    { id: AGENT_ID, first_name: 'Yusuf', company_name: 'Test Travel Agency', email: 'agent@test.invalid', role: 'agent' },
  );
  db.table('bookings').push({ id: 'bk-1', user_id: USER.id, package_id: PKG_ID, status: 'confirmed', amount_paid: 100, created_at: new Date().toISOString() });
  const row = {
    id: PID, user_id: USER.id, package_id: PKG_ID, traveler_index: 0,
    full_name: 'Amina Hassan', passport_number: 'AK1234567', nationality: 'KEN',
    date_of_birth: '1990-01-01', passport_expiry: '2030-01-01', face_photo_url: 'https://r2.test.invalid/face.jpg',
    verification_status: 'verified', verified: true, attempts: 1,
    image_key: 'passports/u/p/0.jpg', passport_image_url: 'https://r2.test.invalid/p.jpg',
    admin_review_status: 'pending', failure_reason: null, released_to_agent_at: null,
    ...overrides,
  };
  db.table('passport_verifications').push(row);
  return row;
}

beforeEach(() => resetAll());

test('agent sees only "being verified" until a superadmin approves', async () => {
  seed();
  const res = await call(agentClients, { user: AGENT });
  assert.equal(res.statusCode, 200);
  const c = res.body.clients[0];
  assert.equal(c.passportVerified, false);
  assert.equal(c.passportStatus, 'in_review');
  assert.equal(c.passportNumber, null);
  assert.equal(c.facePhotoUrl, null);
  assert.deepEqual(c.passports, [{ id: PID, travelerIndex: 0, released: false, stage: 'in_review' }]);
  // No passport data leaks anywhere in the payload.
  assert.doesNotMatch(JSON.stringify(res.body), /AK1234567|face\.jpg|1990-01-01/);

  const img = await call(agentImage, { user: AGENT, params: { passportId: PID } });
  assert.equal(img.statusCode, 403);
});

test('after approval the agent gets details and a short-lived image link', async () => {
  seed();
  await svc.approvePassport(PID, 'admin@test');
  const row = db.table('passport_verifications')[0];
  assert.equal(row.admin_review_status, 'approved');
  assert.ok(row.released_to_agent_at);

  const res = await call(agentClients, { user: AGENT });
  const c = res.body.clients[0];
  assert.equal(c.passportVerified, true);
  assert.equal(c.passportNumber, 'AK1234567');
  assert.equal(c.passports[0].released, true);
  assert.equal(c.passports[0].hasImage, true);
  assert.equal('image_key' in c.passports[0], false, 'storage key is never sent');

  const img = await call(agentImage, { user: AGENT, params: { passportId: PID } });
  assert.equal(img.statusCode, 200);
  assert.match(img.body.url, /^https:\/\/signed\.test\.invalid\/.+expires=300$/);
  assert.equal(img.headers['cache-control'], 'no-store');
});

test('another agent cannot open the passport, even once approved', async () => {
  seed({ admin_review_status: 'approved', released_to_agent_at: new Date().toISOString() });
  const img = await call(agentImage, { user: { id: 'other-agent', role: 'agent' }, params: { passportId: PID } });
  assert.equal(img.statusCode, 404);
  const client = await call(agentImage, { user: { id: USER.id, role: 'client' }, params: { passportId: PID } });
  assert.equal(client.statusCode, 403);
});

test('approval notifies the pilgrim and the agent', async () => {
  seed();
  await svc.approvePassport(PID, 'admin@test');
  const notes = db.table('user_notifications');
  assert.ok(notes.some((n) => n.user_id === USER.id && n.type === 'passport_approved'));
  assert.ok(notes.some((n) => n.user_id === AGENT_ID && n.type === 'passport_released'));
  assert.ok(spies.emails.some((m) => m.to === USER.email));
  assert.ok(spies.emails.some((m) => m.to === 'agent@test.invalid'));
});

test('an expired or unfinished passport cannot be approved', async () => {
  seed({ verification_status: 'expired_passport', verified: false });
  await assert.rejects(svc.approvePassport(PID, 'admin'), (e) => e.status === 422);
  resetAll();
  seed({ verification_status: 'pending', verified: false, attempts: 1 });
  await assert.rejects(svc.approvePassport(PID, 'admin'), (e) => e.status === 422);
  assert.equal(db.table('passport_verifications')[0].admin_review_status, 'pending');
});

test('rejection withdraws it, gives 3 fresh attempts and tells the pilgrim why', async () => {
  seed({ admin_review_status: 'approved', released_to_agent_at: new Date().toISOString() });
  await assert.rejects(svc.rejectPassport(PID, 'admin', 'bad'), (e) => e.status === 422);
  await svc.rejectPassport(PID, 'admin', 'The photo is blurry. Please upload a clear photo.');
  const row = db.table('passport_verifications')[0];
  assert.equal(row.admin_review_status, 'rejected');
  assert.equal(row.verification_status, 'pending');
  assert.equal(row.attempts, 0);
  assert.equal(row.released_to_agent_at, null);
  assert.ok(db.table('user_notifications').some((n) => n.user_id === USER.id && n.type === 'passport_rejected' && /blurry/.test(n.body)));

  const res = await call(agentClients, { user: AGENT });
  assert.equal(res.body.clients[0].passportVerified, false);
  assert.doesNotMatch(JSON.stringify(res.body), /AK1234567/);
});

test('the pilgrim sees each stage clearly, with a masked number', async () => {
  const stage = (r) => svc.passportStage(r).stage;
  assert.equal(stage({ verification_status: 'verified', admin_review_status: 'pending' }), 'awaiting_approval');
  assert.equal(stage({ verification_status: 'manual_review', admin_review_status: 'pending', failure_reason: 'unreadable' }), 'manual_review');
  assert.equal(stage({ verification_status: 'expired_passport', admin_review_status: 'pending' }), 'expired');
  assert.equal(stage({ verification_status: 'pending', attempts: 2, failure_reason: 'mismatch', admin_review_status: 'pending' }), 'retry');
  assert.equal(stage({ verification_status: 'verified', admin_review_status: 'approved' }), 'approved');
  assert.equal(svc.passportStage({ verification_status: 'pending', admin_review_status: 'rejected', admin_review_note: 'Too dark.' }).canReupload, true);

  seed();
  const mine = await svc.listMine(USER.id);
  assert.equal(mine.length, 1);
  assert.equal(mine[0].passportNumberMasked, '••••••567');
  assert.equal(mine[0].stage.stage, 'awaiting_approval');
  assert.equal(mine[0].package.name, 'Ramadan Umrah 14 Nights');
});

test('superadmin queue: manual review is its own list, flagged, with the upload shown', async () => {
  seed({ verification_status: 'manual_review', verified: false, attempts: 3, failure_reason: 'unreadable' });
  const awaiting = await svc.listForReview('awaiting');
  assert.equal(awaiting.data.length, 0, 'manual review is not mixed into "awaiting"');

  const manual = await svc.listForReview('manual');
  assert.equal(manual.data.length, 1);
  assert.equal(manual.data[0].needsManualReview, true);
  assert.equal(manual.data[0].uploaded, true);
  assert.equal(manual.counts.manual, 1);
  assert.equal(manual.counts.not_uploaded, 0);
});

test('superadmin queue: bookings with no passport photo are listed as not uploaded', async () => {
  seed({ image_key: null, passport_image_url: 'pending://no-image', verification_status: 'pending', attempts: 0 });
  db.table('bookings').push(
    { id: 'bk-2', user_id: 'user-2', package_id: PKG_ID, status: 'confirmed', created_at: new Date().toISOString() },
    { id: 'bk-3', user_id: 'user-3', package_id: PKG_ID, status: 'cancelled', created_at: new Date().toISOString() },
  );
  const list = await svc.listForReview('not_uploaded');
  const ids = list.data.map((r) => r.bookingId).sort();
  assert.deepEqual(ids, ['bk-1', 'bk-2'], 'a row without an image counts as missing; cancelled bookings are skipped');
  assert.ok(list.data.every((r) => r.kind === 'not_uploaded' && r.uploaded === false && r.hasImage === false));
  assert.equal(list.counts.not_uploaded, 2);

  const all = await svc.listForReview('all');
  assert.equal(all.data[0].uploaded, false, 'the card says no passport was uploaded');
});
