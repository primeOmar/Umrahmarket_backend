// WhatsApp templates set up from the dashboard: created in Twilio, saved in
// whatsapp_templates, used for sending only once approved, env var first.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const sids = await appModule('services/whatsappTemplateSids.js');
const setup = await appModule('services/whatsappTemplateSetup.service.js');
const notify = await appModule('services/whatsappNotify.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const realFetch = globalThis.fetch;
let twilio;

/** Minimal fake of Twilio's Content API. */
function fakeTwilio() {
  const state = { contents: new Map(), approvals: new Map(), calls: [], next: 100 };
  globalThis.fetch = async (url, opts = {}) => {
    const method = opts.method || 'GET';
    const path = String(url).replace('https://content.twilio.com/v1', '');
    const body = opts.body ? JSON.parse(opts.body) : null;
    state.calls.push(`${method} ${path.split('?')[0]}`);
    const reply = (json, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(json) });
    if (method === 'GET' && path.startsWith('/Content?')) {
      return reply({ contents: [...state.contents.values()], meta: { next_page_url: null } });
    }
    if (method === 'POST' && path === '/Content') {
      const sid = HX(state.next++);
      state.contents.set(sid, { sid, friendly_name: body.friendly_name, types: body.types });
      return reply({ sid }, 201);
    }
    let m = path.match(/^\/Content\/(HX\w+)\/ApprovalRequests$/);
    if (m) return reply({ whatsapp: state.approvals.get(m[1]) || { status: 'unsubmitted' } });
    m = path.match(/^\/Content\/(HX\w+)\/ApprovalRequests\/whatsapp$/);
    if (m) { state.approvals.set(m[1], { status: 'received', name: body.name, category: body.category }); return reply({}, 201); }
    m = path.match(/^\/Content\/(HX\w+)$/);
    if (m && method === 'DELETE') { state.contents.delete(m[1]); return reply({}, 204); }
    return reply({ message: `unexpected ${method} ${path}` }, 404);
  };
  return state;
}

const ENV_KEYS = ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'WHATSAPP_MEDIA_BASE_URL', 'CLOUDFLARE_R2_PUBLIC_URL', 'WHATSAPP_SAMPLE_IMAGE'];
const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

beforeEach(() => {
  resetAll();
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  for (const k of ENV_KEYS) delete process.env[k];
  process.env.TWILIO_ACCOUNT_SID = 'AC_test';
  process.env.TWILIO_AUTH_TOKEN = 'token';
  sids._setRowsForTest([]);
  twilio = fakeTwilio();
});
afterEach(() => {
  globalThis.fetch = realFetch;
  for (const [k, v] of Object.entries(savedEnv)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
});

test('resolver: Render env var first, then an approved dashboard SID, never an unapproved one', () => {
  sids._setRowsForTest([{ template_key: 'passport_failed', content_sid: HX(7), approval_status: 'received' }]);
  assert.equal(sids.resolveTemplateSid('WHATSAPP_TEMPLATE_PASSPORT_FAILED'), null);
  assert.equal(notify.templateSid('passport_failed'), null);

  sids._setRowsForTest([{ template_key: 'passport_failed', content_sid: HX(7), approval_status: 'approved' }]);
  assert.equal(sids.resolveTemplateSid('WHATSAPP_TEMPLATE_PASSPORT_FAILED'), HX(7));
  assert.deepEqual(sids.templateSidInfo('passport_failed'), { sid: HX(7), source: 'database' });

  process.env.WHATSAPP_TEMPLATE_PASSPORT_FAILED = HX(9);
  assert.deepEqual(sids.templateSidInfo('passport_failed'), { sid: HX(9), source: 'env' });
  assert.equal(sids.resolveTemplateSid('SOME_OTHER_ENV'), null);
});

test('create: makes the template in Twilio, saves the SID and submits it for approval', async () => {
  const r = await setup.setUpTemplate('passport_failed', { by: 'admin-1' });
  assert.equal(r.action, 'created');
  assert.equal(r.row.approval_status, 'received');
  const [row] = db.table('whatsapp_templates');
  assert.equal(row.template_key, 'passport_failed');
  assert.match(row.content_sid, /^HX/);
  assert.equal(row.category, 'UTILITY');
  assert.equal(row.created_by, 'admin-1');
  const approval = twilio.approvals.get(row.content_sid);
  assert.deepEqual([approval.name, approval.category], ['passport_failed', 'UTILITY']);

  // Not used while in review…
  assert.equal(notify.templateSid('passport_failed'), null);
  // …and used once WhatsApp approves it (picked up by the background sync).
  twilio.approvals.set(row.content_sid, { status: 'approved' });
  await setup.syncPendingApprovals({ olderThanMs: 0 });
  assert.equal(notify.templateSid('passport_failed'), row.content_sid);
});

test('create again is a no-op; a template already in Twilio by name is linked, not duplicated', async () => {
  twilio.contents.set(HX(55), { sid: HX(55), friendly_name: 'task_assigned' });
  twilio.approvals.set(HX(55), { status: 'approved' });
  const r = await setup.setUpTemplate('task_assigned');
  assert.equal(r.action, 'linked');
  assert.equal(r.row.content_sid, HX(55));
  assert.equal(twilio.calls.filter((c) => c === 'POST /Content').length, 0);
  assert.equal(sids.resolveTemplateSid('TWILIO_TEMPLATE_TASK_ASSIGNED_SID'), HX(55));

  const again = await setup.setUpTemplate('task_assigned');
  assert.equal(again.action, 'unchanged');
  assert.equal(db.table('whatsapp_templates').length, 1);
});

test('image templates need the media settings before they can be created', async () => {
  await assert.rejects(setup.setUpTemplate('promo_new_package'), /WHATSAPP_MEDIA_BASE_URL/);
  process.env.WHATSAPP_MEDIA_BASE_URL = 'https://cdn.example.com';
  process.env.WHATSAPP_SAMPLE_IMAGE = 'whatsapp/sample.jpg';
  const r = await setup.setUpTemplate('promo_new_package');
  assert.equal(r.action, 'created');
  assert.equal(twilio.contents.get(r.row.content_sid).types['twilio/card'].media[0], 'https://cdn.example.com/{{1}}');
});

test('re-create replaces a rejected copy under a new name; an approved one is refused', async () => {
  const first = await setup.setUpTemplate('passport_rejected');
  twilio.approvals.set(first.row.content_sid, { status: 'rejected', rejection_reason: 'Too vague' });
  await setup.checkTemplate('passport_rejected');
  assert.equal(sids.storedTemplate('passport_rejected').rejection_reason, 'Too vague');
  await assert.rejects(setup.submitTemplate('passport_rejected'), /Re-create/);

  const r = await setup.recreateTemplate('passport_rejected');
  assert.notEqual(r.row.content_sid, first.row.content_sid);
  assert.equal(r.row.version, 2);
  assert.equal(twilio.approvals.get(r.row.content_sid).name, 'passport_rejected_v2');

  twilio.approvals.set(r.row.content_sid, { status: 'approved' });
  await setup.checkTemplate('passport_rejected');
  await assert.rejects(setup.recreateTemplate('passport_rejected'), /Update wording/);
});

test('set up missing: skips templates set on Render and image ones without media settings', async () => {
  process.env.WHATSAPP_TEMPLATE_ADMIN_ACTION_REQUIRED = HX(1);
  const results = await setup.setUpMissing({ audience: 'admin' });
  const by = Object.fromEntries(results.map((r) => [r.key, r]));
  assert.equal(by.admin_action_required.result, 'skipped');
  assert.equal(by.task_assigned.result, 'created');
  assert.equal(by.admin_passport_review.result, 'created');

  const clients = await setup.setUpMissing({ audience: 'client' });
  assert.ok(clients.filter((r) => r.key.startsWith('promo_')).every((r) => r.reason === 'image settings missing'));
});

test('without Twilio credentials the error says what to set', async () => {
  delete process.env.TWILIO_AUTH_TOKEN;
  await assert.rejects(setup.setUpTemplate('passport_failed'), (e) => e.status === 503 && /TWILIO_AUTH_TOKEN/.test(e.message));
});
