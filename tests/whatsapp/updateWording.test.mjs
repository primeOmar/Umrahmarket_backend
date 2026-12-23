// Changing the wording of a live template: the new version is reviewed while
// the approved one keeps sending, then the backend switches over.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const sids = await appModule('services/whatsappTemplateSids.js');
const setup = await appModule('services/whatsappTemplateSetup.service.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const realFetch = globalThis.fetch;
let twilio;

function fakeTwilio() {
  const state = { contents: new Map(), approvals: new Map(), deleted: [], next: 100 };
  globalThis.fetch = async (url, opts = {}) => {
    const method = opts.method || 'GET';
    const path = String(url).replace('https://content.twilio.com/v1', '');
    const body = opts.body ? JSON.parse(opts.body) : null;
    const reply = (json, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(json) });
    if (method === 'GET' && path.startsWith('/Content?')) return reply({ contents: [...state.contents.values()], meta: {} });
    if (method === 'POST' && path === '/Content') {
      const sid = HX(state.next++);
      state.contents.set(sid, { sid, friendly_name: body.friendly_name, types: body.types });
      return reply({ sid }, 201);
    }
    let m = path.match(/^\/Content\/(HX\w+)\/ApprovalRequests$/);
    if (m) return reply({ whatsapp: state.approvals.get(m[1]) || { status: 'unsubmitted' } });
    m = path.match(/^\/Content\/(HX\w+)\/ApprovalRequests\/whatsapp$/);
    if (m) { state.approvals.set(m[1], { status: 'received', name: body.name }); return reply({ status: 'received' }, 201); }
    m = path.match(/^\/Content\/(HX\w+)$/);
    if (m && method === 'DELETE') { state.contents.delete(m[1]); state.deleted.push(m[1]); return reply({}, 204); }
    if (m && method === 'GET') return state.contents.has(m[1]) ? reply(state.contents.get(m[1])) : reply({ message: 'not found' }, 404);
    return reply({ message: `unexpected ${method} ${path}` }, 404);
  };
  return state;
}

/** A Twilio copy with the old "Hello" greeting, as approved before the change. */
function oldCopy(key, sid) {
  const t = catalog.TEMPLATE_BY_KEY.get(key);
  const types = setup.buildCreateBody(t).types;
  const [type, d] = Object.entries(types)[0];
  const old = { [type]: { ...d, body: d.body.replace(/^Assalamu alaikum (\{\{1\}\}),/, 'Hello $1,') } };
  twilio.contents.set(sid, { sid, friendly_name: key, types: old });
  twilio.approvals.set(sid, { status: 'approved' });
}

const KEY = 'agent_payout_sent';
const ENV = catalog.TEMPLATE_BY_KEY.get(KEY).envVar;

beforeEach(() => {
  resetAll();
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  process.env.TWILIO_ACCOUNT_SID = 'AC_test';
  process.env.TWILIO_AUTH_TOKEN = 'token';
  sids._setRowsForTest([]);
  twilio = fakeTwilio();
});
afterEach(() => { globalThis.fetch = realFetch; });

async function liveFromDashboard() {
  oldCopy(KEY, HX(1));
  const row = { template_key: KEY, content_sid: HX(1), approval_name: KEY, version: 1, approval_status: 'approved' };
  db.table('whatsapp_templates').push({ ...row });
  sids._setRowsForTest([row]);
}

test('the greeting change is detected; new wording is reviewed while the old copy keeps sending', async () => {
  await liveFromDashboard();
  assert.equal(await setup.wordingChanged(KEY), true);

  const { row } = await setup.updateWording(KEY);
  assert.equal(row.next_version, 2);
  assert.equal(row.next_approval_name, `${KEY}_v2`);
  assert.equal(row.next_status, 'received');
  assert.match(JSON.stringify(twilio.contents.get(row.next_content_sid).types), /Assalamu alaikum \{\{1\}\}/);
  assert.equal(sids.templateSidInfo(KEY).sid, HX(1), 'old copy still sends');
  await assert.rejects(setup.updateWording(KEY), /already in WhatsApp review/);

  // WhatsApp approves the new wording → switch over, old copy deleted.
  twilio.approvals.set(row.next_content_sid, { status: 'approved' });
  await setup.syncPendingApprovals();
  const now = sids.storedTemplate(KEY);
  assert.equal(now.content_sid, row.next_content_sid);
  assert.equal(now.version, 2);
  assert.equal(now.next_content_sid, null);
  assert.equal(sids.templateSidInfo(KEY).sid, row.next_content_sid);
  assert.deepEqual(twilio.deleted, [HX(1)]);
  assert.equal(await setup.wordingChanged(KEY), false);
  await assert.rejects(setup.updateWording(KEY), /already has this wording/);
});

test('a rejected new wording leaves the old one live and can be submitted again as v3', async () => {
  await liveFromDashboard();
  const { row } = await setup.updateWording(KEY);
  twilio.approvals.set(row.next_content_sid, { status: 'rejected', rejection_reason: 'Too promotional' });
  await setup.checkTemplate(KEY);
  const r = sids.storedTemplate(KEY);
  assert.equal(r.next_status, 'rejected');
  assert.equal(r.next_reason, 'Too promotional');
  assert.equal(sids.templateSidInfo(KEY).sid, HX(1));
  const again = await setup.updateWording(KEY);
  assert.equal(again.row.next_version, 3);
  assert.ok(twilio.deleted.includes(row.next_content_sid));
});

test('live only through a Render env var: recorded here; the env copy is never deleted', async () => {
  oldCopy(KEY, HX(5));
  process.env[ENV] = HX(5);
  const { row } = await setup.updateWording(KEY);
  assert.equal(row.content_sid, HX(5));
  twilio.approvals.set(row.next_content_sid, { status: 'approved' });
  await setup.syncPendingApprovals();
  assert.equal(sids.storedTemplate(KEY).content_sid, row.next_content_sid);
  assert.deepEqual(twilio.deleted, []);
  assert.equal(sids.templateSidInfo(KEY).source, 'env', 'Render value still wins until removed');
});

test('bulk: only live templates whose wording changed are submitted', async () => {
  await liveFromDashboard();
  // a second live template whose Twilio copy already matches the catalog
  const t2 = catalog.TEMPLATE_BY_KEY.get('agent_verified');
  twilio.contents.set(HX(2), { sid: HX(2), friendly_name: t2.key, types: setup.buildCreateBody(t2).types });
  const rows = [sids.storedTemplate(KEY), { template_key: t2.key, content_sid: HX(2), approval_status: 'approved', version: 1 }];
  db.table('whatsapp_templates').push({ ...rows[1] });
  sids._setRowsForTest(rows);
  const results = await setup.updateChangedWording({ audience: 'agent' });
  assert.deepEqual(results.map((r) => [r.key, r.result]), [[KEY, 'submitted']]);
});
