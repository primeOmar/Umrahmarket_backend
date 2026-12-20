// WhatsApp templates: every catalogued template follows WhatsApp's rules,
// and the sender maps named values to {{n}} safely and skips unset templates.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const notify = await appModule('services/whatsappNotify.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
beforeEach(() => {
  resetAll();
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
});

test('every template passes the WhatsApp rule checks', () => {
  for (const t of catalog.TEMPLATES) assert.deepEqual(catalog.lintTemplate(t), [], t.key);
});

test('keys and env vars are unique; every audience is covered', () => {
  const keys = catalog.TEMPLATES.map((t) => t.key);
  const envs = catalog.TEMPLATES.map((t) => t.envVar);
  assert.equal(new Set(keys).size, keys.length);
  assert.equal(new Set(envs).size, envs.length);
  for (const a of catalog.AUDIENCES) assert.ok(catalog.TEMPLATES.some((t) => t.audience === a), a);
  for (const t of catalog.TEMPLATES) assert.match(t.key, /^[a-z0-9_]+$/, 'WhatsApp names: lowercase and underscores');
});

test('existing templates keep the variable order older code sends', () => {
  const vars = (k) => catalog.TEMPLATE_BY_KEY.get(k).vars;
  assert.deepEqual(vars('booking_confirmed'), ['name', 'package', 'reference', 'amount', 'link']);
  assert.deepEqual(vars('deposit_plan_received'), ['name', 'amount', 'package', 'paid_so_far', 'balance', 'deadline']);
  assert.deepEqual(vars('savings_deposit_received').length, 5);
  assert.deepEqual(vars('task_assigned'), ['name', 'task']);
  assert.equal(catalog.TEMPLATE_BY_KEY.get('booking_confirmed').envVar, 'WHATSAPP_TEMPLATE_BOOKING_CONFIRMED');
});

test('marketing templates carry an opt-out and image cards use a fixed host', () => {
  for (const t of catalog.TEMPLATES.filter((x) => x.category === 'MARKETING')) {
    assert.match(JSON.stringify(t.types({ site: 's', media: 'm' })), /STOP/, t.key);
  }
  const body = catalog.contentCreateBody(catalog.TEMPLATE_BY_KEY.get('promo_new_package'), { site: 'https://www.umrahmarket.net', media: 'https://cdn.example.com' });
  assert.equal(body.types['twilio/card'].media[0], 'https://cdn.example.com/{{1}}');
  assert.equal(body.types['twilio/card'].actions[0].url, 'https://www.umrahmarket.net/{{5}}');
  assert.equal(Object.keys(body.variables).length, 5);
});

test('buildVariables maps names to {{n}}, flattens newlines and fills blanks', () => {
  const v = notify.buildVariables('passport_rejected', { name: 'Amina', traveler: 'Yusuf\nOmar', reason: '' });
  assert.deepEqual(v, { 1: 'Amina', 2: 'Yusuf Omar', 3: '-' });
});

test('a template with no Content SID is skipped quietly; a set one is used', async () => {
  const skipped = await notify.sendTemplate('passport_failed', { to: '0712345678', values: { name: 'A' } });
  assert.equal(skipped.skipped, true);
  assert.equal(db.table('whatsapp_messages').length, 0);

  process.env.WHATSAPP_TEMPLATE_PASSPORT_FAILED = 'not-a-sid';
  assert.equal(notify.templateSid('passport_failed'), null);
  process.env.WHATSAPP_TEMPLATE_PASSPORT_FAILED = HX(1);
  assert.equal(notify.templateSid('passport_failed'), HX(1));
});

test('notifyProfile respects whatsapp_opt_in = false', async () => {
  process.env.WHATSAPP_TEMPLATE_PASSPORT_APPROVED = HX(2);
  db.table('profiles').push({ id: 'p1', phone: '0712345678', whatsapp_opt_in: false, role: 'client' });
  const r = await notify.notifyProfile('passport_approved', 'p1', { name: 'A', traveler: 'B', package: 'C' });
  assert.equal(r.skipped, true);
  assert.equal(db.table('whatsapp_messages').length, 0);
});
