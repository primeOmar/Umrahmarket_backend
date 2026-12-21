// Template builder: definitions → catalog templates, validation, automatic events.
import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const sent = [];
mock.module(pathToFileURL(path.join(ROOT, 'services/whatsappService.js')).href, {
  namedExports: {
    sendWhatsAppTemplate: async ({ to, templateName, variables }) => { sent.push({ to, templateName, variables }); return { ok: true }; },
    toE164Kenya: (p) => p,
    getWhatsAppConfigStatus: () => ({ ready: true, problems: [] }),
    sendWhatsAppBroadcast: async () => ({ sentCount: 0, failedCount: 0, failed: [] }),
  },
});

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const builder = await appModule('services/whatsappCustomTemplates.js');
const svc = await appModule('services/whatsappCustomTemplates.service.js');
const sids = await appModule('services/whatsappTemplateSids.js');
const notify = await appModule('services/whatsappNotify.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const AGENT = 'a0000000-0000-4000-8000-000000000001';

beforeEach(async () => {
  resetAll(); sent.length = 0;
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  catalog.registerCustomTemplates([]);
  sids._setRowsForTest([]);
  db.table('profiles').push({ id: AGENT, role: 'agent', first_name: 'Hassan', phone: '+254712000001' });
});

const manual = {
  key: 'eid_greeting', audience: 'client', category: 'MARKETING', kind: 'buttons',
  body: 'Eid Mubarak {name}! Enjoy {discount} off Umrah packages booked this week.',
  buttons: [{ title: 'See packages', url: '/umrah-packages-kenya' }],
  samples: { name: 'Amina', discount: '10%' },
};

test('placeholders become {{1}}, {{2}}; marketing gets STOP; site paths become full links', () => {
  const { def, problems } = builder.validateDefinition(manual);
  assert.deepEqual(problems, []);
  const t = builder.toTemplateDef(def);
  assert.deepEqual(t.vars, ['name', 'discount']);
  const body = catalog.contentCreateBody(t, { site: 'https://www.umrahmarket.net', media: 'm' });
  const cta = body.types['twilio/call-to-action'];
  assert.match(cta.body, /^Eid Mubarak \{\{1\}\}! Enjoy \{\{2\}\} off/);
  assert.match(cta.body, /Reply STOP to stop offers$/);
  assert.equal(cta.actions[0].url, 'https://www.umrahmarket.net/umrah-packages-kenya');
  assert.deepEqual(body.variables, { 1: 'Amina', 2: '10%' });
});

test('WhatsApp rule problems are explained in plain words', () => {
  const p = (over) => builder.validateDefinition({ ...manual, ...over }).problems;
  assert.match(p({ body: '{name}, welcome back to UmrahMarket.' })[0], /can't start with a placeholder/);
  assert.match(p({ category: 'UTILITY', body: 'Hello {name} {discount}.' }).join(' '), /next to each other/);
  assert.match(p({ samples: {} })[0], /example value for \{name\}/);
  assert.match(p({ key: 'booking_confirmed' })[0], /already used/);
  assert.match(p({ buttons: [{ title: 'Go', url: 'www.x.com' }] })[0], /must start with/);
  assert.match(p({ buttons: [] })[0], /at least one button/);
});

test('automatic templates may only use the event\'s values, and take its samples', () => {
  const base = { key: 'payout_thanks', audience: 'agent', kind: 'text', trigger: 'agent_payout_sent' };
  const bad = builder.validateDefinition({ ...base, body: 'Hi {name}, {bonus} is on the way.' });
  assert.match(bad.problems[0], /only provides .*remove \{bonus\}/);
  const wrongAudience = builder.validateDefinition({ ...base, audience: 'client', body: 'Hi {name}, thanks.' });
  assert.match(wrongAudience.problems[0], /goes to agents/);
  const ok = builder.validateDefinition({ ...base, body: 'Hi {name}, your payout of {amount} is on the way. Thank you!' });
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.def.samples.amount, 'KES 230,300');
});

test('saved templates join the catalog and fire with their event (alongside or instead of the built-in)', async () => {
  await svc.createCustomTemplate({ key: 'payout_thanks', audience: 'agent', kind: 'text', trigger: 'agent_payout_sent', body: 'Hi {name}, your payout of {amount} is on the way. Thank you!' });
  assert.ok(catalog.TEMPLATE_BY_KEY.get('payout_thanks')?.custom);
  assert.equal(db.table('whatsapp_custom_templates').length, 1);

  const values = { name: 'Hassan', amount: 'KES 5,000', package: 'P', client: 'C' };
  // not approved yet → nothing
  await notify.notifyProfile('agent_payout_sent', AGENT, values);
  assert.equal(sent.length, 0);

  sids._setRowsForTest([{ template_key: 'payout_thanks', content_sid: HX(9), approval_status: 'approved' }]);
  process.env.WHATSAPP_TEMPLATE_AGENT_PAYOUT_SENT = HX(1);
  await notify.notifyProfile('agent_payout_sent', AGENT, values);
  assert.deepEqual(sent.map((s) => s.templateName), ['agent_payout_sent', 'payout_thanks']);
  assert.deepEqual(sent[1].variables, { 1: 'Hassan', 2: 'KES 5,000' });

  // instead of the built-in
  sent.length = 0;
  await svc.updateCustomTemplate('payout_thanks', { ...db.table('whatsapp_custom_templates')[0].definition, replaceBuiltIn: true });
  await notify.notifyProfile('agent_payout_sent', AGENT, values);
  assert.deepEqual(sent.map((s) => s.templateName), ['payout_thanks']);

  // paused → built-in again
  sent.length = 0;
  await svc.setCustomTemplateActive('payout_thanks', false);
  await notify.notifyProfile('agent_payout_sent', AGENT, values);
  assert.deepEqual(sent.map((s) => s.templateName), ['agent_payout_sent']);
});

test('approved wording is locked; delete removes it from the catalog', async () => {
  await svc.createCustomTemplate(manual);
  sids._setRowsForTest([{ template_key: 'eid_greeting', content_sid: HX(5), approval_status: 'approved' }]);
  await assert.rejects(svc.updateCustomTemplate('eid_greeting', { ...manual, body: 'Eid Mubarak {name}! Now {discount} off everything this week.' }), /can't change/);
  // description only: fine
  await svc.updateCustomTemplate('eid_greeting', { ...manual, description: 'Eid offer' });
  await svc.deleteCustomTemplate('eid_greeting');
  assert.equal(catalog.TEMPLATE_BY_KEY.get('eid_greeting'), undefined);
});

test('image cards: the picture is {{1}} and they are manual only', () => {
  const { def, problems } = builder.validateDefinition({ ...manual, kind: 'card' });
  assert.deepEqual(problems, []);
  const t = builder.toTemplateDef(def);
  assert.deepEqual(t.vars, ['image_path', 'name', 'discount']);
  assert.equal(catalog.usesMedia(t), true);
  const auto = builder.validateDefinition({ ...manual, kind: 'card', audience: 'agent', trigger: 'agent_verified', body: 'Welcome {name} to UmrahMarket.' });
  assert.match(auto.problems.join(' '), /only be sent manually/);
});
