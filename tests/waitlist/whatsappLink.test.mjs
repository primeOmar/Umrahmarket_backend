// The WhatsApp message carries the activation link, and the log never does.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';

const sent = [];
const APP = (p) => new URL(`../../${p}`, import.meta.url).href;
mock.module(APP('services/whatsappService.js'), { namedExports: { sendWhatsAppTemplate: async (m) => { sent.push(m); return { ok: true }; } } });
mock.module(APP('services/whatsappTemplateSids.js'), { namedExports: { templateSidInfo: () => ({ sid: 'HX1' }) } });
mock.module(APP('services/whatsappCustomTemplates.js'), { namedExports: { customForEvent: () => [] } });
mock.module(APP('config/supabase.js'), { namedExports: { supabaseAdmin: {} } });
const { sendTemplate } = await import(APP('services/whatsappNotify.js'));
const { TEMPLATE_BY_KEY } = await import(APP('services/whatsappTemplates.catalog.js'));

test('the token fills the button link and is marked as hidden for the log', async () => {
  const url = TEMPLATE_BY_KEY.get('waitlist_activate').types({ site: 'https://s.test' })['twilio/call-to-action'].actions[0].url;
  assert.equal(url, 'https://s.test/umrah-waitlist/open/{{3}}');
  await sendTemplate('waitlist_activate', { to: '+254712345678', values: { name: 'Amina', traveler: 'Amina Ali', token: 'tok-1' } });
  assert.deepEqual(sent[0].variables, { 1: 'Amina', 2: 'Amina Ali', 3: 'tok-1' });
  assert.deepEqual(sent[0].meta.hideVars, ['3']);
});

test('the reopening message has the same link', async () => {
  const url = TEMPLATE_BY_KEY.get('waitlist_open_link').types({ site: 'https://s.test' })['twilio/call-to-action'].actions[0].url;
  assert.equal(url, 'https://s.test/umrah-waitlist/open/{{3}}');
  await sendTemplate('waitlist_open_link', { to: '+254712345678', values: { name: 'Amina', offers: '1 package', token: 'tok-2' } });
  assert.deepEqual([sent.at(-1).variables[3], sent.at(-1).meta.hideVars], ['tok-2', ['3']]);
});
