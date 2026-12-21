// Automatic WhatsApp messages about agent documents. whatsappService is mocked.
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
      // what the real sender logs, so cooldowns can be checked
      db.table('whatsapp_messages').push({ template_name: templateName, recipient_profile_id: meta?.recipientId, status: 'sent', created_at: new Date(clock).toISOString() });
      return { ok: true };
    },
    toE164Kenya: (p) => p,
    getWhatsAppConfigStatus: () => ({ ready: true, problems: [] }),
    sendWhatsAppBroadcast: async () => ({ sentCount: 0, failedCount: 0, failed: [] }),
  },
});

const catalog = await appModule('services/whatsappTemplates.catalog.js');
const docs = await appModule('services/agentDocumentNotify.service.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const DAY = 24 * 3600 * 1000;
const AGENT = 'a0000000-0000-4000-8000-000000000001';

beforeEach(() => {
  resetAll(); sent.length = 0; clock = Date.now();
  for (const t of catalog.TEMPLATES) delete process.env[t.envVar];
  process.env.WHATSAPP_TEMPLATE_AGENT_DOCUMENT_REJECTED = HX(1);
  process.env.WHATSAPP_TEMPLATE_AGENT_VERIFIED = HX(2);
  process.env.WHATSAPP_TEMPLATE_AGENT_DOCUMENTS_FIX_REMINDER = HX(3);
  db.table('profiles').push({ id: AGENT, role: 'agent', first_name: 'Hassan', phone: '+254712000001', verification_status: 'rejected' });
});

test('a rejected document is named, with the reason, in the WhatsApp to the agent', async () => {
  await docs.notifyDocumentRejected(AGENT, 'tourism', 'The licence has expired.');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].templateName, 'agent_document_rejected');
  assert.deepEqual(sent[0].variables, { 1: 'Hassan', 2: 'Tourism Licence', 3: 'The licence has expired.' });

  await docs.notifyDocumentRejected(AGENT, null, '');
  assert.equal(sent[1].variables['2'], 'verification documents');
  assert.match(sent[1].variables['3'], /unclear/);
});

test('verified notice; nothing is sent while the template is not live or the agent opted out', async () => {
  await docs.notifyAgentVerified(AGENT);
  assert.equal(sent.at(-1).templateName, 'agent_verified');

  delete process.env.WHATSAPP_TEMPLATE_AGENT_VERIFIED;
  await docs.notifyAgentVerified(AGENT);
  assert.equal(sent.length, 1);

  db.table('profiles')[0].whatsapp_opt_in = false;
  await docs.notifyDocumentRejected(AGENT, 'krapin', 'Blurred');
  assert.equal(sent.length, 1);
});

test('fix-your-documents reminder: after 2 days, every 3 days, at most 3 times', async () => {
  const reviewed = Date.now();
  db.table('agent_documents').push({
    user_id: AGENT, tourism_status: 'rejected', tourism_reviewed_at: new Date(reviewed).toISOString(),
    krapin_status: 'rejected', krapin_reviewed_at: new Date(reviewed).toISOString(), incorporation_status: 'approved',
  });

  clock = reviewed + 1 * DAY; // just rejected: they already got agent_document_rejected
  assert.equal((await docs.runRejectedDocumentReminders(clock)).sent, 0);

  clock = reviewed + 2.5 * DAY;
  assert.equal((await docs.runRejectedDocumentReminders(clock)).sent, 1);
  assert.equal(sent.at(-1).variables['2'], 'Tourism Licence, KRA PIN certificate');

  clock = reviewed + 4 * DAY; // only 1.5 days since the last reminder
  assert.equal((await docs.runRejectedDocumentReminders(clock)).sent, 0);

  for (const d of [6, 9, 12, 15]) { clock = reviewed + d * DAY; await docs.runRejectedDocumentReminders(clock); }
  assert.equal(sent.filter((s) => s.templateName === 'agent_documents_fix_reminder').length, 3);
});

test('no reminder once the rejected documents are replaced', async () => {
  db.table('agent_documents').push({ user_id: AGENT, tourism_status: 'pending', krapin_status: 'approved' });
  assert.equal((await docs.runRejectedDocumentReminders(Date.now() + 10 * DAY)).sent, 0);
});

test('new season / Umrah templates follow WhatsApp rules and link agents straight to batch upload', () => {
  for (const key of ['umrah_reopened', 'umrah_closing_soon', 'agent_umrah_reopened', 'agent_season_packages', 'agent_document_rejected', 'agent_documents_fix_reminder', 'agent_verified']) {
    const t = catalog.TEMPLATE_BY_KEY.get(key);
    assert.ok(t, key);
    assert.deepEqual(catalog.lintTemplate(t), [], key);
  }
  const body = catalog.contentCreateBody(catalog.TEMPLATE_BY_KEY.get('agent_umrah_reopened'), { site: 'https://www.umrahmarket.net', media: 'm' });
  assert.equal(body.types['twilio/call-to-action'].actions[0].url, 'https://www.umrahmarket.net/agent/dashboard?tab=packages&batch=1');
});
