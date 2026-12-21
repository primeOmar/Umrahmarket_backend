// Repeating WhatsApp campaigns and STOP handling for any number.
// whatsappService is mocked: nothing is sent to Twilio.
import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { db, resetAll, appModule } from '../pesapal/helpers/harness.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const sent = [];
const toE164Kenya = (raw) => {
  const d = String(raw || '').replace(/\D/g, '');
  if (d.startsWith('254') && d.length === 12) return `+${d}`;
  if (d.startsWith('0') && d.length === 10) return `+254${d.slice(1)}`;
  if (String(raw).startsWith('+') && d.length >= 8) return `+${d}`;
  return null;
};
mock.module(pathToFileURL(path.join(ROOT, 'services/whatsappService.js')).href, {
  namedExports: {
    toE164Kenya,
    getWhatsAppConfigStatus: () => ({ ready: true, problems: [] }),
    sendWhatsAppBroadcast: async ({ recipients, templateSid, broadcastId, buildVariables }) => {
      for (const r of recipients) sent.push({ to: r.phone, templateSid, broadcastId, vars: buildVariables(r) });
      return { sentCount: recipients.length, failedCount: 0, failed: [], abortedReason: null };
    },
    sendWhatsAppTemplate: async () => ({ ok: true }),
  },
});

const campaigns = await appModule('services/whatsappCampaigns.service.js');
const broadcast = await appModule('services/whatsappBroadcast.service.js');

const HX = (n) => `HX${String(n).padStart(32, '0')}`;
const HOUR = 3600 * 1000;
const base = {
  name: 'Ramadan promo', templateSid: HX(5), templateName: 'promo_seasonal_offer',
  variables: { 1: 'whatsapp/2026-12/ramadan.jpg', 2: '{name}', 3: '10% off Ramadan packages', 4: 'umrah-packages-kenya' },
  audience: 'numbers_only', extraNumbers: '0712000001\n0712000002', intervalDays: 7, sendHour: 10,
};

beforeEach(() => { resetAll(); sent.length = 0; });

test('schedule slots are at the send hour, Nairobi time', () => {
  // 2026-12-21 08:00 Nairobi = 05:00 UTC → today 10:00 Nairobi = 07:00 UTC
  const now = Date.UTC(2026, 11, 21, 5, 0);
  assert.equal(campaigns.firstRunAt(10, now).toISOString(), '2026-12-21T07:00:00.000Z');
  // 11:00 Nairobi: today's 10:00 has passed → tomorrow
  assert.equal(campaigns.firstRunAt(10, now + 3 * HOUR).toISOString(), '2026-12-22T07:00:00.000Z');
  assert.equal(campaigns.nextRunAfter(now, 7, 10).toISOString(), '2026-12-28T07:00:00.000Z');
  // 23:30 Nairobi on the 21st is already the 21st there, not the 22nd
  assert.equal(campaigns.nextRunAfter(Date.UTC(2026, 11, 21, 20, 30), 1, 9).toISOString(), '2026-12-22T06:00:00.000Z');
});

test('create checks every variable of our image templates (the picture included)', async () => {
  await assert.rejects(campaigns.createCampaign({ ...base, variables: { ...base.variables, 1: '' } }), /image path/);
  await assert.rejects(campaigns.createCampaign({ ...base, intervalDays: 0 }), /Repeat every/);
  const c = await campaigns.createCampaign(base, { by: 'admin-1' });
  assert.equal(c.active, true);
  assert.equal(c.interval_days, 7);
  assert.ok(new Date(c.next_run_at).getTime() > Date.now());
});

test('a due campaign is sent once, then scheduled interval_days later; STOP numbers are skipped', async () => {
  await broadcast.recordOptOut('+254712000002', true, 'STOP');
  const c = await campaigns.createCampaign(base);
  const due = Date.parse(c.next_run_at) + 60 * 1000;

  const results = await campaigns.runDueCampaigns(due);
  assert.equal(results.length, 1);
  assert.equal(results[0].sent, 1);
  assert.equal(results[0].optedOut, 1);
  assert.deepEqual(sent.map((s) => s.to), ['+254712000001']);
  assert.equal(sent[0].vars['1'], 'whatsapp/2026-12/ramadan.jpg');
  assert.equal(sent[0].vars['2'], 'there');

  const [b] = db.table('whatsapp_broadcasts');
  assert.equal(b.campaign_id, c.id);
  const after = db.table('whatsapp_campaigns')[0];
  assert.equal(after.run_count, 1);
  assert.equal(Date.parse(after.next_run_at), campaigns.nextRunAfter(due, 7, 10).getTime());

  // Same moment again (e.g. a second server instance): nothing more is sent.
  assert.deepEqual(await campaigns.runDueCampaigns(due), []);
  assert.equal(sent.length, 1);
});

test('editing the image changes what the next round sends; pause stops it', async () => {
  const c = await campaigns.createCampaign(base);
  await campaigns.updateCampaign(c.id, { variables: { ...base.variables, 1: 'whatsapp/2026-12/eid.jpg' } });
  await campaigns.runCampaignNow(c.id);
  assert.equal(sent.at(-1).vars['1'], 'whatsapp/2026-12/eid.jpg');

  await campaigns.setCampaignActive(c.id, false);
  const far = Date.now() + 30 * 24 * HOUR;
  assert.deepEqual(await campaigns.runDueCampaigns(far), []);
});

test('a campaign stops by itself after its end date', async () => {
  const c = await campaigns.createCampaign({ ...base, endsAt: new Date(Date.now() + 3 * 24 * HOUR).toISOString() });
  const due = Date.parse(c.next_run_at) + 60 * 1000;
  await campaigns.runDueCampaigns(due);
  const after = db.table('whatsapp_campaigns')[0];
  assert.equal(after.active, false, 'next round (7 days) is after the end date');
  assert.equal(after.next_run_at, null);
});

test('STOP then START for a number that is not a registered user', async () => {
  await broadcast.recordOptOut('+254712000009', true, 'STOP');
  let r = await broadcast.resolveRecipients({ audience: 'numbers_only', extraNumbers: '0712000009' });
  assert.equal(r.recipients.length, 0);
  assert.equal(r.optedOut, 1);
  await broadcast.recordOptOut('+254712000009', false, 'START');
  r = await broadcast.resolveRecipients({ audience: 'numbers_only', extraNumbers: '0712000009' });
  assert.equal(r.recipients.length, 1);
});

test('uploads are converted to a WhatsApp-safe JPEG (≤1600 px, under 5 MB)', async () => {
  const { default: sharp } = await import('sharp');
  const media = await appModule('services/whatsappMedia.service.js');
  const png = await sharp({ create: { width: 3000, height: 2000, channels: 4, background: { r: 10, g: 120, b: 80, alpha: 0.5 } } }).png().toBuffer();
  const out = await media.toWhatsAppJpeg(png);
  assert.equal(out.width, 1600);
  assert.ok(out.buffer.length < 5 * 1024 * 1024);
  assert.equal((await sharp(out.buffer).metadata()).format, 'jpeg');
  await assert.rejects(media.toWhatsAppJpeg(Buffer.from('<?php echo 1; ?>')), /JPG, PNG or WebP/);
});

test('a sample image saved from the dashboard unlocks image templates without a Render setting', async () => {
  const sids = await appModule('services/whatsappTemplateSids.js');
  const setup = await appModule('services/whatsappTemplateSetup.service.js');
  const saved = { media: process.env.WHATSAPP_MEDIA_BASE_URL, sample: process.env.WHATSAPP_SAMPLE_IMAGE };
  process.env.WHATSAPP_MEDIA_BASE_URL = 'https://cdn.example.com';
  delete process.env.WHATSAPP_SAMPLE_IMAGE;
  try {
    sids._setSettingsForTest({});
    assert.equal(setup.setupSettings().mediaReady, false);
    await sids.saveWhatsAppSetting('sample_image', 'whatsapp/2026-12/sample.jpg', 'admin-1');
    assert.equal(db.table('whatsapp_settings')[0].value, 'whatsapp/2026-12/sample.jpg');
    assert.equal(setup.setupSettings().sampleImage, 'whatsapp/2026-12/sample.jpg');
    assert.equal(setup.setupSettings().mediaReady, true);
  } finally {
    if (saved.media === undefined) delete process.env.WHATSAPP_MEDIA_BASE_URL; else process.env.WHATSAPP_MEDIA_BASE_URL = saved.media;
    if (saved.sample !== undefined) process.env.WHATSAPP_SAMPLE_IMAGE = saved.sample;
  }
});
