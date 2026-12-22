// Contact-detail redaction for public package photos.
//
//   node --test --experimental-test-module-mocks tests/images/
//   RUN_OCR_E2E=1 …   also runs real Tesseract on a generated poster
//                      (downloads eng.traineddata on first run).
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import { db, appModule, call, makeRes, AGENT_ID } from '../pesapal/helpers/harness.mjs';

// R2 is replaced by a recorder; redaction can be forced to fail.
const r2Puts = [];
const redaction = { fail: false, real: null };
mock.module('@aws-sdk/client-s3', {
  namedExports: {
    S3Client: class { async send(cmd) { r2Puts.push(cmd.input); return {}; } },
    PutObjectCommand: class { constructor(input) { this.input = input; } },
    DeleteObjectsCommand: class { constructor(input) { this.input = input; } },
    GetObjectCommand: class { constructor(input) { this.input = input; } },
    ListObjectsV2Command: class { constructor(input) { this.input = input; } },
  },
});
const realLib = await appModule('lib/contactRedaction.js');
mock.module(new URL('../../lib/contactRedaction.js', import.meta.url).href, {
  namedExports: {
    ...realLib,
    redactContactDetails: async (buf, mime) => {
      if (redaction.fail) throw new Error('OCR timed out');
      return { buffer: Buffer.concat([Buffer.from('CLEAN'), buf]), mime, redactions: [{ types: ['phone'], left: 0, top: 0, width: 1, height: 1 }], ocrMs: 1 };
    },
  },
});

const { findSensitiveSpans } = realLib;
const hidden = (text, ctx) => findSensitiveSpans(text, ctx).map((s) => text.slice(s.start, s.end).trim());
const hides = (text, needle, ctx) => hidden(text, ctx).some((h) => h.includes(needle) || needle.includes(h) && h.length >= 4);
const nothing = (text, ctx) => assert.deepEqual(findSensitiveSpans(text, ctx), [], `should keep: ${text}`);

// ── Rules: what must be hidden ──────────────────────────────────────────────
test('phones: Kenyan and international formats', () => {
  for (const t of ['Call 0712 345 678', '+254 712 345 678 today', 'Tel 0712-345-678', '+966 55 123 4567', '(0712) 345678', '0112345678']) {
    assert.ok(findSensitiveSpans(t).some((s) => s.type === 'phone'), t);
  }
});

test('emails, including OCR-garbled ones', () => {
  assert.ok(hides('Write to bookings@alnoor.co.ke now', 'bookings@alnoor.co.ke'));
  assert.ok(hides('bookings @ alnoor . com', 'bookings @ alnoor . com'));
  assert.ok(hides('alnoortravel gmail com', 'gmail'));
  assert.ok(hides('Email: info at alnoor dot com', 'info at alnoor dot com'));
});

test('websites, links and social handles', () => {
  assert.ok(hides('Visit www.alnoortravel.co.ke', 'www.alnoortravel.co.ke'));
  assert.ok(hides('alnoortravel.com', 'alnoortravel.com'));
  assert.ok(hides('chat wa.me/254712345678', 'wa.me/254712345678'));
  assert.ok(hides('Follow @alnoor_travel', '@alnoor_travel'));
  assert.ok(hides('Instagram: alnoor.umrah', 'alnoor.umrah'));
});

test('M-Pesa and bank details', () => {
  assert.ok(hides('Paybill 522522 Account 1234567', '522522'));
  assert.ok(hides('Paybill 522522 Account 1234567', '1234567'));
  assert.ok(hides('Till No 987654', '987654'));
  assert.ok(hides('Buy Goods 987654', '987654'));
  assert.ok(hides('Equity Bank A/C 0123456789012', '0123456789012'));
  assert.ok(hides('KCB Bank, Account No. 1100 2233 44', '1100 2233 44'));
  assert.ok(hides('IBAN SA03 8000 0000 6080 1016 7519', 'SA03 8000 0000 6080 1016 7519'));
});

test('a label on the line above hides the number below', () => {
  assert.ok(hides('11002233', '11002233', { keywordAbove: true }));
  nothing('11002233'); // a lone 8-digit number with no label stays (could be a booking code)
});

// ── Rules: what must stay visible ───────────────────────────────────────────
test('prices, dates, durations and package text stay visible', () => {
  nothing('RAMADAN UMRAH 2027');
  nothing('From KES 250,000 per person');
  nothing('USD 1,850 per pilgrim');
  nothing('14 Nights Makkah and Madinah');
  nothing('Departure 12.03.2027');
  nothing('15 March 2027 - 29 March 2027');
  nothing('Valid till 30 March 2027');
  nothing('Valid till: 30 March 2027');
  nothing('5 star hotel, 300m from Haram');
  nothing('Includes visa, flights, accommodation and ziyarah');
});

// ── Upload middleware: fail closed, nothing published unchecked ─────────────
const { uploadImagesToR2 } = await appModule('middleware/uploads/Uploadtocloudflare.js');
const PNG = Buffer.from('89504E470D0A1A0A0000000D49484452000000010000000108060000001F15C4890000000D49444154789C6360000002000154A24F5D0000000049454E44AE426082', 'hex');
const files = (n) => Array.from({ length: n }, (_, i) => ({ buffer: PNG, mimetype: 'image/png', originalname: `p${i}.png` }));

async function runUpload(n) {
  // Only agents may upload package photos (staging guard), as every real upload is.
  const req = { files: files(n), userId: AGENT_ID, user: { id: AGENT_ID, role: 'agent' }, ip: '127.0.0.1' };
  const res = makeRes();
  let nextCalled = false;
  await uploadImagesToR2(req, res, () => { nextCalled = true; });
  return { req, res, nextCalled };
}

test('upload: every photo is cleaned before upload and redactions are reported', async () => {
  r2Puts.length = 0; redaction.fail = false;
  const { req, nextCalled } = await runUpload(3);
  assert.equal(nextCalled, true);
  assert.equal(r2Puts.length, 3);
  assert.ok(r2Puts.every((p) => p.Body.subarray(0, 5).toString() === 'CLEAN'));
  assert.ok(r2Puts.every((p) => p.Key.endsWith('.png')));
  assert.equal(req.imageRedactions.length, 3);
});

test('upload: if any photo cannot be scanned, NOTHING is uploaded (503)', async () => {
  r2Puts.length = 0; redaction.fail = true;
  const { res, nextCalled } = await runUpload(3);
  redaction.fail = false;
  assert.equal(res.statusCode, 503);
  assert.equal(nextCalled, false);
  assert.equal(r2Puts.length, 0);
});

// ── Kept photo URLs can't smuggle in an unredacted image ────────────────────
test('kept image URLs: only our uploads or photos already on the agent’s packages', async () => {
  process.env.CLOUDFLARE_R2_PUBLIC_URL = 'https://pub.test.invalid';
  const { filterKeptImageUrls } = await appModule('controllers/packages/createpackages.controller.js');
  db.reset();
  db.table('packages').push({ id: 'p1', created_by: AGENT_ID, image_urls: ['https://images.unsplash.com/old-stock.jpg'] });
  db.table('packages').push({ id: 'p2', created_by: 'someone-else', image_urls: ['https://elsewhere.test/theirs.jpg'] });
  const kept = await filterKeptImageUrls([
    'https://pub.test.invalid/packages/a/1.jpg',
    'https://images.unsplash.com/old-stock.jpg',
    'https://evil.test/unblurred-poster.jpg',
    'https://elsewhere.test/theirs.jpg',
    'https://pub.test.invalid/documents/a/passport.jpg',
  ], AGENT_ID);
  assert.deepEqual(kept, ['https://pub.test.invalid/packages/a/1.jpg', 'https://images.unsplash.com/old-stock.jpg']);
});

// ── Real OCR end to end (opt-in) ────────────────────────────────────────────
test('E2E: real OCR blurs contact details on a poster and keeps the rest', { skip: !process.env.RUN_OCR_E2E }, async () => {
  const sharp = (await import('sharp')).default;
  const line = (y, t, size = 40) => `<text x="60" y="${y}" font-family="Arial" font-size="${size}" fill="#fff">${t}</text>`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="900"><rect width="100%" height="100%" fill="#0d3d2b"/>
    ${line(110, 'RAMADAN UMRAH 2027', 64)}${line(300, 'From KES 250,000 per person', 44)}
    ${line(490, 'Call / WhatsApp: 0712 345 678')}${line(570, 'Email: bookings@alnoortravel.co.ke')}
    ${line(650, 'Paybill 522522  Account 1234567')}${line(730, 'Equity Bank A/C 0123456789012')}${line(810, 'www.alnoortravel.co.ke')}</svg>`;
  const input = await sharp(Buffer.from(svg)).jpeg().toBuffer();
  const out = await realLib.redactContactDetails(input, 'image/jpeg');
  const types = new Set(out.redactions.flatMap((r) => r.types));
  for (const t of ['phone', 'email', 'account_number', 'url']) assert.ok(types.has(t), `expected ${t} in ${[...types]}`);
  assert.ok(out.redactions.every((r) => r.top > 400), 'title and price must not be blurred');
  const meta = await sharp(out.buffer).metadata();
  assert.equal(meta.exif, undefined);
  await realLib.terminateRedactionWorker();
});

// ── Typed package text (description, highlights, itinerary …) ───────────────
const { maskContactDetails } = realLib;

test('description: contact and payment details become ••••, the rest is kept', () => {
  const cases = [
    ['Book now! Call 0712 345 678 for details.', 'Book now! Call •••• for details.'],
    ['WhatsApp +254712345678 or email info@alahbaab.com', 'WhatsApp •••• or email ••••'],
    ['Visit Alahbaab.com for more', 'Visit •••• for more'],
    ['Pay via M-Pesa Paybill 522522 Account 1234567', 'Pay via M-Pesa Paybill •••• Account ••••'],
    ['Deposit to Equity Bank A/C 0123456789012.', 'Deposit to Equity Bank A/C ••••.'],
    ['Follow us @alahbaab_travel today', 'Follow us •••• today'],
    ['Contact: info at alahbaab dot com. Limited seats!', 'Contact: ••••. Limited seats!'],
  ];
  for (const [input, expected] of cases) assert.equal(maskContactDetails(input), expected, input);
});

test('description: ordinary package text is unchanged', () => {
  const keep = [
    '14 nights in Makkah and Madinah, 5-star hotels 300m from the Haram.',
    'From KES 250,000 per person. First 10 days of Ramadan $1,400.',
    'Departure 12.03.2027, return 26.03.2027. Valid till 30 March 2027.',
    'Call us about 2027 packages with a 15000 KES deposit.',
    'Live the experience of Umrah with our guided Ziyarah.',
    'Includes return ticket, Umrah visa, 1-year multiple entry.',
    'Line one\nLine two with 12 pilgrims',
  ];
  for (const t of keep) assert.equal(maskContactDetails(t), t);
});

test('description: payment label on one line hides the number on the next', () => {
  assert.equal(maskContactDetails('Lipa na M-Pesa Till No:\n987654'), 'Lipa na M-Pesa Till No:\n••••');
});

test('description: non-strings pass through', () => {
  assert.equal(maskContactDetails(null), null);
  assert.equal(maskContactDetails(''), '');
});
