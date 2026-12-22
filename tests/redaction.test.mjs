// node --test tests/redaction.test.mjs
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { HIDDEN, maskContactText, posterLineIsSensitive, publicPackage } from '../services/contactRedaction.service.js';
import { closePhotoChecker, redactPhoto, regionsToBlur } from '../services/photoRedaction.service.js';

const sharp = createRequire(import.meta.url)('sharp');
after(closePhotoChecker);

// All numbers below are invented.
const SECRET = [
  'Call 0712345678', 'Call 0712 345 678', 'Call 0712-345-678', 'Call (0712) 345 678', '0.7.1.2.3.4.5.6.7.8',
  'O712345678', '0 7 1 2 3 4 5 6 7 8', '0112345678', '+254 712 345 678', '+254 (0) 712 345 678', '254712345678',
  '00254 712 345 678', '+255 713 123 456', '+252 61 5123456', '+44 7700 900123', '+966 50 123 4567', '020 2345678',
  '712345678', '712 345 678', '٠٧١٢٣٤٥٦٧٨', '０７１２３４５６７８', '0712​345678', '0️⃣7️⃣1️⃣2️⃣3️⃣4️⃣5️⃣6️⃣7️⃣8️⃣',
  'zero seven one two three four five six seven eight',
  'agent@example.com', 'agent @ example.com', 'agent (at) example (dot) com', 'agent gmail.com',
  'https://wa.me/254712345678', 'chat.whatsapp.com/AbCdEfGh', 't.me/someagent',
  'Paybill 123456', 'Pay bill: 123 456', 'PAYBILL NO. 123456', 'Till 543210', 'Till No: 54 32 10', 'Buy goods 543210',
  'Account: 0012345678', 'A/C no 12345678', 'Acc 998877', 'A/C Name: Some Travel Ltd', 'Account name - Some Travel Ltd',
  'M-Pesa to 543210', 'Lipa na Mpesa 543210', 'Send money 0712345678', 'Equity Bank 1234567890', '1234567890123',
];

const SAFE = [
  '9-Day Umrah Package December 2026 — Makkah & Madinah (4★ Hotels) | Book from Kenya',
  '10-Day Umrah Package December 2026 — Makkah & Madinah (4★ Hotels) | Book from Kenya',
  '6-Day Umrah Package December 2026 — Makkah (3★ Hotels) | Book from Kenya',
  'UMANAA TRAVEL AGENCY LTD', 'Abu lujeyna travel', 'UMRH2026017',
  'From 17 December 2026 to 26 December 2026', '2026-12-17 to 2026-12-26', '2026-12-03 2026-12-07',
  '01.12.2026-10.12.2026', '01-12-2026 - 10-12-2026', '17/12/2026', 'Departs 07:30, returns 18:45',
  'Price $1,300 or KES 169,000', 'USD 1300 per person', 'KES 250,000', 'budget 300000', '1472.5',
  '900m from Haram', '5 minutes', 'Zamzam water (5L)', '24/7 customer support', 'Group: 10-50 people',
  'Create an account to book', 'Offer open till December', 'Visa processing', 'Room 2, 3 or 4 sharing',
  'Booking Reference: 12345678-1234-4123-8123-123456789012',
  'Abu Bakr and Umar sites', 'Email confirmation is sent by UmrahMarket', 'Pay safely with M-Pesa in the app',
];

for (const text of SECRET) {
  test(`hides: ${text}`, () => {
    const out = maskContactText(text);
    assert.ok(out.includes(HIDDEN), out);
    assert.doesNotMatch(out, /\d{4}|@|wa\.me|Some Travel/);
  });
}
for (const text of SAFE) {
  test(`keeps: ${text}`, () => assert.equal(maskContactText(text), text));
}

test('keeps the words around a detail', () => {
  assert.equal(maskContactText('Great hotel. Call 0712345678 today'), `Great hotel. Call ${HIDDEN} today`);
});

test('is stable when run twice', () => {
  for (const text of SECRET) assert.equal(maskContactText(maskContactText(text)), maskContactText(text));
});

test('cleans every text field of a package, and nothing else', () => {
  const id = '3201457d-70af-4136-8393-8906d83850dd';
  const out = publicPackage({
    id,
    price: 1300,
    name: 'Umrah 0712345678',
    highlights: ['Paybill 123456', 'Breakfast'],
    itinerary: [{ day: 1, title: 'Email a@example.com', activities: ['+254712345678'] }],
    city_hotels: { jeddah: { hotel_name: 'Hotel', hotel_address: 'Till 543210' } },
    image_urls: ['https://cdn.example/packages/1791807437569-ab.jpg'],
  });
  assert.doesNotMatch(JSON.stringify([out.name, out.highlights, out.itinerary, out.city_hotels]), /0712|123456|@|543210|254712/);
  assert.equal(out.id, id);
  assert.equal(out.price, 1300);
  assert.equal(out.itinerary[0].day, 1);
  assert.deepEqual(out.image_urls, ['https://cdn.example/packages/1791807437569-ab.jpg']);
});

for (const line of ['919700', 'Paybill:', 'premier bank', 'www.sometravel.co.ke', 'A/C Name: Some Ltd', 'WhatsApp us']) {
  test(`poster hides: ${line}`, () => assert.ok(posterLineIsSensitive(line, 90)));
}
for (const line of ['UMRAH PACKAGE', 'For USD 1,300 Only', 'KES 250000', '9 NOVEMBER - 18 NOVEMBER', 'Accommodation', 'Visa Processing']) {
  test(`poster keeps: ${line}`, () => assert.ok(!posterLineIsSensitive(line, 90)));
}

test('a footer goes to the edge, a middle line stays small', () => {
  const footer = regionsToBlur([
    { left: 100, right: 400, top: 880, bottom: 900 },
    { left: 600, right: 800, top: 920, bottom: 940 },
  ], 1000, 1000);
  assert.deepEqual([footer[0].left, footer[0].width, footer[0].top + footer[0].height], [0, 1000, 1000]);

  const middle = regionsToBlur([{ left: 300, right: 500, top: 500, bottom: 520 }], 1000, 1000);
  assert.ok(middle[0].width < 400 && middle[0].height < 60);
});

// ── The real OCR, on posters drawn here ─────────────────────────────────────

const poster = (body, background = '#0D3D2B') => sharp(Buffer.from(
  `<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="1300">
     <rect width="1000" height="1300" fill="${background}"/>
     <g font-family="Arial, sans-serif" text-anchor="middle">${body}</g>
   </svg>`,
)).jpeg().toBuffer();

const words = (y, text, fill = '#ffffff', size = 42) =>
  `<text x="500" y="${y}" font-size="${size}" font-weight="bold" fill="${fill}">${text}</text>`;

async function bandDifference(before, after, top, height) {
  const read = (buffer) => sharp(buffer).extract({ left: 100, top, width: 800, height }).greyscale().raw().toBuffer();
  const [a, b] = await Promise.all([read(before), read(after)]);
  let total = 0;
  for (let i = 0; i < a.length; i += 1) total += Math.abs(a[i] - b[i]);
  return total / a.length;
}

const TITLE = words(330, 'DECEMBER UMRAH', '#ffffff', 70) + words(430, 'For USD 1,300 Only');

for (const [name, detail, colour, background, y] of [
  ['phone at the bottom', 'Call 0712 345 678', '#ffffff', '#0D3D2B', 1180],
  ['gold Paybill', 'Paybill: 123456', '#C9A84C', '#0D3D2B', 1180],
  ['email on white', 'bookings@example.com', '#0D3D2B', '#ffffff', 1180],
  ['account in the middle', 'Account: 0012345678', '#ffffff', '#1A6B4A', 700],
  ['phone at the top', '+254 712 345 678', '#ffffff', '#0D3D2B', 120],
  ['red till number', 'Till No: 543210', '#B91C1C', '#ffffff', 1180],
  ['small print', '0712345678', '#ffffff', '#0D3D2B', 1180],
]) {
  test(`photo: ${name} is blurred, the title stays`, { timeout: 180_000 }, async () => {
    const title = background === '#ffffff' ? TITLE.replaceAll('#ffffff', '#0D3D2B') : TITLE;
    const before = await poster(title + words(y, detail, colour, name === 'small print' ? 22 : 42), background);
    const result = await redactPhoto(before);
    assert.equal(result.redacted, true);
    assert.ok(await bandDifference(before, result.buffer, y - 40, 55) > 4, 'detail unchanged');
    assert.ok(await bandDifference(before, result.buffer, 260, 190) < 4, 'title damaged');
  });
}

test('photo: a clean poster is left alone', { timeout: 180_000 }, async () => {
  const before = await poster(TITLE + words(800, 'Flights, Visa and Hotels'));
  const result = await redactPhoto(before);
  assert.equal(result.redacted, false);
  assert.ok(await bandDifference(before, result.buffer, 260, 600) < 4);
});

test('photo: metadata is removed', { timeout: 180_000 }, async () => {
  const before = await sharp(await poster(TITLE)).withExif({ IFD0: { Copyright: 'call 0712345678' } }).jpeg().toBuffer();
  const { buffer } = await redactPhoto(before);
  assert.equal((await sharp(buffer).metadata()).exif, undefined);
});

test('photo: unreadable files are refused', async () => {
  await assert.rejects(redactPhoto(Buffer.from('not an image')), { status: 400 });
});
