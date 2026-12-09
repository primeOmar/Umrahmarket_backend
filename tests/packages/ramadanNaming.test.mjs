// Ramadan package naming: which part of Ramadan a trip covers, and a unique
// name per agent.  node --test tests/packages/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ramadanInfo } from '../../utils/ramadan.js';
import { ramadanPackageName, normaliseName } from '../../utils/packageNaming.js';

// Umm al-Qura: 1 Ramadan 1448 = 8 Feb 2027, 1 Shawwal (Eid) = 9 Mar 2027.
test('segments of Ramadan 2027', () => {
  assert.equal(ramadanInfo('2027-02-06', '2027-02-17').label, 'First 10 Days');
  assert.equal(ramadanInfo('2027-02-17', '2027-02-28').label, 'Middle 10 Days');
  assert.equal(ramadanInfo('2027-02-27', '2027-03-08').label, 'Last 10 Days');
  assert.equal(ramadanInfo('2027-02-27', '2027-03-11').label, 'Last 10 Days + Eid');
  assert.equal(ramadanInfo('2027-02-20', '2027-03-08').label, 'Middle & Last 10 Days');
  assert.equal(ramadanInfo('2027-02-07', '2027-03-10').label, 'Full Ramadan + Eid');
  assert.equal(ramadanInfo('2027-02-27', '2027-03-11').year, 2027);
});

test('return date can come from nights', () => {
  assert.equal(ramadanInfo('2027-02-27', null, 12).label, 'Last 10 Days + Eid');
  assert.equal(ramadanInfo('2027-02-27', '', 12).label, 'Last 10 Days + Eid');
});

test('trips outside Ramadan, or touching it for under 3 days, are not Ramadan', () => {
  assert.equal(ramadanInfo('2027-01-10', '2027-01-20'), null);
  assert.equal(ramadanInfo('2027-03-07', '2027-03-14'), null); // 2 Ramadan days
  assert.equal(ramadanInfo('2027-06-01', '2027-06-14'), null);
  assert.equal(ramadanInfo('not-a-date', '2027-03-01'), null);
  assert.equal(ramadanInfo(undefined), null);
});

test('works for later years without hard-coded dates', () => {
  const r = ramadanInfo('2028-01-25', '2028-02-05');
  assert.equal(r.year, 2028);
  assert.equal(r.label, 'First 10 Days');
});

const spec = (from, to, nights, extra = {}) => ({
  ramadan: ramadanInfo(from, to, nights), duration: nights, departure: from,
  locationLabel: 'Makkah & Madinah', stars: 5, hotel: 'Swissotel Al Maqam', ...extra,
});

test('name says Ramadan, the segment, the year and the exact departure', () => {
  const name = ramadanPackageName(spec('2027-02-27', '2027-03-11', 12), new Set());
  assert.match(name, /^Ramadan 2027 Umrah — Last 10 Days \+ Eid · 12-Day Package from 27 Feb 2027/);
  assert.ok(name.length <= 120);
});

test('names are unique per agent: hotel, then #n', () => {
  const taken = new Set();
  const a = ramadanPackageName(spec('2027-02-27', '2027-03-11', 12), taken);
  const b = ramadanPackageName(spec('2027-02-27', '2027-03-11', 12), taken);
  const c = ramadanPackageName(spec('2027-02-27', '2027-03-11', 12), taken);
  assert.equal(new Set([a, b, c].map(normaliseName)).size, 3);
  assert.match(b, /Swissotel Al Maqam/);
  assert.match(c, / #2$/);
  assert.ok([a, b, c].every((n) => n.length <= 120));
});

test('different segments for the same agent never collide', () => {
  const taken = new Set();
  const first = ramadanPackageName(spec('2027-02-06', '2027-02-17', 11), taken);
  const last = ramadanPackageName(spec('2027-02-27', '2027-03-08', 9), taken);
  assert.match(first, /First 10 Days/);
  assert.match(last, /Last 10 Days/);
  assert.notEqual(first, last);
});

test('very long hotel / location still fits in 120 characters', () => {
  const long = spec('2027-02-20', '2027-03-11', 19, { locationLabel: 'Makkah, Madinah & Jeddah', hotel: 'Fairmont Makkah Clock Royal Tower Hotel With Haram View Rooms' });
  const taken = new Set();
  for (let i = 0; i < 4; i++) assert.ok(ramadanPackageName(long, taken).length <= 120);
});
