// Which part of Ramadan a trip covers, from its travel dates.
//
// Uses the Umm al-Qura calendar (Saudi Arabia's official calendar, the one
// Umrah operators plan by) through the built-in Intl API — no hard-coded
// dates, so it keeps working every year. Moon sighting can move the real start
// by a day; segments are wide enough that this rarely changes the label.
//
// Mirrored in umrah-market/src/utils/ramadan.js (dashboard name preview).

const DAY_MS = 86400000;
const MAX_TRIP_DAYS = 120;

const hijri = new Intl.DateTimeFormat('en-u-ca-islamic-umalqura', {
  day: 'numeric', month: 'numeric', year: 'numeric', timeZone: 'UTC',
});

function hijriParts(ms) {
  const parts = Object.fromEntries(hijri.formatToParts(new Date(ms)).map((p) => [p.type, p.value]));
  return { day: Number(parts.day), month: Number(parts.month) };
}

const parseDay = (s) => {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(s)) return NaN;
  return Date.parse(`${s.slice(0, 10)}T12:00:00Z`);
};

const SEGMENTS = [
  { key: 'first', label: 'First 10 Days', from: 1, to: 10 },
  { key: 'middle', label: 'Middle 10 Days', from: 11, to: 20 },
  { key: 'last', label: 'Last 10 Days', from: 21, to: 30 },
];

/**
 * @param {string} from  departure 'YYYY-MM-DD'
 * @param {string} [to]  return 'YYYY-MM-DD' (or derived from nights)
 * @param {number} [nights]
 * @returns {null | { year:number, label:string, segments:string[], ramadanDays:number, includesEid:boolean }}
 *   null when the trip has fewer than 3 days in Ramadan.
 */
export function ramadanInfo(from, to, nights) {
  const start = parseDay(from);
  if (!Number.isFinite(start)) return null;
  let end = parseDay(to);
  if (!Number.isFinite(end) || end < start) end = Number(nights) > 0 ? start + Number(nights) * DAY_MS : start;
  if ((end - start) / DAY_MS > MAX_TRIP_DAYS) end = start + MAX_TRIP_DAYS * DAY_MS;

  const counts = { first: 0, middle: 0, last: 0 };
  let ramadanDays = 0;
  let firstRamadanMs = null;
  let includesEid = false;
  for (let ms = start; ms <= end; ms += DAY_MS) {
    const { day, month } = hijriParts(ms);
    if (month === 9) {
      ramadanDays += 1;
      if (firstRamadanMs == null) firstRamadanMs = ms;
      counts[SEGMENTS.find((s) => day >= s.from && day <= s.to)?.key ?? 'last'] += 1;
    } else if (month === 10 && day === 1 && ramadanDays > 0) {
      includesEid = true;
    }
  }
  if (ramadanDays < 3) return null;

  let segments;
  if (counts.first >= 5 && counts.middle >= 5 && counts.last >= 5) {
    segments = ['first', 'middle', 'last'];
  } else {
    segments = SEGMENTS.filter((s) => counts[s.key] >= 4).map((s) => s.key);
    if (!segments.length) segments = [SEGMENTS.reduce((a, b) => (counts[b.key] > counts[a.key] ? b : a)).key];
  }

  const byKey = Object.fromEntries(SEGMENTS.map((s) => [s.key, s]));
  let label;
  if (segments.length === 3) label = 'Full Ramadan';
  else if (segments.length === 2) label = `${byKey[segments[0]].label.split(' ')[0]} & ${byKey[segments[1]].label}`;
  else label = byKey[segments[0]].label;
  if (includesEid && segments.includes('last')) label += ' + Eid';

  return { year: new Date(firstRamadanMs).getUTCFullYear(), label, segments, ramadanDays, includesEid };
}
