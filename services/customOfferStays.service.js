// Hotel stays in an agent's custom offer: hotel, stars, distance, address and
// check-in / check-out for each city. An agent who cannot name a hotel yet
// says why, and the client reads that before booking.
const LABELS = { makkah: 'Makkah', madinah: 'Madinah', jeddah: 'Jeddah' };
const DATE = /^\d{4}-\d{2}-\d{2}$/;
export const HOTEL_TBC = 'Hotel to be confirmed';

export const citiesOf = (route) => String(route || 'makkah_madinah').split('_').filter((c) => LABELS[c]);
// Jeddah is usually a stop on the way, so its hotel is optional.
const neededCities = (route) => citiesOf(route).filter((c) => c !== 'jeddah');
export const nightsBetween = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 86400000);

/** Reads the stays from what the agent sent into `o`. clean(text, max) sanitises text. */
export function readStays(raw, o, clean) {
  const cities = citiesOf(o.route);
  for (const city of cities) {
    const text = { hotel: 120, distance: 30, address: 120 };
    for (const [k, max] of Object.entries(text)) {
      const v = clean(raw[`${city}_${k}`], max);
      if (v) o[`${city}_${k}`] = v;
    }
    const stars = parseInt(raw[`${city}_stars`], 10);
    if (stars >= 1 && stars <= 5) o[`${city}_stars`] = stars;
    const [from, to] = [raw[`${city}_check_in`], raw[`${city}_check_out`]];
    // Both or neither: the packages table refuses half a stay.
    if (DATE.test(from ?? '') && DATE.test(to ?? '') && nightsBetween(from, to) > 0) {
      o[`${city}_check_in`] = from;
      o[`${city}_check_out`] = to;
    }
  }
  const note = clean(raw.hotel_note, 300);
  const open = neededCities(o.route).filter((c) => Array.isArray(raw.unconfirmed_hotels) && raw.unconfirmed_hotels.includes(c) && !o[`${c}_hotel`]);
  if (note && open.length) { o.unconfirmed_hotels = open; o.hotel_note = note; }

  // The first check-in and last check-out are the trip dates.
  const stays = staysOf(o);
  if (stays.length) {
    o.departure_date = stays[0].from;
    o.return_date = stays.map((s) => s.to).sort().at(-1);
    o.nights = nightsBetween(o.departure_date, o.return_date);
  }
  return o;
}

/** [{ city, label, from, to }], earliest first. */
export function staysOf(o) {
  return Object.keys(LABELS).filter((c) => o[`${c}_check_in`] && o[`${c}_check_out`])
    .map((c) => ({ city: c, label: LABELS[c], from: o[`${c}_check_in`], to: o[`${c}_check_out`] }))
    .sort((a, b) => (a.from < b.from ? -1 : a.from > b.from ? 1 : 0));
}

/** A message for the agent when two stays cover the same night, or null. */
export function stayClash(o) {
  const s = staysOf(o);
  const i = s.findIndex((x, n) => n > 0 && x.from < s[n - 1].to);
  return i < 0 ? null : `The ${s[i - 1].label} and ${s[i].label} stays overlap. Check the check-in and check-out dates.`;
}

const unconfirmed = (o, city) => !!o.hotel_note && (o.unconfirmed_hotels || []).includes(city);

/** What is missing about the hotels before the offer can be booked. */
export function missingStays(o, { needHotels = false } = {}) {
  const out = [];
  const cities = neededCities(o.route);
  const dated = cities.filter((c) => o[`${c}_check_in`]);
  for (const c of cities) {
    if ((!o[`${c}_hotel`] || !o[`${c}_stars`]) && (needHotels || !unconfirmed(o, c))) out.push(`the ${LABELS[c]} hotel name and stars`);
    // One stay without the other would sell only part of the trip.
    if (dated.length && !dated.includes(c)) out.push(`the ${LABELS[c]} check-in and check-out dates`);
  }
  return out;
}

/** The hotel columns of the package row. */
export function stayColumns(o) {
  const cities = citiesOf(o.route);
  const row = {};
  for (const c of ['makkah', 'madinah']) {
    const on = cities.includes(c);
    const only = on && cities.length === 1; // one city: the whole trip is that stay
    row[`${c}_hotel_name`] = on ? o[`${c}_hotel`] || (unconfirmed(o, c) ? HOTEL_TBC : null) : null;
    row[`${c}_hotel_rating`] = on && o[`${c}_stars`] ? String(o[`${c}_stars`]) : null;
    row[`${c}_hotel_distance`] = (on && o[`${c}_distance`]) || null;
    row[`${c}_hotel_address`] = (on && o[`${c}_address`]) || null;
    row[`${c}_check_in_date`] = (on && o[`${c}_check_in`]) || (only ? o.departure_date : null);
    row[`${c}_check_out_date`] = (on && o[`${c}_check_out`]) || (only ? o.return_date : null);
  }
  row.city_hotels = cities.includes('jeddah') && o.jeddah_hotel ? { jeddah: {
    hotel_name: o.jeddah_hotel, hotel_rating: o.jeddah_stars ?? null, hotel_distance: o.jeddah_distance ?? null,
    hotel_address: o.jeddah_address ?? null, check_in_date: o.jeddah_check_in ?? null, check_out_date: o.jeddah_check_out ?? null,
  } } : {};
  return row;
}

/** One line per city for emails and the superadmin, e.g. "Hilton (5★), 200m, 2027-03-01 to 2027-03-05 (4 nights)". */
export function stayLines(o) {
  return Object.keys(LABELS).map((c) => {
    const [from, to] = [o[`${c}_check_in`], o[`${c}_check_out`]];
    const stars = o[`${c}_stars`] ? ` (${o[`${c}_stars`]}★)` : '';
    const name = o[`${c}_hotel`] || (unconfirmed(o, c) ? 'To be confirmed' : null);
    return [`${LABELS[c]} hotel`, [name && `${name}${stars}`, o[`${c}_distance`],
      from && to && `${from} to ${to} (${nightsBetween(from, to)} night${nightsBetween(from, to) === 1 ? '' : 's'})`].filter(Boolean).join(', ')];
  }).concat([['Why not confirmed', o.hotel_note]]).filter(([, v]) => v);
}
