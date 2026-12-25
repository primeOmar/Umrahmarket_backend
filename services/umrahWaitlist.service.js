// services/umrahWaitlist.service.js
// The Umrah waiting list: registered pilgrims who want to be told when Umrah
// reopens. Not a booking. Each person has one entry (when they want to go, who
// is travelling, budget, WhatsApp number) and one saved passport per traveller.
// A saved passport can be used later when booking (controllers/passport →
// useSavedPassport). Messages: services/umrahWaitlistNotify.service.js.
// Tables: sql/2026-12-24_umrah_waitlist.sql, sql/2026-12-25_waitlist_phone_verified.sql.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { extractPassport } from '../lib/passportOcr.js';
import { uploadPassportBuffer, deletePassportKeys } from '../middleware/uploads/PassportUpload.js';
import { getUsdKesRate, kesToUsd } from './currency.service.js';
import { deriveClientCountry, isCountryPricingAvailable, resolvePriceTiers } from './pricing.service.js';
import { phoneProvenAt } from './umrahWaitlistPhone.service.js';
import { isPackageExpired, notExpiredFilter } from '../utils/packageExpiry.js';

export class WaitlistError extends Error {
  constructor(message, status = 400, code = undefined) { super(message); this.status = status; this.code = code; }
}

const LIST = 'umrah_waitlist';
const PASSPORTS = 'umrah_waitlist_passports';
const MISSING = new Set(['42P01', 'PGRST205', '42703', 'PGRST204']);
const MIN_OCR_CONFIDENCE = 45; // same as the booking passport check
const OCR_TIMEOUT_MS = 45_000;
const MAX_TRAVELLERS = 30;
export const CONFIRMED = new Set(['verified', 'manual_review']);

/** Unwrap a Supabase result; a missing table says which SQL to run. */
export function must({ data, error }) {
  if (!error) return data;
  if (MISSING.has(error.code)) throw new WaitlistError('The waiting list is not set up yet: run sql/2026-12-24_umrah_waitlist.sql, then sql/2026-12-25_waitlist_phone_verified.sql, in Supabase.', 503, 'MIGRATION_REQUIRED');
  throw Object.assign(new Error(error.message), { code: error.code });
}

const text = (v, max) => String(v ?? '').replace(/[<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, max);
const iso = () => new Date().toISOString();
const dayOf = (d) => (d instanceof Date && !Number.isNaN(d.getTime()) ? d.toISOString().slice(0, 10) : null);
const today = () => iso().slice(0, 10);

function realDate(v) {
  const s = String(v ?? '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const d = new Date(`${s}T00:00:00Z`);
  return dayOf(d) === s ? s : null;
}
function addMonths(day, n) {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCMonth(d.getUTCMonth() + n);
  return dayOf(d);
}

/** "+254712345678" from what the form sends; Kenyan local formats are accepted. */
export function waitlistPhone(raw) {
  const d = String(raw ?? '').replace(/[^\d+]/g, '');
  const digits = d.replace(/\D/g, '');
  if (/^0[17]\d{8}$/.test(digits)) return `+254${digits.slice(1)}`;
  if (digits.startsWith('254')) return /^254[17]\d{8}$/.test(digits) ? `+${digits}` : null;
  return d.startsWith('+') && /^[1-9]\d{8,14}$/.test(digits) ? `+${digits}` : null;
}

function count(v, min, label) {
  const n = v === undefined || v === null || v === '' ? min : Number(v);
  if (!Number.isInteger(n) || n < min || n > MAX_TRAVELLERS) throw new WaitlistError(`Check the number of ${label}.`);
  return n;
}

/** Validate the form. Throws WaitlistError with a message for the pilgrim. */
export async function cleanEntry(body = {}) {
  const when = String(body.travelWhen ?? '');
  if (!['asap', 'unsure'].includes(when)) {
    if (!/^20\d{2}-(0[1-9]|1[0-2])$/.test(when)) throw new WaitlistError('Choose when you would like to travel.');
    if (when < today().slice(0, 7)) throw new WaitlistError('Choose a travel month that has not passed.');
  }
  const adults = count(body.adults, 1, 'adults');
  const children = count(body.children, 0, 'children');
  const infants = count(body.infants, 0, 'infants');
  if (adults + children + infants > MAX_TRAVELLERS) throw new WaitlistError(`You can add up to ${MAX_TRAVELLERS} travellers.`);

  const amount = Math.round(Number(body.budgetAmount) * 100) / 100;
  const currency = body.budgetCurrency === 'USD' ? 'USD' : 'KES';
  if (!Number.isFinite(amount) || amount <= 0) throw new WaitlistError('Enter your budget per person.');
  const usd = currency === 'USD' ? amount : Number(kesToUsd(amount, await getUsdKesRate()));
  // Catches KES typed as USD and missing zeros, without judging a real budget.
  if (usd < 50 || usd > 100_000) throw new WaitlistError('Check your budget: enter the amount per person, and the right currency.');

  const phone = waitlistPhone(body.phone);
  if (!phone) throw new WaitlistError('Enter a valid WhatsApp number with its country code.');
  if (body.consent !== true) throw new WaitlistError('Please agree to us keeping your details and passport for the waiting list.');
  return {
    travel_when: when, adults, children, infants,
    budget_amount: amount, budget_currency: currency, budget_usd: Math.round(usd * 100) / 100,
    departure_city: text(body.departureCity, 60) || null, notes: text(body.notes, 500) || null, phone,
  };
}

export const travellersOf = (e) => (e.adults || 0) + (e.children || 0) + (e.infants || 0);

export async function entryOf(userId) {
  return must(await supabaseAdmin.from(LIST).select('*').eq('user_id', userId).maybeSingle());
}
export async function passportsOf(userId) {
  return must(await supabaseAdmin.from(PASSPORTS).select('*').eq('user_id', userId).order('traveler_index')) || [];
}

/** Join, or change the details. One entry per person. */
export async function saveEntry(userId, body, { needsPassword = false } = {}) {
  const row = { ...(await cleanEntry(body)), updated_at: iso() };
  const old = await entryOf(userId);
  row.phone_verified_at = phoneProvenAt(row.phone, body.phoneProof, old);
  if (old) {
    const gone = (await passportsOf(userId)).filter((p) => p.traveler_index >= travellersOf(row));
    if (gone.some((p) => p.verification_status !== 'draft')) {
      throw new WaitlistError('You have saved passports for more travellers than that. Remove those passports first.', 409);
    }
    must(await supabaseAdmin.from(LIST).update(row).eq('id', old.id));
  } else {
    const { error } = await supabaseAdmin.from(LIST).insert({ ...row, user_id: userId, consent_at: iso(), needs_password: needsPassword });
    // Double tap on "Join": the first one made the entry.
    if (error?.code === '23505') must(await supabaseAdmin.from(LIST).update(row).eq('user_id', userId));
    else must({ error });
  }
  // Google never shares a phone number, so the account often has none yet.
  const { data: profile } = await supabaseAdmin.from('profiles').select('phone').eq('id', userId).maybeSingle();
  // And a wrong number that came from this form is corrected there too.
  const fix = !!profile && (!profile.phone || (!!row.phone_verified_at && profile.phone === old?.phone && profile.phone !== row.phone));
  if (fix) await supabaseAdmin.from('profiles').update({ phone: row.phone }).eq('id', userId);
  return { created: !old, phoneSaved: fix };
}

// ── Passports ───────────────────────────────────────────────────────────────

const FIELD_CHECKS = { passportNumber: 'passportNumber', expiry: 'passportExpiry', dob: 'dateOfBirth' };

async function readPassport(buffer) {
  let timer;
  try {
    const ocr = await Promise.race([
      extractPassport(buffer),
      new Promise((_, no) => { timer = setTimeout(() => no(new Error('timed out')), OCR_TIMEOUT_MS); }),
    ]);
    if (ocr?.ok && ocr.confidence >= MIN_OCR_CONFIDENCE) return ocr;
  } catch (err) {
    logger.error('[waitlist] passport scan failed', { error: err.message });
  } finally { clearTimeout(timer); }
  return null;
}

/**
 * Store a passport photo and read it. Nothing already confirmed changes until
 * confirmPassport(): the scan waits in `draft`.
 */
export async function scanPassport(userId, index, file, ip) {
  const entry = await entryOf(userId);
  if (!entry) throw new WaitlistError('Fill in the waiting list form first.', 409);
  if (!Number.isInteger(index) || index < 0 || index >= travellersOf(entry)) throw new WaitlistError('That traveller is not on your waiting list.');

  const ocr = await readPassport(file.buffer);
  let stored;
  try {
    stored = await uploadPassportBuffer({ ...file, userId, packageId: 'waitlist', ip });
  } catch (err) {
    logger.error('[waitlist] passport image not stored', { userId, error: err.message });
    throw new WaitlistError('We could not store your passport photo. Please try again.', 502);
  }

  const f = ocr?.fields || {};
  const fields = {
    surname: f.surname || '', givenNames: f.givenNames || '', passportNumber: f.passportNumber || '',
    nationality: f.nationality || '', dateOfBirth: dayOf(f.dateOfBirth) || '', passportExpiry: dayOf(f.expiry) || '',
  };
  const draft = {
    image_key: stored.key, image_url: stored.url, fields, readable: !!ocr,
    checks: ocr?.checks || null, confidence: ocr?.confidence ?? null, mrz: ocr?.mrz || null,
  };
  const old = (await passportsOf(userId)).find((p) => p.traveler_index === index);
  if (old) {
    must(await supabaseAdmin.from(PASSPORTS).update({ draft, updated_at: iso() }).eq('id', old.id));
    if (old.draft?.image_key) await dropImages([old.draft.image_key]);
  } else {
    must(await supabaseAdmin.from(PASSPORTS).insert({ waitlist_id: entry.id, user_id: userId, traveler_index: index, verification_status: 'draft', draft, updated_at: iso() }));
  }
  // Fields whose passport check digit failed: the pilgrim is asked to look twice.
  const checkAgain = ocr ? Object.entries(FIELD_CHECKS).filter(([k]) => ocr.checks?.[k] === false).map(([, v]) => v) : [];
  return { readable: !!ocr, fields, checkAgain };
}

const alnum = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

/** Save the details the pilgrim confirmed for a scanned passport. */
export async function confirmPassport(userId, index, body = {}) {
  const rows = await passportsOf(userId);
  const row = rows.find((p) => p.traveler_index === index);
  if (!row?.draft?.image_key) throw new WaitlistError('Add a photo of the passport first.', 409);

  const surname = text(body.surname, 60).toUpperCase();
  const givenNames = text(body.givenNames, 80).toUpperCase();
  const number = String(body.passportNumber ?? '').replace(/\s/g, '').toUpperCase();
  const nationality = String(body.nationality ?? '').trim().toUpperCase();
  const dob = realDate(body.dateOfBirth);
  const expiry = realDate(body.passportExpiry);
  if (!surname) throw new WaitlistError('Enter the surname as printed on the passport.');
  if (!/^[A-Z0-9]{4,20}$/.test(number)) throw new WaitlistError('Check the passport number: letters and numbers only.');
  if (!/^[A-Z]{3}$/.test(nationality)) throw new WaitlistError('Enter the 3-letter nationality code, for example KEN.');
  if (!dob || dob >= today() || dob < '1900-01-01') throw new WaitlistError('Check the date of birth.');
  if (!expiry) throw new WaitlistError('Check the passport expiry date.');
  if (expiry <= today()) throw new WaitlistError('This passport has expired. Please renew it, then add the new one.');
  if (rows.some((p) => p.id !== row.id && p.passport_number === number)) throw new WaitlistError('This passport is already saved for another traveller.', 409);

  const d = row.draft;
  const same = {
    passportNumber: alnum(d.fields?.passportNumber) === number,
    expiry: d.fields?.passportExpiry === expiry,
    surname: alnum(d.fields?.surname) === alnum(surname),
  };
  const verified = !!d.readable && d.checks?.passportNumber === true && d.checks?.expiry === true && Object.values(same).every(Boolean);
  const oldKey = row.image_key;
  must(await supabaseAdmin.from(PASSPORTS).update({
    surname, given_names: givenNames || null, passport_number: number, nationality, date_of_birth: dob, passport_expiry: expiry,
    image_key: d.image_key, image_url: d.image_url, mrz_raw: d.mrz || null, ocr_confidence: d.confidence ?? null, match_details: same,
    verification_status: verified ? 'verified' : 'manual_review', review_note: null, draft: null, confirmed_at: iso(), updated_at: iso(),
  }).eq('id', row.id));
  if (oldKey && oldKey !== d.image_key) await dropImages([oldKey]);
  return { travellerName: [givenNames, surname].filter(Boolean).join(' '), verified };
}

/** Delete stored photos, except any that a booking is using. Never throws. */
async function dropImages(keys) {
  const list = [...new Set(keys.filter(Boolean))];
  if (!list.length) return;
  try {
    const used = must(await supabaseAdmin.from('passport_verifications').select('image_key').in('image_key', list)) || [];
    const free = list.filter((k) => !used.some((u) => u.image_key === k));
    if (free.length) await deletePassportKeys(free);
  } catch (err) { logger.error('[waitlist] passport photos not deleted', { count: list.length, error: err.message }); }
}
const keysOf = (rows) => rows.flatMap((p) => [p.image_key, p.draft?.image_key]);

export async function removePassport(userId, index) {
  const row = (await passportsOf(userId)).find((p) => p.traveler_index === index);
  if (!row) return;
  must(await supabaseAdmin.from(PASSPORTS).delete().eq('id', row.id));
  await dropImages(keysOf([row]));
}

/** Leave the list: the entry, saved passports and their photos are deleted. */
export async function leaveWaitlist(userId) {
  const rows = await passportsOf(userId);
  must(await supabaseAdmin.from(PASSPORTS).delete().eq('user_id', userId));
  must(await supabaseAdmin.from(LIST).delete().eq('user_id', userId));
  await dropImages(keysOf(rows));
}

// ── Views ───────────────────────────────────────────────────────────────────

export const passportName = (p) => [p.given_names, p.surname].filter(Boolean).join(' ') || 'Traveller';
const mask = (n) => (n ? `${'•'.repeat(Math.max(0, n.length - 3))}${n.slice(-3)}` : null);

/** Umrah needs 6 months of validity after travel: tell people early. */
export function expiresTooSoon(p, travelWhen) {
  if (!p.passport_expiry) return false;
  const from = /^\d{4}-\d{2}$/.test(travelWhen || '') ? `${travelWhen}-01` : today();
  return String(p.passport_expiry).slice(0, 10) < addMonths(from < today() ? today() : from, 6);
}

export function passportView(p, travelWhen) {
  return {
    id: p.id, travelerIndex: p.traveler_index, status: p.verification_status, name: passportName(p),
    passportNumberMasked: mask(p.passport_number), nationality: p.nationality || null,
    passportExpiry: p.passport_expiry || null, renewSoon: expiresTooSoon(p, travelWhen),
    note: p.verification_status === 'rejected' ? p.review_note : null, confirmedAt: p.confirmed_at || null,
  };
}

export function entryView(e) {
  return {
    travelWhen: e.travel_when, adults: e.adults, children: e.children, infants: e.infants,
    budgetAmount: Number(e.budget_amount), budgetCurrency: e.budget_currency, budgetUsd: Number(e.budget_usd),
    departureCity: e.departure_city, notes: e.notes, phone: e.phone, phoneProven: !!e.phone_verified_at,
    joinedAt: e.created_at, reopenedNotifiedAt: e.reopened_notified_at || null,
  };
}

// ── Packages for a budget ───────────────────────────────────────────────────

const NATIONALITY = { KEN: 'KE', TZA: 'TZ', SOM: 'SO' };
/** Countries whose price the package must have: checkout uses the phone, the booking screen the passport. */
export function countriesFor(phone, passports = []) {
  const own = deriveClientCountry(phone);
  return { own, all: [own, ...passports.map((p) => NATIONALITY[p.nationality])].filter(Boolean) };
}

export async function openPackages() {
  const data = must(await supabaseAdmin.from('packages')
    .select('id, name, type, price, price_tiers, country_pricing, duration, available_from, available_to, agent_name, image_urls, status')
    .eq('status', 'Active').or(notExpiredFilter()));
  return (data || []).filter((p) => p.type !== 'hajj' && !isPackageExpired(p));
}

/** Packages this person can book: `fits` their budget (their month, then the earliest departure), and `over` it (cheapest first). */
function sortForBudget(packages, entry, { phone, passports = [] }) {
  const { own, all } = countriesFor(phone || entry.phone, passports);
  const month = /^\d{4}-\d{2}$/.test(entry.travel_when) ? entry.travel_when : null;
  const priced = packages.filter((p) => all.every((c) => isCountryPricingAvailable(p, c)))
    .map((p) => ({
      id: p.id, name: p.name, priceUsd: resolvePriceTiers(p, own).adult, duration: p.duration || null,
      availableFrom: p.available_from || null, agentName: p.agent_name || null, image: p.image_urls?.[0] || null,
    }))
    .filter((p) => p.priceUsd > 0)
    .map((p) => ({ ...p, inBudget: p.priceUsd <= Number(entry.budget_usd), inMonth: !!month && String(p.availableFrom || '').startsWith(month) }));
  return {
    fits: priced.filter((p) => p.inBudget).sort((a, b) => Number(b.inMonth) - Number(a.inMonth)
      || String(a.availableFrom || '9').localeCompare(String(b.availableFrom || '9')) || a.priceUsd - b.priceUsd),
    over: priced.filter((p) => !p.inBudget).sort((a, b) => a.priceUsd - b.priceUsd),
  };
}

/**
 * For messages: up to `limit` packages within budget. With none in budget, the
 * cheapest ones, marked `inBudget: false`, so messages never claim otherwise.
 */
export function matchPackages(packages, entry, { limit = 3, ...who } = {}) {
  const { fits, over } = sortForBudget(packages, entry, who);
  return (fits.length ? fits : over).slice(0, limit);
}

/** For the dashboard: packages within budget, then others above it. */
export function packagesFor(packages, entry, { limit = 6, ...who } = {}) {
  const { fits, over } = sortForBudget(packages, entry, who);
  return [...fits.slice(0, limit), ...over.slice(0, limit)];
}
