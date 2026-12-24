// The package behind an agent's custom offer.
//
//   linked, no offer price   the client books the agent's own package at the
//                            price already set on it; nothing is typed again
//   linked + offer price     a private copy of that package at the lower price
//   custom, kept private     a private package built from the offer
//   custom, made public      a normal Active package anyone can book
//
// Checkout always charges the price stored on the package row, so a private
// package is what makes the offered price the price the client really pays.
// Migration: sql/2026-12-24_custom_offer_private_packages.sql.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { missingStays, nightsBetween, stayClash, stayColumns } from './customOfferStays.service.js';
import { isCountryPricingAvailable, resolvePriceTiers } from './pricing.service.js';
import { passportLabel } from './customRequestCountry.service.js';
import { isPackageExpired, EXPIRY_DAYS } from '../utils/packageExpiry.js';
import { normaliseName, uniquePackageName } from '../utils/packageNaming.js';
import { ramadanNameFor } from '../controllers/packages/createpackages.controller.js';

// Checkout accepts 'Approved' as bookable; public lists only show 'Active'.
export const PRIVATE_STATUS = 'Approved';
export const isPrivatePackage = (p) => p?.status === PRIVATE_STATUS;

// Same shares of the adult price as the create-package form.
const CHILD_SHARE = 0.95;
const INFANT_SHARE = 0.45;

const COLS = `id, name, type, location, cities, city_hotels, description, price, price_tiers, country_pricing, original_price, duration,
  available_from, available_to, min_group_size, max_group_size,
  makkah_hotel_name, makkah_hotel_rating, makkah_hotel_distance, makkah_hotel_address, makkah_check_in_date, makkah_check_out_date,
  madinah_hotel_name, madinah_hotel_rating, madinah_hotel_distance, madinah_hotel_address, madinah_check_in_date, madinah_check_out_date,
  highlights, inclusions, exclusions, image_urls, itinerary, profit_percentage, created_by, agent_name, agent_number, status`;

export class OfferError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

const cents = (n) => Math.round(n * 100) / 100;
const usd = (n) => `$${Number(n).toLocaleString('en-US')}`;
const day = (v) => (v ? String(v).slice(0, 10) : null);
const stars = (v) => { const n = Math.round(Number(v)); return n >= 1 && n <= 5 ? n : undefined; };

async function insertPackage(row) {
  const { data, error } = await supabase.from('packages').insert([row]).select('id').single();
  if (error) throw error;
  return data.id;
}

/** Removes the private package of an offer that no longer needs one. */
export async function dropPrivatePackage(recipientId) {
  const { data, error } = await supabase.from('packages').select('id').eq('custom_recipient_id', recipientId).maybeSingle();
  if (error || !data) return; // nothing there, or the migration has not been run
  const { error: delErr } = await supabase.from('packages').delete().eq('id', data.id);
  // Something (a started payment) still points at it: make it unbookable instead.
  if (delErr) await supabase.from('packages').update({ status: 'Inactive' }).eq('id', data.id);
}

async function savePrivatePackage(recipientId, row) {
  const now = new Date().toISOString();
  const full = { ...row, custom_recipient_id: recipientId, status: PRIVATE_STATUS, updated_at: now };
  const { data: old, error } = await supabase.from('packages').select('id').eq('custom_recipient_id', recipientId).maybeSingle();
  if (error) throw error;
  if (!old) return insertPackage({ ...full, created_at: now });
  const { error: upErr } = await supabase.from('packages').update(full).eq('id', old.id);
  if (upErr) throw upErr;
  return old.id;
}

// The client was quoted these prices, so they apply whatever passport they hold.
const pricing = (t, countries = []) => ({
  price: t.adult, price_tiers: t,
  country_pricing: Object.fromEntries(['TZ', 'SO', ...abroad(countries)].map((c) => [c, t])),
});
// Countries that need a price of their own on the package.
const abroad = (countries) => countries.filter((c) => c && c !== 'KE' && c !== 'OTHER');
const withSuffix = (name, ref) => { const s = ` · Offer #${ref}`; return `${String(name).slice(0, 120 - s.length).trimEnd()}${s}`; };

/** What the package says about the trip, in the shape the offer card shows. */
function offerFromPackage(p) {
  const from = day(p.available_from);
  const to = day(p.available_to);
  const nights = from && to ? nightsBetween(from, to) : null;
  const o = {
    route: p.location, departure_date: from, return_date: to,
    nights: nights > 0 ? nights : Number(p.duration) || null,
    makkah_hotel: p.makkah_hotel_name, makkah_stars: stars(p.makkah_hotel_rating),
    madinah_hotel: p.madinah_hotel_name, madinah_stars: stars(p.madinah_hotel_rating),
    makkah_distance: p.makkah_hotel_distance, madinah_distance: p.madinah_hotel_distance,
    makkah_check_in: day(p.makkah_check_in_date), makkah_check_out: day(p.makkah_check_out_date),
    madinah_check_in: day(p.madinah_check_in_date), madinah_check_out: day(p.madinah_check_out_date),
    highlights: p.highlights, inclusions: p.inclusions, exclusions: p.exclusions, package_name: p.name, currency: 'USD',
  };
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length)));
}

/**
 * The agent's package has no price for this client's passport, so checkout
 * would refuse it: the agent types the price, which may be above or below the
 * Kenyan one, and only this client gets it.
 */
function quotePrices(pkg, country, offer, price) {
  const adult = offer?.adult_price ?? price;
  if (!adult) throw new OfferError(`"${pkg.name}" has no price for a ${passportLabel(country)}. Enter the price for this client.`);
  const base = resolvePriceTiers(pkg);
  const ratio = base.adult > 0 ? adult / base.adult : 1;
  const child = offer?.child_price ?? cents(base.child * ratio);
  return { adult, child, minor_child: Math.min(child, cents(base.minor_child * ratio)), infant: offer?.infant_price ?? cents(base.infant * ratio) };
}

const sameTiers = (a, b) => ['adult', 'child', 'minor_child', 'infant'].every((k) => a[k] === b[k]);

// country: whose price the client is quoted. payCountry: whose price checkout
// charges (their phone number). They differ for e.g. a Somali passport with a
// Kenyan number; a private copy then makes sure the quoted price is charged.
async function linkedOffer({ rcpId, ref, agent, hasClient, offer, price, packageId, country = null, payCountry = null }) {
  const { data: pkg, error } = await supabase.from('packages').select(COLS).eq('id', packageId).eq('created_by', agent.id).maybeSingle();
  if (error) throw error;
  if (!pkg) throw new OfferError('That package was not found in your packages.', 404);
  if (pkg.status !== 'Active' || isPackageExpired(pkg)) {
    throw new OfferError('That package is not live, so the client could not book it. Choose a live package.', 409);
  }
  const trip = offerFromPackage(pkg);
  if (!isCountryPricingAvailable(pkg, country)) {
    return privateCopy({ rcpId, ref, hasClient, pkg, trip, t: quotePrices(pkg, country, offer, price), countries: [country, payCountry] });
  }
  const base = resolvePriceTiers(pkg, country);
  const adult = offer?.adult_price ?? price ?? base.adult;
  if (adult > base.adult) {
    throw new OfferError(`The offer price must be lower than your package price (${usd(base.adult)}). To charge more, change the package price first.`);
  }
  const ratio = adult / base.adult;
  const tier = (given, full) => Math.min(given ?? cents(full * ratio), full);
  const child = tier(offer?.child_price, base.child);
  const t = { adult, child, minor_child: Math.min(child, cents(base.minor_child * ratio)), infant: tier(offer?.infant_price, base.infant) };

  if (t.adult >= base.adult && t.child >= base.child && t.infant >= base.infant) {
    if (!isCountryPricingAvailable(pkg, payCountry) || !sameTiers(base, resolvePriceTiers(pkg, payCountry))) {
      return privateCopy({ rcpId, ref, hasClient, pkg, trip, t: base, countries: [country, payCountry] });
    }
    await dropPrivatePackage(rcpId);
    return { package_id: pkg.id, linked_id: pkg.id, offer: { ...trip, adult_price: base.adult, child_price: base.child, infant_price: base.infant } };
  }
  return privateCopy({ rcpId, ref, hasClient, pkg, trip, t, base, countries: [country, payCountry] });
}

/** The agent's package at a price only this client gets. base: the normal price, when t is below it. */
async function privateCopy({ rcpId, ref, hasClient, pkg, trip, t, base = null, countries }) {
  if (!hasClient) throw new OfferError('An offer price needs a client with an account.', 409);
  const { id: _id, original_price: _o, price_tiers: _t, country_pricing: _c, ...copy } = pkg;
  let id;
  try {
    id = await savePrivatePackage(rcpId, {
      ...copy, name: withSuffix(pkg.name, ref), ...pricing(t, countries),
      original_price: base?.adult ?? null, discount: base ? Math.round((1 - t.adult / base.adult) * 100) : 0,
    });
  } catch (e) {
    // Never fall back to the full price: the client would be quoted one and charged another.
    logger.error('Custom offer: private package failed (is sql/2026-12-24_custom_offer_private_packages.sql run?)', { error: e?.message, code: e?.code });
    throw new OfferError('Offer prices are not available right now. Send the package at its normal price, or try again later.', 503);
  }
  return {
    package_id: id, linked_id: pkg.id,
    offer: {
      ...trip, adult_price: t.adult, child_price: t.child, infant_price: t.infant,
      private_package: true, source_package_id: pkg.id,
      ...(base && { package_price: { adult: base.adult, child: base.child, infant: base.infant } }),
    },
  };
}

/** What is still missing before this offer can be booked as a package. */
function missingForPackage(o, makePublic) {
  const out = [];
  if (!o.departure_date || !o.return_date) out.push('departure and return dates');
  else if (!(nightsBetween(o.departure_date, o.return_date) > 0)) out.push('a return date after the departure date');
  else if (isPackageExpired({ available_from: o.departure_date })) out.push(`a departure more than ${EXPIRY_DAYS} days from now`);
  // Anyone can book a public package, so its hotels must be named.
  return [...out, ...missingStays(o, { needHotels: makePublic })];
}

async function customOffer({ rcpId, ref, agent, hasClient, offer, price, makePublic, country = null, payCountry = null }) {
  const clash = offer && stayClash(offer);
  if (clash) throw new OfferError(clash);
  const adult = offer?.adult_price ?? price;
  if (!adult) {
    if (makePublic) throw new OfferError('Add an adult price to list this package publicly.');
    await dropPrivatePackage(rcpId);
    return { package_id: null, linked_id: null, offer };
  }
  const o = {
    ...offer, route: offer?.route ?? 'makkah_madinah', adult_price: adult, currency: 'USD',
    child_price: offer?.child_price ?? cents(adult * CHILD_SHARE),
    infant_price: offer?.infant_price ?? cents(adult * INFANT_SHARE),
  };
  const missing = missingForPackage(o, makePublic);
  if (makePublic && missing.length) throw new OfferError(`To list this package publicly, add ${missing.join(', ')}.`);
  if (makePublic && !agent.agentNumber) throw new OfferError('Complete your agent profile first: an agent number is needed to list a package.');
  if (missing.length || (!hasClient && !makePublic)) {
    await dropPrivatePackage(rcpId);
    return { package_id: null, linked_id: null, offer: o };
  }

  const duration = nightsBetween(o.departure_date, o.return_date);
  const madinah = o.route !== 'makkah';
  const { data: mine } = await supabase.from('packages').select('name').eq('created_by', agent.id);
  const spec = {
    type: 'umrah', location: o.route, duration, departure: o.departure_date,
    stars: Math.max(o.makkah_stars || 0, madinah ? o.madinah_stars || 0 : 0), hotel: o.makkah_hotel,
  };
  const name = await ramadanNameFor({
    type: 'umrah', available_from: o.departure_date, available_to: o.return_date, duration, location: o.route,
    makkah_hotel_rating: o.makkah_stars, madinah_hotel_rating: madinah ? o.madinah_stars : null, hotel: o.makkah_hotel, agentId: agent.id,
  }) || uniquePackageName(spec, new Set((mine ?? []).map((p) => normaliseName(p.name || ''))));
  const t = { adult, child: o.child_price, minor_child: o.child_price, infant: o.infant_price };
  const row = {
    name, type: 'umrah', location: o.route,
    cities: ['makkah', 'madinah', 'jeddah'].slice(0, o.route.split('_').length),
    ...pricing(t, [country, payCountry]), duration, available_from: o.departure_date, available_to: o.return_date, min_group_size: 1, max_group_size: 50,
    ...stayColumns(o),
    highlights: o.highlights ?? null,
    inclusions: o.inclusions ?? null, exclusions: o.exclusions ?? null,
    created_by: agent.id, agent_name: agent.agentName, agent_number: agent.agentNumber,
  };

  if (makePublic) {
    const now = new Date().toISOString();
    // Kenya only, plus this client's country so they can book it themselves.
    const publicCountries = Object.fromEntries(abroad([country, payCountry]).map((c) => [c, t]));
    const id = await insertPackage({ ...row, country_pricing: publicCountries, status: 'Active', created_at: now, updated_at: now });
    await dropPrivatePackage(rcpId);
    return { package_id: id, linked_id: id, created_id: id, offer: { ...o, package_name: name } };
  }
  try {
    const id = await savePrivatePackage(rcpId, { ...row, name: withSuffix(name, ref) });
    return { package_id: id, linked_id: null, offer: { ...o, private_package: true } };
  } catch (e) {
    // The offer still goes out; the client just cannot book it straight away.
    logger.error('Custom offer: private package failed (is sql/2026-12-24_custom_offer_private_packages.sql run?)', { error: e?.message, code: e?.code });
    return { package_id: null, linked_id: null, offer: o };
  }
}

/**
 * Turns what the agent sent into the offer to store and the package to book.
 * Returns { offer, package_id, linked_id, created_id? }; linked_id is the
 * agent's own package (null when the offer is private to the client).
 * Throws OfferError with a message for the agent.
 */
export const resolveOfferPackage = (args) => (args.packageId ? linkedOffer(args) : customOffer(args));

/** Can this signed-in user open a private package? Only its agent and its client. */
export async function canOpenPrivatePackage(pkg, user) {
  if (!user?.id) return false;
  if (pkg.created_by === user.id) return true;
  const { data: row } = await supabase.from('packages').select('custom_recipient_id').eq('id', pkg.id).maybeSingle();
  if (!row?.custom_recipient_id) return false;
  const { data: rcp } = await supabase.from('custom_request_recipients').select('request_id').eq('id', row.custom_recipient_id).maybeSingle();
  if (!rcp) return false;
  const { data: reqRow } = await supabase.from('custom_package_requests').select('client_id').eq('id', rcp.request_id).maybeSingle();
  return !!reqRow?.client_id && reqRow.client_id === user.id;
}
