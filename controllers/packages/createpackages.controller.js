import { supabaseAdmin as supabase } from '../../config/supabase.js';
import { deleteImagesFromR2, keepableImageUrls } from '../../middleware/uploads/Uploadtocloudflare.js';
import { maskContactText } from '../../services/contactRedaction.service.js';
import { maskContactDetails } from '../../lib/contactRedaction.js';
import { normaliseName, ramadanPackageName, locationLabelFor } from '../../utils/packageNaming.js';
import { ramadanInfo } from '../../utils/ramadan.js';
import { markChangesMade } from '../../services/packageSuspension.service.js';

export const handleDatabaseError = (res, error) => {
  
  return res.status(500).json({ success: false, message: 'An internal server error occurred.' });
};

const ALLOWED_TYPES     = ['umrah', 'hajj'];
// A package's `location` is one of three coverage tiers, not an independent
// single city — keep in sync with validatePackage.js's ALLOWED_LOCATIONS.
const ALLOWED_LOCATIONS = ['makkah', 'makkah_madinah', 'makkah_madinah_jeddah'];

export function sanitizeText(value = '', maxLen = 120) {
  const clean = String(value)
    .replace(/\0/g, '')
    .replace(/<[^>]*>/g, '')
    .replace(/&(?:#x?[\da-f]+|[a-z]+);/gi, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/[ \t]+/g, ' ')
    .trimStart();
  // Masked before cutting, or the cut could leave most of a phone number readable.
  return maskContactText(clean).slice(0, maxLen);
}

export function sanitizeNumber(value) {
  const n = parseFloat(String(value).replace(/[^\d.]/g, ''));
  return isNaN(n) ? null : n;
}

export function sanitizeDate(value = '') {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(value).trim()) ? value.trim() : null;
}

// DB has check_dates_makkah / check_dates_madinah constraints requiring each
// pair to be either both null or a valid range (check_out after check_in).
// A lone date (only one of the pair set) or an inverted range would violate
// that constraint and fail the whole write — so instead of letting the DB
// reject the entire update, silently drop an invalid/incomplete pair here.
function sanitizeDatePair(inRaw, outRaw) {
  const inD  = sanitizeDate(inRaw);
  const outD = sanitizeDate(outRaw);
  if (!inD || !outD) return { in: null, out: null };
  if (new Date(outD) <= new Date(inD)) return { in: null, out: null };
  return { in: inD, out: outD };
}

// Public package text: contact / payment details (phones, emails, websites,
// Paybill / account numbers) are masked as "••••" so buyers can't take the
// booking off-platform. Hotel address fields are NOT run through this: they
// legitimately hold Google Maps links.
export const sanitizePublicText = (value, maxLen) => maskContactDetails(sanitizeText(value, maxLen));
export const sanitizePublicTags = (arr, maxLen, maxCount) => sanitizeTags(arr, maxLen, maxCount).map(maskContactDetails);

/**
 * Umrah trips that fall in Ramadan are named by the part of Ramadan they
 * cover, unique among this agent's packages (excludeId = the package being
 * edited, so re-saving keeps its own name). Returns null for non-Ramadan trips,
 * which keep the name the dashboard generated.
 */
export async function ramadanNameFor({ type, available_from, available_to, duration, location, makkah_hotel_rating, madinah_hotel_rating, hotel, agentId, excludeId }) {
  if (type === 'hajj' || !available_from) return null;
  const ramadan = ramadanInfo(available_from, available_to, duration);
  if (!ramadan) return null;
  const { data } = await supabase.from('packages').select('id, name').eq('created_by', agentId);
  const taken = new Set((data || []).filter((p) => p.id !== excludeId).map((p) => normaliseName(p.name || '')));
  const stars = Math.max(Number(makkah_hotel_rating) || 0, Number(madinah_hotel_rating) || 0) || null;
  return ramadanPackageName({
    ramadan, duration, departure: available_from, locationLabel: locationLabelFor(location), stars, hotel,
  }, taken);
}

export function sanitizeTags(arr, maxLen = 80, maxCount = 30) {
  if (!Array.isArray(arr)) return [];
  return arr.slice(0, maxCount).map((t) => sanitizeText(t, maxLen)).filter(Boolean);
}

// Normalises a city key the same way the frontend does (lowercase, spaces →
// underscores, stripped of anything that isn't a letter/digit/dash) so a
// city selected client-side always matches its city_hotels entry key.
function sanitizeCityKey(value = '') {
  return String(value)
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/ /g, '_')
    .slice(0, 40);
}

const MAX_CITIES = 12; // sane cap — nobody's building a 12-city Umrah package

// `cities`: the full list of cities this package covers, Makkah always
// first and always present regardless of what the client sent.
export function sanitizeCities(raw) {
  let parsed = [];
  if (raw) {
    try {
      parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!Array.isArray(parsed)) parsed = [];
    } catch {
      parsed = [];
    }
  }
  const seen = new Set(['makkah']);
  const out = ['makkah'];
  parsed.forEach((c) => {
    const key = sanitizeCityKey(c);
    if (!key || seen.has(key)) return;
    seen.add(key);
    out.push(key);
  });
  return out.slice(0, MAX_CITIES);
}

// `city_hotels`: hotel details for every city beyond Makkah/Madinah (those
// two keep their own dedicated columns for backward compatibility with
// existing consumers — PackageCard, PackageDetailPage, receipts, etc.).
// Only entries for cities actually in `cities` are kept — an entry for a
// city the agent deselected (or never selected) is dropped rather than
// trusted from the client. An entry without a hotel name is dropped too, so
// a half-filled block can never create a stray empty record.
export function sanitizeCityHotels(raw, cities = []) {
  let parsed = {};
  if (raw) {
    try {
      parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!parsed || typeof parsed !== 'object') parsed = {};
    } catch {
      parsed = {};
    }
  }
  const allowedCities = new Set(
    (Array.isArray(cities) ? cities : []).filter((c) => c !== 'makkah' && c !== 'madinah')
  );

  const out = {};
  allowedCities.forEach((city) => {
    const entry = parsed[city];
    if (!entry || typeof entry !== 'object') return;
    const hotel_name = sanitizeText(entry.hotel_name, 120);
    if (!hotel_name) return;
    const { in: check_in_date, out: check_out_date } =
      sanitizeDatePair(entry.check_in_date, entry.check_out_date);
    out[city] = {
      hotel_name,
      hotel_rating: sanitizeNumber(entry.hotel_rating) || null,
      hotel_distance: sanitizeText(entry.hotel_distance, 30) || null,
      hotel_address: sanitizeText(entry.hotel_address, 120) || null,
      check_in_date,
      check_out_date,
    };
  });
  return out;
}

// Age-tier pricing (stored as a single `price_tiers` jsonb column):
//   adult       — 12+ yrs, required, mirrors the top-level `price` column
//                 so every existing query/UI that reads pkg.price keeps working
//   child       — 7-11 yrs
//   minor_child — 2-6 yrs
//   infant      — under 2 yrs
// Any tier the agent leaves blank/invalid falls back to the adult price —
// never null — so a booking for that age group always resolves to a real
// amount instead of the booking modal having to guess.
export function sanitizePriceTiers(raw, adultPrice) {
  let parsed = {};
  if (raw) {
    try {
      parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!parsed || typeof parsed !== 'object') parsed = {};
    } catch {
      parsed = {};
    }
  }
  const adult = sanitizeNumber(parsed.adult) ?? adultPrice ?? 0;
  const tierOrFallback = (key) => {
    const n = sanitizeNumber(parsed[key]);
    return (n !== null && n >= 0) ? n : adult;
  };
  return {
    adult,
    child: tierOrFallback('child'),
    minor_child: tierOrFallback('minor_child'),
    infant: tierOrFallback('infant'),
  };
}

// Optional per-nationality price overrides (stored as a single
// `country_pricing` jsonb column, keyed by ISO country code):
//   { TZ: { adult, child, minor_child, infant }, SO: { ... } }
// Kenya has no entry here — it's simply the default `price`/`price_tiers`
// above. Only the two currently-supported extra countries are accepted;
// anything else is silently dropped. Within an accepted country, the same
// adult-price-required / blank-tier-falls-back-to-adult rules as
// sanitizePriceTiers apply — a country with no valid adult price is
// dropped entirely (better to have no override than a broken $0 one).
const ALLOWED_COUNTRY_CODES = ['TZ', 'SO'];

export function sanitizeCountryPricing(raw) {
  let parsed = {};
  if (raw) {
    try {
      parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!parsed || typeof parsed !== 'object') parsed = {};
    } catch {
      parsed = {};
    }
  }
  const out = {};
  ALLOWED_COUNTRY_CODES.forEach((code) => {
    const entry = parsed[code];
    if (!entry || typeof entry !== 'object') return;
    const adult = sanitizeNumber(entry.adult);
    if (adult === null || adult <= 0) return;
    const tierOrFallback = (key) => {
      const n = sanitizeNumber(entry[key]);
      return (n !== null && n >= 0) ? n : adult;
    };
    out[code] = {
      adult,
      child: tierOrFallback('child'),
      minor_child: tierOrFallback('minor_child'),
      infant: tierOrFallback('infant'),
    };
  });
  return out;
}

// Used by both create (duplicate carries photos over) and update (agent kept
// some existing images) — client sends the URLs it wants to keep as JSON,
// newly uploaded files always come through req.imageUrls from uploadImagesToR2.
export function parseImageUrls(raw) {
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    return arr.filter((u) => typeof u === 'string' && /^https?:\/\//.test(u)).slice(0, 10);
  } catch {
    return [];
  }
}

/**
 * "Kept" photo URLs come from the client, so they could point anywhere —
 * including an un-blurred poster hosted elsewhere, which would bypass the
 * contact-detail redaction in uploadImagesToR2. Keep a URL only if it is one
 * of our own (already redacted) package uploads, or a photo already on one
 * of this agent's packages (e.g. older stock images).
 */
export async function filterKeptImageUrls(urls, agentId) {
  if (!urls.length) return [];
  const ownPrefix = process.env.CLOUDFLARE_R2_PUBLIC_URL ? `${process.env.CLOUDFLARE_R2_PUBLIC_URL}/packages/` : null;
  const outside = urls.filter((u) => !ownPrefix || !u.startsWith(ownPrefix));
  let known = new Set();
  if (outside.length && agentId) {
    const { data } = await supabase.from('packages').select('image_urls').eq('created_by', agentId);
    known = new Set((data || []).flatMap((p) => (Array.isArray(p.image_urls) ? p.image_urls : [])));
  }
  return urls.filter((u) => (ownPrefix && u.startsWith(ownPrefix)) || known.has(u));
}

// ─────────────────────────────────────────────────────────────────────────────
// createPackage  POST /api/packages
// ─────────────────────────────────────────────────────────────────────────────
export const createPackage = async (req, res) => {
  const userId = req.user.id;
  const { firstName, lastName, agentName, agentNumber } = req.user;

  // Validate required agent data
  if (!agentNumber) {
    return res.status(400).json({
      success: false,
      message: 'Agent number is required. Please complete your agent profile.'
    });
  }

  const parseArray = (field) => {
    const raw = req.body[field];
    if (!raw) return [];
    if (Array.isArray(raw)) return raw;
    try { return JSON.parse(raw); } catch { return []; }
  };

  // ── Sanitise ────────────────────────────────────────────────────────────────
  let name            = sanitizePublicText(req.body.name, 120);
  const type          = ALLOWED_TYPES.includes(req.body.type) ? req.body.type : null;
  const location      = ALLOWED_LOCATIONS.includes(req.body.location) ? req.body.location : null;
  const description   = sanitizePublicText(req.body.description, 1200);

  const price          = sanitizeNumber(req.body.price);
  const original_price = sanitizeNumber(req.body.original_price);
  const discount       = sanitizeNumber(req.body.discount);
  const duration       = sanitizeNumber(req.body.duration);
  const price_tiers    = sanitizePriceTiers(req.body.price_tiers, price);
  const country_pricing = sanitizeCountryPricing(req.body.country_pricing);

  const min_group_size = sanitizeNumber(req.body.min_group_size) ?? 1;
  const max_group_size = sanitizeNumber(req.body.max_group_size) ?? 50;

  const available_from = sanitizeDate(req.body.available_from);
  const available_to   = sanitizeDate(req.body.available_to);

  const makkah_hotel_name     = sanitizeText(req.body.makkah_hotel_name, 120);
  const makkah_hotel_rating   = sanitizeNumber(req.body.makkah_hotel_rating)?.toString();
  const makkah_hotel_distance = sanitizeText(req.body.makkah_hotel_distance, 30);
  const makkah_hotel_address  = sanitizeText(req.body.makkah_hotel_address, 120);
  const { in: makkah_check_in_date, out: makkah_check_out_date } =
    sanitizeDatePair(req.body.makkah_check_in_date, req.body.makkah_check_out_date);

 const madinah_hotel_name     = sanitizeText(req.body.madinah_hotel_name, 120)     || null;
  const madinah_hotel_rating   = sanitizeNumber(req.body.madinah_hotel_rating)?.toString();
const madinah_hotel_distance = sanitizeText(req.body.madinah_hotel_distance, 30)  || null;
  const madinah_hotel_address  = sanitizeText(req.body.madinah_hotel_address, 120)  || null;
  const { in: madinah_check_in_date, out: madinah_check_out_date } =
    sanitizeDatePair(req.body.madinah_check_in_date, req.body.madinah_check_out_date);

  const highlights = sanitizePublicTags(parseArray('highlights'));
  const inclusions = sanitizePublicTags(parseArray('inclusions'));
  const exclusions = sanitizePublicTags(parseArray('exclusions'));

  // Full city list + per-city hotel details for anything beyond Makkah/
  // Madinah (Jeddah, Dubai, Riyadh, Taif, or a custom-typed city) — see the
  // sanitizeCities/sanitizeCityHotels helpers above.
  const cities      = sanitizeCities(req.body.cities);
  const city_hotels = sanitizeCityHotels(req.body.city_hotels, cities);
  // Madinah is required whenever it's actually part of the trip — either
  // because it's in the new `cities` list, or (for any older client that
  // only ever sent the legacy `location` bucket) because `location` implies
  // it. Checked server-side too, not just trusted from the client-side
  // step validation.
  const needsMadinah = cities.includes('madinah') || (location && location !== 'makkah');

  // existing_image_urls carries over photos when duplicating a package;
  // req.imageUrls is whatever uploadImagesToR2 just uploaded fresh.
  const keptImageUrls = keepableImageUrls(parseImageUrls(req.body.existing_image_urls), userId);
  const uploadedUrls  = Array.isArray(req.imageUrls) ? req.imageUrls : [];
  const image_urls    = [...keptImageUrls, ...uploadedUrls].slice(0, 10);

  // ── Build record ────────────────────────────────────────────────────────────
  const currentTime = new Date().toISOString();

  // ── Validate required fields ─────────────────────────────────────────────────
  // Ramadan trips get a unique "Ramadan <year> Umrah — First/Last 10 Days …" name.
  name = (await ramadanNameFor({ type, available_from, available_to, duration, location, makkah_hotel_rating, madinah_hotel_rating, hotel: makkah_hotel_name, agentId: userId })) || name;

  if (!name || !type || !location || !price || !duration) {
    return res.status(400).json({
      success: false,
      message: 'Missing required fields: name, type, location, price, duration are required.'
    });
  }
  if (!makkah_hotel_name || !makkah_hotel_rating || !makkah_check_in_date || !makkah_check_out_date) {
    return res.status(400).json({
      success: false,
      message: 'Makkah hotel details (name, rating, check-in and check-out dates) are required.'
    });
  }
  if (needsMadinah && (!madinah_hotel_name || !madinah_hotel_rating || !madinah_check_in_date || !madinah_check_out_date)) {
    return res.status(400).json({
      success: false,
      message: 'Madinah hotel details are required for a package that includes Madinah.'
    });
  }
  // Every OTHER selected city needs a matching, non-blank city_hotels entry
  // (sanitizeCityHotels already dropped anything without a hotel name) —
  // this catches a city the agent picked but never actually filled in.
  const missingCityHotels = cities.filter((c) => c !== 'makkah' && c !== 'madinah' && !city_hotels[c]);
  if (missingCityHotels.length > 0) {
    return res.status(400).json({
      success: false,
      message: `Hotel details are required for: ${missingCityHotels.map((c) => c.replace(/_/g, ' ')).join(', ')}.`
    });
  }

  // ── Insert ──────────────────────────────────────────────────────────────────
  try {
    // Build package with all fields, filtering out null/undefined values for optional fields
    const packageToInsert = {
      name,
      type,
      location,
      cities,
      city_hotels,
      description: description || null,
      price,
      original_price: original_price || null,
      discount: discount || null,
      duration,
      price_tiers,
      country_pricing,
      available_from: available_from || null,
      available_to: available_to || null,
      min_group_size,
      max_group_size,
      makkah_hotel_name: makkah_hotel_name || null,
      makkah_hotel_rating: makkah_hotel_rating || null,
      makkah_hotel_distance: makkah_hotel_distance || null,
      makkah_hotel_address: makkah_hotel_address || null,
      makkah_check_in_date: makkah_check_in_date || null,
      makkah_check_out_date: makkah_check_out_date || null,
      madinah_hotel_name: madinah_hotel_name || null,
      madinah_hotel_rating: madinah_hotel_rating || null,
      madinah_hotel_distance: madinah_hotel_distance || null,
      madinah_hotel_address: madinah_hotel_address || null,
      madinah_check_in_date: madinah_check_in_date || null,
      madinah_check_out_date: madinah_check_out_date || null,
      highlights: highlights.length > 0 ? highlights : null,
      inclusions: inclusions.length > 0 ? inclusions : null,
      exclusions: exclusions.length > 0 ? exclusions : null,
      image_urls: image_urls.length > 0 ? image_urls : null,
      created_by: userId,
      agent_name: agentName,
      agent_number: agentNumber,
      status: 'Active',
      created_at: currentTime,
      updated_at: currentTime,
    };

    

    const { data, error } = await supabase
      .from('packages')
      .insert([packageToInsert])
      .select('id, name, type, location, cities, price, price_tiers, country_pricing, duration, status, created_by, agent_name, agent_number');

    if (error) {
      
      
      throw error;
    }

    const record = data?.[0] ?? null;
    

    return res.status(201).json({
      success:      true,
      message:      `Package "${name}" has been created successfully.`,
      package:      record,
      totalRecords: data?.length ?? 0,
    });

  } catch (error) {
    if (error.code === '23505') {
      const match = error.details?.match(/Key \(([^)]+)\)/);
      const field = match?.[1] ?? 'field';
      return res.status(409).json({
        success: false,
        message: `A package with this ${field} already exists.`,
      });
    }
    return handleDatabaseError(res, error);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// updatePackage  PUT /api/packages/:id
// Agent can edit every field of a package they own. Ownership is re-verified
// server-side (never trust the :id + client-side state alone). Images: the
// client sends `existing_image_urls` (JSON array) for photos it wants to
// keep, plus any new files in the multipart body — the two are merged here.
// ─────────────────────────────────────────────────────────────────────────────
export const updatePackage = async (req, res) => {
  const { id } = req.params;
  const userId = req.user.id;

  const { data: existing, error: fetchErr } = await supabase
    .from('packages')
    .select('id, created_by, image_urls, status')
    .eq('id', id)
    .single();

  if (fetchErr || !existing) {
    return res.status(404).json({ success: false, message: 'Package not found.' });
  }
  if (existing.created_by !== userId) {
    return res.status(403).json({ success: false, message: 'You do not have permission to edit this package.' });
  }
  // 'Approved' = private custom-offer package: its price was agreed with a client.
  if (existing.status === 'Approved') {
    return res.status(409).json({ success: false, message: 'This package belongs to a custom offer. Change it from the custom request.' });
  }

  const parseArray = (field) => {
    const raw = req.body[field];
    if (!raw) return [];
    if (Array.isArray(raw)) return raw;
    try { return JSON.parse(raw); } catch { return []; }
  };

  // ── Sanitise (mirrors createPackage) ──────────────────────────────────────
  let name            = sanitizePublicText(req.body.name, 120);
  const type          = ALLOWED_TYPES.includes(req.body.type) ? req.body.type : null;
  const location      = ALLOWED_LOCATIONS.includes(req.body.location) ? req.body.location : null;
  const description   = sanitizePublicText(req.body.description, 1200);

  const price          = sanitizeNumber(req.body.price);
  const original_price = sanitizeNumber(req.body.original_price);
  const discount       = sanitizeNumber(req.body.discount);
  const duration       = sanitizeNumber(req.body.duration);
  const price_tiers    = sanitizePriceTiers(req.body.price_tiers, price);
  const country_pricing = sanitizeCountryPricing(req.body.country_pricing);

  const min_group_size = sanitizeNumber(req.body.min_group_size) ?? 1;
  const max_group_size = sanitizeNumber(req.body.max_group_size) ?? 50;

  const available_from = sanitizeDate(req.body.available_from);
  const available_to   = sanitizeDate(req.body.available_to);

  const makkah_hotel_name     = sanitizeText(req.body.makkah_hotel_name, 120);
  const makkah_hotel_rating   = sanitizeNumber(req.body.makkah_hotel_rating)?.toString();
  const makkah_hotel_distance = sanitizeText(req.body.makkah_hotel_distance, 30);
  const makkah_hotel_address  = sanitizeText(req.body.makkah_hotel_address, 120);
  const { in: makkah_check_in_date, out: makkah_check_out_date } =
    sanitizeDatePair(req.body.makkah_check_in_date, req.body.makkah_check_out_date);

  const madinah_hotel_name     = sanitizeText(req.body.madinah_hotel_name, 120)     || null;
  const madinah_hotel_rating   = sanitizeNumber(req.body.madinah_hotel_rating)?.toString();
  const madinah_hotel_distance = sanitizeText(req.body.madinah_hotel_distance, 30)  || null;
  const madinah_hotel_address  = sanitizeText(req.body.madinah_hotel_address, 120)  || null;
  const { in: madinah_check_in_date, out: madinah_check_out_date } =
    sanitizeDatePair(req.body.madinah_check_in_date, req.body.madinah_check_out_date);

  const highlights = sanitizePublicTags(parseArray('highlights'));
  const inclusions = sanitizePublicTags(parseArray('inclusions'));
  const exclusions = sanitizePublicTags(parseArray('exclusions'));

  // Full city list + per-city hotel details — see createPackage above for
  // the full rationale, kept identical here so create/edit never drift.
  const cities      = sanitizeCities(req.body.cities);
  const city_hotels = sanitizeCityHotels(req.body.city_hotels, cities);
  const needsMadinah = cities.includes('madinah') || (location && location !== 'makkah');

  const keptImageUrls = keepableImageUrls(parseImageUrls(req.body.existing_image_urls), userId, existing.image_urls);
  const uploadedUrls  = Array.isArray(req.imageUrls) ? req.imageUrls : [];
  const image_urls    = [...keptImageUrls, ...uploadedUrls].slice(0, 10);

  name = (await ramadanNameFor({ type, available_from, available_to, duration, location, makkah_hotel_rating, madinah_hotel_rating, hotel: makkah_hotel_name, agentId: userId, excludeId: id })) || name;

  if (!name || !type || !location || !price || !duration) {
    return res.status(400).json({
      success: false,
      message: 'Missing required fields: name, type, location, price, duration are required.'
    });
  }
  if (!makkah_hotel_name || !makkah_hotel_rating || !makkah_check_in_date || !makkah_check_out_date) {
    return res.status(400).json({
      success: false,
      message: 'Makkah hotel details (name, rating, check-in and check-out dates) are required.'
    });
  }
  if (needsMadinah && (!madinah_hotel_name || !madinah_hotel_rating || !madinah_check_in_date || !madinah_check_out_date)) {
    return res.status(400).json({
      success: false,
      message: 'Madinah hotel details are required for a package that includes Madinah.'
    });
  }
  const missingCityHotels = cities.filter((c) => c !== 'makkah' && c !== 'madinah' && !city_hotels[c]);
  if (missingCityHotels.length > 0) {
    return res.status(400).json({
      success: false,
      message: `Hotel details are required for: ${missingCityHotels.map((c) => c.replace(/_/g, ' ')).join(', ')}.`
    });
  }

  try {
    const packageToUpdate = {
      name, type, location,
      cities,
      city_hotels,
      description: description || null,
      price,
      original_price: original_price || null,
      discount: discount || null,
      duration,
      price_tiers,
      country_pricing,
      available_from: available_from || null,
      available_to: available_to || null,
      min_group_size,
      max_group_size,
      makkah_hotel_name: makkah_hotel_name || null,
      makkah_hotel_rating: makkah_hotel_rating || null,
      makkah_hotel_distance: makkah_hotel_distance || null,
      makkah_hotel_address: makkah_hotel_address || null,
      makkah_check_in_date: makkah_check_in_date || null,
      makkah_check_out_date: makkah_check_out_date || null,
      madinah_hotel_name: madinah_hotel_name || null,
      madinah_hotel_rating: madinah_hotel_rating || null,
      madinah_hotel_distance: madinah_hotel_distance || null,
      madinah_hotel_address: madinah_hotel_address || null,
      madinah_check_in_date: madinah_check_in_date || null,
      madinah_check_out_date: madinah_check_out_date || null,
      highlights: highlights.length > 0 ? highlights : null,
      inclusions: inclusions.length > 0 ? inclusions : null,
      exclusions: exclusions.length > 0 ? exclusions : null,
      image_urls: image_urls.length > 0 ? image_urls : null,
      updated_at: new Date().toISOString(),
    };

    const { data, error } = await supabase
      .from('packages')
      .update(packageToUpdate)
      .eq('id', id)
      .select('id, name, type, location, cities, price, price_tiers, country_pricing, duration, status, created_by, agent_name, agent_number, image_urls');

    if (error) {
      
      throw error;
    }

    const record = data?.[0] ?? null;

    // Any image that was on the package before but isn't in the new
    // image_urls is one the agent removed (or replaced) — clean it up from
    // R2. Fire-and-forget: the update already succeeded, so a cleanup
    // failure here shouldn't turn into a failed response.
    const previousUrls = Array.isArray(existing.image_urls) ? existing.image_urls : [];
    const removedUrls = previousUrls.filter((u) => !image_urls.includes(u));
    if (removedUrls.length > 0) {
      deleteImagesFromR2(removedUrls, userId).catch(() => {});
    }

    // Suspended package edited: mark it ready for review (shown in Superadmin → Packages).
    // The package stays suspended until a superadmin lifts it.
    const suspended = record?.status === 'Suspended';
    if (suspended) {
      await markChangesMade({ packageId: id, agentId: userId }).catch((e) => console.error('[packages] suspension review notice failed', e.message));
    }

    return res.status(200).json({
      success: true,
      message: suspended
        ? `Package "${name}" has been updated. It stays suspended until Umrah Market reviews and accepts your changes.`
        : `Package "${name}" has been updated successfully.`,
      package: record,
    });

  } catch (error) {
    if (error.code === '23505') {
      const match = error.details?.match(/Key \(([^)]+)\)/);
      const field = match?.[1] ?? 'field';
      return res.status(409).json({
        success: false,
        message: `A package with this ${field} already exists.`,
      });
    }
    return handleDatabaseError(res, error);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// deletePackage  DELETE /api/packages/:id
// Agent can delete their own package. Ownership re-verified server-side —
// the frontend already had a delete confirmation modal + packagesApi call
// wired up, but there was no matching route, so it silently failed (404).
// Also cleans up the package's images from R2 after the row is gone.
// ─────────────────────────────────────────────────────────────────────────────
export const deletePackage = async (req, res) => {
  const { id } = req.params;
  const userId = req.user.id;

  const { data: existing, error: fetchErr } = await supabase
    .from('packages')
    .select('id, created_by, name, image_urls')
    .eq('id', id)
    .single();

  if (fetchErr || !existing) {
    return res.status(404).json({ success: false, message: 'Package not found.' });
  }
  if (existing.created_by !== userId) {
    return res.status(403).json({ success: false, message: 'You do not have permission to delete this package.' });
  }

  try {
    const { error } = await supabase
      .from('packages')
      .delete()
      .eq('id', id);

    if (error) {
      
      throw error;
    }

    // Row is gone either way at this point — cleanup is best-effort and
    // shouldn't turn into a failed response if R2 hiccups.
    if (Array.isArray(existing.image_urls) && existing.image_urls.length > 0) {
      deleteImagesFromR2(existing.image_urls, userId).catch(() => {});
    }

    return res.status(200).json({
      success: true,
      message: `Package "${existing.name}" has been deleted.`,
    });
  } catch (error) {
    return handleDatabaseError(res, error);
  }
};