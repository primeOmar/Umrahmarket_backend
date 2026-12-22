// Payments must go through UmrahMarket, so text that agents publish may not carry phone numbers,
// emails, messaging links, Paybill / Till numbers or bank details.
//
// Masked on write, and again on every public read so that rows saved earlier are covered.
// Never sent to the browser and hidden with CSS: the characters themselves are removed.

export const HIDDEN = '••••••';

const INVISIBLE = /[​⁠﻿­]/g;

/** Same length as the input, so positions found here apply to the original. */
function normalise(text) {
  return text
    .replace(/[٠-٩]/g, (c) => String(c.charCodeAt(0) - 0x0660)) // Arabic digits
    .replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 0x06f0))
    .replace(/[０-９]/g, (c) => String(c.charCodeAt(0) - 0xff10)) // full-width digits
    .replace(/＠/g, '@')
    .replace(/[️⃣ ‐-―•·]/g, ' ');
}

const DATE = /(?<!\d)(?:\d{1,2}[./-]\d{1,2}[./-](?:19|20)\d\d|(?:19|20)\d\d[./-]\d{1,2}[./-]\d{1,2})(?!\d)/;
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

const SEP = String.raw`[ .()_*,-]{0,3}`;
const DIGIT = String.raw`[0-9Oo]`;

const RULES = [
  // Messaging links
  { re: /(?:https?:\/\/)?(?:www\.)?(?:wa\.me|wa\.link|chat\.whatsapp\.com|api\.whatsapp\.com|t\.me)\/[^\s<>"]*/gi },
  // Emails, also spelled "name (at) gmail (dot) com"
  { re: /[\w.+-]{1,64}\s?@\s?[\w-]{1,63}(?:\.[\w-]{1,63})+/g },
  { re: /[\w.+-]{1,64}\s*[([{]\s*at\s*[)\]}]\s*[\w-]{1,63}(?:\s*(?:\.|[([{]\s*dot\s*[)\]}])\s*[a-z]{2,10})+/gi },
  { re: /\b[\w.+-]{2,64}\s*@?\s*(?:gmail|yahoo|hotmail|outlook|icloud)\s*(?:\.|\sdot\s)\s*com\b/gi },
  // Account names
  { re: /\b(?:a\/c|acc(?:oun)?t)\.?\s*name\s*[:=-]\s*[^\n,;|]{2,60}/gi },
  // Labelled payment numbers: "Paybill 919700", "Till: 52 34 56", "A/C no. 0018862701"
  { re: /\b(?:pay\s*-?\s*bill|paybil|buy\s*goods|business\s*(?:no|number)|merchant\s*(?:no|number|code)|send\s*money|pochi(?:\s*la\s*biashara)?|a\/c|acct?|account|iban)\b[^\d\n]{0,25}\d(?:[ .-]?\d){3,19}/gi },
  { re: /\b(?:till|m-?\s?pesa|lipa\s*na|bank|equity|kcb|absa|ncba|co-?op)\b[^\d\n]{0,20}\d(?:[ .-]?\d){4,19}/gi },
  // Phone numbers
  { re: new RegExp(String.raw`\+\s?[1-9](?:${SEP}\d){8,13}`, 'g'), notDate: true },
  { re: new RegExp(String.raw`(?<![\w+])[0O]${SEP}[17](?:${SEP}${DIGIT}){8}(?!\w)`, 'g'), notDate: true, minDigits: 7 },
  { re: /(?<!\w)0[ -]?[2-6](?:[ -]?\d){8}(?!\w)/g, notDate: true },
  { re: new RegExp(String.raw`(?<!\w)(?:00)?(?:254|255|256|257|250|251|252|966|971)${SEP}[1-9](?:${SEP}\d){7,8}(?!\w)`, 'g'), notDate: true },
  { re: /(?<![\w.,])[17]\d{8}(?!\w)/g },
  { re: /(?<!\w)7\d\d[ -]\d{3}[ -]\d{3}(?!\w)/g },
  { re: /(?<![\w.,])\d{10,}(?!\w)/g }, // no price or date has ten digits in a row
  { re: /\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)(?:[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)){6,}\b/gi },
];

function spansToHide(text) {
  const ids = [...text.matchAll(UUID)].map((m) => [m.index, m.index + m[0].length]);
  const found = [];
  for (const { re, notDate, minDigits } of RULES) {
    for (const match of text.matchAll(re)) {
      const start = match.index;
      const end = start + match[0].length;
      if (ids.some(([a, b]) => start < b && end > a)) continue; // booking references
      if (notDate && DATE.test(match[0])) continue;
      if (minDigits && (match[0].match(/\d/g) || []).length < minDigits) continue;
      found.push([start, end]);
    }
  }
  found.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [start, end] of found) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1]) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

export function maskContactText(value) {
  if (typeof value !== 'string' || !value) return value;
  const original = value.replace(INVISIBLE, '');
  const spans = spansToHide(normalise(original));
  if (!spans.length) return value;

  let out = '';
  let at = 0;
  for (const [start, end] of spans) {
    out += original.slice(at, start) + HIDDEN;
    at = end;
  }
  return out + original.slice(at);
}

export const hasContactText = (value) =>
  typeof value === 'string' && spansToHide(normalise(value.replace(INVISIBLE, ''))).length > 0;

/** Masks every string inside arrays and objects. Keys are left alone. */
export function maskContactDeep(value) {
  if (typeof value === 'string') return maskContactText(value);
  if (Array.isArray(value)) return value.map(maskContactDeep);
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, maskContactDeep(inner)]));
  }
  return value;
}

const PACKAGE_TEXT = [
  'name', 'description', 'highlights', 'inclusions', 'exclusions', 'itinerary', 'agent_name',
  'city_hotels', 'makkah_hotel_name', 'makkah_hotel_address', 'makkah_hotel_distance',
  'madinah_hotel_name', 'madinah_hotel_address', 'madinah_hotel_distance',
];

/** A package row as the public may see it. */
export function publicPackage(row) {
  if (!row) return row;
  const out = { ...row };
  for (const field of PACKAGE_TEXT) {
    if (out[field] != null) out[field] = maskContactDeep(out[field]);
  }
  return out;
}

// ── Reading posters ─────────────────────────────────────────────────────────
// OCR text is noisy and a poster has no reason to hold long numbers, so this is stricter.

const POSTER_LABEL = new RegExp(
  String.raw`\b(?:pay\s*-?\s*bil+|buy\s*goods|till\s*(?:no|number)|a\/c|acc(?:oun)?t\s*(?:no|number|name|[:.#])|account|iban|send\s*money|m-?pesa|lipa\s*na|whats\s*app|e-?mail|tel\s*[:.]|call\s*(?:us|now|[:.])|contact\s*(?:us|[:.])|(?:equity|premier|kcb|absa|ncba|family|gulf|amal|salaam|co-?op(?:erative)?)\s*bank|bank\s*(?:transfer|details))(?![a-z])`,
  'i',
);
const POSTER_ADDRESS = /@\s?[a-z0-9-]{3,}|\b(?:gmail|yahoo|hotmail|outlook)\b|\bwww\.|[a-z0-9-]{3,}\.(?:com|co\.ke|co\.tz)\b/i;
const CURRENCY_BEFORE = /(?:\$|usd|kes|ksh|kshs|tzs|ugx|sar)[\s.:]*$/i;

export function posterLineIsSensitive(raw, confidence = 100) {
  const text = normalise(String(raw ?? ''));
  if (hasContactText(text)) return true;
  if (confidence < 15) return false; // scribbles that OCR took for letters
  if (POSTER_LABEL.test(text)) return true;
  if (POSTER_ADDRESS.test(text) && !/umrahmarket\.net/i.test(text)) return true;
  for (const match of text.matchAll(/(?<![\d,.])\d{5,}(?![\d,]|\.\d)/g)) {
    if (!CURRENCY_BEFORE.test(text.slice(0, match.index))) return true;
  }
  return false;
}
