/**
 * Rules for what an agent may show on their PUBLIC profile.
 *
 * Agencies must not send pilgrims off UmrahMarket to book on their own website,
 * phone or social pages. So:
 *   • no website link at all (profiles.website_url is never returned publicly
 *     and can no longer be set);
 *   • the office location must be a real Google Maps link (checked by parsing
 *     the URL, not by "contains google.com/maps", which "mysite.com/?google.com/maps" passed);
 *   • company name, bio and specialties may not contain a website, email,
 *     phone number, social handle or payment number. Saving such text is
 *     refused with a clear message, and anything already stored is masked
 *     ("••••") before it is shown.
 */
import { findSensitiveSpans, maskContactDetails } from './contactRedaction.js';

const MAPS_SHORT_HOSTS = new Set(['maps.app.goo.gl', 'goo.gl']);
// google.com, google.co.ke, google.co.uk, google.ae … with or without www./maps.
const GOOGLE_HOST = /^(?:www\.|maps\.)?google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2})$/;

/** True only for an https Google Maps link. */
export function isGoogleMapsUrl(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 2000) return false;
  let u;
  try { u = new URL(value.trim()); } catch { return false; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return false;
  const host = u.hostname.toLowerCase();
  if (host === 'maps.app.goo.gl') return u.pathname.length > 1;
  if (MAPS_SHORT_HOSTS.has(host)) return u.pathname.startsWith('/maps');
  if (!GOOGLE_HOST.test(host)) return false;
  return host.startsWith('maps.') || u.pathname === '/maps' || u.pathname.startsWith('/maps/');
}

/** Google Maps link or null: what the public may see. */
export const publicMapsUrl = (value) => (isGoogleMapsUrl(value) ? value.trim() : null);

const LABELS = {
  email: 'an email address',
  url: 'a website',
  website: 'a website',
  handle: 'a social media handle',
  phone: 'a phone number',
  bank_account: 'a bank account',
  account_number: 'a payment or account number',
  labelled_value: 'contact details',
};

/** Kinds of contact detail found in agent-typed text, e.g. ['a website', 'a phone number']. */
export function contactDetailsIn(value) {
  if (typeof value !== 'string' || !value) return [];
  const found = new Set();
  let keywordAbove = false;
  for (const line of value.split('\n')) {
    for (const s of findSensitiveSpans(line, { keywordAbove, mode: 'text' })) found.add(LABELS[s.type] || 'contact details');
    keywordAbove = /\b(?:acc(?:ount)?|paybill|till|bank|m-?pesa|lipa)\b/i.test(line);
  }
  return [...found];
}

/**
 * Throws an Error with a message for the agent when the text holds contact
 * details. `field` is the human name, e.g. "Your bio".
 */
export function assertNoContactDetails(field, value) {
  const kinds = contactDetailsIn(value);
  if (kinds.length) {
    const err = new Error(`${field} can't include ${kinds.join(', ')}. Pilgrims contact and book you through UmrahMarket, so please remove it.`);
    err.status = 400;
    throw err;
  }
}

/** Text as the public may see it (contact details masked). */
export const publicText = (value) => maskContactDetails(value);
export const publicList = (list) => (Array.isArray(list) ? list.map((s) => maskContactDetails(String(s))) : []);
