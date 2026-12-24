// Which country a custom request comes from, so agents can quote the right
// price. The passport the client chose on the form comes first; otherwise the
// dialling code of their phone (+254 Kenya, +255 Tanzania, +252 Somalia...).
// Agents only ever get the country, never the number.

const COUNTRIES = {
  KE: ['Kenya', 'Kenyan', '254'], TZ: ['Tanzania', 'Tanzanian', '255'], SO: ['Somalia', 'Somali', '252'],
  UG: ['Uganda', 'Ugandan', '256'], RW: ['Rwanda', 'Rwandan', '250'], BI: ['Burundi', 'Burundian', '257'],
  ET: ['Ethiopia', 'Ethiopian', '251'], DJ: ['Djibouti', 'Djiboutian', '253'], SS: ['South Sudan', 'South Sudanese', '211'],
  SD: ['Sudan', 'Sudanese', '249'], CD: ['DR Congo', 'Congolese', '243'], ZM: ['Zambia', 'Zambian', '260'],
  MW: ['Malawi', 'Malawian', '265'], MZ: ['Mozambique', 'Mozambican', '258'], ZA: ['South Africa', 'South African', '27'],
  GB: ['United Kingdom', 'British', '44'], AE: ['United Arab Emirates', 'Emirati', '971'], SA: ['Saudi Arabia', 'Saudi', '966'],
  QA: ['Qatar', 'Qatari', '974'], OM: ['Oman', 'Omani', '968'], YE: ['Yemen', 'Yemeni', '967'],
  IN: ['India', 'Indian', '91'], PK: ['Pakistan', 'Pakistani', '92'],
};
const BY_DIAL = Object.entries(COUNTRIES).map(([code, [, , dial]]) => [dial, code]).sort((a, b) => b[0].length - a[0].length);

/** A passport country we know, 'OTHER', or null. */
export const passportCountry = (v) => (v === 'OTHER' || Object.hasOwn(COUNTRIES, String(v)) ? v : null);

/** Country of a phone number's dialling code, or null (local format or not in the list). */
export function countryOfPhone(phone) {
  const digits = String(phone ?? '').replace(/\D/g, '').replace(/^00/, '');
  if (digits.length < 10 || digits.startsWith('0')) return null;
  return BY_DIAL.find(([dial]) => digits.startsWith(dial))?.[1] ?? null;
}

/** { code, label, source: 'passport'|'phone' } for the agent, or null when unknown. */
export function clientCountry(details, phone) {
  const passport = passportCountry(details?.passport_country);
  const fromPhone = countryOfPhone(phone);
  if (passport) {
    const own = passport === 'OTHER' ? 'Passport from another country' : `${COUNTRIES[passport][1]} passport`;
    return { code: passport, source: 'passport', label: fromPhone && fromPhone !== passport ? `${own}, ${COUNTRIES[fromPhone][0]} phone number` : own };
  }
  return fromPhone ? { code: fromPhone, source: 'phone', label: `${COUNTRIES[fromPhone][0]} phone number` } : null;
}

/**
 * The country whose price applies. A phone number alone only counts for
 * Tanzania and Somalia, the same rule checkout uses (deriveClientCountry).
 */
export function priceCountry(details, phone) {
  const passport = passportCountry(details?.passport_country);
  if (passport) return passport;
  const c = countryOfPhone(phone);
  return ['KE', 'TZ', 'SO'].includes(c) ? c : null;
}

export const passportLabel = (code) => (COUNTRIES[code] ? `${COUNTRIES[code][1]} passport` : 'this passport');

/** Details plus `client_country` text, for the messages sent to agents and superadmins. */
export const withClientCountry = (details, phone) => {
  const c = clientCountry(details, phone);
  return c ? { ...details, client_country: c.label } : { ...details };
};
