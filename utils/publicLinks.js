// Agent links are shown publicly, so they may not open a chat, a call or an email.
const CONTACT_LINK = /(?:wa\.me|wa\.link|whatsapp|\bt\.me\/|telegram\.me|mailto:|\btel:|\bsms:|gmail\.com)/i;

export const publicLink = (url) =>
  typeof url === 'string' && CONTACT_LINK.test(url) ? null : url;
