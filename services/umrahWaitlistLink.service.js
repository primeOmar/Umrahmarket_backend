// services/umrahWaitlistLink.service.js
// The link in the waiting-list email and WhatsApp message. One tap activates
// the account, signs the pilgrim in and opens their waiting list, so there is
// no separate confirmation email.
//
// Signed, not stored (nothing to run in Supabase). It works again and again
// for 30 days, on any phone, until the account is active and has a password;
// after that they sign in. Changing the email or WhatsApp number cancels links
// already sent, so one that went to a mistyped number stops working.
import crypto from 'crypto';
import { supabaseAdmin } from '../config/supabase.js';
import config from '../config/security.config.js';
import { logSecurityEvent } from '../config/logger.js';
import { FRONTEND_BASE_URL } from './emailVerification.service.js';
import { WaitlistError, entryOf, must } from './umrahWaitlist.service.js';

const DAYS = 30;
const SIG = 43; // base64url sha256
const EXP = 8;  // unix seconds, hex

const sign = (userId, exp, email, phone) => crypto
  .createHmac('sha256', config.jwt.secret)
  .update(['waitlist-link', userId, exp, String(email || '').toLowerCase(), phone].join('|'))
  .digest('base64url');

/** The link still has something to do: activate, or sign in someone who has no password. */
const useful = (profile, entry) => !profile.email_verified || entry.needs_password;

/** Path-safe token (letters, digits, - and _), or null when they should simply sign in. */
export function linkToken(profile, entry) {
  if (!profile || !useful(profile, entry)) return null;
  const exp = Math.floor(Date.now() / 1000 + DAYS * 86400).toString(16).padStart(EXP, '0');
  return Buffer.from(String(profile.id)).toString('base64url') + exp + sign(profile.id, exp, profile.email, entry.phone);
}
export const linkUrl = (token) => `${FRONTEND_BASE_URL}/umrah-waitlist/open/${token}`;

const invalid = () => new WaitlistError('This link does not work any more. Ask for a new one below.', 400, 'INVALID_LINK');

/** Activates the account behind a link and returns its user. */
export async function openLink(token, ip) {
  const t = String(token ?? '');
  if (t.length > 300 || !/^[\w-]+$/.test(t) || t.length <= SIG + EXP) throw invalid();
  const sig = t.slice(-SIG);
  const exp = t.slice(-SIG - EXP, -SIG);
  const userId = Buffer.from(t.slice(0, -SIG - EXP), 'base64url').toString();
  if (!/^[\w-]{1,64}$/.test(userId)) throw invalid();

  const [found, entry] = await Promise.all([
    supabaseAdmin.from('profiles').select('id, email, first_name, last_name, role, approved, phone, email_verified').eq('id', userId).maybeSingle(),
    entryOf(userId),
  ]);
  const profile = must(found);
  if (!profile || !entry || profile.role !== 'client') throw invalid();
  const good = Buffer.from(sign(userId, exp, profile.email, entry.phone));
  const given = Buffer.from(sig);
  if (given.length !== good.length || !crypto.timingSafeEqual(given, good)) throw invalid();
  if (!(parseInt(exp, 16) * 1000 > Date.now())) throw invalid();
  if (!useful(profile, entry)) throw new WaitlistError('Your account is already active. Sign in to see your waiting list.', 409, 'SIGN_IN');

  if (!profile.email_verified) {
    must(await supabaseAdmin.from('profiles')
      .update({ email_verified: true, email_verify_token_hash: null, email_verify_expires_at: null }).eq('id', userId));
    logSecurityEvent('Account activated from a waiting list link', { userId, ip });
  }
  return {
    id: profile.id, email: profile.email, firstName: profile.first_name, lastName: profile.last_name,
    phone: profile.phone || null, role: 'client', approved: profile.approved, emailVerified: true,
  };
}
