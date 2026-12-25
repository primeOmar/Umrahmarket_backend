// services/umrahWaitlistPhone.service.js
// Proves a waiting-list WhatsApp number with a code (Twilio Verify, the same
// service the custom-request guest form uses: TWILIO_VERIFY_SERVICE_SID).
// A right code gives a signed proof for that one number, which the form sends
// when it saves. Only a proven number is ever sent a sign-in link.
//
// Until Twilio Verify is set up on Render no code can be sent. Joining then
// works without one, and that number gets no sign-in link by WhatsApp.
import crypto from 'crypto';
import { supabaseAdmin } from '../config/supabase.js';
import config from '../config/security.config.js';
import { checkGuestWhatsAppOtp, isGuestVerificationConfigured, sendGuestWhatsAppOtp } from './guestVerification.service.js';
import { WaitlistError, waitlistPhone } from './umrahWaitlist.service.js';

const PROOF_MS = 2 * 60 * 60 * 1000; // time to finish the form or sign in
const CODES_PER_DAY = 5;             // per number

export const codesReady = () => isGuestVerificationConfigured();

const sign = (phone, exp) => crypto.createHmac('sha256', config.jwt.secret).update(['waitlist-phone', phone, exp].join('|')).digest('base64url');
function proves(proof, phone) {
  const [exp, sig] = String(proof ?? '').split('.');
  if (!/^\d+$/.test(exp) || Number(exp) < Date.now()) return false;
  const good = Buffer.from(sign(phone, exp));
  const given = Buffer.from(sig ?? '');
  return given.length === good.length && crypto.timingSafeEqual(given, good);
}

const numberFrom = (raw) => {
  const phone = waitlistPhone(raw);
  if (!phone) throw new WaitlistError('Enter a valid WhatsApp number with its country code.');
  return phone;
};

/** Sends a code. `required: false` when codes are not set up. */
export async function sendCode(raw, ip) {
  const phone = numberFrom(raw);
  if (!codesReady()) return { required: false };
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const { count } = await supabaseAdmin.from('guest_otp_throttle').select('id', { count: 'exact', head: true }).eq('phone', phone).gte('created_at', since);
  if ((count ?? 0) >= CODES_PER_DAY) throw new WaitlistError('Too many codes were sent to this number today. Please try again tomorrow.', 429);
  await supabaseAdmin.from('guest_otp_throttle').insert([{ phone, ip: String(ip || '').slice(0, 64) || null }]);
  const sent = await sendGuestWhatsAppOtp(phone);
  if (!sent.ok) throw new WaitlistError('We could not send a code to that number. Check that it is right and uses WhatsApp, then try again.', 502, 'CODE_NOT_SENT');
  return { required: true };
}

export async function checkCode(raw, code) {
  const phone = numberFrom(raw);
  const digits = String(code ?? '').replace(/\s/g, '');
  if (!/^\d{4,10}$/.test(digits)) throw new WaitlistError('Enter the code we sent to your WhatsApp.');
  const r = await checkGuestWhatsAppOtp(phone, digits);
  if (!r.ok) throw new WaitlistError('We could not check the code. Please try again.', 502);
  if (!r.approved) throw new WaitlistError('That code is not right, or it has expired. Check it, or ask for a new one.', 400, 'WRONG_CODE');
  const exp = String(Date.now() + PROOF_MS);
  return { proof: `${exp}.${sign(phone, exp)}` };
}

/**
 * When `phone` was proven: now (with a proof), before (unchanged number), or
 * never (null). A new or changed number without a proof is refused.
 */
export function phoneProvenAt(phone, proof, old = null) {
  if (proves(proof, phone)) return new Date().toISOString();
  if (old?.phone === phone) return old.phone_verified_at ?? null;
  if (codesReady()) throw new WaitlistError('Confirm your WhatsApp number with the code we send you.', 409, 'PHONE_CODE_REQUIRED');
  return null;
}
