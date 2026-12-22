// Second factor for superadmins. No TOTP secret is stored anywhere, so the code
// is emailed. It is derived from the pending-session token and needs no schema
// change.
import crypto from 'crypto';

const MAX_ATTEMPTS = 5;
const TTL_MS = 10 * 60 * 1000;
const attempts = new Map();

export function adminOtp(sessionToken) {
  const mac = crypto.createHmac('sha256', `${process.env.JWT_SECRET}:superadmin-2fa`)
    .update(String(sessionToken))
    .digest();
  return String(mac.readUInt32BE(0) % 1_000_000).padStart(6, '0');
}

/** Returns 'ok', 'invalid' or 'locked'. */
export function checkAdminOtp(sessionToken, code) {
  const now = Date.now();
  for (const [key, value] of attempts) if (value.expires < now) attempts.delete(key);

  const key = String(sessionToken);
  const entry = attempts.get(key) || { count: 0, expires: now + TTL_MS };
  if (entry.count >= MAX_ATTEMPTS) return 'locked';

  const given = Buffer.from(typeof code === 'string' ? code : '');
  const expected = Buffer.from(adminOtp(key));
  if (given.length === expected.length && crypto.timingSafeEqual(given, expected)) {
    attempts.delete(key);
    return 'ok';
  }
  entry.count += 1;
  attempts.set(key, entry);
  return 'invalid';
}
