// services/emailVerification.service.js — "confirm your email" links.
// Independent of Supabase Auth's own confirmation: we track
// `profiles.email_verified`, gated by a hashed, expiring token.
// Used by routes/auth.routes.js and the Umrah waiting list.
import crypto from 'crypto';
import { supabaseAdmin } from '../config/supabase.js';
import config from '../config/security.config.js';
import logger from '../config/logger.js';
import { sendVerificationEmail } from './email.service.js';

const EMAIL_VERIFY_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const EMAIL_VERIFY_RESEND_COOLDOWN_MS = 60 * 1000; // 60 seconds between resends

export const hashToken = (rawToken) => crypto.createHash('sha256').update(rawToken).digest('hex');

const getFrontendBaseUrl = () => {
  const explicit = (
    process.env.FRONTEND_URL ||
    process.env.APP_URL ||
    process.env.WEB_APP_URL ||
    ''
  ).trim();

  if (explicit) return explicit.replace(/\/$/, '');

  const origins = (config.cors.allowedOrigins || []).map((o) => String(o).trim()).filter(Boolean);
  if (!origins.length) return 'http://localhost:5173';

  if (process.env.NODE_ENV === 'production') {
    const nonLocal = origins.find((o) => !/localhost|127\.0\.0\.1/i.test(o));
    if (nonLocal) return nonLocal.replace(/\/$/, '');
  }

  return origins[0].replace(/\/$/, '');
};

export const FRONTEND_BASE_URL = getFrontendBaseUrl();

/**
 * Stores a fresh token (older links stop working) and returns the link, or
 * null when it could not be stored. `next: 'waitlist'` opens the waiting list
 * after confirming.
 */
export async function createVerifyLink(userId, { next } = {}) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const { error } = await supabaseAdmin
    .from('profiles')
    .update({
      email_verify_token_hash: hashToken(rawToken),
      email_verify_expires_at: new Date(Date.now() + EMAIL_VERIFY_TOKEN_TTL_MS).toISOString(),
      email_verify_last_sent_at: new Date().toISOString(),
    })
    .eq('id', userId);
  if (error) {
    logger.error('Failed to store email verification token', { error: error.message, userId });
    return null;
  }
  return `${FRONTEND_BASE_URL}/verify-email?token=${rawToken}${next ? `&next=${next}` : ''}`;
}

// Fires off the branded confirmation email. Never throws — email delivery
// failures are logged but must not block registration/login.
export const issueVerificationEmail = async ({ userId, email, firstName, next }) => {
  try {
    const verifyUrl = await createVerifyLink(userId, { next });
    if (verifyUrl) await sendVerificationEmail({ to: email, firstName, verifyUrl });
  } catch (err) {
    logger.error('Failed to send verification email', { error: err.message, userId, email });
  }
};
