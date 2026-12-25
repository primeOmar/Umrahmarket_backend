// services/umrahWaitlistAccount.service.js
// Joining the waiting list opens an UmrahMarket account from the same form.
// Nobody picks a password while joining. The account is confirmed by email
// once we have the first passport (umrahWaitlistNotify → notifyPassportReceived);
// the pilgrim can then create a password in the dashboard.
import crypto from 'crypto';
import validatorLib from 'validator';
import { supabaseAdmin } from '../config/supabase.js';
import logger, { logSecurityEvent } from '../config/logger.js';
import { generateAccessToken, generateRefreshToken } from '../middleware/auth.middleware.js';
import { passwordStrengthValidator } from '../middleware/validation.middleware.js';
import { EMAIL_VERIFY_RESEND_COOLDOWN_MS, issueVerificationEmail } from './emailVerification.service.js';
import { sendLinkEmail } from './umrahWaitlistNotify.service.js';
import { phoneProvenAt } from './umrahWaitlistPhone.service.js';
import { WaitlistError, cleanEntry, entryOf, must, saveEntry } from './umrahWaitlist.service.js';

const name = (v) => String(v ?? '').replace(/[<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 60);

/** The account using this email: as typed (Google sign-ups), or the way registration stores it. */
async function accountByEmail(typed, normal) {
  for (const email of new Set([typed, normal])) {
    const rows = must(await supabaseAdmin.from('profiles')
      .select('id, email, first_name, role, email_verified, email_verify_last_sent_at')
      .ilike('email', email.replace(/[%_\\]/g, '\\$&')).limit(1));
    if (rows?.[0]) return rows[0];
  }
  return null;
}

const askedJustNow = (account) => Date.now() - (Date.parse(account.email_verify_last_sent_at ?? '') || 0) < EMAIL_VERIFY_RESEND_COOLDOWN_MS;

/** Emails the waiting-list link, at most once a minute. False when they should simply sign in. */
async function emailLink(account) {
  const entry = account.role === 'client' ? await entryOf(account.id) : null;
  if (!entry || (account.email_verified && !entry.needs_password)) return false;
  if (!askedJustNow(account)) {
    must(await supabaseAdmin.from('profiles').update({ email_verify_last_sent_at: new Date().toISOString() }).eq('id', account.id));
    await sendLinkEmail(account, entry);
  }
  return true;
}

/** "Send me a new link". The answer never says whether the email is on the list. */
export async function requestLink(rawEmail) {
  const typed = String(rawEmail ?? '').trim().toLowerCase();
  if (typed.length > 100 || !validatorLib.isEmail(typed)) throw new WaitlistError('Enter a valid email address.');
  const account = await accountByEmail(typed, validatorLib.normalizeEmail(typed) || typed);
  if (account) await emailLink(account);
}

/**
 * An email that already has an account never gets a session here: the owner
 * signs in, or opens the link we email them if they never confirmed it.
 */
async function refuseExisting(account) {
  if (await emailLink(account)) {
    throw new WaitlistError('You are already on the waiting list. We have emailed you a link: open it to see your details.', 409, 'CONFIRM_SENT');
  }
  if (account.role === 'client' && !account.email_verified) {
    if (!askedJustNow(account)) {
      await issueVerificationEmail({ userId: account.id, email: account.email, firstName: account.first_name, next: 'waitlist' });
    }
    throw new WaitlistError('You already have an account with this email. We have sent you a link: open it to confirm your account and continue.', 409, 'CONFIRM_SENT');
  }
  throw new WaitlistError('You already have an account with this email. Sign in and your details will be waiting for you.', 409, 'EMAIL_EXISTS');
}

/** Creates the account and the waiting-list entry. Returns the user. */
export async function joinWithNewAccount(body = {}, ip) {
  const firstName = name(body.firstName);
  const lastName = name(body.lastName);
  const typed = String(body.email ?? '').trim().toLowerCase();
  if (!firstName || !lastName) throw new WaitlistError('Enter your first and last name.');
  if (typed.length > 100 || !validatorLib.isEmail(typed)) throw new WaitlistError('Enter a valid email address.');
  const email = validatorLib.normalizeEmail(typed) || typed; // the same rule as registration and login
  const entry = await cleanEntry(body); // before an account exists
  phoneProvenAt(entry.phone, body.phoneProof);

  const existing = await accountByEmail(typed, email);
  if (existing) await refuseExisting(existing);

  const { data, error } = await supabaseAdmin.auth.admin.createUser({
    email,
    password: `${crypto.randomBytes(24).toString('base64url')}aA1!`, // never shown: they create their own
    // Same as registration: Supabase's side is confirmed, ours is profiles.email_verified.
    email_confirm: true,
    user_metadata: { firstName, lastName, phone: entry.phone, role: 'client', approved: true, createdAt: new Date().toISOString() },
  });
  if (error || !data?.user) {
    if (error?.code === 'email_exists' || /already (been )?registered/i.test(error?.message || '')) {
      throw new WaitlistError('You already have an account with this email. Sign in and your details will be waiting for you.', 409, 'EMAIL_EXISTS');
    }
    throw new Error(error?.message || 'account not created');
  }

  const { id } = data.user;
  try {
    must(await supabaseAdmin.from('profiles').upsert({
      id, email, first_name: firstName, last_name: lastName, phone: entry.phone,
      role: 'client', approved: true, email_verified: false, created_at: new Date().toISOString(),
    }, { onConflict: 'id' }));
    await saveEntry(id, body, { needsPassword: true });
  } catch (err) {
    // No half-made accounts: they can simply press Join again.
    await supabaseAdmin.from('profiles').delete().eq('id', id);
    const { error: undo } = await supabaseAdmin.auth.admin.deleteUser(id);
    if (undo) logger.error('[waitlist] unfinished account not removed', { userId: id, error: undo.message });
    throw err;
  }
  logSecurityEvent('New client registered', { userId: id, email, ip, source: 'waitlist' });
  return { id, email, firstName, lastName, phone: entry.phone, role: 'client', approved: true, emailVerified: false };
}

/** Signs the new pilgrim in, with the same cookies and tokens as /auth/register/client. */
export function startSession(res, user) {
  const accessToken = generateAccessToken(user.id, user.role, user.email);
  const refreshToken = generateRefreshToken(user.id, user.role, user.email);
  const isProd = process.env.NODE_ENV === 'production';
  const opts = { httpOnly: true, secure: isProd, sameSite: isProd ? 'none' : 'lax' };
  res.cookie('access_token', accessToken, { ...opts, maxAge: 15 * 60 * 1000 });
  res.cookie('refresh_token', refreshToken, { ...opts, maxAge: 7 * 24 * 60 * 60 * 1000 });
  return { accessToken, refreshToken };
}

/** What the screens need to know about the account. */
export async function accountView(userId, entry) {
  const p = must(await supabaseAdmin.from('profiles').select('email, email_verified').eq('id', userId).maybeSingle());
  return { email: p?.email || null, confirmed: !!p?.email_verified, needsPassword: !!entry?.needs_password };
}

/** First password of an account opened by the waiting list. Changing one later is "Forgot password". */
export async function createPassword(userId, password) {
  const entry = await entryOf(userId);
  const account = await accountView(userId, entry);
  if (!account.needsPassword) throw new WaitlistError('Your account already has a password. Use "Forgot password" to change it.', 409);
  if (!account.confirmed) throw new WaitlistError('Confirm your email first.', 409);
  try { passwordStrengthValidator(String(password ?? '')); } catch (err) { throw new WaitlistError(err.message); }
  const { error } = await supabaseAdmin.auth.admin.updateUserById(userId, { password: String(password) });
  if (error) throw new WaitlistError(error.message);
  must(await supabaseAdmin.from('umrah_waitlist').update({ needs_password: false }).eq('user_id', userId));
}
