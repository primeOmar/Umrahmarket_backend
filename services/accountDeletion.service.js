/**
 * Account deletion, asked for by the account holder (app stores require it).
 *
 * What goes:   name, phone and email on the profile; saved packages; passport
 *              checks, passport scans and face photos; the Umrah waiting list
 *              entry; next of kin; open
 *              custom requests (closed). The sign-in is blocked for good and
 *              its email freed, so the person can register again later.
 * What stays:  bookings, payments and their chat (financial records the
 *              business must keep). An agent's company name and number stay on
 *              those records; their packages are taken off sale.
 *
 * Nothing is hard-deleted from profiles or auth.users: other tables point at
 * them, and a cascade could take booking and payment records with it.
 *
 * While a booked trip has not finished, deletion is refused: the agent (or
 * the pilgrims, for an agent) still need the account for that trip.
 * It is also refused while we hold the person's money: savings, or a package
 * being paid in bits.
 */
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { deletePassportFilesFor } from '../middleware/uploads/PassportUpload.js';

export const DELETED_EMAIL_DOMAIN = 'deleted.invalid';

/** A profile whose owner deleted the account. Its tokens no longer work. */
export const isDeletedProfile = (profile) =>
  String(profile?.email ?? '').toLowerCase().endsWith(`@${DELETED_EMAIL_DOMAIN}`);

const DAY = 24 * 60 * 60 * 1000;
// Room for late returns before an account may be deleted.
const GRACE_DAYS = 7;
// When a booking's package has no date, count the trip as running this long.
const UNKNOWN_TRIP_DAYS = 365;

/** When a paid booking's trip is over, from its package's date and length. */
export function tripOver(booking, now = Date.now()) {
  const pkg = booking.package ?? {};
  const days = Number.parseInt(pkg.duration, 10);
  const start = Date.parse(pkg.available_from ?? '');
  let end;
  if (Number.isFinite(start)) {
    end = start + (Number.isFinite(days) && days > 0 ? days : 30) * DAY;
  } else {
    const paid = Date.parse(booking.confirmed_at ?? booking.created_at ?? '');
    end = (Number.isFinite(paid) ? paid : now) + UNKNOWN_TRIP_DAYS * DAY;
  }
  return end + GRACE_DAYS * DAY < now;
}

const fail = (status, code, error) => Object.assign(new Error(error), { status, code });

async function check(promise, what) {
  const { data, error } = await promise;
  if (error) {
    logger.error('Account deletion step failed', { step: what, error: error.message });
    throw fail(500, 'DELETE_FAILED', 'Your account could not be deleted. Please try again later.');
  }
  return data;
}

/** The paid bookings that keep this account open: trips not yet over. */
async function unfinishedTrips(userId, role) {
  const fields = 'id, status, confirmed_at, created_at, package:package_id(available_from, duration)';
  let bookings;
  if (role === 'agent') {
    const packages = await check(
      supabaseAdmin.from('packages').select('id').eq('created_by', userId),
      'agent packages',
    );
    const ids = (packages ?? []).map((p) => p.id);
    bookings = ids.length
      ? await check(
        supabaseAdmin.from('bookings').select(fields).in('package_id', ids).eq('status', 'confirmed'),
        'agent bookings',
      )
      : [];
  } else {
    bookings = await check(
      supabaseAdmin.from('bookings').select(fields).eq('user_id', userId).eq('status', 'confirmed'),
      'client bookings',
    );
  }
  return (bookings ?? []).filter((b) => !tripOver(b));
}

/** Money we hold for this person that is not yet spent on a booking. */
async function moneyHeld(userId) {
  const tableMissing = (r) => ['42P01', 'PGRST205'].includes(r.error?.code);
  const [savings, plans] = await Promise.all([
    supabaseAdmin.from('savings_accounts').select('balance_kes').eq('user_id', userId),
    supabaseAdmin.from('deposit_plans').select('paid_kes').eq('user_id', userId).in('status', ['ACTIVE', 'OVERDUE']),
  ]);
  const saved = tableMissing(savings) ? [] : await check(savings, 'savings balance');
  const paid = tableMissing(plans) ? [] : await check(plans, 'payment plans');
  return [...(saved ?? []).map((r) => r.balance_kes), ...(paid ?? []).map((r) => r.paid_kes)]
    .reduce((sum, v) => sum + (Number(v) || 0), 0);
}

export async function deleteAccount({ userId, role }) {
  if (role !== 'client' && role !== 'agent') {
    throw fail(403, 'NOT_ALLOWED', 'This account cannot be deleted here.');
  }

  const open = await unfinishedTrips(userId, role);
  if (open.length) {
    throw fail(
      409,
      'TRIP_NOT_FINISHED',
      role === 'agent'
        ? `Pilgrims have ${open.length} booked trip${open.length === 1 ? '' : 's'} with you that ${open.length === 1 ? 'has' : 'have'} not finished. You can delete your account once ${open.length === 1 ? 'it is' : 'they are'} over.`
        : 'You have a booked trip that has not finished. You can delete your account after you return.',
    );
  }

  const held = await moneyHeld(userId);
  if (held > 0) {
    throw fail(
      409,
      'MONEY_HELD',
      `We still hold KES ${held.toLocaleString('en-KE')} for you. Use it for a booking, or write to support@umrahmarket.net about getting it back, before you delete your account.`,
    );
  }

  const now = new Date().toISOString();

  if (role === 'agent') {
    await check(
      supabaseAdmin.from('packages').update({ status: 'Draft', updated_at: now }).eq('created_by', userId),
      'packages off sale',
    );
  } else {
    await check(
      supabaseAdmin.from('custom_package_requests')
        .update({ status: 'closed', updated_at: now })
        .eq('client_id', userId).eq('status', 'open'),
      'close requests',
    );
  }

  await check(supabaseAdmin.from('favourites').delete().eq('user_id', userId), 'favourites');
  await check(supabaseAdmin.from('next_of_kin').delete().eq('user_id', userId), 'next of kin');
  await check(supabaseAdmin.from('passport_verifications').delete().eq('user_id', userId), 'passport checks');
  // Waiting list; its saved passports go with it. No table yet: nothing to delete.
  const list = await supabaseAdmin.from('umrah_waitlist').delete().eq('user_id', userId);
  if (!['42P01', 'PGRST205'].includes(list.error?.code)) await check(list, 'waiting list');
  await check(supabaseAdmin.from('device_tokens').delete().eq('user_id', userId), 'phones for notifications');

  let files = 0;
  try {
    files = await deletePassportFilesFor(userId);
  } catch (err) {
    // The rows are gone already; the files are retried by hand from this log.
    logger.error('Account deletion: passport files not removed', { userId, error: err.message });
  }

  const email = `deleted-${userId}@${DELETED_EMAIL_DOMAIN}`;
  await check(
    supabaseAdmin.from('profiles').update({
      email,
      first_name: 'Deleted',
      last_name: 'account',
      phone: null,
      email_verify_token_hash: null,
      email_verify_expires_at: null,
    }).eq('id', userId),
    'profile',
  );

  // Last: blocks every sign-in and frees the old address for a new account.
  const { error: authError } = await supabaseAdmin.auth.admin.updateUserById(userId, {
    email,
    ban_duration: '876000h',
    user_metadata: {},
  });
  if (authError) {
    // The profile is already marked deleted, so tokens stop working anyway.
    logger.error('Account deletion: sign-in not blocked', { userId, error: authError.message });
  }

  logger.info('Account deleted by its owner', { userId, role, passportFiles: files });
}
