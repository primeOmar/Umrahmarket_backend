/**
 * Phone notifications for the UmrahMarket app, sent through Firebase Cloud
 * Messaging (FCM HTTP v1), which delivers to Android and, through Apple, iOS.
 *
 * Set FCM_SERVICE_ACCOUNT to the Firebase service account JSON (or the same
 * JSON in base64). Without it nothing is sent and nothing fails: every caller
 * treats a notification as a bonus, never as part of its own work.
 *
 * Notifications show on a locked screen, so they never carry message text,
 * prices, passport or payment details: only what happened and where to look.
 * Tokens are never logged.
 */
import axios from 'axios';
import jwt from 'jsonwebtoken';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const PLATFORMS = ['android', 'ios'];
// One person rarely has more phones than this; older ones are dropped.
export const MAX_DEVICES_PER_USER = 5;
// The app only opens screens it knows; anything else opens the home page.
const ROUTE = /^\/(chat\/[\w-]{1,64}|bookings|custom-requests|agent\/clients|agent\/messages|agent\/requests\/[\w-]{1,64})$/;

let account;
let access = { token: null, until: 0 };

function serviceAccount() {
  if (account !== undefined) return account;
  const raw = process.env.FCM_SERVICE_ACCOUNT?.trim();
  account = null;
  if (!raw) return account;
  try {
    const json = JSON.parse(raw.startsWith('{') ? raw : Buffer.from(raw, 'base64').toString('utf8'));
    if (json.project_id && json.client_email && json.private_key) account = json;
    else logger.error('FCM_SERVICE_ACCOUNT is missing project_id, client_email or private_key');
  } catch {
    logger.error('FCM_SERVICE_ACCOUNT is not valid JSON');
  }
  return account;
}

export const pushEnabled = () => serviceAccount() !== null;

async function accessToken() {
  if (access.token && Date.now() < access.until) return access.token;
  const sa = serviceAccount();
  const now = Math.floor(Date.now() / 1000);
  const assertion = jwt.sign(
    { iss: sa.client_email, scope: SCOPE, aud: TOKEN_URL, iat: now, exp: now + 3600 },
    sa.private_key,
    { algorithm: 'RS256' },
  );
  const { data } = await axios.post(
    TOKEN_URL,
    new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
    { headers: { 'content-type': 'application/x-www-form-urlencoded' }, timeout: 10_000 },
  );
  access = { token: data.access_token, until: Date.now() + (Number(data.expires_in) || 3600) * 1000 - 60_000 };
  return access.token;
}

/** Saves this phone for the signed-in person. A phone belongs to one account at a time. */
export async function registerDevice(userId, token, platform) {
  const now = new Date().toISOString();
  const { error } = await supabaseAdmin
    .from('device_tokens')
    .upsert({ token, user_id: userId, platform, updated_at: now }, { onConflict: 'token' });
  if (error) throw error;

  const { data: mine } = await supabaseAdmin
    .from('device_tokens')
    .select('id, updated_at')
    .eq('user_id', userId)
    .order('updated_at', { ascending: false });
  const extra = (mine ?? []).slice(MAX_DEVICES_PER_USER).map((d) => d.id);
  if (extra.length) await supabaseAdmin.from('device_tokens').delete().in('id', extra);
}

/** Stops notifications to this phone (signing out). Knowing the token is enough. */
export async function forgetDevice(token) {
  const { error } = await supabaseAdmin.from('device_tokens').delete().eq('token', token);
  if (error) throw error;
}

export function validDevice(body) {
  const token = typeof body?.token === 'string' ? body.token.trim() : '';
  const platform = PLATFORMS.includes(body?.platform) ? body.platform : null;
  // FCM tokens are long base64url-like strings with ':' and '-'.
  if (!/^[\w:.-]{20,4096}$/.test(token)) return null;
  return { token, platform };
}

function messageFor(token, { title, body, route, kind }) {
  return {
    message: {
      token,
      notification: { title, body },
      data: { kind: kind ?? 'update', route: ROUTE.test(route ?? '') ? route : '/' },
      android: { priority: 'high' },
      apns: { payload: { aps: { sound: 'default' } } },
    },
  };
}

// FCM's answer for a phone that uninstalled the app or a token that will never work.
const gone = (err) => {
  const status = err?.response?.status;
  const code = err?.response?.data?.error?.details?.find?.((d) => d.errorCode)?.errorCode;
  return status === 404 || code === 'UNREGISTERED' || (status === 400 && code === 'INVALID_ARGUMENT');
};

/**
 * Sends one notification to every phone of these people. Never throws.
 * note: { title, body, route, kind }
 */
export async function notifyUsers(userIds, note) {
  const ids = [...new Set((userIds ?? []).filter(Boolean))];
  if (!ids.length || !pushEnabled()) return { sent: 0 };
  try {
    const { data: devices, error } = await supabaseAdmin
      .from('device_tokens')
      .select('id, token')
      .in('user_id', ids);
    if (error) throw error;
    if (!devices?.length) return { sent: 0 };

    const bearer = await accessToken();
    const url = `https://fcm.googleapis.com/v1/projects/${serviceAccount().project_id}/messages:send`;
    let sent = 0;
    const dead = [];
    await Promise.all(devices.map(async (d) => {
      try {
        await axios.post(url, messageFor(d.token, note), {
          headers: { authorization: `Bearer ${bearer}` },
          timeout: 10_000,
        });
        sent += 1;
      } catch (err) {
        if (gone(err)) dead.push(d.id);
        else logger.warn('Push not delivered', { kind: note.kind, status: err?.response?.status ?? err?.code });
      }
    }));
    if (dead.length) await supabaseAdmin.from('device_tokens').delete().in('id', dead);
    return { sent };
  } catch (err) {
    logger.warn('Push sending failed', { kind: note.kind, error: err?.message });
    return { sent: 0 };
  }
}

/** For callers that must not wait: fire and forget. */
export function notify(userIds, note) {
  notifyUsers(userIds, note).catch(() => {});
}
