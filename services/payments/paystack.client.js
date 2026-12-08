// services/payments/paystack.client.js
// Thin Paystack REST client. Secret key comes from PAYSTACK_SECRET_KEY:
//   sk_test_… → Paystack test mode (no real money). sk_live_… → live.
// Development and testing must only ever use sk_test_ keys.
import axios from 'axios';
import crypto from 'crypto';

const BASE_URL = 'https://api.paystack.co';

export class PaystackError extends Error {
  constructor(message, { status = 502, details = null } = {}) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

// Tolerates the usual copy-paste slips in a hosting dashboard: surrounding
// spaces or quotes, and a pasted "Bearer " prefix.
const normalizedKey = () => String(process.env.PAYSTACK_SECRET_KEY || '')
  .trim().replace(/^['"]|['"]$/g, '').replace(/^Bearer\s+/i, '').trim();

function secretKey() {
  const key = normalizedKey();
  if (!key) throw new PaystackError('PAYSTACK_SECRET_KEY not set', { status: 500 });
  if (key.startsWith('pk_')) {
    throw new PaystackError('PAYSTACK_SECRET_KEY holds the PUBLIC key (pk_...). Use the SECRET key (sk_test_... or sk_live_...).', { status: 500 });
  }
  return key;
}

export const isTestMode = () => normalizedKey().startsWith('sk_test_');

async function request(method, path, data) {
  try {
    const res = await axios({
      method,
      url: `${BASE_URL}${path}`,
      data,
      headers: { Authorization: `Bearer ${secretKey()}`, 'Content-Type': 'application/json', Accept: 'application/json' },
      timeout: 15_000,
    });
    if (!res.data?.status) throw new PaystackError(res.data?.message || 'Paystack request failed', { details: res.data });
    return res.data.data;
  } catch (err) {
    if (err instanceof PaystackError) throw err;
    throw new PaystackError(err.response?.data?.message || err.message, { details: err.response?.data ?? null });
  }
}

/** POST /transaction/initialize → { authorization_url, access_code, reference } */
export const initializeTransaction = (payload) => request('post', '/transaction/initialize', payload);

/** GET /transaction/verify/:reference → transaction (status, amount, currency, fees, subaccount, …) */
export const verifyTransaction = (reference) =>
  request('get', `/transaction/verify/${encodeURIComponent(reference)}`);

/** POST /subaccount → { subaccount_code, … } */
export const createSubaccount = (payload) => request('post', '/subaccount', payload);

/** PUT /subaccount/:code */
export const updateSubaccount = (code, payload) => request('put', `/subaccount/${encodeURIComponent(code)}`, payload);

/** GET /subaccount/:code: used to link a subaccount created in the Paystack dashboard. */
export const fetchSubaccount = (code) => request('get', `/subaccount/${encodeURIComponent(code)}`);

/** GET /bank?currency=KES: settlement banks (for the admin subaccount form). */
export const listBanks = (currency = 'KES') => request('get', `/bank?currency=${encodeURIComponent(currency)}`);

/**
 * Webhook authenticity: HMAC-SHA512 of the RAW request body with the secret key
 * must equal the x-paystack-signature header. Constant-time comparison.
 */
export function isValidWebhookSignature(rawBody, signature) {
  const key = normalizedKey();
  if (!rawBody || !signature || !key) return false;
  const expected = crypto.createHmac('sha512', key).update(rawBody).digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(signature), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
