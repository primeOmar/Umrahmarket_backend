// services/payments/daraja.disbursement.js
// Safaricom Daraja B2B / B2C payout client (agency settlements, plan §10).
//
// Payouts usually come from a DIFFERENT shortcode/app than collections, so they
// have their own credentials (falling back to the collection app's keys):
//   MPESA_ENV                         sandbox | production (shared with collections)
//   MPESA_B2X_CONSUMER_KEY / _SECRET  (fallback: MPESA_CONSUMER_KEY / _SECRET)
//   MPESA_B2X_SHORTCODE               the disbursing shortcode (PartyA)
//   MPESA_INITIATOR_NAME              API operator username from the M-Pesa org portal
//   MPESA_SECURITY_CREDENTIAL         initiator password encrypted with Safaricom's cert
//   MPESA_B2X_RESULT_URL              → POST /api/payments/safaricom/payout/result
//   MPESA_B2X_TIMEOUT_URL             → POST /api/payments/safaricom/payout/timeout
// Production use requires Safaricom to approve B2B/B2C for the shortcode.
import axios from 'axios';

const baseUrl = () => ((process.env.MPESA_ENV || 'sandbox').toLowerCase() === 'production'
  ? 'https://api.safaricom.co.ke'
  : 'https://sandbox.safaricom.co.ke');

export const PAYOUT_ENV_VARS = [
  'MPESA_B2X_SHORTCODE', 'MPESA_INITIATOR_NAME', 'MPESA_SECURITY_CREDENTIAL',
  'MPESA_B2X_RESULT_URL', 'MPESA_B2X_TIMEOUT_URL',
];

export function missingPayoutEnv() {
  const missing = PAYOUT_ENV_VARS.filter((k) => !process.env[k]);
  if (!(process.env.MPESA_B2X_CONSUMER_KEY || process.env.MPESA_CONSUMER_KEY)) missing.push('MPESA_B2X_CONSUMER_KEY');
  if (!(process.env.MPESA_B2X_CONSUMER_SECRET || process.env.MPESA_CONSUMER_SECRET)) missing.push('MPESA_B2X_CONSUMER_SECRET');
  return missing;
}

let tokenCache = { token: null, expiresAt: 0 };
export function resetDarajaTokenCache() { tokenCache = { token: null, expiresAt: 0 }; }

async function accessToken() {
  if (tokenCache.token && Date.now() < tokenCache.expiresAt) return tokenCache.token;
  const key = process.env.MPESA_B2X_CONSUMER_KEY || process.env.MPESA_CONSUMER_KEY;
  const secret = process.env.MPESA_B2X_CONSUMER_SECRET || process.env.MPESA_CONSUMER_SECRET;
  const auth = Buffer.from(`${key}:${secret}`).toString('base64');
  const { data } = await axios.get(`${baseUrl()}/oauth/v1/generate?grant_type=client_credentials`, {
    headers: { Authorization: `Basic ${auth}` }, timeout: 10_000,
  });
  if (!data?.access_token) throw new Error('Daraja returned no access_token');
  tokenCache = { token: data.access_token, expiresAt: Date.now() + (parseInt(data.expires_in || '3600', 10) - 60) * 1000 };
  return tokenCache.token;
}

async function post(path, body) {
  const token = await accessToken();
  const { data } = await axios.post(`${baseUrl()}${path}`, body, {
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, timeout: 20_000,
  });
  // Accepted for processing ≠ paid. The final outcome arrives on the ResultURL.
  if (String(data?.ResponseCode) !== '0') {
    const err = new Error(data?.ResponseDescription || data?.errorMessage || 'Daraja rejected the request');
    err.daraja = data;
    throw err;
  }
  return { conversationId: data.ConversationID ?? null, originatorConversationId: data.OriginatorConversationID ?? null, raw: data };
}

/**
 * B2B to an agency Paybill (BusinessPayBill) or Till (BusinessBuyGoods).
 * @param {{ amount:number, channel:'B2B_PAYBILL'|'B2B_TILL', partyB:string, accountRef?:string, remarks:string, originatorId:string }} p
 */
export function sendB2B({ amount, channel, partyB, accountRef, remarks, originatorId }) {
  return post('/mpesa/b2b/v1/paymentrequest', {
    Initiator: process.env.MPESA_INITIATOR_NAME,
    SecurityCredential: process.env.MPESA_SECURITY_CREDENTIAL,
    CommandID: channel === 'B2B_TILL' ? 'BusinessBuyGoods' : 'BusinessPayBill',
    SenderIdentifierType: '4',
    RecieverIdentifierType: '4',   // (sic: Daraja's spelling)
    Amount: Math.round(amount),
    PartyA: process.env.MPESA_B2X_SHORTCODE,
    PartyB: partyB,
    AccountReference: (accountRef || 'UmrahMarket').slice(0, 13),
    Remarks: remarks.slice(0, 100),
    QueueTimeOutURL: process.env.MPESA_B2X_TIMEOUT_URL,
    ResultURL: process.env.MPESA_B2X_RESULT_URL,
    Occassion: originatorId,       // (sic) echoed back for correlation
  });
}

/** B2C to an agency phone (BusinessPayment). */
export function sendB2C({ amount, phone, remarks, originatorId }) {
  return post('/mpesa/b2c/v3/paymentrequest', {
    OriginatorConversationID: originatorId,
    InitiatorName: process.env.MPESA_INITIATOR_NAME,
    SecurityCredential: process.env.MPESA_SECURITY_CREDENTIAL,
    CommandID: 'BusinessPayment',
    Amount: Math.round(amount),
    PartyA: process.env.MPESA_B2X_SHORTCODE,
    PartyB: phone,
    Remarks: remarks.slice(0, 100),
    QueueTimeOutURL: process.env.MPESA_B2X_TIMEOUT_URL,
    ResultURL: process.env.MPESA_B2X_RESULT_URL,
    Occasion: originatorId,
  });
}
