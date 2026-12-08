// utils/fieldCrypto.js
// Field-level encryption for sensitive values stored in the database
// (agent bank account / M-Pesa numbers).
//
// AES-256-GCM with a random 96-bit IV per value; the auth tag makes tampering
// detectable. Stored as "v1:<iv b64>:<tag b64>:<ciphertext b64>".
//
// Key: PAYOUT_DETAILS_ENC_KEY, 32 bytes as 64 hex chars. Generate one with
//   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
// There is deliberately NO fallback key: a random per-process key would make
// stored data unreadable after a restart, so callers fail closed instead.
import crypto from 'crypto';

const VERSION = 'v1';

export class FieldCryptoUnavailableError extends Error {
  constructor() {
    super('PAYOUT_DETAILS_ENC_KEY is missing or not 64 hex characters');
    this.name = 'FieldCryptoUnavailableError';
  }
}

function key() {
  const hex = String(process.env.PAYOUT_DETAILS_ENC_KEY || '').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new FieldCryptoUnavailableError();
  return Buffer.from(hex, 'hex');
}

export const fieldCryptoReady = () => {
  try { key(); return true; } catch { return false; }
};

export function encryptField(plain) {
  if (plain == null || plain === '') return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  return [VERSION, iv.toString('base64'), cipher.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
}

export function decryptField(stored) {
  if (stored == null || stored === '') return null;
  const [version, iv, tag, ct] = String(stored).split(':');
  if (version !== VERSION || !iv || !tag || ct === undefined) throw new Error('Unrecognised encrypted field format');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(ct, 'base64')), decipher.final()]).toString('utf8');
}

export const last4 = (v) => (v ? String(v).slice(-4) : null);
