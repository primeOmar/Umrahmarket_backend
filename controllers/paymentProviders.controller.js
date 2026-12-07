// controllers/paymentProviders.controller.js
// Superadmin: which providers checkout offers (payment_providers table).
// Mounted at /api/superadmin/payments/providers behind authenticateSuperadmin.
//
// Guardrails (PAYMENTS_MASTER_PLAN.md, owner amendment):
//   • PesaPal can never be disabled from here. That needs the owner's explicit approval.
//   • A provider can only be enabled once its flow is built and its env is present;
//     Safaricom also needs a collection tariff in effect (else every quote fails).
//   • Only the checkout flag, order and label change here. Commission and fee
//     models are code-versioned and not editable. Callback/IPN/webhook endpoints
//     are never affected: in-flight payments always settle.
//   • Every change is audit-logged.
import { supabaseAdmin } from '../config/supabase.js';
import { listProviders, invalidateProviderCache } from '../services/payments/providers.registry.js';

const MISSING_TABLE_CODES = new Set(['42P01', 'PGRST205']);
const SETTLEMENT_MODE = { pesapal: 'manual_superadmin', paystack: 'provider_split', safaricom: 'automated_b2b_b2c' };

const callerIp = (req) => (req.headers?.['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || req.ip || 'unknown';

async function audit(req, action, code, reason) {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'payment_provider', resource_id: String(code),
      reason, status: 'success', error_message: '',
      ip_address: callerIp(req), user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

const missingEnv = (p) => (p.env || []).filter((k) => !process.env[k]);

async function hasCollectionTariff() {
  const { data, error } = await supabaseAdmin.from('provider_tariffs')
    .select('id, effective_from').eq('provider', 'safaricom').eq('kind', 'collection');
  if (error) return false;
  const now = Date.now();
  return (data || []).some((t) => new Date(t.effective_from).getTime() <= now);
}

/** GET / : every provider with its settings, readiness and the data source. */
export const adminListProviders = async (_req, res) => {
  invalidateProviderCache();
  const { providers, source } = await listProviders();
  const data = providers.map((p) => ({
    code: p.code,
    displayName: p.display_name,
    enabled: !!p.enabled,
    checkoutPriority: p.checkout_priority,
    method: p.method,
    currencies: p.currencies,
    implemented: p.implemented,
    settlementMode: p.settlement_mode || SETTLEMENT_MODE[p.code],
    missingEnv: missingEnv(p),
    protected: p.code === 'pesapal',
    updatedAt: p.updated_at ?? null,
  }));
  return res.json({ success: true, source, data });
};

/** PATCH /:code  Body: { enabled?, checkoutPriority?, displayName? } */
export const adminUpdateProvider = async (req, res) => {
  const code = String(req.params.code || '').toLowerCase();
  const { providers } = await listProviders();
  const current = providers.find((p) => p.code === code);
  if (!current) return res.status(404).json({ success: false, message: 'Unknown provider' });

  const body = req.body || {};
  const patch = {};
  if (body.enabled !== undefined) {
    if (typeof body.enabled !== 'boolean') return res.status(400).json({ success: false, message: 'enabled must be true or false' });
    patch.enabled = body.enabled;
  }
  if (body.checkoutPriority !== undefined) {
    const n = Number(body.checkoutPriority);
    if (!Number.isInteger(n) || n < 1 || n > 100) return res.status(400).json({ success: false, message: 'checkoutPriority must be a whole number from 1 to 100' });
    patch.checkout_priority = n;
  }
  if (body.displayName !== undefined) {
    const name = String(body.displayName).trim();
    if (!name || name.length > 40) return res.status(400).json({ success: false, message: 'displayName must be 1–40 characters' });
    patch.display_name = name;
  }
  if (!Object.keys(patch).length) return res.status(400).json({ success: false, message: 'Nothing to change' });

  if (code === 'pesapal' && patch.enabled === false) {
    return res.status(403).json({
      success: false, code: 'PESAPAL_PROTECTED',
      message: 'PesaPal cannot be disabled here. Removing or disabling PesaPal requires the owner\'s explicit approval.',
    });
  }
  if (patch.enabled === true && !current.enabled) {
    if (!current.implemented) return res.status(409).json({ success: false, code: 'NOT_IMPLEMENTED', message: 'This provider is not available yet.' });
    const missing = missingEnv(current);
    if (missing.length) return res.status(409).json({ success: false, code: 'MISSING_ENV', missingEnv: missing, message: `Server is missing: ${missing.join(', ')}` });
    if (code === 'safaricom' && !(await hasCollectionTariff())) {
      return res.status(409).json({ success: false, code: 'NO_TARIFF', message: 'Add the current M-PESA collection tariff bands first; without them every quote is refused.' });
    }
  }

  const now = new Date().toISOString();
  const row = { ...patch, updated_by: String(req.superadmin?.id ?? ''), updated_at: now };
  let { data, error } = await supabaseAdmin.from('payment_providers').update(row).eq('code', code).select('code');
  if (!error && !data?.length) {
    // Row missing (table exists but was not seeded): create it from the defaults.
    ({ error } = await supabaseAdmin.from('payment_providers').insert({
      code, display_name: current.display_name, enabled: !!current.enabled, checkout_priority: current.checkout_priority,
      settlement_mode: SETTLEMENT_MODE[code], ...row,
    }));
  }
  if (error) {
    if (MISSING_TABLE_CODES.has(error.code) || /does not exist|schema cache/i.test(error.message || '')) {
      return res.status(503).json({ success: false, code: 'MIGRATION_REQUIRED', message: 'Run the multi-provider payments migration first.' });
    }
    return res.status(500).json({ success: false, message: 'Failed to update provider' });
  }

  invalidateProviderCache();
  const changes = Object.entries(patch).map(([k, v]) => `${k}=${v}`).join(', ');
  await audit(req, 'PAYMENT_PROVIDER_UPDATED', code, changes);
  return res.json({ success: true, data: { code, ...patch } });
};
