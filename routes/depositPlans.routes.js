// routes/depositPlans.routes.js
// Package deposit plans (pay for a package in bits: card via Paystack, M-Pesa via Daraja).
//   Pilgrim:    /api/deposit-plans              (requireAuth)
//   Superadmin: /api/superadmin/deposit-plans   (authenticateSuperadmin, mounted in server.js)
// Money logic lives in services/payments/depositPlans.service.js.
import express from 'express';
import rateLimit from 'express-rate-limit';
import { requireAuth } from '../middleware/auth.middleware.js';
import { supabaseAdmin } from '../config/supabase.js';
import {
  planConfig, PlanError, quotePlan, createOrGetPlan, startDeposit, settleDepositByReference,
  getPlanForUser, listTransactions, planView, transferPlan, isDepositReference,
  handleMpesaCallback, channelReadiness, liveState, loadPlanSettings, invalidatePlanSettings, emergencyStopped,
  mpesaTariffReady,
} from '../services/payments/depositPlans.service.js';
import { loadSafaricomTariffs, currentCollectionBands } from '../services/payments/mpesaTariffs.js';
import { agentCutFor, AGENT_CUT_PCT, AGENT_CUT_BREAKDOWN } from '../services/payments/agentCut.js';

// ── Safaricom Daraja STK result (public, mounted in server.js before auth) ───
// Safaricom's published callback IPs; enforced in production only.
const SAFARICOM_IPS = new Set([
  '196.201.214.200', '196.201.214.206', '196.201.213.114', '196.201.214.207',
  '196.201.214.208', '196.201.213.44', '196.201.212.127', '196.201.212.138',
  '196.201.212.129', '196.201.212.136', '196.201.212.74', '196.201.212.69',
]);
export async function depositPlanMpesaCallback(req, res) {
  const ack = () => res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
  const isSandbox = (process.env.MPESA_ENV || 'sandbox').toLowerCase() !== 'production';
  if (!isSandbox && !SAFARICOM_IPS.has(ip)) {
    console.warn('[deposit-plans] M-Pesa callback from unexpected IP ignored', { ip });
    return ack();
  }
  try {
    const r = await handleMpesaCallback(req.body);
    if (r.outcome === 'UNKNOWN') console.warn('[deposit-plans] M-Pesa callback for unknown checkout');
  } catch (err) {
    // Ack anyway: the reconcile job queries Safaricom for anything still pending.
    console.error('[deposit-plans] M-Pesa callback failed', { error: err?.message });
  }
  return ack();
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const limiter = (windowMs, max, message) => rateLimit({
  windowMs, max, standardHeaders: true, legacyHeaders: false,
  keyGenerator: (req) => `${req.user?.id || req.userId || req.ip}`,
  message: { success: false, message },
});
const payLimiter = limiter(60_000, 6, 'Too many payment attempts. Please wait a minute.');
const verifyLimiter = limiter(60_000, 30, 'Too many checks. Please wait a moment.');
const actionLimiter = limiter(15 * 60_000, 20, 'Too many requests. Please try again later.');

const noStore = (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); };

function sendError(res, err, fallback) {
  if (err instanceof PlanError) {
    return res.status(err.status).json({ success: false, message: err.message, ...(err.code ? { code: err.code } : {}) });
  }
  console.error(`[deposit-plans] ${fallback}`, { error: err?.message });
  return res.status(500).json({ success: false, message: fallback });
}

const userOf = (req) => ({ id: req.user?.id || req.userId, email: req.user?.email, phone: req.user?.phone });

async function packagesById(ids) {
  const uniq = [...new Set(ids.filter(Boolean))];
  if (!uniq.length) return new Map();
  const { data } = await supabaseAdmin.from('packages').select('id, name, agent_name, available_from, created_by').in('id', uniq);
  return new Map((data || []).map((p) => [p.id, p]));
}

// ── Pilgrim ──────────────────────────────────────────────────────────────────
const router = express.Router();
router.use(requireAuth, noStore);

/** GET /config?packageId=…&travelers=<json> → can this package be paid in bits, and how. */
router.get('/config', async (req, res) => {
  const cfg = planConfig();
  const live = await liveState(cfg);
  const channels = live.channels;
  const base = {
    enabled: live.newPlans,                            // can start a new plan
    depositsOpen: channels.card || channels.mpesa,     // existing plans can still pay
    channels,
    fees: { cardPct: cfg.feeCardPct, mpesaPct: cfg.feeMpesaPct, intlCardPct: cfg.feeIntlCardPct },
    // M-Pesa transaction fee bands (pilgrim pays the band's fee on top of each M-Pesa deposit).
    mpesaFeeBands: channels.mpesa ? currentCollectionBands(await loadSafaricomTariffs().catch(() => [])) : [],
    phone: userOf(req).phone || null,
    deadlineDaysBefore: cfg.deadlineDaysBefore,
    minDepositKes: cfg.minDepositKes,
    minFirstPct: cfg.minFirstPct,
  };
  if (!req.query.packageId || !base.enabled) return res.json({ success: true, data: base });
  try {
    let travelers;
    try { travelers = req.query.travelers ? JSON.parse(String(req.query.travelers)) : undefined; } catch { travelers = undefined; }
    const user = userOf(req);
    const q = await quotePlan({ user, packageId: String(req.query.packageId), travelers });
    const { data: open } = await supabaseAdmin.from('deposit_plans').select('*')
      .eq('user_id', user.id).eq('package_id', q.pkg.id).in('status', ['ACTIVE', 'OVERDUE']).limit(1);
    return res.json({
      success: true,
      data: {
        ...base,
        eligible: q.eligible,
        reason: q.reason,
        totalKes: q.totalKes,
        deadline: q.deadline,
        minFirstDepositKes: q.minFirstDepositKes,
        existingPlan: open?.[0] ? planView(open[0], { pkg: q.pkg }) : null,
      },
    });
  } catch (err) {
    return sendError(res, err, 'Could not check this package.');
  }
});

/**
 * GET /agent/clients → (agents) pilgrims paying for this agency's packages in bits.
 * Open plans plus those completed in the last 30 days. A plan is "new" for 7 days.
 */
router.get('/agent/clients', async (req, res) => {
  const agentId = userOf(req).id;
  if (req.user?.role !== 'agent') return res.status(403).json({ success: false, message: 'Forbidden' });
  try {
    const since = new Date(Date.now() - 30 * 86_400_000).toISOString();
    const { data: open, error } = await supabaseAdmin.from('deposit_plans').select('*')
      .eq('agent_id', agentId).in('status', ['ACTIVE', 'OVERDUE', 'COMPLETED'])
      .order('created_at', { ascending: false }).limit(300);
    if (error) {
      if (/deposit_plans/.test(error.message || '')) return res.json({ success: true, data: [] });   // migration not run yet
      throw error;
    }
    const plans = (open || []).filter((p) => p.status !== 'COMPLETED' || (p.completed_at && p.completed_at >= since));
    const pkgIds = [...new Set(plans.map((p) => p.package_id))];
    const { data: pkgRows } = pkgIds.length
      ? await supabaseAdmin.from('packages').select('id, name, available_from, profit_percentage').in('id', pkgIds)
      : { data: [] };
    const pkgs = new Map((pkgRows || []).map((p) => [p.id, p]));
    const userIds = [...new Set(plans.map((p) => p.user_id))];
    const { data: people } = userIds.length
      ? await supabaseAdmin.from('profiles').select('id, first_name, last_name, email, phone').in('id', userIds)
      : { data: [] };
    const byId = new Map((people || []).map((p) => [p.id, p]));
    const planIds = plans.map((p) => p.id);
    const { data: lastTx } = planIds.length
      ? await supabaseAdmin.from('deposit_plan_transactions').select('plan_id, paid_at')
        .in('plan_id', planIds).eq('status', 'SUCCESS').order('paid_at', { ascending: false })
      : { data: [] };
    const lastPaid = new Map();
    for (const t of lastTx || []) if (!lastPaid.has(t.plan_id)) lastPaid.set(t.plan_id, t.paid_at);
    const weekAgo = Date.now() - 7 * 86_400_000;

    return res.json({
      success: true,
      data: plans.map((p) => {
        const pkg = pkgs.get(p.package_id);
        const who = byId.get(p.user_id) || {};
        const cut = agentCutFor(Number(p.total_kes));
        const v = planView(p, { pkg: pkg ? { ...pkg, agent_name: null } : null });
        return {
          planId: p.id,
          status: p.status,
          isNew: new Date(p.created_at).getTime() >= weekAgo,
          name: [who.first_name, who.last_name].filter(Boolean).join(' ') || 'Pilgrim',
          email: who.email || null,
          phone: who.phone || null,
          packageId: p.package_id,
          packageName: pkg?.name || '—',
          departureDate: pkg?.available_from || null,
          travelerCount: p.traveler_count,
          totalKes: v.totalKes,
          paidKes: v.paidKes,
          balanceKes: v.balanceKes,
          percent: v.percent,
          deadline: p.deadline,
          daysToDeadline: v.daysToDeadline,
          lastPaymentAt: lastPaid.get(p.id) || null,
          startedAt: p.created_at,
          completedAt: p.completed_at || null,
          commissionPct: cut.pct,
          commissionKes: cut.cutKes,
          cutLines: cut.lines,
          agentShareKes: cut.shareKes,
        };
      }),
    });
  } catch (err) {
    return sendError(res, err, 'Could not load clients paying in bits.');
  }
});

/**
 * GET /agent/cut-policy?priceKes=… → (agents) what they receive when pilgrims
 * pay through Umrah Market: price − 6% (with the reasons). All transaction
 * and transfer costs are inside the 6%.
 */
router.get('/agent/cut-policy', (req, res) => {
  if (req.user?.role !== 'agent') return res.status(403).json({ success: false, message: 'Forbidden' });
  const price = Number(req.query.priceKes);
  return res.json({
    success: true,
    data: {
      pct: AGENT_CUT_PCT,
      breakdown: AGENT_CUT_BREAKDOWN,
      example: Number.isFinite(price) && price > 0 ? agentCutFor(price) : null,
    },
  });
});

/** GET / → my plans. */
router.get('/', async (req, res) => {
  try {
    const { data, error } = await supabaseAdmin.from('deposit_plans').select('*')
      .eq('user_id', userOf(req).id).order('created_at', { ascending: false }).limit(50);
    if (error) throw error;
    const pkgs = await packagesById((data || []).map((p) => p.package_id));
    return res.json({ success: true, data: (data || []).map((p) => planView(p, { pkg: pkgs.get(p.package_id) })) });
  } catch (err) {
    return sendError(res, err, 'Could not load your payment plans.');
  }
});

/** GET /:id → one plan with its payments. */
router.get('/:id', async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid plan id' });
  try {
    const plan = await getPlanForUser(req.params.id, userOf(req).id);
    if (!plan) return res.status(404).json({ success: false, message: 'Payment plan not found.' });
    const [txs, pkgs] = await Promise.all([listTransactions(plan.id), packagesById([plan.package_id])]);
    return res.json({ success: true, data: planView(plan, { pkg: pkgs.get(plan.package_id), transactions: txs.filter((t) => t.status === 'SUCCESS' || t.status === 'PENDING') }) });
  } catch (err) {
    return sendError(res, err, 'Could not load the payment plan.');
  }
});

/** POST / { packageId, travelers } → open (or existing) plan. */
router.post('/', actionLimiter, async (req, res) => {
  try {
    const { plan, created } = await createOrGetPlan({ user: userOf(req), packageId: req.body?.packageId, travelers: req.body?.travelers });
    const pkgs = await packagesById([plan.package_id]);
    return res.status(created ? 201 : 200).json({ success: true, created, data: planView(plan, { pkg: pkgs.get(plan.package_id) }) });
  } catch (err) {
    return sendError(res, err, 'Could not start the payment plan.');
  }
});

/** POST /:id/deposits { amountKes, channel, phone? } → card: Paystack URL · mpesa: STK push sent. */
router.post('/:id/deposits', payLimiter, async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid plan id' });
  try {
    const out = await startDeposit({
      user: userOf(req), planId: req.params.id, amountKes: req.body?.amountKes, channel: req.body?.channel, phone: req.body?.phone,
      cardRegion: req.body?.cardRegion,
    });
    return res.json({ success: true, ...out });
  } catch (err) {
    return sendError(res, err, 'Could not start the payment.');
  }
});

/** POST /deposits/verify { reference } → status after returning from Paystack. */
router.post('/deposits/verify', verifyLimiter, async (req, res) => {
  const reference = String(req.body?.reference || '');
  if (!isDepositReference(reference)) return res.status(400).json({ success: false, message: 'Invalid reference' });
  try {
    const r = await settleDepositByReference(reference, { userId: userOf(req).id });
    const plan = await getPlanForUser(r.tx.plan_id, userOf(req).id);
    const pkgs = await packagesById([plan?.package_id]);
    const status = r.outcome === 'ALREADY' ? 'SUCCESS' : r.outcome;
    return res.json({
      success: status !== 'FAILED',
      status,
      message: r.message || (status === 'FAILED' ? 'The payment was not completed.' : undefined),
      receiptNo: r.tx?.receipt_no ?? null,
      plan: plan ? planView(plan, { pkg: pkgs.get(plan.package_id) }) : null,
    });
  } catch (err) {
    if (err?.name === 'PaystackError') return res.status(502).json({ success: false, message: 'Could not confirm the payment yet. If you were charged it will show here within a few minutes.' });
    return sendError(res, err, 'Could not confirm the payment.');
  }
});

/** GET /transactions/:txId/receipt → PDF. */
router.get('/transactions/:txId/receipt', verifyLimiter, async (req, res) => {
  if (!UUID_RE.test(req.params.txId)) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const { data: tx } = await supabaseAdmin.from('deposit_plan_transactions').select('*')
      .eq('id', req.params.txId).eq('user_id', userOf(req).id).eq('status', 'SUCCESS').maybeSingle();
    if (!tx || !tx.receipt_no || tx.kind === 'TRANSFER_OUT') return res.status(404).json({ success: false, message: 'Receipt not found.' });
    const { data: plan } = await supabaseAdmin.from('deposit_plans').select('*').eq('id', tx.plan_id).maybeSingle();
    const notify = await import('../services/depositPlanNotify.service.js');
    const [pkgs, before, { data: profile }] = await Promise.all([
      packagesById([plan.package_id]),
      notify.paidBefore(tx),
      supabaseAdmin.from('profiles').select('first_name, last_name, email, phone').eq('id', tx.user_id).maybeSingle(),
    ]);
    const pdf = await notify.renderPlanReceiptPdf({ tx, plan, pkg: pkgs.get(plan.package_id), profile, paidBeforeKes: before });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${tx.receipt_no}.pdf"`);
    return res.send(pdf);
  } catch (err) {
    return sendError(res, err, 'Could not create the receipt.');
  }
});

/** POST /:id/transfer { packageId, travelers } → move the money to another package. */
router.post('/:id/transfer', actionLimiter, async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid plan id' });
  try {
    const { to } = await transferPlan({ user: userOf(req), planId: req.params.id, packageId: req.body?.packageId, travelers: req.body?.travelers });
    const pkgs = await packagesById([to.package_id]);
    return res.json({ success: true, data: planView(to, { pkg: pkgs.get(to.package_id) }) });
  } catch (err) {
    return sendError(res, err, 'Could not move your money.');
  }
});

export default router;

// ── Superadmin (mounted behind authenticateSuperadmin) ──────────────────────
export const depositPlansAdminRouter = express.Router();
depositPlansAdminRouter.use(noStore);

depositPlansAdminRouter.get('/', async (req, res) => {
  try {
    const status = String(req.query.status || '').toUpperCase();
    let q = supabaseAdmin.from('deposit_plans').select('*').order('updated_at', { ascending: false }).limit(300);
    if (['ACTIVE', 'COMPLETED', 'OVERDUE', 'TRANSFERRED', 'CANCELLED'].includes(status)) q = q.eq('status', status);
    const { data: plans, error } = await q;
    if (error) throw error;
    const list = plans || [];
    const pkgs = await packagesById(list.map((p) => p.package_id));
    const peopleIds = [...new Set(list.flatMap((p) => [p.user_id, p.agent_id]).filter(Boolean))];
    const { data: people } = peopleIds.length
      ? await supabaseAdmin.from('profiles').select('id, first_name, last_name, email, phone, agent_number').in('id', peopleIds)
      : { data: [] };
    const byId = new Map((people || []).map((p) => [p.id, p]));
    const payIds = list.map((p) => p.payment_id).filter(Boolean);
    const { data: pays } = payIds.length
      ? await supabaseAdmin.from('payments').select('id, disbursed, disbursed_at').in('id', payIds)
      : { data: [] };
    const payById = new Map((pays || []).map((p) => [p.id, p]));
    const name = (p) => (p ? [p.first_name, p.last_name].filter(Boolean).join(' ') : null);

    return res.json({
      success: true,
      data: list.map((p) => {
        const pilgrim = byId.get(p.user_id);
        const agent = byId.get(p.agent_id);
        const pay = payById.get(p.payment_id);
        return {
          ...planView(p, { pkg: pkgs.get(p.package_id) }),
          pilgrimName: name(pilgrim), pilgrimEmail: pilgrim?.email ?? null, pilgrimPhone: pilgrim?.phone ?? null,
          agentId: p.agent_id, agentName: name(agent), agentNumber: agent?.agent_number ?? null,
          paymentId: p.payment_id ?? null,
          disbursed: pay ? !!pay.disbursed : null,
          disbursedAt: pay?.disbursed_at ?? null,
        };
      }),
    });
  } catch (err) {
    return sendError(res, err, 'Could not load payment plans.');
  }
});

// ── Dashboard switches: Superadmin → Payments → Payment plans ───────────────
const encKeyOk = () => /^[0-9a-fA-F]{64}$/.test(String(process.env.PAYOUT_DETAILS_ENC_KEY || '').trim());
const backendBase = () => {
  if (process.env.BACKEND_PUBLIC_URL) return process.env.BACKEND_PUBLIC_URL.replace(/\/$/, '');
  const m = String(process.env.MPESA_CALLBACK_URL || '').match(/^(https?:\/\/[^/]+)/);
  return m ? m[1] : 'https://api.umrahmarket.net';
};
const callerIp = (req) => (req.headers?.['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';

async function settingsView() {
  const cfg = planConfig();
  const row = await loadPlanSettings({ fresh: true });
  const state = await liveState(cfg);
  const mpesaTariff = await mpesaTariffReady();
  const ready = channelReadiness(cfg, { mpesaTariff });
  const { error: tablesErr } = await supabaseAdmin.from('deposit_plans').select('id').limit(1);
  return {
    migrated: !!row && !tablesErr,
    enabled: !!row?.enabled,
    cardEnabled: !!row?.card_enabled,
    mpesaEnabled: !!row?.mpesa_enabled,
    updatedAt: row?.updated_at || null,
    emergencyStop: emergencyStopped(),
    live: { newPlans: state.newPlans, card: state.channels.card, mpesa: state.channels.mpesa, source: state.source },
    readiness: {
      encryptionKey: encKeyOk(),
      card: ready.card,
      mpesa: ready.mpesa,
      holdingSubaccount: cfg.holdingSubaccount,
      mpesaTariff,
    },
    // Set these in the provider dashboards (cannot be checked from here).
    urls: {
      paystackWebhook: `${backendBase()}/api/payments/paystack/webhook`,
      paystackCallback: cfg.callbackUrl,
      mpesaCallback: cfg.mpesaCallbackUrl,
    },
  };
}

depositPlansAdminRouter.get('/settings', async (_req, res) => {
  try {
    return res.json({ success: true, data: await settingsView() });
  } catch (err) {
    return sendError(res, err, 'Could not load the payment plan settings.');
  }
});

/** PATCH /settings  Body: { enabled?, cardEnabled?, mpesaEnabled? } (booleans). */
depositPlansAdminRouter.patch('/settings', async (req, res) => {
  try {
    const body = req.body || {};
    const map = { enabled: 'enabled', cardEnabled: 'card_enabled', mpesaEnabled: 'mpesa_enabled' };
    const patch = {};
    for (const [k, col] of Object.entries(map)) {
      if (body[k] === undefined) continue;
      if (typeof body[k] !== 'boolean') return res.status(400).json({ success: false, message: `${k} must be true or false` });
      patch[col] = body[k];
    }
    if (!Object.keys(patch).length) return res.status(400).json({ success: false, message: 'Nothing to change' });

    const row = await loadPlanSettings({ fresh: true });
    if (!row) {
      return res.status(503).json({ success: false, code: 'MIGRATION_REQUIRED', message: 'Run sql/2026-12-10_deposit_plans.sql in Supabase first.' });
    }
    const next = { ...row, ...patch };
    const ready = channelReadiness(planConfig(), { mpesaTariff: await mpesaTariffReady() });
    if (patch.card_enabled === true && !ready.card.ready) {
      return res.status(409).json({ success: false, code: 'MISSING_ENV', missingEnv: ready.card.missing, message: `Card deposits need: ${ready.card.missing.join(', ')}` });
    }
    if (patch.mpesa_enabled === true && !ready.mpesa.ready) {
      return res.status(409).json({ success: false, code: 'MISSING_ENV', missingEnv: ready.mpesa.missing, message: `M-Pesa deposits need: ${ready.mpesa.missing.join(', ')}` });
    }
    if (next.enabled) {
      if (!encKeyOk()) {
        return res.status(409).json({ success: false, code: 'MISSING_ENV', missingEnv: ['PAYOUT_DETAILS_ENC_KEY'], message: 'Set PAYOUT_DETAILS_ENC_KEY (64 hex characters) first: agencies need it to save their payout details.' });
      }
      const anyChannel = (next.card_enabled && ready.card.ready) || (next.mpesa_enabled && ready.mpesa.ready);
      if (!anyChannel) {
        return res.status(409).json({ success: false, code: 'NO_CHANNEL', message: 'Turn on card or M-Pesa deposits first.' });
      }
    }

    const { error } = await supabaseAdmin.from('deposit_plan_settings')
      .update({ ...patch, updated_by: String(req.superadmin?.id ?? ''), updated_at: new Date().toISOString() })
      .eq('id', 1);
    if (error) throw error;
    invalidatePlanSettings();
    try {
      await supabaseAdmin.from('superadmin_audit_logs').insert({
        superadmin_id: req.superadmin?.id, action: 'DEPOSIT_PLAN_SETTINGS_UPDATED', resource_type: 'deposit_plan_settings', resource_id: '1',
        reason: Object.entries(patch).map(([k, v]) => `${k}=${v}`).join(', '), status: 'success', error_message: '',
        ip_address: callerIp(req), user_agent: req.get?.('user-agent') || 'unknown',
      });
    } catch { /* audit must not block */ }
    return res.json({ success: true, data: await settingsView() });
  } catch (err) {
    return sendError(res, err, 'Could not save the payment plan settings.');
  }
});

depositPlansAdminRouter.get('/:id', async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid plan id' });
  try {
    const { data: plan } = await supabaseAdmin.from('deposit_plans').select('*').eq('id', req.params.id).maybeSingle();
    if (!plan) return res.status(404).json({ success: false, message: 'Plan not found' });
    const [txs, pkgs] = await Promise.all([listTransactions(plan.id), packagesById([plan.package_id])]);
    return res.json({
      success: true,
      data: {
        ...planView(plan, { pkg: pkgs.get(plan.package_id), transactions: txs }),
        transactions: txs.map((t) => ({ ...t })),   // superadmin sees references and provider notes
      },
    });
  } catch (err) {
    return sendError(res, err, 'Could not load the plan.');
  }
});
