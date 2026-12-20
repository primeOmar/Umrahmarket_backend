// services/depositPlanNotify.service.js
// Messages around package deposit plans: receipts (PDF), reminders,
// congratulations, agent and superadmin notices. Every channel fails on its
// own; a failed email never affects money. See depositPlans.service.js.
//
// WhatsApp needs approved Twilio templates (skipped while unset):
//   WHATSAPP_TEMPLATE_DEPOSIT_RECEIVED   {{1}} name {{2}} amount {{3}} package {{4}} paid so far {{5}} balance {{6}} deadline
//   WHATSAPP_TEMPLATE_DEPOSIT_REMINDER   {{1}} name {{2}} package {{3}} balance {{4}} deadline {{5}} link
//   WHATSAPP_TEMPLATE_DEPOSIT_COMPLETED  {{1}} name {{2}} package {{3}} link
// Superadmin notices go to DEPOSIT_PLAN_OPS_EMAIL (falls back to SAVINGS_OPS_EMAIL).
import { resolveTemplateSid } from './whatsappTemplateSids.js';
import PDFDocument from 'pdfkit';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { sendWhatsAppTemplate } from './whatsappService.js';
import { planConfig, daysUntil } from './payments/depositPlans.service.js';
import { agentCutFor, AGENT_CUT_PCT, INTL_CARD_SURCHARGE_PCT } from './payments/agentCut.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const fmtKes = (n) => `KES ${Number(n || 0).toLocaleString('en-KE', { maximumFractionDigits: 2 })}`;
const fmtDate = (d) => (d ? new Date(`${String(d).slice(0, 10)}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }) : '—');
const CHANNEL_LABEL = { card: 'Card (Paystack)', mpesa: 'M-Pesa' };
const viaLabel = (tx) => (tx.channel === 'card' ? (tx.card_region === 'international' ? 'International card' : 'Kenyan card') : (CHANNEL_LABEL[tx.channel] || tx.channel));
const feeLabel = (tx) => (tx.channel === 'mpesa' ? 'M-Pesa transaction fee' : `International card charge (${Number(tx.fee_pct)}%)`);
const hasFee = (tx) => Number(tx.fee_kes) > 0;

// M-Pesa (Daraja) deposits: the pilgrim pays the M-Pesa transaction fee on top
// (shown as its own line on the receipt). It is not part of the package price.
const MPESA_COST_NOTE = 'The M-Pesa transaction fee is paid on top of your deposit and does not count toward the package price.';

/**
 * The agent's final amount, in rows and in one sentence: package price − 6%
 * (2.9% processing, 1.6% marketing, 1.5% platform). Every transaction and
 * transfer cost is inside the 6%; nothing else is deducted.
 */
export function agentAmountRows(totalKes) {
  const c = agentCutFor(totalKes);
  return [
    ['Package price', fmtKes(c.grossKes)],
    ...c.lines.map((l) => [`${l.label} (${l.pct}%)`, `- ${fmtKes(l.kes)}`]),
    [`You will receive (price - ${c.pct}%)`, fmtKes(c.shareKes)],
  ];
}
export function agentAmountSentence(totalKes) {
  const c = agentCutFor(totalKes);
  return `Final amount to you: ${fmtKes(c.grossKes)} package price - ${c.pct}% (${c.lines.map((l) => `${l.pct}% ${l.key === 'processing' ? 'payment processing' : l.key === 'marketing' ? 'marketing' : 'platform & system maintenance'}`).join(', ')}) = ${fmtKes(c.shareKes)}. `
    + `All M-Pesa, card and transfer costs come out of the ${c.pct}%, so nothing else is deducted.`;
}
// Who pays agents and handles payment problems. Env wins; otherwise the
// public office address printed on every receipt.
const opsEmail = () => process.env.DEPOSIT_PLAN_OPS_EMAIL || process.env.SAVINGS_OPS_EMAIL || 'info@umrahmarket.net';
const urls = () => {
  const f = planConfig().frontendUrl;
  return { pilgrim: `${f}/client/dashboard?tab=plans`, agentDocs: `${f}/agent/dashboard?tab=documents`, agentClients: `${f}/agent/dashboard?tab=clients` };
};

/**
 * WhatsApp to the agency. One generic approved template, e.g.
 * "Assalamu Alaikum {{1}}, {{2}} Open your dashboard: {{3}}"
 * in WHATSAPP_TEMPLATE_AGENT_DEPOSIT_PLAN. Skipped while unset.
 */
async function agentWhatsapp(agent, summary, link) {
  const templateSid = resolveTemplateSid('WHATSAPP_TEMPLATE_AGENT_DEPOSIT_PLAN');
  if (!templateSid || !agent?.phone || agent.whatsapp_opt_in === false) return;
  try {
    await sendWhatsAppTemplate({
      to: agent.phone, templateSid, templateName: 'agent_deposit_plan',
      variables: { 1: String(agent.first_name || 'there').slice(0, 60), 2: String(summary).replace(/\s+/g, ' ').trim().slice(0, 900), 3: link },
      category: 'deposit_plan', meta: { recipientType: 'agent', recipientId: agent.id },
    });
  } catch (err) {
    logger.error('[deposit-plans] agent WhatsApp failed', { error: err.message });
  }
}

export const disclaimerText = (deadline) =>
  `If the full package price is not paid by ${fmtDate(deadline)}, the money you have paid is not lost: it will be moved to another Umrah package of your choice. M-Pesa transaction fees and international card charges are not refundable.`;

// ── Lookups ──────────────────────────────────────────────────────────────────
async function profileOf(id) {
  if (!id) return null;
  const { data } = await supabaseAdmin
    .from('profiles').select('id, first_name, last_name, email, phone, whatsapp_opt_in, approved, verification_status, agent_number')
    .eq('id', id).maybeSingle();
  return data ?? null;
}
async function packageOf(id) {
  const { data } = await supabaseAdmin
    .from('packages').select('id, name, agent_name, created_by, available_from, profit_percentage')
    .eq('id', id).maybeSingle();
  return data ?? null;
}
const fullName = (p) => [p?.first_name, p?.last_name].filter(Boolean).join(' ') || 'Pilgrim';

/** Can we pay this agency? Documents approved + payout details on file. */
export async function agentPayoutReadiness(agentId) {
  const agent = await profileOf(agentId);
  const docsApproved = !!(agent?.approved && agent?.verification_status === 'approved');
  let payoutReady = false;
  try {
    const { data: details } = await supabaseAdmin
      .from('agent_payout_details').select('id').eq('agent_id', agentId).eq('status', 'approved').limit(1);
    payoutReady = !!details?.length;
  } catch { /* table may not exist yet */ }
  if (!payoutReady) {
    const { data: accounts } = await supabaseAdmin
      .from('agency_payout_accounts').select('id').eq('agent_id', agentId).not('verified_at', 'is', null).limit(1);
    payoutReady = !!accounts?.length;
  }
  return { agent, docsApproved, payoutReady };
}

async function inApp(userId, { type, title, body, data = {} }) {
  const { error } = await supabaseAdmin.from('user_notifications').insert({ user_id: userId, type, title, body, data });
  if (error) logger.error('[deposit-plans] in-app notification failed', { userId, type, error: error.message });
}

async function whatsapp(profile, envKey, templateName, variables) {
  const templateSid = resolveTemplateSid(envKey);
  if (!templateSid || !profile?.phone || profile.whatsapp_opt_in === false) return;
  const clean = Object.fromEntries(Object.entries(variables).map(([k, v]) => [k, String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, 900)]));
  try {
    await sendWhatsAppTemplate({ to: profile.phone, templateSid, templateName, variables: clean, category: 'deposit_plan', meta: { recipientType: 'client', recipientId: profile.id } });
  } catch (err) {
    logger.error('[deposit-plans] WhatsApp failed', { templateName, error: err.message });
  }
}

async function email(args) {
  if (!args.to) return;
  try { await sendBrandedEmail(args); } catch (err) {
    logger.error('[deposit-plans] email failed', { subject: args.subject, error: err.message });
  }
}

// ── Email building blocks ────────────────────────────────────────────────────
const p = (html) => `<p style="margin:0 0 14px;font-size:14px;line-height:22px;color:#475467;">${html}</p>`;
const h1 = (t) => `<h1 style="margin:0 0 12px;font-size:20px;font-weight:700;color:#101828;">${esc(t)}</h1>`;
const button = (href, label) => `
  <table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 4px;"><tr><td style="border-radius:10px;background:#0f9f6e;">
    <a href="${href}" style="display:inline-block;padding:12px 26px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:10px;">${esc(label)}</a>
  </td></tr></table>`;
const rows = (list) => `
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:6px 0 18px;border:1px solid #edf2ee;border-radius:12px;">
    ${list.map(([k, v], i) => `<tr>
      <td style="padding:10px 14px;font-size:13px;color:#667085;${i ? 'border-top:1px solid #f1f5f2;' : ''}">${esc(k)}</td>
      <td style="padding:10px 14px;font-size:13px;color:#101828;font-weight:600;text-align:right;${i ? 'border-top:1px solid #f1f5f2;' : ''}">${esc(v)}</td>
    </tr>`).join('')}
  </table>`;
const notice = (title, body, tone = 'amber') => {
  const c = tone === 'red' ? ['#fef2f2', '#fecaca', '#991b1b'] : ['#fff7ed', '#fed7aa', '#9a3412'];
  return `<div style="margin:18px 0;padding:14px 16px;background:${c[0]};border:1px solid ${c[1]};border-radius:12px;">
    <p style="margin:0 0 6px;font-size:14px;font-weight:700;color:${c[2]};">${esc(title)}</p>
    <p style="margin:0;font-size:13px;line-height:20px;color:${c[2]};">${esc(body)}</p></div>`;
};
const progressBar = (pct) => `<div style="margin:6px 0 14px;background:#eef2f0;border-radius:999px;height:12px;overflow:hidden;">
  <div style="width:${Math.max(2, Math.min(100, pct))}%;height:12px;background:linear-gradient(90deg,#0b6b4e,#d4af37);border-radius:999px;"></div></div>`;

const pctOf = (plan) => (Number(plan.total_kes) > 0 ? Math.min(100, Math.floor((Number(plan.paid_kes) / Number(plan.total_kes)) * 100)) : 0);
const balanceOf = (plan) => Math.max(0, Number(plan.total_kes) - Number(plan.paid_kes));

function agentMissingBox({ docsApproved, payoutReady }) {
  if (docsApproved && payoutReady) return '';
  const missing = [!docsApproved && 'your verification documents', !payoutReady && 'your bank or M-Pesa payout details'].filter(Boolean).join(' and ');
  return notice('Action needed so we can pay you', `Please upload ${missing} in your agent dashboard. We can only send you this money once they are approved.`, 'red');
}

// PDFKit's built-in fonts only cover Latin-1 (+ a few typographic marks).
const pdfSafe = (v, max = 200) => {
  const t = String(v ?? '').replace(/(\d)\s*★/g, '$1-star').replace(/★/g, '*')
    .replace(/[^\x20-\xFF\u2013\u2014\u2018\u2019\u201C\u201D\u2022\u00B7]/g, '').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};

// ── PDF receipt ──────────────────────────────────────────────────────────────
let logoCache;
async function logo() {
  if (logoCache !== undefined) return logoCache;
  try { logoCache = await fs.readFile(path.resolve(__dirname, '..', 'assets', 'umrahmarket.png')); } catch { logoCache = null; }
  return logoCache;
}

/** One-page A4 receipt for a deposit (or a transfer-in). */
export async function renderPlanReceiptPdf({ tx, plan, pkg, profile, paidBeforeKes }) {
  const img = await logo();
  const total = Number(plan.total_kes);
  const paidAfter = Math.min(Number(paidBeforeKes) + Number(tx.principal_kes), Number.MAX_SAFE_INTEGER);
  const balance = Math.max(0, total - paidAfter);
  const pct = total > 0 ? Math.min(100, Math.floor((paidAfter / total) * 100)) : 0;
  const when = new Date(tx.paid_at || tx.created_at || Date.now());

  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'A4', margin: 0 });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    const W = doc.page.width; const H = doc.page.height; const M = 48; const CW = W - M * 2;
    const EM = '#0B6B4E'; const GOLD = '#D4AF37'; const INK = '#0F172A'; const MUTED = '#64748B'; const LINE = '#E2E8F0';

    const grad = doc.linearGradient(0, 0, W, 96); grad.stop(0, '#E6F4EC').stop(0.55, '#FDFDFC').stop(1, '#F5EFDD');
    doc.rect(0, 0, W, 96).fill(grad);
    doc.roundedRect(M, 18, 60, 60, 10).fillAndStroke('#FFFFFF', '#E7E2D6');
    if (img) { try { doc.image(img, M + 6, 24, { fit: [48, 48] }); } catch { /* no logo */ } }
    doc.fontSize(17).font('Helvetica-Bold').fillColor(GOLD).text('UMRAH ', M + 74, 26, { continued: true }).fillColor(EM).text('MARKET');
    doc.fillColor(MUTED).fontSize(7.5).font('Helvetica').text('PACKAGE PAYMENT PLAN  ·  LIPA MDOGO', M + 74, 48, { characterSpacing: 1 }).text('www.umrahmarket.net', M + 74, 60);
    doc.fillColor(INK).fontSize(13).font('Helvetica-Bold').text(tx.kind === 'TRANSFER_IN' ? 'TRANSFER RECEIPT' : 'DEPOSIT RECEIPT', W - M - 220, 24, { width: 220, align: 'right', characterSpacing: 1.2 });
    doc.fillColor(MUTED).fontSize(8.5).font('Helvetica')
      .text(`No. ${tx.receipt_no}`, W - M - 220, 44, { width: 220, align: 'right' })
      .text(when.toLocaleString('en-KE', { timeZone: 'Africa/Nairobi', day: '2-digit', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' }), W - M - 220, 56, { width: 220, align: 'right' });
    const rule = doc.linearGradient(0, 96, W, 96); rule.stop(0, GOLD).stop(0.5, INK).stop(1, EM);
    doc.rect(0, 96, W, 3).fill(rule);

    let y = 126;
    const colW = (CW - 20) / 2;
    const label = (t, x, yy) => doc.fillColor(MUTED).fontSize(7.5).font('Helvetica-Bold').text(t, x, yy, { characterSpacing: 0.5 });
    const val = (t, x, yy, o = {}) => doc.fillColor(INK).fontSize(o.size || 10).font(o.bold ? 'Helvetica-Bold' : 'Helvetica').text(String(t), x, yy, { width: colW - 16 });
    doc.roundedRect(M, y, CW, 110, 8).fillAndStroke('#FAFAF8', LINE);
    doc.roundedRect(M, y, 4, 110, 2).fill(GOLD);
    label('RECEIVED FROM', M + 20, y + 16);
    val(pdfSafe(fullName(profile), 60), M + 20, y + 30, { bold: true, size: 10.5 });
    val(profile?.email || '—', M + 20, y + 46, { size: 8.5 });
    val(profile?.phone || '—', M + 20, y + 60, { size: 8.5 });
    const c2 = M + 20 + colW + 10;
    label('PACKAGE', c2, y + 16);
    val(pdfSafe(pkg?.name || 'Umrah package', 80), c2, y + 30, { bold: true, size: 9.5 });
    val(`Agent: ${pdfSafe(pkg?.agent_name || '—', 40)}`, c2, y + 58, { size: 8.5 });
    val(`Departure: ${fmtDate(pkg?.available_from)}`, c2, y + 72, { size: 8.5 });
    val(tx.kind === 'TRANSFER_IN' ? 'Moved from an earlier plan' : `Paid via ${CHANNEL_LABEL[tx.channel] || tx.channel}`, c2, y + 86, { size: 8.5 });
    y += 110 + 22;

    doc.roundedRect(M, y, CW, 44, 6).fill('#E6F4EF');
    doc.roundedRect(M, y, CW, 44, 6).lineWidth(1).stroke(EM);
    doc.fillColor(EM).fontSize(9).font('Helvetica-Bold').text('PAID TOWARD YOUR PACKAGE', M + 16, y + 17, { characterSpacing: 0.5 });
    doc.fontSize(17).text(fmtKes(tx.principal_kes), M, y + 13, { width: CW - 16, align: 'right' });
    y += 44 + 20;

    const lines = [
      ...(tx.kind === 'DEPOSIT' ? [
        ['Amount toward package', fmtKes(tx.principal_kes)],
        ...(hasFee(tx) ? [[feeLabel(tx), fmtKes(tx.fee_kes)], ['Total charged', fmtKes(tx.total_charged_kes)]] : []),
        ...(tx.mpesa_receipt ? [['M-Pesa code', pdfSafe(tx.mpesa_receipt, 20)]] : []),
      ] : []),
      ['Package price', fmtKes(total)],
      ['Total paid so far', fmtKes(paidAfter)],
      ['Balance to pay', fmtKes(balance)],
      ['Pay in full by', fmtDate(plan.deadline)],
    ];
    lines.forEach(([k, v], i) => {
      const strong = k === 'Balance to pay' || k === 'Pay in full by';
      doc.fillColor(strong ? INK : MUTED).fontSize(strong ? 10.5 : 10).font(strong ? 'Helvetica-Bold' : 'Helvetica').text(k, M + 4, y).text(v, M, y, { width: CW - 4, align: 'right' });
      y += 20;
      if (i < lines.length - 1) doc.moveTo(M, y - 5).lineTo(M + CW, y - 5).lineWidth(0.5).stroke(LINE);
    });
    y += 10;
    doc.fillColor(INK).fontSize(9.5).font('Helvetica-Bold').text('Progress', M, y);
    doc.fillColor(EM).text(`${pct}%`, M, y, { width: CW, align: 'right' });
    y += 16;
    doc.roundedRect(M, y, CW, 10, 5).fill('#EEF2F0');
    if (pct > 0) { const bg = doc.linearGradient(M, y, M + CW, y); bg.stop(0, EM).stop(1, GOLD); doc.roundedRect(M, y, Math.max(10, (CW * pct) / 100), 10, 5).fill(bg); }
    y += 28;

    doc.roundedRect(M, y, CW, 62, 8).fillAndStroke('#FFF7ED', '#FED7AA');
    doc.fillColor('#9A3412').fontSize(8.5).font('Helvetica-Bold').text('IMPORTANT', M + 14, y + 12, { characterSpacing: 0.5 });
    doc.font('Helvetica').fontSize(8.5).text(disclaimerText(plan.deadline), M + 14, y + 26, { width: CW - 28, lineGap: 1.5 });

    const fy = H - 96;
    doc.rect(0, fy, W, 2).fill(rule);
    doc.fillColor(MUTED).fontSize(7.8).font('Helvetica')
      .text('Al Mukarram Shopping Mall, Captain Mungai Street, Eastleigh, Nairobi  ·  +254 700 111 106  ·  info@umrahmarket.net', M, fy + 18, { width: CW, align: 'center' })
      .text(`Reference: ${tx.paystack_reference || tx.receipt_no}. Your money is held by Umrah Market until your package is fully paid.${tx.channel === 'mpesa' ? ` ${MPESA_COST_NOTE}` : ''} System-generated receipt; no signature required.`, M, fy + 34, { width: CW, align: 'center' });
    doc.end();
  });
}

/** Principal paid on the plan before this transaction (for the receipt). */
export async function paidBefore(tx) {
  const { data } = await supabaseAdmin
    .from('deposit_plan_transactions').select('id, kind, principal_kes, paid_at, created_at')
    .eq('plan_id', tx.plan_id).eq('status', 'SUCCESS');
  const at = new Date(tx.paid_at || tx.created_at).getTime();
  let sum = 0;
  for (const t of data || []) {
    if (t.id === tx.id) continue;
    const tAt = new Date(t.paid_at || t.created_at).getTime();
    if (tAt > at) continue;
    sum += t.kind === 'TRANSFER_OUT' ? -Number(t.principal_kes) : Number(t.principal_kes);
  }
  return Math.max(0, sum);
}

// ── Deposit received ─────────────────────────────────────────────────────────
export async function notifyDeposit(txId) {
  // Claim once: webhook, verify and reconcile can all reach here.
  const { data: claimed } = await supabaseAdmin
    .from('deposit_plan_transactions').update({ notified_at: new Date().toISOString() })
    .eq('id', txId).eq('status', 'SUCCESS').is('notified_at', null).select('*');
  const tx = claimed?.[0];
  if (!tx) return;

  const { data: plan } = await supabaseAdmin.from('deposit_plans').select('*').eq('id', tx.plan_id).maybeSingle();
  if (!plan) return;
  const [profile, pkg, before] = await Promise.all([profileOf(plan.user_id), packageOf(plan.package_id), paidBefore(tx)]);
  const paidAfter = before + Number(tx.principal_kes);
  const balance = Math.max(0, Number(plan.total_kes) - paidAfter);
  const pct = Number(plan.total_kes) > 0 ? Math.min(100, Math.floor((paidAfter / Number(plan.total_kes)) * 100)) : 0;
  const name = profile?.first_name || 'Pilgrim';
  const pkgName = pkg?.name || 'your Umrah package';
  const { pilgrim, agentDocs } = urls();

  await inApp(plan.user_id, {
    type: 'deposit_plan_deposit',
    title: `Payment received: ${fmtKes(tx.principal_kes)} for ${pkgName}`,
    body: `Receipt ${tx.receipt_no}. Paid so far ${fmtKes(paidAfter)} of ${fmtKes(plan.total_kes)}. Balance ${fmtKes(balance)}, due by ${fmtDate(plan.deadline)}.`,
    data: { planId: plan.id, transactionId: tx.id, receiptNo: tx.receipt_no },
  });

  if (profile?.email) {
    let attachments;
    try {
      const pdf = await renderPlanReceiptPdf({ tx, plan, pkg, profile, paidBeforeKes: before });
      attachments = [{ filename: `${tx.receipt_no}.pdf`, content: pdf, contentType: 'application/pdf' }];
    } catch (err) {
      logger.error('[deposit-plans] receipt PDF failed', { txId, error: err.message });
    }
    await email({
      to: profile.email,
      subject: `Receipt ${tx.receipt_no}: ${fmtKes(tx.principal_kes)} paid toward ${pkgName}`,
      preheader: `Paid so far ${fmtKes(paidAfter)}. Balance ${fmtKes(balance)} by ${fmtDate(plan.deadline)}.`,
      bodyHtml: `
        ${h1('We have received your payment')}
        ${p(`Assalamu Alaikum ${esc(name)},`)}
        ${p(`Jazakallahu khairan. We have received your payment toward <strong>${esc(pkgName)}</strong>. Your receipt is attached.`)}
        ${rows([
          ['Receipt number', tx.receipt_no],
          ['Package', pkgName],
          ['Travel agent', pkg?.agent_name || '—'],
          ['Paid toward package', fmtKes(tx.principal_kes)],
          ...(hasFee(tx) ? [[feeLabel(tx), fmtKes(tx.fee_kes)], ['Total charged', fmtKes(tx.total_charged_kes)]] : []),
          ['Paid via', viaLabel(tx)],
          ...(tx.mpesa_receipt ? [['M-Pesa code', tx.mpesa_receipt]] : []),
          ['Package price', fmtKes(plan.total_kes)],
          ['Paid so far', fmtKes(paidAfter)],
          ['Balance', fmtKes(balance)],
          ['Pay in full by', fmtDate(plan.deadline)],
        ])}
        <p style="margin:0 0 4px;font-size:13px;font-weight:600;color:#101828;">${pct}% paid</p>
        ${progressBar(pct)}
        ${tx.channel === 'mpesa' ? p(esc(MPESA_COST_NOTE)) : ''}
        ${notice('Important', disclaimerText(plan.deadline))}
        ${button(pilgrim, balance > 0 ? 'Add another payment' : 'View my booking')}
      `,
      text: `Assalamu Alaikum ${name},\n\nWe received ${fmtKes(tx.principal_kes)} toward ${pkgName} (${hasFee(tx) ? `${feeLabel(tx)} ${fmtKes(tx.fee_kes)}, total charged ${fmtKes(tx.total_charged_kes)}, ` : ''}paid via ${viaLabel(tx)}${tx.mpesa_receipt ? `, M-Pesa code ${tx.mpesa_receipt}` : ''}).\nReceipt: ${tx.receipt_no}\nPaid so far: ${fmtKes(paidAfter)} of ${fmtKes(plan.total_kes)}\nBalance: ${fmtKes(balance)}, due by ${fmtDate(plan.deadline)}\n${tx.channel === 'mpesa' ? `\n${MPESA_COST_NOTE}\n` : ''}\n${disclaimerText(plan.deadline)}\n\n${pilgrim}\n\nUmrah Market`,
      attachments,
    });
  }
  await whatsapp(profile, 'WHATSAPP_TEMPLATE_DEPOSIT_RECEIVED', 'deposit_plan_received', {
    1: name, 2: fmtKes(tx.principal_kes), 3: pkgName, 4: fmtKes(paidAfter), 5: fmtKes(balance), 6: fmtDate(plan.deadline),
  });

  // Agent: every deposit, with our commission and what they will receive.
  if (pkg?.created_by) {
    const readiness = await agentPayoutReadiness(pkg.created_by);
    const isNewClient = before <= 0;
    const { agentClients } = urls();
    const missing = readiness.docsApproved && readiness.payoutReady ? '' : ' Please upload your documents and bank or M-Pesa details so we can pay you.';
    const via = viaLabel(tx);
    const finalLine = `${agentAmountSentence(plan.total_kes)} Paid once the client clears the balance.`;
    await agentWhatsapp(readiness.agent, isNewClient
      ? `you have a new client! ${fullName(profile)} has started paying for ${pkgName} in bits with a deposit of ${fmtKes(tx.principal_kes)} via ${via}, to be paid in full by ${fmtDate(plan.deadline)}. ${finalLine}${missing}`
      : `${fullName(profile)} paid ${fmtKes(tx.principal_kes)} toward ${pkgName} via ${via}. Paid so far ${fmtKes(paidAfter)} of ${fmtKes(plan.total_kes)} (${pct}%). ${finalLine}${missing}`,
      missing ? agentDocs : agentClients);
    await email({
      to: readiness.agent?.email,
      subject: isNewClient
        ? `New client: ${fullName(profile)} is paying for ${pkgName} in bits`
        : `Deposit received for ${pkgName}: ${fmtKes(tx.principal_kes)}`,
      preheader: `${fullName(profile)} has paid ${fmtKes(paidAfter)} of ${fmtKes(plan.total_kes)}.`,
      bodyHtml: `
        ${h1(isNewClient ? 'You have a new client' : 'A client paid another deposit')}
        ${p(`${esc(fullName(profile))} has made a payment toward <strong>${esc(pkgName)}</strong>. Umrah Market holds the money until the package is fully paid, then the booking is confirmed and your share is sent to you.`)}
        ${rows([
          ['This payment toward the package', fmtKes(tx.principal_kes)],
          ['Paid via', via],
          ['Paid so far', `${fmtKes(paidAfter)} (${pct}%)`],
          ['Balance', fmtKes(balance)],
          ['Pilgrim must pay in full by', fmtDate(plan.deadline)],
          ['Travellers', String(plan.traveler_count || 1)],
        ])}
        <p style="margin:0 0 6px;font-size:14px;font-weight:700;color:#101828;">Your final amount</p>
        ${rows(agentAmountRows(plan.total_kes))}
        ${p(`Every package paid through Umrah Market has the same ${AGENT_CUT_PCT}% deduction: it covers the cost of collecting the money by M-Pesa or card, marketing your packages to pilgrims, and running the platform. ${tx.channel === 'mpesa' ? "The pilgrim's own Safaricom M-Pesa charge" : 'Any international card charge'} is paid by the pilgrim, not by you.`)}
        ${agentMissingBox(readiness)}
        ${readiness.docsApproved && readiness.payoutReady ? button(agentClients, 'View my clients') : button(agentDocs, 'Upload documents and payout details')}
      `,
      text: `${fullName(profile)} paid ${fmtKes(tx.principal_kes)} toward ${pkgName} via ${via}. Paid so far ${fmtKes(paidAfter)} of ${fmtKes(plan.total_kes)}.\n${finalLine}${readiness.docsApproved && readiness.payoutReady ? '' : ` Please upload your documents and payout details: ${agentDocs}`}`,
    });
  }
}

// ── Fully paid ───────────────────────────────────────────────────────────────
export async function notifyCompleted({ plan, pkg, booking, paymentId, financials }) {
  const profile = await profileOf(plan.user_id);
  const name = profile?.first_name || 'Pilgrim';
  const pkgName = pkg?.name || 'your Umrah package';
  const { pilgrim, agentDocs } = urls();
  const surplus = Math.max(0, Number(plan.paid_kes) - Number(plan.total_kes));

  await inApp(plan.user_id, {
    type: 'deposit_plan_completed',
    title: `Mabrook! ${pkgName} is fully paid`,
    body: `Your booking is confirmed. ${pkg?.agent_name || 'Your agent'} will contact you about your travel arrangements.`,
    data: { planId: plan.id, bookingId: booking?.id ?? null },
  });
  await email({
    to: profile?.email,
    subject: `Mabrook! Your Umrah package is fully paid`,
    preheader: `${pkgName} is paid in full and your booking is confirmed.`,
    bodyHtml: `
      ${h1(`Mabrook, ${name}!`)}
      ${p(`Alhamdulillah, you have paid the full price of <strong>${esc(pkgName)}</strong> and your booking is confirmed. Your booking receipt follows in a separate email.`)}
      ${rows([
        ['Package', pkgName],
        ['Travel agent', pkg?.agent_name || '—'],
        ['Total paid', fmtKes(plan.total_kes)],
        ['Departure', fmtDate(pkg?.available_from)],
      ])}
      ${surplus > 0 ? notice('You paid a little extra', `You paid ${fmtKes(surplus)} more than the package price. Our team will contact you to refund it.`) : ''}
      ${p('May Allah accept your Umrah and make your journey easy.')}
      ${button(pilgrim, 'View my booking')}
    `,
    text: `Mabrook ${name}! ${pkgName} is fully paid (${fmtKes(plan.total_kes)}) and your booking is confirmed. ${pilgrim}`,
  });
  await whatsapp(profile, 'WHATSAPP_TEMPLATE_DEPOSIT_COMPLETED', 'deposit_plan_completed', { 1: name, 2: pkgName, 3: pilgrim });

  try {
    const { createBookingMessage } = await import('../controllers/messagesController.js');
    if (booking?.id) await createBookingMessage(booking.id, plan.user_id, pkg?.created_by || null, pkgName, pkg?.agent_name || 'Travel Agency');
  } catch (err) { logger.error('[deposit-plans] booking message failed', { error: err.message }); }
  try {
    const { sendBookingReceiptEmail } = await import('./bookingReceipt.service.js');
    if (booking?.id && paymentId) await sendBookingReceiptEmail({ paymentId, bookingId: booking.id });
  } catch (err) { logger.error('[deposit-plans] booking receipt failed', { error: err.message }); }

  const readiness = pkg?.created_by ? await agentPayoutReadiness(pkg.created_by) : { agent: null, docsApproved: false, payoutReady: false };
  const fin = financials;
  await email({
    to: readiness.agent?.email,
    subject: `Fully paid: ${pkgName} booking confirmed`,
    bodyHtml: `
      ${h1('Booking confirmed: fully paid')}
      ${p(`${esc(fullName(profile))} has finished paying for <strong>${esc(pkgName)}</strong>. The booking is confirmed and is now in your dashboard.`)}
      ${rows(agentAmountRows(fin.grossAmount))}
      ${p(`The ${fin.commissionRatePct}% covers collecting the money by M-Pesa or card, sending it to you, marketing your packages and running the platform. Nothing else is deducted.`)}
      ${readiness.docsApproved && readiness.payoutReady
        ? p('Umrah Market will send your share to your approved payout account.')
        : agentMissingBox(readiness) + button(agentDocs, 'Upload documents and payout details')}
    `,
    text: `${fullName(profile)} fully paid ${pkgName}.\n${agentAmountSentence(fin.grossAmount)}`,
  });

  await agentWhatsapp(readiness.agent,
    `${fullName(profile)} has fully paid ${pkgName}. The booking is confirmed in your dashboard. ${agentAmountSentence(fin.grossAmount)}${readiness.docsApproved && readiness.payoutReady ? '' : ' Please upload your documents and bank or M-Pesa details so we can pay you.'}`,
    readiness.docsApproved && readiness.payoutReady ? urls().agentClients : agentDocs);

  const agentName = fullName(readiness.agent) !== 'Pilgrim' ? fullName(readiness.agent) : (pkg?.agent_name || 'the agency');
  await email({
    to: opsEmail(),
    subject: `[Payment plan] Cleared: pay ${agentName} ${fmtKes(fin.expectedSettlement)}`,
    bodyHtml: `
      ${h1('A pilgrim has cleared their balance')}
      ${p('The money is in the holding account. Send the agency its share, then mark the payment as disbursed in Superadmin → Accounting. Send the full amount shown: the transfer cost is paid by Umrah Market (inside the 6%). You can record it in the disburse dialog for the books.')}
      ${rows([
        ['Pilgrim', `${fullName(profile)} (${profile?.email || '—'})`],
        ['Package', pkgName],
        ['Agency', `${agentName}${readiness.agent?.agent_number ? ` · ${readiness.agent.agent_number}` : ''}`],
        ['Package total', fmtKes(fin.grossAmount)],
        [`Standard deduction (${fin.commissionRatePct}%)`, fmtKes(fin.commissionAmount)],
        ...(fin.lines || []).map((l) => [`  of which ${l.label.toLowerCase()} (${l.pct}%)`, fmtKes(l.kes)]),
        ['Send to agency (full amount)', fmtKes(fin.expectedSettlement)],
        ...(Number(plan.fees_paid_kes) > 0 ? [['Charges paid by the pilgrim (M-Pesa fees, international card)', fmtKes(plan.fees_paid_kes)]] : []),
        ['Payment id', String(paymentId || '—')],
        ['Agency documents approved', readiness.docsApproved ? 'Yes' : 'NO'],
        ['Agency payout details approved', readiness.payoutReady ? 'Yes' : 'NO'],
        ...(surplus > 0 ? [['Overpaid (refund to pilgrim)', fmtKes(surplus)]] : []),
      ])}
      ${readiness.docsApproved && readiness.payoutReady ? '' : notice('Do not pay yet', 'This agency has not finished its documents or payout details. They have been asked to upload them.', 'red')}
    `,
    text: `Cleared: ${fullName(profile)} paid ${pkgName}. Send ${fmtKes(fin.expectedSettlement)} to ${agentName} (transfer cost paid by Umrah Market). Payment ${paymentId}.`,
  });
}

// ── Reminders / deadline / transfer ─────────────────────────────────────────
export async function notifyReminder(plan, key) {
  const [profile, pkg] = await Promise.all([profileOf(plan.user_id), packageOf(plan.package_id)]);
  const name = profile?.first_name || 'Pilgrim';
  const pkgName = pkg?.name || 'your Umrah package';
  const balance = balanceOf(plan);
  const left = daysUntil(plan.deadline);
  const { pilgrim } = urls();
  const when = left === 0 ? 'today' : left === 1 ? 'tomorrow' : `in ${left} days`;
  const title = key.startsWith('D') ? `${fmtKes(balance)} left to pay: due ${when}` : `Keep going: ${fmtKes(balance)} left for ${pkgName}`;

  await inApp(plan.user_id, {
    type: 'deposit_plan_reminder', title,
    body: `${pkgName}: paid ${fmtKes(plan.paid_kes)} of ${fmtKes(plan.total_kes)}. Pay the balance by ${fmtDate(plan.deadline)}.`,
    data: { planId: plan.id, reminder: key },
  });
  await email({
    to: profile?.email,
    subject: title,
    preheader: `Pay the balance of ${fmtKes(balance)} by ${fmtDate(plan.deadline)}.`,
    bodyHtml: `
      ${h1('A gentle reminder about your Umrah payment')}
      ${p(`Assalamu Alaikum ${esc(name)},`)}
      ${p(`You have paid <strong>${esc(fmtKes(plan.paid_kes))}</strong> of <strong>${esc(fmtKes(plan.total_kes))}</strong> for <strong>${esc(pkgName)}</strong>.`)}
      ${progressBar(pctOf(plan))}
      ${rows([['Balance', fmtKes(balance)], ['Pay in full by', `${fmtDate(plan.deadline)} (${when})`]])}
      ${notice('Important', disclaimerText(plan.deadline))}
      ${button(pilgrim, 'Make a payment')}
    `,
    text: `Assalamu Alaikum ${name}, you have paid ${fmtKes(plan.paid_kes)} of ${fmtKes(plan.total_kes)} for ${pkgName}. Balance ${fmtKes(balance)}, due ${fmtDate(plan.deadline)}. ${pilgrim}`,
  });
  await whatsapp(profile, 'WHATSAPP_TEMPLATE_DEPOSIT_REMINDER', 'deposit_plan_reminder', {
    1: name, 2: pkgName, 3: fmtKes(balance), 4: fmtDate(plan.deadline), 5: pilgrim,
  });
}

export async function notifyOverdue(plan) {
  const [profile, pkg] = await Promise.all([profileOf(plan.user_id), packageOf(plan.package_id)]);
  const name = profile?.first_name || 'Pilgrim';
  const pkgName = pkg?.name || 'your Umrah package';
  const { pilgrim } = urls();
  await inApp(plan.user_id, {
    type: 'deposit_plan_overdue',
    title: 'Your payment deadline has passed: your money is safe',
    body: `You paid ${fmtKes(plan.paid_kes)} toward ${pkgName}. Choose another package and we will move the money there.`,
    data: { planId: plan.id, action: 'transfer' },
  });
  await email({
    to: profile?.email,
    subject: 'Your payment deadline has passed: your money is safe',
    bodyHtml: `
      ${h1('Choose a new package for your money')}
      ${p(`Assalamu Alaikum ${esc(name)},`)}
      ${p(`The deadline for <strong>${esc(pkgName)}</strong> was ${esc(fmtDate(plan.deadline))} and the package was not fully paid. The <strong>${esc(fmtKes(plan.paid_kes))}</strong> you paid is safe with Umrah Market.`)}
      ${p('Log in, open your payment plans and choose another Umrah package. All the money you paid will be moved there.')}
      ${button(pilgrim, 'Choose another package')}
    `,
    text: `The deadline for ${pkgName} has passed. Your ${fmtKes(plan.paid_kes)} is safe; choose another package: ${pilgrim}`,
  });
  if (pkg?.created_by) {
    const agent = await profileOf(pkg.created_by);
    await agentWhatsapp(agent, `${fullName(profile)} did not finish paying for ${pkgName} by ${fmtDate(plan.deadline)}. No booking was created; the pilgrim may move their money to another package.`, urls().agentClients);
    await email({
      to: agent?.email,
      subject: `Payment plan not completed: ${pkgName}`,
      bodyHtml: `${h1('A payment plan missed its deadline')}${p(`${esc(fullName(profile))} did not finish paying for <strong>${esc(pkgName)}</strong> by ${esc(fmtDate(plan.deadline))}. No booking was created. The pilgrim may move their money to another package.`)}`,
      text: `${fullName(profile)} did not finish paying for ${pkgName} by ${fmtDate(plan.deadline)}.`,
    });
  }
  await email({
    to: opsEmail(),
    subject: `[Payment plan] Deadline missed: ${fmtKes(plan.paid_kes)} held for ${fullName(profile)}`,
    bodyHtml: `${h1('Deadline missed')}${rows([['Pilgrim', `${fullName(profile)} (${profile?.email || '—'})`], ['Package', pkgName], ['Held', fmtKes(plan.paid_kes)], ['Deadline', fmtDate(plan.deadline)], ['Plan id', plan.id]])}`,
    text: `Deadline missed for plan ${plan.id}; ${fmtKes(plan.paid_kes)} held.`,
  });
}

export async function notifyTransferred({ from, to, carriedKes }) {
  const [profile, fromPkg, toPkg] = await Promise.all([profileOf(to.user_id), packageOf(from.package_id), packageOf(to.package_id)]);
  const name = profile?.first_name || 'Pilgrim';
  const { pilgrim } = urls();
  const balance = balanceOf(to);
  await inApp(to.user_id, {
    type: 'deposit_plan_transferred',
    title: `${fmtKes(carriedKes)} moved to ${toPkg?.name || 'your new package'}`,
    body: `Balance ${fmtKes(balance)}, due by ${fmtDate(to.deadline)}.`,
    data: { planId: to.id, fromPlanId: from.id },
  });
  await email({
    to: profile?.email,
    subject: `Your money has been moved to ${toPkg?.name || 'your new package'}`,
    bodyHtml: `
      ${h1('Your money has been moved')}
      ${p(`Assalamu Alaikum ${esc(name)},`)}
      ${rows([
        ['From', fromPkg?.name || '—'],
        ['To', toPkg?.name || '—'],
        ['Amount moved', fmtKes(carriedKes)],
        ['New package price', fmtKes(to.total_kes)],
        ['Balance', fmtKes(balance)],
        ['Pay in full by', fmtDate(to.deadline)],
      ])}
      ${balance > 0 ? notice('Important', disclaimerText(to.deadline)) : ''}
      ${button(pilgrim, balance > 0 ? 'Make a payment' : 'View my booking')}
    `,
    text: `${fmtKes(carriedKes)} moved from ${fromPkg?.name} to ${toPkg?.name}. Balance ${fmtKes(balance)} by ${fmtDate(to.deadline)}.`,
  });
  await email({
    to: opsEmail(),
    subject: `[Payment plan] ${fmtKes(carriedKes)} moved to another package`,
    bodyHtml: `${h1('Plan transferred')}${rows([['Pilgrim', `${fullName(profile)} (${profile?.email || '—'})`], ['From', fromPkg?.name || '—'], ['To', toPkg?.name || '—'], ['Amount', fmtKes(carriedKes)], ['New plan', to.id]])}`,
    text: `${fmtKes(carriedKes)} moved from plan ${from.id} to ${to.id}.`,
  });
}

export async function alertOps(message) {
  logger.error('[deposit-plans] OPS ALERT', { message });
  await email({
    to: opsEmail(),
    subject: '[Payment plan] Needs attention',
    bodyHtml: `${h1('Payment plan alert')}${p(esc(message))}`,
    text: message,
  });
}
