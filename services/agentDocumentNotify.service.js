// services/agentDocumentNotify.service.js
// Automatic WhatsApp messages about an agent's verification documents:
//   - a document is rejected          → agent_document_rejected (right away)
//   - every required one is approved  → agent_verified (once, on the change)
//   - rejected ones not replaced      → agent_documents_fix_reminder
//                                       (every 3 days, at most 3 times; cron)
// All are skipped quietly while the template isn't live or the agent opted out,
// and never throw: a review must never fail because of WhatsApp.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { notifyProfile } from './whatsappNotify.js';

export const DOC_LABELS = {
  incorporation: 'Certificate of Incorporation',
  tourism: 'Tourism Licence',
  krapin: 'KRA PIN certificate',
  director_id: 'Director / Manager ID',
  office_photo: 'Office photo',
};
const STATUS_COL = (k) => (k === 'office_photo' ? 'office_photo_status' : `${k}_status`);
const REVIEWED_COL = (k) => (k === 'office_photo' ? 'office_photo_reviewed_at' : `${k}_reviewed_at`);

const FIX_TEMPLATE = 'agent_documents_fix_reminder';
const FIX_EVERY_MS = 3 * 24 * 60 * 60 * 1000;
const FIX_MAX = 3;

async function agentName(agentId) {
  const { data } = await supabase.from('profiles').select('first_name, company_name').eq('id', agentId).maybeSingle();
  return (data?.first_name || data?.company_name || 'there').trim();
}

/** One document (docType key) or the whole bundle (docType null) was rejected. */
export async function notifyDocumentRejected(agentId, docType, reason) {
  try {
    if (!agentId) return;
    await notifyProfile('agent_document_rejected', agentId, {
      name: await agentName(agentId),
      document: docType ? DOC_LABELS[docType] || docType.replace(/_/g, ' ') : 'verification documents',
      reason: String(reason || '').trim() || 'It was unclear, incomplete or not the right document.',
    });
  } catch (err) {
    logger.warn('[agentDocumentNotify] rejected notice failed', { agentId, error: err.message });
  }
}

/** The agency just became verified (call only on the change to approved). */
export async function notifyAgentVerified(agentId) {
  try {
    if (!agentId) return;
    await notifyProfile('agent_verified', agentId, { name: await agentName(agentId) });
  } catch (err) {
    logger.warn('[agentDocumentNotify] verified notice failed', { agentId, error: err.message });
  }
}

/** Labels of documents still rejected in an agent_documents row. */
export const rejectedDocs = (row) => Object.keys(DOC_LABELS).filter((k) => row?.[STATUS_COL(k)] === 'rejected');

/**
 * Remind agents whose rejected documents are still not replaced. Skips anyone
 * rejected in the last 2 days (they just got agent_document_rejected), anyone
 * reminded in the last 3 days, and anyone reminded 3 times already.
 */
export async function runRejectedDocumentReminders(now = Date.now()) {
  const { data: agents, error } = await supabase.from('profiles')
    .select('id, first_name, company_name').eq('role', 'agent').eq('verification_status', 'rejected');
  if (error) { logger.error('[agentDocumentNotify] reminder query failed', { error: error.message }); return { sent: 0 }; }
  if (!agents?.length) return { sent: 0 };

  const ids = agents.map((a) => a.id);
  const [{ data: docs }, { data: past }] = await Promise.all([
    supabase.from('agent_documents').select('*').in('user_id', ids),
    supabase.from('whatsapp_messages').select('recipient_profile_id, created_at')
      .eq('template_name', FIX_TEMPLATE).in('recipient_profile_id', ids).neq('status', 'failed'),
  ]);
  const docsBy = new Map((docs || []).map((d) => [d.user_id, d]));
  const history = new Map();
  for (const m of past || []) {
    const h = history.get(m.recipient_profile_id) || { count: 0, last: 0 };
    h.count++; h.last = Math.max(h.last, Date.parse(m.created_at) || 0);
    history.set(m.recipient_profile_id, h);
  }

  let sent = 0;
  for (const a of agents) {
    const row = docsBy.get(a.id);
    const keys = rejectedDocs(row);
    if (!keys.length) continue;
    const lastReview = Math.max(...keys.map((k) => Date.parse(row[REVIEWED_COL(k)]) || 0));
    if (now - lastReview < 2 * 24 * 60 * 60 * 1000) continue;
    const h = history.get(a.id) || { count: 0, last: 0 };
    if (h.count >= FIX_MAX || now - h.last < FIX_EVERY_MS) continue;
    const r = await notifyProfile(FIX_TEMPLATE, a.id, {
      name: (a.first_name || a.company_name || 'there').trim(),
      documents: keys.map((k) => DOC_LABELS[k]).join(', '),
    });
    if (r?.ok) sent++;
  }
  if (sent) logger.info(`[agentDocumentNotify] sent ${sent} fix-your-documents reminder(s)`);
  return { sent };
}
