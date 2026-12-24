// Website bell (user_notifications) entries for custom package requests: the
// client's request going out, agents receiving it, replies and decisions.
// Phone push, WhatsApp and email are sent separately. Never throws.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { maskContactText } from './contactRedaction.service.js';

const refOf = (id) => String(id).slice(0, 6).toUpperCase();
const agents = (n) => `${n} agent${n === 1 ? '' : 's'}`;

function travellers(d = {}) {
  const parts = [[d.adults, 'adult', 'adults'], [d.children, 'child', 'children'], [d.infants, 'infant', 'infants']]
    .filter(([n]) => Number(n) > 0).map(([n, one, many]) => `${n} ${Number(n) === 1 ? one : many}`);
  if (d.nights) parts.push(`${d.nights} nights`);
  if (d.client_country) parts.push(d.client_country);
  return parts.join(', ');
}

async function add(userIds, requestId, type, title, body, extra = {}) {
  const ids = [...new Set((userIds ?? []).filter(Boolean))];
  if (!ids.length) return;
  try {
    const data = { request_id: requestId, ref: refOf(requestId), ...extra };
    const { error } = await supabase.from('user_notifications').insert(ids.map((user_id) => ({ user_id, type, title, body, data })));
    if (error) throw error;
  } catch (err) {
    logger.error('[customRequestInbox] notification not saved', { type, requestId, error: err?.message });
  }
}

export const inboxRequestSent = (clientId, requestId, count) => add([clientId], requestId, 'custom_request_sent',
  'Custom request sent', `Your request #${refOf(requestId)} was sent to ${agents(count)}. We'll notify you when they reply.`);

export const inboxNewRequest = (agentIds, requestId, details) => add(agentIds, requestId, 'custom_request_new',
  'New custom package request', [`A client sent request #${refOf(requestId)}`, travellers(details)].filter(Boolean).join(': ') + '. Open it to reply with an offer.');

export const inboxRequestUpdated = (agentIds, requestId) => add(agentIds, requestId, 'custom_request_updated',
  'Custom request updated', `The client changed request #${refOf(requestId)}. Check the new details.`);

export const inboxAgentReply = (clientId, requestId, { agentName, decline = false, updated = false, price = null, recipientId }) => {
  const agent = maskContactText(agentName) || 'An agent';
  const from = price ? ` from $${Number(price).toLocaleString('en-US')} per adult` : '';
  return decline
    ? add([clientId], requestId, 'custom_offer_unavailable', 'An agent declined your request', `${agent} can't take request #${refOf(requestId)}. Other agents can still reply.`, { recipient_id: recipientId })
    : add([clientId], requestId, 'custom_offer_received', updated ? 'An offer was updated' : 'New offer for your custom request',
      `${agent} ${updated ? 'updated their offer' : 'sent you an offer'}${from} for request #${refOf(requestId)}.`, { recipient_id: recipientId });
};

export const inboxOfferDecision = (agentId, requestId, accepted) => add([agentId], requestId, accepted ? 'custom_offer_accepted' : 'custom_offer_declined',
  accepted ? 'Your offer was accepted' : 'Your offer was declined',
  `The client ${accepted ? 'accepted' : 'declined'} your offer for request #${refOf(requestId)}.`);
