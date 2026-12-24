// services/whatsappCustomTemplates.js
// Templates built from the dashboard (Superadmin → WhatsApp → Template builder).
//
// The superadmin writes the message with named placeholders, e.g.
//   "Hello {name}, your {package} booking is confirmed."
// and picks who receives it, the category, a layout (text, text + buttons,
// image card) and how it is sent:
//   - manual: from Broadcast or a repeating campaign (semi-automatic);
//   - automatic: whenever one of the system's existing WhatsApp events
//     happens (a booking is paid, a document is rejected…), with the same
//     values, either alongside the built-in message or instead of it
//     (replaceBuiltIn).
//
// This module is pure: it turns a stored definition into a catalog
// TemplateDef and checks it. Storage lives in whatsappCustomTemplates.service.js.
import { TEMPLATES, TEMPLATE_BY_KEY, lintTemplate } from './whatsappTemplates.catalog.js';

export const KINDS = ['text', 'buttons', 'card'];
export const STOP_LINE = 'Reply STOP to stop offers';
const KEY_RE = /^[a-z][a-z0-9_]{2,49}$/;
const VAR_RE = /\{([a-z][a-z0-9_]{0,30})\}/g;

/**
 * Events a custom template can be attached to: the built-in templates the
 * code sends through notifyProfile / notifyAdmins (one-off events, not the
 * capped reminders). Their variable names are the values available.
 */
const EVENT_KEYS = [
  'booking_confirmed', 'passport_approved', 'passport_failed', 'passport_rejected',
  'agent_new_booking', 'agent_passport_ready', 'agent_payout_details_approved', 'agent_payout_details_rejected',
  'agent_package_suspended', 'agent_package_restored', 'agent_document_rejected', 'agent_verified',
  'agent_payout_sent', 'agent_new_request', 'agent_custom_request', 'agent_offer_accepted',
  'admin_passport_review', 'admin_action_required',
];

export function triggerEvents() {
  return EVENT_KEYS.map((k) => TEMPLATE_BY_KEY.get(k)).filter((t) => t && !t.custom).map((t) => ({
    key: t.key, audience: t.audience, label: t.description, vars: t.vars.filter((v) => v !== 'image_path'), samples: t.samples,
  }));
}
const eventByKey = (k) => triggerEvents().find((e) => e.key === k) || null;

const clean = (v, max) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);

/** Placeholder names in the order they first appear. */
export const placeholders = (text) => [...new Set([...String(text || '').matchAll(VAR_RE)].map((m) => m[1]))];

/**
 * Normalise what the dashboard sent. Returns { def, problems }.
 * `problems` empty → the definition is valid and follows WhatsApp's rules.
 */
export function validateDefinition(raw = {}, { isNew = true } = {}) {
  const problems = [];
  const def = {
    key: clean(raw.key, 50).toLowerCase(),
    description: clean(raw.description, 200),
    audience: ['client', 'agent', 'admin'].includes(raw.audience) ? raw.audience : null,
    category: raw.category === 'MARKETING' ? 'MARKETING' : 'UTILITY',
    kind: KINDS.includes(raw.kind) ? raw.kind : 'text',
    body: String(raw.body ?? '').replace(/\r\n/g, '\n').trim().slice(0, 1024),
    footer: clean(raw.footer, 60),
    buttons: (Array.isArray(raw.buttons) ? raw.buttons : []).slice(0, 2)
      .map((b) => ({ title: clean(b?.title, 25), url: clean(b?.url, 500) }))
      .filter((b) => b.title || b.url),
    samples: {},
    trigger: raw.trigger ? clean(raw.trigger, 60) : null,
  };
  // Automatic only: send this instead of the built-in message for the event.
  def.replaceBuiltIn = !!(def.trigger && raw.replaceBuiltIn);

  if (!KEY_RE.test(def.key)) problems.push('Name: 3–50 characters, lower-case letters, numbers and _ , starting with a letter.');
  else if (isNew && TEMPLATE_BY_KEY.has(def.key)) problems.push(`Name: "${def.key}" is already used by another template.`);
  if (!def.audience) problems.push('Choose who receives it.');
  if (!def.body) problems.push('Write the message.');

  const vars = placeholders(def.body);
  if (vars.includes('image_path')) problems.push('{image_path} is reserved for the picture of image cards.');
  for (const b of def.buttons) {
    if (!b.title) problems.push('Every button needs a label.');
    if (!/^(\/[^\s]*|https:\/\/[^\s]+)$/.test(b.url)) problems.push(`Button "${b.title || '?'}": the link must start with / (a page on the site) or https://`);
    if (/[{}]/.test(b.url)) problems.push(`Button "${b.title || '?'}": links can't contain placeholders.`);
  }
  if (def.kind !== 'text' && !def.buttons.length) problems.push('Add at least one button (or choose "Text only").');
  if (def.kind === 'text') def.buttons = [];

  if (def.trigger) {
    const ev = eventByKey(def.trigger);
    if (!ev) problems.push('Unknown automatic event.');
    else {
      if (def.audience && ev.audience !== def.audience) problems.push(`That event goes to ${ev.audience}s: set "Who receives it" to ${ev.audience}s.`);
      const extra = vars.filter((v) => !ev.vars.includes(v));
      if (extra.length) problems.push(`This event only provides ${ev.vars.map((v) => `{${v}}`).join(', ')}: remove ${extra.map((v) => `{${v}}`).join(', ')}.`);
      if (def.kind === 'card') problems.push('Image cards can only be sent manually (Broadcast / campaign).');
      for (const v of vars) def.samples[v] = String(ev.samples?.[v] ?? v);
    }
  } else {
    const given = raw.samples && typeof raw.samples === 'object' ? raw.samples : {};
    for (const v of vars) {
      const s = clean(given[v], 200);
      if (!s) problems.push(`Give an example value for {${v}} (WhatsApp's reviewers read it).`);
      def.samples[v] = s || v;
    }
  }
  if (def.kind === 'card') def.samples.image_path = 'whatsapp/sample.jpg';

  if (!problems.length) {
    const lint = lintTemplate(toTemplateDef(def)).map(friendlyLint);
    problems.push(...lint);
  }
  return { def, problems };
}

const friendlyLint = (p) => p
  .replace('body starts with a variable', 'The message can\'t start with a placeholder: put a word before it (e.g. "Assalamu alaikum {name}").')
  .replace('body ends with a variable', 'The message can\'t end with a placeholder: add a few words or a full stop sentence after it.')
  .replace('two variables side by side', 'Two placeholders can\'t be next to each other: put words between them.')
  .replace('marketing template without an opt-out line', 'Marketing messages need an opt-out line.');

/** Catalog TemplateDef for a stored definition. */
export function toTemplateDef(def) {
  const bodyVars = placeholders(def.body);
  const vars = def.kind === 'card' ? ['image_path', ...bodyVars] : bodyVars;
  const num = (name) => `{{${vars.indexOf(name) + 1}}}`;
  let body = def.body.replace(VAR_RE, (_, n) => num(n));
  const marketing = def.category === 'MARKETING';
  const ev = def.trigger ? eventByKey(def.trigger) : null;
  return {
    key: def.key,
    custom: true,
    trigger: def.trigger || null,
    active: def.active !== false,
    definition: def,
    audience: def.audience,
    category: def.category,
    envVar: `WHATSAPP_TEMPLATE_${def.key.toUpperCase()}`,
    vars,
    samples: def.samples || {},
    description: def.description || (ev ? `Automatic: ${ev.label}` : 'Built in the template builder'),
    usedBy: ev ? `Automatic: whenever "${ev.key}" is sent (template builder)` : 'Superadmin → WhatsApp → Broadcast / campaign (template builder)',
    types: ({ site, media }) => {
      const url = (u) => (u.startsWith('/') ? `${site}${u}` : u);
      const actions = (def.buttons || []).map((b) => ({ type: 'URL', title: b.title, url: url(b.url) }));
      if (def.kind === 'card') {
        return { 'twilio/card': {
          title: body, subtitle: marketing ? STOP_LINE : (def.footer || undefined),
          media: [`${media}/{{1}}`], actions,
        } };
      }
      const text = marketing && !/STOP/.test(body) ? `${body}\n\n${STOP_LINE}` : body;
      return def.kind === 'buttons'
        ? { 'twilio/call-to-action': { body: text, actions } }
        : { 'twilio/text': { body: text } };
    },
  };
}

/** Custom templates attached to an event, that are switched on. */
export const customForEvent = (eventKey) => TEMPLATES.filter((t) => t.custom && t.active && t.trigger === eventKey);
