// services/whatsappTemplates.catalog.js
// Every WhatsApp template UmrahMarket sends, in one place.
//
//   - scripts/whatsapp/setupTemplates.mjs creates them in Twilio (Content API)
//     and submits them to WhatsApp for approval;
//   - services/whatsappNotify.js sends them by key (vars by name → {{1}}, {{2}}…);
//   - GET /api/superadmin/whatsapp/catalog shows their setup/approval status.
//
// Each approved template's Content SID (HX…) goes in the env var named here.
// Templates marked `existing: true` are already called by older code with
// exactly these variables, in this order. Don't reorder their vars.
//
// WhatsApp rules followed in every body:
//   - never starts or ends with a variable, never two variables side by side;
//   - variables carry data only (no newlines; the sender strips them);
//   - button URLs are fixed at approval: only the END of a URL can be a variable;
//   - images (cards): JPG/PNG, under 5 MB, served over HTTPS from the media
//     base URL; only the path after it is a variable.
//   - UTILITY = about something the person did (booking, passport, payout).
//     MARKETING = offers/news; recipients must have opted in, and they can
//     reply STOP (handled by POST /api/whatsapp/inbound).

export const AUDIENCES = ['client', 'agent', 'admin'];

const STOP_LINE = 'Reply STOP to stop offers';

/**
 * @typedef {Object} TemplateDef
 * @property {string} key           code name; also the Twilio friendly_name
 * @property {'client'|'agent'|'admin'} audience
 * @property {'UTILITY'|'MARKETING'} category
 * @property {string} envVar        where the HX… Content SID goes
 * @property {string[]} vars        variable names, in {{1}}, {{2}}… order
 * @property {Object} samples       sample value per var (WhatsApp reviews these)
 * @property {string} description   when it is sent
 * @property {string} usedBy        code that sends it
 * @property {boolean} [existing]   already referenced by older code
 * @property {(ctx:{site:string, media:string}) => Object} types  Twilio Content `types`
 */

/** @type {TemplateDef[]} */
export const TEMPLATES = [
  // ════════════════════════════ CLIENTS (pilgrims) ════════════════════════════
  {
    key: 'booking_confirmed', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_BOOKING_CONFIRMED',
    vars: ['name', 'package', 'reference', 'amount', 'link'],
    samples: { name: 'Amina', package: '10 Days Ramadan Umrah', reference: 'UM-2481', amount: 'KES 245,000', link: 'https://www.umrahmarket.net/client/dashboard' },
    description: 'Payment received and booking confirmed.',
    usedBy: 'services/bookingReceipt.service.js (after the receipt email)',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, your booking for {{2}} is confirmed. Reference: {{3}}. Amount paid: {{4}}. Your receipt and trip details are here: {{5}} . Jazakum Allahu khairan, UmrahMarket.',
      },
    }),
  },
  {
    key: 'booking_passport_reminder', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_BOOKING_PASSPORT_REMINDER',
    vars: ['name', 'package', 'missing'],
    samples: { name: 'Amina', package: '10 Days Ramadan Umrah', missing: '2 passports' },
    description: 'Paid booking still missing traveller passports (2 days after booking, then every 3 days, at most 3).',
    usedBy: 'cron/verificationReminderJob.js (daily, automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, your booking for {{2}} still needs {{3}}. Please upload them soon so your agent can start the visa process.',
        actions: [{ type: 'URL', title: 'Upload passports', url: `${site}/client/dashboard` }],
      },
    }),
  },
  {
    key: 'passport_failed', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_PASSPORT_FAILED',
    vars: ['name', 'traveler', 'reason'],
    samples: { name: 'Amina', traveler: 'Yusuf Omar', reason: 'The photo was not clear enough to read the passport.' },
    description: 'Automatic passport check failed (expired, unreadable or details did not match).',
    usedBy: 'services/passportReview.service.js → notifyAfterAutoCheck',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, the passport check for {{2}} did not pass. Reason: {{3}} Please upload a clear photo of a valid passport from your dashboard.',
        actions: [{ type: 'URL', title: 'Upload passport', url: `${site}/client/dashboard` }],
      },
    }),
  },
  {
    key: 'passport_approved', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_PASSPORT_APPROVED',
    vars: ['name', 'traveler', 'package'],
    samples: { name: 'Amina', traveler: 'Yusuf Omar', package: '10 Days Ramadan Umrah' },
    description: 'Passport passed both checks and was shared with the agent.',
    usedBy: 'services/passportReview.service.js → approvePassport',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, good news: the passport for {{2}} passed all our checks and has been shared with your agent for {{3}}. No further action is needed.',
        actions: [{ type: 'URL', title: 'View my booking', url: `${site}/client/dashboard` }],
      },
    }),
  },
  {
    key: 'passport_rejected', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_PASSPORT_REJECTED',
    vars: ['name', 'traveler', 'reason'],
    samples: { name: 'Amina', traveler: 'Yusuf Omar', reason: 'The photo is blurred and the passport number cannot be read.' },
    description: 'A superadmin rejected the passport; the pilgrim must upload again.',
    usedBy: 'services/passportReview.service.js → rejectPassport',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, our team could not approve the passport for {{2}}. Reason: {{3}} Please upload a new, clear photo so we can share it with your agent.',
        actions: [{ type: 'URL', title: 'Upload again', url: `${site}/client/dashboard` }],
      },
    }),
  },
  {
    key: 'deposit_plan_received', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_DEPOSIT_RECEIVED',
    vars: ['name', 'amount', 'package', 'paid_so_far', 'balance', 'deadline'],
    samples: { name: 'Amina', amount: 'KES 20,000', package: '10 Days Ramadan Umrah', paid_so_far: 'KES 120,000', balance: 'KES 125,000', deadline: '15 Feb 2027' },
    description: 'Pay-in-bits deposit received.',
    usedBy: 'services/depositPlanNotify.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, we received your payment of {{2}} for {{3}}. Paid so far: {{4}}. Balance: {{5}}, due by {{6}}. Jazakum Allahu khairan.',
      },
    }),
  },
  {
    key: 'deposit_plan_reminder', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_DEPOSIT_REMINDER',
    vars: ['name', 'package', 'balance', 'deadline', 'link'],
    samples: { name: 'Amina', package: '10 Days Ramadan Umrah', balance: 'KES 125,000', deadline: '15 Feb 2027', link: 'https://www.umrahmarket.net/client/dashboard' },
    description: 'Reminder that a pay-in-bits balance is due.',
    usedBy: 'services/depositPlanNotify.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, a reminder about your plan for {{2}}: the balance of {{3}} is due by {{4}}. Pay here: {{5}} . Thank you.',
      },
    }),
  },
  {
    key: 'deposit_plan_completed', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_DEPOSIT_COMPLETED',
    vars: ['name', 'package', 'link'],
    samples: { name: 'Amina', package: '10 Days Ramadan Umrah', link: 'https://www.umrahmarket.net/client/dashboard' },
    description: 'Pay-in-bits plan fully paid; booking confirmed.',
    usedBy: 'services/depositPlanNotify.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Alhamdulillah {{1}}, your payment plan for {{2}} is fully paid and your booking is confirmed. See your booking: {{3}} . May Allah accept your Umrah.',
      },
    }),
  },
  {
    key: 'savings_deposit_received', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_SAVINGS_DEPOSIT',
    vars: ['name', 'amount', 'receipt', 'balance', 'encouragement'],
    samples: { name: 'Amina', amount: 'KES 3,000', receipt: 'LMM-8F21A', balance: 'KES 48,000', encouragement: 'Every step counts. "The most beloved deeds to Allah are the consistent ones, even if small." (Bukhari)' },
    description: 'Lipa Mdogo Mdogo savings deposit received.',
    usedBy: 'services/savings.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, we received your Lipa Mdogo Mdogo saving of {{2}} (receipt {{3}}). Your Umrah savings now stand at {{4}}. {{5}} UmrahMarket.',
      },
    }),
  },
  {
    key: 'savings_passport_reminder', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_SAVINGS_PASSPORT_REMINDER',
    vars: ['name', 'link'],
    samples: { name: 'Amina', link: 'https://www.umrahmarket.net/lipa-mdogo-mdogo' },
    description: 'Saver has no passport on file yet.',
    usedBy: 'services/savings.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, to be ready for Umrah please add your passport to your savings account: {{2}} . A valid passport is needed before you can book.',
      },
    }),
  },
  {
    key: 'savings_goal_reached', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_SAVINGS_GOAL_REACHED',
    vars: ['name', 'balance', 'link'],
    samples: { name: 'Amina', balance: 'KES 250,000', link: 'https://www.umrahmarket.net/lipa-mdogo-mdogo' },
    description: 'Savings reached the Umrah goal.',
    usedBy: 'services/savings.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Alhamdulillah {{1}}! Your Umrah savings have reached {{2}}, enough for your goal. Choose your package and agent here: {{3}} . Bismillah, may Allah make it easy.',
      },
    }),
  },
  {
    key: 'savings_redeemed', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_SAVINGS_REDEEMED',
    vars: ['name', 'package', 'agent', 'amount', 'surplus'],
    samples: { name: 'Amina', package: '10 Days Ramadan Umrah', agent: 'Al Noor Travel', amount: 'KES 245,000', surplus: 'KES 5,000 remains in your savings.' },
    description: 'Savings used to book a package.',
    usedBy: 'services/savings.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, your savings paid for {{2}} with {{3}}. Amount used: {{4}}. {{5}} May Allah make your journey easy.',
      },
    }),
  },
  {
    key: 'custom_request_reply', audience: 'client', category: 'UTILITY', existing: true,
    envVar: 'TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID',
    vars: ['reference', 'summary'],
    samples: { reference: 'CR-1042', summary: 'Al Noor Travel sent an offer from $1,850 per adult. Log in to review and accept.' },
    description: 'An agent replied to a custom package request.',
    usedBy: 'controllers/inquiries.controller.js',
    types: () => ({
      'twilio/text': {
        body: 'Update on your custom Umrah request {{1}}: {{2}} Thank you for using UmrahMarket.',
      },
    }),
  },

  {
    key: 'client_custom_offer', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_CLIENT_CUSTOM_OFFER',
    vars: ['name', 'reference', 'agent', 'offer', 'request_path'],
    samples: { name: 'Amina', reference: 'A1B2C3', agent: 'Al Noor Travel', offer: '10 Days Umrah, $1,850 per adult', request_path: 'client/dashboard?tab=custom&request=a1b2c3' },
    description: 'An agent sent or updated an offer on the pilgrim\'s custom request, with a button that opens it. Replaces custom_request_reply for offers once live.',
    usedBy: 'services/customOfferNotify.service.js (automatic) and Superadmin → Custom Requests → Send to client again',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, there is a new offer on your custom Umrah request #{{2}}.\n\nAgent: {{3}}\nOffer: {{4}}\n\nOpen it to see the full package and accept it.',
        actions: [{ type: 'URL', title: 'View offer', url: `${site}/{{5}}` }],
      },
    }),
  },

  // ── Umrah waiting list ──────────────────────────────────────────────────────
  {
    key: 'waitlist_passport_received', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_WAITLIST_PASSPORT_RECEIVED',
    vars: ['name', 'traveler'],
    samples: { name: 'Amina', traveler: 'Amina Ali' },
    description: 'A pilgrim on the Umrah waiting list saved a passport: we have it, and will message them when Umrah reopens.',
    usedBy: 'services/umrahWaitlistNotify.service.js',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, we have received the passport for {{2}} and you are on the UmrahMarket waiting list. We will message you when Umrah reopens. This is not a booking and nothing has been charged.',
        actions: [{ type: 'URL', title: 'View my details', url: `${site}/client/dashboard?tab=waitlist` }],
      },
    }),
  },
  {
    key: 'waitlist_activate', audience: 'client', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_WAITLIST_ACTIVATE',
    vars: ['name', 'traveler', 'token'],
    secretVars: ['token'], // signs people in: kept out of the message log
    samples: { name: 'Amina', traveler: 'Amina Ali', token: 'sample' },
    description: 'Same as "passport received", for a new account: the button activates the account, signs in and opens the waiting list. Used instead of it once approved.',
    usedBy: 'services/umrahWaitlistNotify.service.js',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, we have received the passport for {{2}} and you are on the UmrahMarket waiting list. Open your account to see your details and your progress. This is not a booking and nothing has been charged.',
        actions: [{ type: 'URL', title: 'Open my account', url: `${site}/umrah-waitlist/open/{{3}}` }],
      },
    }),
  },
  {
    key: 'waitlist_umrah_open', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_WAITLIST_UMRAH_OPEN',
    vars: ['name', 'offers'],
    samples: { name: 'Amina', offers: '3 packages within your budget, from $1,450 per adult' },
    description: 'Umrah has reopened: tells people on the waiting list, with packages for their budget.',
    usedBy: 'Superadmin → Umrah Waiting List → Umrah has reopened',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, good news: Umrah is open again. You asked us to tell you, and we have {{2}}. Open your dashboard to see them and book. Reply STOP to stop offers',
        actions: [{ type: 'URL', title: 'See my packages', url: `${site}/client/dashboard?tab=waitlist` }],
      },
    }),
  },

  {
    key: 'waitlist_open_link', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_WAITLIST_OPEN_LINK',
    vars: ['name', 'offers', 'token'],
    secretVars: ['token'], // signs people in: kept out of the message log
    samples: { name: 'Amina', offers: '3 packages within your budget, from $1,450 per adult', token: 'sample' },
    description: 'Same as "Umrah has reopened", for people who never activated their account or have no password: the button activates the account, signs in and shows their packages. Used instead of it once approved.',
    usedBy: 'Superadmin → Umrah Waiting List → Umrah has reopened',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, good news: Umrah is open again. You asked us to tell you, and we have {{2}}. Open your account to see them and book. Reply STOP to stop offers',
        actions: [{ type: 'URL', title: 'See my packages', url: `${site}/umrah-waitlist/open/{{3}}` }],
      },
    }),
  },

  // ── Client marketing (image cards) ──────────────────────────────────────────
  {
    key: 'promo_new_package', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_PROMO_NEW_PACKAGE',
    vars: ['image_path', 'name', 'package', 'price', 'package_path'],
    samples: { image_path: 'whatsapp/sample-package.jpg', name: 'Amina', package: '14 Days Umrah with Madinah Ziyarah', price: 'KES 235,000', package_path: 'package/sample' },
    description: 'Announce a new package (image of the package + "View package" button).',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}! New on UmrahMarket: {{3}}, from {{4}} per person with a verified, licensed agent. Seats for this departure are limited.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'View package', url: `${site}/{{5}}` }],
      },
    }),
  },
  {
    key: 'promo_seasonal_offer', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_PROMO_SEASONAL_OFFER',
    vars: ['image_path', 'name', 'offer', 'offer_path'],
    samples: { image_path: 'whatsapp/sample-ramadan.jpg', name: 'Amina', offer: 'Ramadan Umrah packages are now open, with early-booking prices until 31 January.', offer_path: 'umrah-packages-kenya' },
    description: 'Seasonal campaign (Ramadan, December holidays, Hajj season).',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, {{3}} Book with licensed agents and pay by M-Pesa, card or in instalments.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'See offers', url: `${site}/{{4}}` }],
      },
    }),
  },
  {
    key: 'promo_lipa_mdogo', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_PROMO_LIPA_MDOGO',
    vars: ['image_path', 'name', 'weekly_amount'],
    samples: { image_path: 'whatsapp/sample-lipa-mdogo.jpg', name: 'Amina', weekly_amount: 'KES 3,000' },
    description: 'Invite pilgrims to start Lipa Mdogo Mdogo savings.',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, start saving for Umrah from as little as {{3}} a week with Lipa Mdogo Mdogo. Save by M-Pesa or card and choose your package when you are ready.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'Start saving', url: `${site}/lipa-mdogo-mdogo` }],
      },
    }),
  },
  {
    key: 'promo_finish_booking', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_PROMO_FINISH_BOOKING',
    vars: ['image_path', 'name', 'package', 'package_path'],
    samples: { image_path: 'whatsapp/sample-package.jpg', name: 'Amina', package: '10 Days Ramadan Umrah', package_path: 'package/sample' },
    description: 'Started a booking but did not pay (send within a few days).',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, your booking for {{3}} is still waiting. Seats are limited, so finish your booking to secure your place. You can pay in instalments.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'Finish booking', url: `${site}/{{4}}` }],
      },
    }),
  },
  {
    key: 'promo_guide_article', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_PROMO_GUIDE_ARTICLE',
    vars: ['image_path', 'name', 'title', 'article_path'],
    samples: { image_path: 'whatsapp/sample-guide.jpg', name: 'Amina', title: '7 things to pack for Umrah in winter', article_path: 'blog/sample' },
    description: 'New blog post or guide.',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, new on the UmrahMarket blog: {{3}}. A short, practical read for pilgrims preparing for Umrah.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'Read now', url: `${site}/{{4}}` }],
      },
    }),
  },

  // Umrah season (Saudi Arabia pauses Umrah visas around Hajj and reopens after).
  {
    key: 'umrah_reopened', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_UMRAH_REOPENED',
    vars: ['image_path', 'name', 'reopen_date', 'offer_path'],
    samples: { image_path: 'whatsapp/sample-umrah-open.jpg', name: 'Amina', reopen_date: 'on 15 June', offer_path: 'umrah-packages-kenya' },
    description: 'Umrah visas reopen after the Hajj pause (send before, with a date, or on the day with "today").',
    usedBy: 'Superadmin → WhatsApp → Broadcast / campaign (when the Umrah pause ends)',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, Umrah visas reopen {{3}}. Compare packages from licensed agents now and book early for the best hotels and prices.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'See Umrah packages', url: `${site}/{{4}}` }],
      },
    }),
  },
  {
    key: 'umrah_closing_soon', audience: 'client', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_UMRAH_CLOSING_SOON',
    vars: ['name', 'last_date'],
    samples: { name: 'Amina', last_date: '20 April' },
    description: 'Umrah visas are about to pause for the Hajj season: book and travel before the last date.',
    usedBy: 'Superadmin → WhatsApp → Broadcast / campaign (a few weeks before the Umrah pause)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, Umrah visas pause for the Hajj season after {{2}}. If you hope to perform Umrah before then, book your package now while seats are still available. Reply STOP to stop offers',
        actions: [{ type: 'URL', title: 'Book Umrah', url: `${site}/umrah-packages-kenya` }],
      },
    }),
  },

  // ═══════════════════════════════ AGENTS ═══════════════════════════════════
  {
    key: 'agent_welcome', audience: 'agent', category: 'UTILITY', existing: true,
    envVar: 'TWILIO_TEMPLATE_WELCOME_SID',
    vars: ['name'],
    samples: { name: 'Hassan' },
    description: 'Agent signed up: upload verification documents.',
    usedBy: 'services/agentVerification.service.js',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, welcome to UmrahMarket. To start listing packages, please upload your Certificate of Incorporation, Tourism Licence and KRA PIN in your agent dashboard.',
        actions: [{ type: 'URL', title: 'Upload documents', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_documents_reminder', audience: 'agent', category: 'UTILITY', existing: true,
    envVar: 'TWILIO_TEMPLATE_REMINDER_SID',
    vars: ['name'],
    samples: { name: 'Hassan' },
    description: 'Agent has not uploaded verification documents yet.',
    usedBy: 'services/agentVerification.service.js',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, we have not received your verification documents yet. Upload them to activate your UmrahMarket agent account and start receiving bookings.',
        actions: [{ type: 'URL', title: 'Upload documents', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_new_booking', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_NEW_BOOKING',
    vars: ['name', 'client', 'package', 'travelers', 'amount'],
    samples: { name: 'Hassan', client: 'Amina Yusuf', package: '10 Days Ramadan Umrah', travelers: '2', amount: 'KES 490,000' },
    description: 'A pilgrim paid for one of the agent\'s packages.',
    usedBy: 'services/bookingReceipt.service.js (after the agent email)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, new booking: {{2}} booked {{3}} for {{4}} traveller(s). Amount paid: {{5}}. Passports appear in your dashboard once UmrahMarket has verified them.',
        actions: [{ type: 'URL', title: 'Open dashboard', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_passport_ready', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PASSPORT_READY',
    vars: ['name', 'traveler', 'package'],
    samples: { name: 'Hassan', traveler: 'Yusuf Omar', package: '10 Days Ramadan Umrah' },
    description: 'A verified passport was released to the agent.',
    usedBy: 'services/passportReview.service.js → approvePassport',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, the passport for {{2}} on {{3}} has passed UmrahMarket\'s checks. You can now view it next to the pilgrim in your dashboard.',
        actions: [{ type: 'URL', title: 'View passport', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_payout_details_approved', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PAYOUT_APPROVED',
    vars: ['name', 'method'],
    samples: { name: 'Hassan', method: 'Bank account' },
    description: 'Superadmin approved the agent\'s payout details.',
    usedBy: 'routes/agentPayoutDetails.routes.js → approve',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, your payout details ({{2}}) have been approved. Payments for your bookings will now be sent to them automatically.',
        actions: [{ type: 'URL', title: 'Open dashboard', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_payout_details_rejected', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PAYOUT_REJECTED',
    vars: ['name', 'method', 'reason'],
    samples: { name: 'Hassan', method: 'Bank account', reason: 'The account name does not match your company name.' },
    description: 'Superadmin rejected the agent\'s payout details.',
    usedBy: 'routes/agentPayoutDetails.routes.js → reject',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, we could not approve your payout details ({{2}}). Reason: {{3}} Please update them in your dashboard so we can pay you.',
        actions: [{ type: 'URL', title: 'Update details', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_package_suspended', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PACKAGE_SUSPENDED',
    vars: ['name', 'package', 'reason'],
    samples: { name: 'Hassan', package: '10 Days Ramadan Umrah', reason: 'The hotel distance does not match the hotel listed.' },
    description: 'Superadmin suspended a package or asked for more changes.',
    usedBy: 'routes/superadmin_routes.js → suspend / request-changes',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, your package {{2}} has been paused on UmrahMarket. Reason: {{3}} Please edit the package; we will review it and make it live again.',
        actions: [{ type: 'URL', title: 'Edit package', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_deposit_plan', audience: 'agent', category: 'UTILITY', existing: true,
    envVar: 'WHATSAPP_TEMPLATE_AGENT_DEPOSIT_PLAN',
    vars: ['name', 'summary', 'link'],
    samples: { name: 'Hassan', summary: 'Amina Yusuf paid KES 20,000 towards 10 Days Ramadan Umrah. You will receive KES 18,800.', link: 'https://www.umrahmarket.net/agent/dashboard' },
    description: 'Pay-in-bits activity on the agent\'s package.',
    usedBy: 'services/depositPlanNotify.service.js',
    types: () => ({
      'twilio/text': {
        body: 'Assalamu alaikum {{1}}, payment plan update: {{2}} Details: {{3}} . UmrahMarket.',
      },
    }),
  },
  {
    key: 'agent_package_reminder', audience: 'agent', category: 'MARKETING', existing: true,
    envVar: 'TWILIO_TEMPLATE_AGENT_PACKAGE_REMINDER_SID',
    vars: ['name'],
    samples: { name: 'Hassan' },
    description: 'Agent has no live packages yet.',
    usedBy: 'services/agentPackageReminder.service.js (Superadmin → WhatsApp)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, pilgrims are searching for Umrah packages on UmrahMarket every day. Add your packages now so they can find and book you. Reply STOP to stop these reminders.',
        actions: [{ type: 'URL', title: 'Add a package', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_feature_update', audience: 'agent', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_FEATURE_UPDATE',
    vars: ['image_path', 'name', 'update'],
    samples: { image_path: 'whatsapp/sample-agent-update.jpg', name: 'Hassan', update: 'pilgrims can now pay for your packages in instalments, and you are paid as each instalment arrives.' },
    description: 'Product news for agents.',
    usedBy: 'Superadmin → WhatsApp → Broadcast',
    types: ({ site, media }) => ({
      'twilio/card': {
        title: 'Assalamu alaikum {{2}}, new on UmrahMarket for agents: {{3}} Log in to try it today.',
        subtitle: STOP_LINE,
        media: [`${media}/{{1}}`],
        actions: [{ type: 'URL', title: 'Open dashboard', url: `${site}/agent/dashboard` }],
      },
    }),
  },

  // ── Agent documents (automatic) ──
  {
    key: 'agent_document_rejected', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_DOCUMENT_REJECTED',
    vars: ['name', 'document', 'reason'],
    samples: { name: 'Hassan', document: 'Tourism Licence', reason: 'The licence on the photo has expired.' },
    description: 'Superadmin rejected one of the agent\'s verification documents (wrong, unclear or expired).',
    usedBy: 'routes/superadmin_routes.js → documents verify / verify-item (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, your {{2}} could not be approved. Reason: {{3}} Please upload a correct copy in your agent dashboard so we can verify your agency.',
        actions: [{ type: 'URL', title: 'Upload documents', url: `${site}/agent/dashboard?tab=documents` }],
      },
    }),
  },
  {
    key: 'agent_documents_fix_reminder', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_DOCUMENTS_FIX_REMINDER',
    vars: ['name', 'documents'],
    samples: { name: 'Hassan', documents: 'Tourism Licence, KRA PIN certificate' },
    description: 'Rejected documents not replaced yet: reminder every 3 days, at most 3 times.',
    usedBy: 'cron/verificationReminderJob.js (automatic, ENABLE_VERIFICATION_REMINDERS=true)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, we are still waiting for corrected copies of: {{2}}. Your packages cannot go live until your agency is verified, so please upload them in your agent dashboard.',
        actions: [{ type: 'URL', title: 'Upload documents', url: `${site}/agent/dashboard?tab=documents` }],
      },
    }),
  },
  {
    key: 'agent_verified', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_VERIFIED',
    vars: ['name'],
    samples: { name: 'Hassan' },
    description: 'All required documents approved: the agency is verified and can publish packages.',
    usedBy: 'routes/superadmin_routes.js → documents verify / verify-item (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, congratulations: your agency is now verified on UmrahMarket. You can publish packages now: add them one by one, or upload many at once with batch upload.',
        actions: [{ type: 'URL', title: 'Add packages', url: `${site}/agent/dashboard?tab=packages&batch=1` }],
      },
    }),
  },
  // ── Agent season / packages (sent by superadmin) ──
  {
    key: 'agent_umrah_reopened', audience: 'agent', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_UMRAH_REOPENED',
    vars: ['name', 'reopen_date'],
    samples: { name: 'Hassan', reopen_date: 'on 15 June' },
    description: 'Umrah visas reopen after the Hajj pause: agents should upload new-season packages.',
    usedBy: 'Superadmin → WhatsApp → Broadcast / campaign (when the Umrah pause ends)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, Umrah visas reopen {{2}} and pilgrims start booking right away. Upload your new Umrah packages now; with batch upload you can add them all at once. Reply STOP to stop these updates',
        actions: [{ type: 'URL', title: 'Batch upload', url: `${site}/agent/dashboard?tab=packages&batch=1` }],
      },
    }),
  },
  {
    key: 'agent_season_packages', audience: 'agent', category: 'MARKETING',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_SEASON_PACKAGES',
    vars: ['name', 'season'],
    samples: { name: 'Hassan', season: 'Ramadan 2027' },
    description: 'Ask agents to upload packages for a season (Ramadan, December holidays, Hajj).',
    usedBy: 'Superadmin → WhatsApp → Broadcast / campaign',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, pilgrims are already searching for {{2}} packages on UmrahMarket. Add yours today; batch upload lets you add all of them at once from one form. Reply STOP to stop these updates',
        actions: [{ type: 'URL', title: 'Batch upload', url: `${site}/agent/dashboard?tab=packages&batch=1` }],
      },
    }),
  },
  // ── Agent payouts, requests, packages (automatic) ──
  {
    key: 'agent_bank_details_request', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_BANK_DETAILS_REQUEST',
    vars: ['name'],
    samples: { name: 'Hassan' },
    description: 'Verified agency has no bank account on file (or it was rejected): ask them to add one so they can be paid.',
    usedBy: 'cron/verificationReminderJob.js (daily: 1 day after verification, then every 3 days, at most 3) · also Broadcast',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, please add your bank account details on UmrahMarket so we can pay you for your bookings. It takes two minutes: open your dashboard and the form appears.',
        actions: [{ type: 'URL', title: 'Add bank details', url: `${site}/agent/dashboard` }],
      },
    }),
  },
  {
    key: 'agent_payout_sent', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PAYOUT_SENT',
    vars: ['name', 'amount', 'package', 'client'],
    samples: { name: 'Hassan', amount: 'KES 230,300', package: '10 Days Ramadan Umrah', client: 'Amina Yusuf' },
    description: 'Superadmin marked a booking payment as disbursed to the agent.',
    usedBy: 'Superadmin → Accounting → Disburse (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, UmrahMarket has sent your payout of {{2}} for {{3}} (client: {{4}}). It may take up to one working day to reach your account.',
        actions: [{ type: 'URL', title: 'View accounting', url: `${site}/agent/dashboard?tab=accounting` }],
      },
    }),
  },
  {
    key: 'agent_new_request', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_NEW_REQUEST',
    vars: ['name', 'summary'],
    samples: { name: 'Hassan', summary: '4 adults, March 2027, 14 nights, 5-star hotels' },
    description: 'A pilgrim sent a custom package request to the agent.',
    usedBy: 'controllers/inquiries.controller.js → createRequest / guest request (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, a pilgrim is asking for a custom Umrah package: {{2}}. Send your offer from your dashboard; the first good offers usually win.',
        actions: [{ type: 'URL', title: 'View request', url: `${site}/agent/dashboard?tab=custom` }],
      },
    }),
  },
  {
    key: 'agent_custom_request', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST',
    vars: ['name', 'reference', 'summary', 'request_path'],
    samples: { name: 'Hassan', reference: 'A1B2C3', summary: '4 adults, March 2027, 14 nights, 5-star hotels, budget USD 2,000 per person', request_path: 'agent/dashboard?tab=custom&request=A1B2C3' },
    description: 'A pilgrim sent a custom package request: reference, what they want, and a button that logs the agent in and opens that request to reply or attach a package. Replaces agent_new_request once live.',
    usedBy: 'services/whatsappAutoNotify.service.js → notifyNewCustomRequest (automatic) and Superadmin → Custom Requests → Send WhatsApp',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: '📩 New custom Umrah request #{{2}}\n\nAssalamu alaikum {{1}}, a pilgrim on UmrahMarket is asking for a custom package: {{3}}.\n\nLog in to reply, send your price or attach one of your packages. The pilgrim sees your offer straight away.',
        actions: [{ type: 'URL', title: 'Reply or attach package', url: `${site}/{{4}}` }],
      },
    }),
  },
  {
    key: 'agent_offer_accepted', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_OFFER_ACCEPTED',
    vars: ['name', 'reference'],
    samples: { name: 'Hassan', reference: 'A1B2C3' },
    description: 'The pilgrim accepted the agent\'s offer on a custom request.',
    usedBy: 'controllers/inquiries.controller.js → decideOffer (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, good news: the pilgrim accepted your offer for custom request {{2}}. Please contact them soon to confirm the details.',
        actions: [{ type: 'URL', title: 'Open request', url: `${site}/agent/dashboard?tab=custom` }],
      },
    }),
  },
  {
    key: 'agent_package_restored', audience: 'agent', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_AGENT_PACKAGE_RESTORED',
    vars: ['name', 'package'],
    samples: { name: 'Hassan', package: '10 Days Ramadan Umrah' },
    description: 'Superadmin lifted a package suspension: the package is visible again.',
    usedBy: 'services/packageSuspension.service.js → liftSuspension (automatic)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, thank you for the changes. Your package {{2}} has been reviewed and is visible to pilgrims again.',
        actions: [{ type: 'URL', title: 'View packages', url: `${site}/agent/dashboard?tab=packages` }],
      },
    }),
  },

  // ═══════════════════════════════ ADMINS ═══════════════════════════════════
  {
    key: 'task_assigned', audience: 'admin', category: 'UTILITY', existing: true,
    envVar: 'TWILIO_TEMPLATE_TASK_ASSIGNED_SID',
    vars: ['name', 'task'],
    samples: { name: 'Fatma', task: 'Call new agents who have not uploaded documents' },
    description: 'A task was assigned to a team member.',
    usedBy: 'services/agentVerification.service.js (tasks)',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'Assalamu alaikum {{1}}, a new task has been assigned to you: {{2}}. Open the dashboard to see the details and deadline.',
        actions: [{ type: 'URL', title: 'Open tasks', url: `${site}/superadmin/dashboard` }],
      },
    }),
  },
  {
    key: 'admin_passport_review', audience: 'admin', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_ADMIN_PASSPORT_REVIEW',
    vars: ['traveler', 'package', 'status'],
    samples: { traveler: 'Yusuf Omar', package: '10 Days Ramadan Umrah', status: 'passed the automatic check and is waiting for approval' },
    description: 'A passport needs a superadmin (waiting for approval, or failed).',
    usedBy: 'services/passportReview.service.js → notifyAfterAutoCheck',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'UmrahMarket admin alert: the passport for {{1}} ({{2}}) {{3}}. The agent will not receive it until it is approved.',
        actions: [{ type: 'URL', title: 'Review passports', url: `${site}/superadmin/dashboard` }],
      },
    }),
  },
  {
    key: 'admin_action_required', audience: 'admin', category: 'UTILITY',
    envVar: 'WHATSAPP_TEMPLATE_ADMIN_ACTION_REQUIRED',
    vars: ['item', 'details'],
    samples: { item: 'New bank details', details: 'Al Noor Travel submitted bank details for approval.' },
    description: 'Anything else waiting for a superadmin (agent documents, bank details, payouts in review).',
    usedBy: 'services/whatsappNotify.js → notifyAdmins',
    types: ({ site }) => ({
      'twilio/call-to-action': {
        body: 'UmrahMarket admin alert: {{1}} needs your attention. {{2}} Please review it in the superadmin dashboard.',
        actions: [{ type: 'URL', title: 'Open dashboard', url: `${site}/superadmin/dashboard` }],
      },
    }),
  },
];

export const TEMPLATE_BY_KEY = new Map(TEMPLATES.map((t) => [t.key, t]));

export const usesMedia = (t) => JSON.stringify(t.types({ site: 'x', media: 'MEDIA' })).includes('MEDIA');

/** Build the Twilio Content API create body for one template. */
export function contentCreateBody(t, { site, media }) {
  const variables = Object.fromEntries(t.vars.map((v, i) => [String(i + 1), String(t.samples[v] ?? v)]));
  return { friendly_name: t.key, language: 'en', variables, types: t.types({ site, media }) };
}

/** Basic WhatsApp-rule checks, run by the tests and the setup script. */
export function lintTemplate(t) {
  const problems = [];
  const json = t.types({ site: 'https://www.umrahmarket.net', media: 'https://media.example.com' });
  const [type, def] = Object.entries(json)[0];
  const body = def.body || def.title || '';
  const used = new Set([...JSON.stringify(json).matchAll(/\{\{(\d+)\}\}/g)].map((m) => Number(m[1])));
  for (let i = 1; i <= t.vars.length; i++) if (!used.has(i)) problems.push(`{{${i}}} (${t.vars[i - 1]}) is never used`);
  for (const n of used) if (n > t.vars.length) problems.push(`{{${n}}} has no variable name`);
  if (/^\s*\{\{\d+\}\}/.test(body)) problems.push('body starts with a variable');
  if (/\{\{\d+\}\}\s*[.!?]?\s*$/.test(body)) problems.push('body ends with a variable');
  if (/\}\}\s*\{\{/.test(body)) problems.push('two variables side by side');
  if (body.length > 1024) problems.push('body over 1024 characters');
  if (def.subtitle && def.subtitle.length > 60) problems.push('footer over 60 characters');
  for (const a of def.actions || []) {
    if (a.type === 'URL' && /\{\{\d+\}\}(?!$)/.test(a.url)) problems.push(`button "${a.title}": a variable may only end the URL`);
    if (a.title.length > 25) problems.push(`button "${a.title}" over 25 characters`);
  }
  for (const m of def.media || []) if (/\{\{\d+\}\}(?!$)/.test(m)) problems.push('media: a variable may only end the URL');
  for (const v of t.vars) if (!(v in t.samples)) problems.push(`no sample for ${v}`);
  if (!['twilio/text', 'twilio/call-to-action', 'twilio/card', 'twilio/media'].includes(type)) problems.push(`unknown type ${type}`);
  if (t.category === 'MARKETING' && !JSON.stringify(json).includes('STOP')) problems.push('marketing template without an opt-out line');
  return problems;
}

/**
 * Templates built in Superadmin → WhatsApp → Template builder are kept in the
 * database and added here at runtime (marked custom: true). TEMPLATES and
 * TEMPLATE_BY_KEY are updated in place so every importer sees them.
 * @param {TemplateDef[]} defs
 */
export function registerCustomTemplates(defs) {
  for (let i = TEMPLATES.length - 1; i >= 0; i--) {
    if (TEMPLATES[i].custom) { TEMPLATE_BY_KEY.delete(TEMPLATES[i].key); TEMPLATES.splice(i, 1); }
  }
  for (const d of defs) {
    if (TEMPLATE_BY_KEY.has(d.key)) continue; // never shadow a built-in
    TEMPLATES.push(d);
    TEMPLATE_BY_KEY.set(d.key, d);
  }
}
