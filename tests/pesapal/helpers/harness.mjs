// Shared, hermetic harness for the PesaPal regression suite.
//
// Must be imported (statically) BEFORE any application module is loaded:
// it pins env vars and registers module mocks so that
//   • no HTTP request can leave the process (axios + fetch are replaced),
//   • no database is touched (config/supabase.js → in-memory fake),
//   • no email / WhatsApp / message is sent (spies instead),
//   • the real .env is never loaded (config modules are mocked, dotenv never runs).
//
// Run with:  node --test --experimental-test-module-mocks tests/pesapal/

import { mock } from 'node:test';
import express from 'express';
import { createFakeSupabase } from './fakeSupabase.mjs';

// ── Deterministic, obviously-fake configuration ─────────────────────────────
Object.assign(process.env, {
  NODE_ENV: 'test',
  PESAPAL_ENV: 'sandbox',
  PESAPAL_CONSUMER_KEY: 'test-consumer-key',
  PESAPAL_CONSUMER_SECRET: 'test-consumer-secret',
  PESAPAL_IPN_URL: 'https://test.invalid/api/payments/card/ipn',
  PESAPAL_CALLBACK_URL: 'https://test.invalid/payment/callback',
  MPESA_ENV: 'sandbox',
  KES_PER_USD: '130',
  FX_SELL_MARGIN_PCT: '1.5',
  PACKAGE_EXPIRY_DAYS: '3',
  FRONTEND_URL: 'https://test.invalid',
});
delete process.env.PLATFORM_PROFIT_PERCENTAGE; // exercise the built-in 10% default

// Hard stop on any real network call that slips past the axios mock.
globalThis.fetch = async (url) => { throw new Error(`network disabled in tests (fetch ${url})`); };

const here = (rel) => new URL(rel, import.meta.url).href;
const APP = (p) => here(`../../../${p}`);

// ── Fakes and spies ─────────────────────────────────────────────────────────
export const db = createFakeSupabase();

export const spies = {
  bookingMessages: [],
  receipts: [],
  savingsNotified: [],
  emails: [],          // sendBrandedEmail calls
  emailError: null,    // set to an Error to make sendBrandedEmail fail
  receiptResult: { success: true },
  ocr: null,            // what extractPassport returns
  stored: null,         // what uploadPassportBuffer returns
  deletedPassports: [],
  verifyEmails: [],     // sendVerificationEmail calls
  authCalls: [],        // Supabase admin account calls: [name, args]
};

export const fx = { midRate: 130 };

// Scripted PesaPal API. Tests set `pesapal.status[trackingId] = {...}`.
export const pesapal = {
  calls: [],
  token: 'fake-pesapal-token',
  ipnList: [],
  status: {},
  statusError: null,       // set to an Error to make GetTransactionStatus fail
  statusGate: null,        // set to a Promise to hold GetTransactionStatus (race tests)
  statusHook: null,        // async (trackingId, callNo) => void: per-call control (race tests)
  statusCalls: 0,
  submitResponse: null,    // override SubmitOrderRequest response data
  seq: 0,
  reset() {
    this.calls.length = 0;
    this.ipnList = [];
    this.status = {};
    this.statusError = null;
    this.statusGate = null;
    this.statusHook = null;
    this.statusCalls = 0;
    this.submitResponse = null;
  },
};

// Scripted Paystack API. Tests set `paystack.transactions[reference] = {...}`.
export const paystack = {
  calls: [],
  transactions: {},
  initResponse: null,
  verifyError: null,
  reset() {
    this.calls.length = 0;
    this.transactions = {};
    this.subaccounts = {};
    this.initResponse = null;
    this.verifyError = null;
  },
};
// Scripted Safaricom: STK (via the Mpesaservice mock) and Daraja B2B/B2C (via axios).
export const mpesa = {
  pushes: [], queries: [], queryResult: {}, pushError: null,
  payouts: [], payoutError: null,
  reset() {
    this.pushes.length = 0; this.queries.length = 0; this.queryResult = {}; this.pushError = null;
    this.payouts.length = 0; this.payoutError = null;
  },
};
const DARAJA = /^https:\/\/(sandbox|api)\.safaricom\.co\.ke/;
async function darajaApi(method, url, body) {
  if (method === 'GET' && url.includes('/oauth/v1/generate')) return { data: { access_token: 'daraja-test-token', expires_in: '3599' } };
  if (method === 'POST' && /\/mpesa\/(b2b|b2c)\//.test(url)) {
    mpesa.payouts.push({ url, body });
    if (mpesa.payoutError) throw mpesa.payoutError;
    const n = mpesa.payouts.length;
    return { data: { ResponseCode: '0', ResponseDescription: 'Accept the service request successfully.', ConversationID: `AG_TEST_${n}`, OriginatorConversationID: body.OriginatorConversationID || `OC_TEST_${n}` } };
  }
  throw new Error(`unexpected Daraja ${method} ${url}`);
}

const PAYSTACK = 'https://api.paystack.co';
const ok = (data) => ({ data: { status: true, message: 'ok', data } });

async function paystackApi(method, url, body) {
  paystack.calls.push({ method, url, body });
  const path = url.slice(PAYSTACK.length);
  if (method === 'POST' && path === '/transaction/initialize') {
    const code = `ac_${body.reference.slice(-6)}`;
    return ok(paystack.initResponse ?? { authorization_url: `https://checkout.paystack.com/${code}`, access_code: code, reference: body.reference });
  }
  const v = path.match(/^\/transaction\/verify\/(.+)$/);
  if (method === 'GET' && v) {
    if (paystack.verifyError) throw paystack.verifyError;
    const ref = decodeURIComponent(v[1]);
    return ok(paystack.transactions[ref] ?? { status: 'abandoned', reference: ref });
  }
  if (method === 'POST' && path === '/subaccount') return ok({ subaccount_code: 'ACCT_test_new', ...body });
  const s = path.match(/^\/subaccount\/(.+)$/);
  if (method === 'PUT' && s) return ok({ subaccount_code: decodeURIComponent(s[1]), ...body });
  if (method === 'GET' && s) {
    const sub = paystack.subaccounts?.[decodeURIComponent(s[1])];
    if (!sub) { const e = new Error('Request failed with status code 404'); e.response = { status: 404, data: { status: false, message: 'Subaccount not found' } }; throw e; }
    return ok(sub);
  }
  if (method === 'GET' && path.startsWith('/bank')) return ok([{ name: 'Test Bank Kenya', code: '68', currency: 'KES', type: 'kepss' }]);
  throw new Error(`unexpected Paystack ${method} ${path}`);
}

async function fakeAxios(cfg) {
  const method = String(cfg.method || 'get').toUpperCase();
  if (cfg.url.startsWith(PAYSTACK)) return paystackApi(method, cfg.url, cfg.data);
  if (method === 'GET') return fakeAxios.get(cfg.url, cfg);
  return fakeAxios.post(cfg.url, cfg.data, cfg);
}
Object.assign(fakeAxios, {
  async post(url, body) {
    if (url.startsWith(PAYSTACK)) return paystackApi('POST', url, body);
    if (DARAJA.test(url)) return darajaApi('POST', url, body);
    pesapal.calls.push({ method: 'POST', url, body });
    if (url.endsWith('/api/Auth/RequestToken')) return { data: { token: pesapal.token, status: '200' } };
    if (url.endsWith('/api/URLSetup/RegisterIPN')) return { data: { ipn_id: 'ipn-registered-1', url: body.url } };
    if (url.endsWith('/api/Transactions/SubmitOrderRequest')) {
      const n = ++pesapal.seq;
      return {
        data: pesapal.submitResponse ?? {
          order_tracking_id: `trk-0000-0000-${String(n).padStart(4, '0')}`,
          merchant_reference: body.id,
          redirect_url: `https://cybqa.pesapal.com/iframe?OrderTrackingId=trk-${n}`,
        },
      };
    }
    throw new Error(`unexpected POST in tests: ${url}`);
  },
  async get(url) {
    if (url.startsWith(PAYSTACK)) return paystackApi('GET', url);
    if (DARAJA.test(url)) return darajaApi('GET', url);
    pesapal.calls.push({ method: 'GET', url });
    if (url.endsWith('/api/URLSetup/GetIpnList')) return { data: pesapal.ipnList };
    const m = url.match(/GetTransactionStatus\?orderTrackingId=(.+)$/);
    if (m) {
      const callNo = ++pesapal.statusCalls;
      if (pesapal.statusHook) await pesapal.statusHook(m[1], callNo);
      if (pesapal.statusGate) await pesapal.statusGate;
      if (pesapal.statusError) throw pesapal.statusError;
      return { data: pesapal.status[m[1]] ?? { payment_status_description: 'INVALID' } };
    }
    throw new Error(`unexpected GET in tests: ${url}`);
  },
});
fakeAxios.create = () => fakeAxios;

export function resetAll() {
  db.reset();
  pesapal.reset();
  paystack.reset();
  mpesa.reset();
  spies.bookingMessages.length = 0;
  spies.receipts.length = 0;
  spies.savingsNotified.length = 0;
  spies.emails.length = 0;
  spies.emailError = null;
  spies.ocr = null;
  spies.stored = null;
  spies.deletedPassports.length = 0;
  spies.verifyEmails.length = 0;
  spies.authCalls.length = 0;
  spies.receiptResult = { success: true };
  fx.midRate = 130;
}

// ── Module mocks ─────────────────────────────────────────────────────────────
const noopLogger = { info() {}, warn() {}, error() {}, debug() {}, http() {} };

let accounts = 0;
db.client.auth ??= {};
db.client.auth.admin ??= {
  createUser: async (a) => { spies.authCalls.push(['create', a]); return { data: { user: { id: `new-user-${++accounts}`, email: a.email } }, error: null }; },
  updateUserById: async (id, a) => { spies.authCalls.push(['update', { id, ...a }]); return { data: {}, error: null }; },
  deleteUser: async (id) => { spies.authCalls.push(['delete', { id }]); return { data: {}, error: null }; },
};

mock.module('axios', { defaultExport: fakeAxios });
mock.module(APP('config/supabase.js'), {
  namedExports: {
    supabase: db.client,
    supabaseAdmin: db.client,
    verifySupabaseConnection: async () => true,
    getUserFromToken: async () => null,
    refreshUserSession: async () => null,
    signOutUser: async () => null,
  },
  defaultExport: db.client,
});
mock.module(APP('config/logger.js'), {
  defaultExport: noopLogger,
  namedExports: Object.fromEntries(['logSecurityEvent', 'logAuthAttempt', 'logFileUpload', 'logSuspiciousActivity', 'logRateLimitExceeded', 'logAccountLockout'].map((n) => [n, () => {}])),
});
mock.module(APP('controllers/messagesController.js'), {
  namedExports: {
    createBookingMessage: async (...args) => { spies.bookingMessages.push(args); return { success: true }; },
  },
});
mock.module(APP('services/bookingReceipt.service.js'), {
  namedExports: {
    sendBookingReceiptEmail: async (args) => { spies.receipts.push(args); return spies.receiptResult; },
  },
});

// Real FX maths, fake live rate (the real getUsdKesRate would hit the network).
const realCurrency = await import(`${APP('services/currency.service.js')}?real`);
mock.module(APP('services/currency.service.js'), {
  namedExports: { ...realCurrency, getUsdKesRate: async () => fx.midRate },
});

// Savings controller dependencies (only the PesaPal settle path is exercised).
let stkSequence = 0;
mock.module(APP('services/Mpesaservice.js'), {
  namedExports: {
    stkPush: async (args) => {
      mpesa.pushes.push(args);
      if (mpesa.pushError) throw mpesa.pushError;
      // Unique across tests, like Safaricom's: a checkout still awaiting confirmation
      // in one test must not be mistaken for a new one in the next.
      const n = ++stkSequence;
      return { CheckoutRequestID: `ws_CO_TEST_${n}`, MerchantRequestID: `MR_TEST_${n}`, ResponseCode: '0' };
    },
    stkQuery: async (id) => {
      mpesa.queries.push(id);
      if (!mpesa.queryResult[id]) throw new Error('The transaction is being processed');
      return mpesa.queryResult[id];
    },
    getAccessToken: async () => 'fake',
  },
});
mock.module(APP('lib/passportOcr.js'), { namedExports: { extractPassport: async () => spies.ocr ?? {}, compareWithInput: () => ({}) } });
mock.module(APP('middleware/uploads/PassportUpload.js'), {
  namedExports: {
    uploadPassportBuffer: async () => spies.stored ?? {}, uploadFacePhotoBuffer: async () => ({}),
    deletePassportFilesFor: async () => 0,
    deletePassportKeys: async (keys) => { spies.deletedPassports.push(...keys); },
    parsePassportImage: (_req, _res, next) => next(), validatePassportFile: (_req, _res, next) => next(),
    getPassportSignedUrl: async (key, expiresIn = 300) => `https://signed.test.invalid/${key}?expires=${expiresIn}`,
  },
});
// WhatsApp codes: off unless a test sets spies.codes = { sent: [], right: '123456' }.
mock.module(APP('services/guestVerification.service.js'), {
  namedExports: {
    isGuestVerificationConfigured: () => !!spies.codes, toE164: (p) => p,
    sendGuestWhatsAppOtp: async (to) => { if (spies.codes.fail) return { ok: false }; spies.codes.sent.push(to); return { ok: true }; },
    checkGuestWhatsAppOtp: async (to, code) => ({ ok: true, approved: spies.codes.sent.includes(to) && code === spies.codes.right }),
  },
});
mock.module(APP('services/savings.service.js'), {
  namedExports: {
    SAVINGS: {}, FRONTEND_URL: 'https://test.invalid', EXTRA_SERVICES: [],
    getSavingsQuote: async () => ({}), computeProgress: () => ({}), ensureSavingsAccount: async () => ({ status: 'active' }),
    getPassportOnFile: async () => null, passportStatusView: () => ({}),
    notifyDepositCredited: async (txId) => { spies.savingsNotified.push(txId); },
    notifyRedemption: async () => {}, notifySurplusRequested: async () => {},
    renderDepositReceiptPdf: async () => Buffer.from(''), loadProfile: async () => ({}),
    parseDateOnly: () => null, addMonthsUTC: () => null,
  },
});

// Accounting routers' heavy neighbours.
mock.module(APP('routes/blog.routes.js'), { defaultExport: express.Router() });
mock.module(APP('routes/task.routes.js'), { defaultExport: express.Router() });
mock.module(APP('routes/whatsappRoutes.js'), { defaultExport: express.Router() });
mock.module(APP('services/email.service.js'), {
  namedExports: {
    sendBroadcastEmail: async () => ({}), sendPasswordResetEmail: async () => ({}),
    sendVerificationEmail: async (mail) => { spies.verifyEmails.push(mail); return {}; },
    sendAgentBookingNotificationEmail: async () => ({}),
    sendCustomRequestReplyEmail: async () => ({}),
    sendBrandedEmail: async (mail) => { if (spies.emailError) throw spies.emailError; spies.emails.push(mail); return {}; },
    escapeEmailHtml: (v) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
  },
});
mock.module(APP('middleware/auth.middleware.js'), {
  namedExports: {
    requireAuth: (req, _res, next) => next(), verifyToken: (req, _res, next) => next(),
    requireUserType: () => (req, _res, next) => next(),
    generateAccessToken: (id) => `access-${id}`, generateRefreshToken: (id) => `refresh-${id}`,
  },
});

// ── Helpers ─────────────────────────────────────────────────────────────────
export const appModule = (p) => import(APP(p));

export function makeRes() {
  return {
    statusCode: 200,
    body: undefined,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    cookies: {},
    cookie(k, v) { this.cookies[k] = v; return this; },
    headers: {},
    setHeader(k, v) { this.headers[String(k).toLowerCase()] = v; return this; },
    set(k, v) { return this.setHeader(k, v); },
    send(body) { this.body = body; return this; },
  };
}

export async function call(handler, req) {
  const res = makeRes();
  const headers = { 'user-agent': 'pesapal-regression-suite', ...(req.headers || {}) };
  await handler({
    socket: {}, query: {}, params: {}, body: {}, ...req, headers,
    get: (name) => headers[String(name).toLowerCase()],
  }, res);
  return res;
}

/** Last handler of a route registered on an express Router (skips auth middleware). */
export function routeHandler(router, method, path) {
  const layer = router.stack.find((l) => l.route?.path === path && l.route.methods[method]);
  if (!layer) throw new Error(`route ${method.toUpperCase()} ${path} not found`);
  const stack = layer.route.stack;
  return stack[stack.length - 1].handle;
}

// ── Fixtures ────────────────────────────────────────────────────────────────
export const USER = {
  id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeABC123',
  email: 'pilgrim@test.invalid',
  firstName: 'Test',
  lastName: 'Pilgrim',
  phone: '254700000001',
};
export const OTHER_USER_ID = 'ffffffff-bbbb-4ccc-8ddd-eeeeee999999';
export const AGENT_ID = '11111111-2222-4333-8444-555555555555';
export const PKG_ID = '22222222-3333-4444-8555-666666666666';

export function futureDate(days = 60) {
  return new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
}

export function seedPackage(overrides = {}) {
  const pkg = {
    id: PKG_ID,
    name: 'Ramadan Umrah 14 Nights',
    price: 2000,
    price_tiers: { adult: 2000, child: 1500, minor_child: 1000, infant: 300 },
    country_pricing: null,
    status: 'active',
    created_by: AGENT_ID,
    agent_name: 'Test Travel Agency',
    available_from: futureDate(),
    profit_percentage: 15,
    ...overrides,
  };
  db.table('packages').push(pkg);
  return pkg;
}

export function seedPassports(count, status = 'verified', { userId = USER.id, packageId = PKG_ID } = {}) {
  for (let i = 0; i < count; i++) {
    db.table('passport_verifications').push({
      user_id: userId, package_id: packageId, traveler_index: i,
      verification_status: status, verified: status === 'verified',
    });
  }
}

export function seedPendingCardPayment(overrides = {}) {
  const row = {
    id: `pay-${Math.random().toString(16).slice(2, 10)}`,
    user_id: USER.id,
    package_id: PKG_ID,
    method: 'CARD',
    status: 'PENDING',
    amount_kes: 263900,
    amount_usd: 2000,
    fx_rate_used: 131.95,
    currency: 'KES',
    travelers: { adult: 1, child: 0, minor_child: 0, infant: 0 },
    traveler_count: 1,
    phone: USER.phone,
    pesapal_merchant_ref: 'UMR-ABC123-1700000000000',
    pesapal_order_tracking_id: 'trk-aaaa-bbbb-cccc-0001',
    pesapal_redirect_url: 'https://cybqa.pesapal.com/iframe?OrderTrackingId=trk-1',
    created_at: new Date().toISOString(),
    ...overrides,
  };
  db.table('payments').push(row);
  return row;
}

export const completed = (amount, currency = 'KES', extra = {}) => ({
  payment_status_description: 'Completed',
  amount,
  currency,
  confirmation_code: 'CONF123XYZ',
  ...extra,
});
