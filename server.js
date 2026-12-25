import express from 'express';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import rateLimit from 'express-rate-limit';
import config, { validateConfig } from './config/security.config.js';
import logger from './config/logger.js';
import { verifySupabaseConnection } from './config/supabase.js';
import securityMiddleware from './middleware/security.middleware.js';
import { handleValidationErrors } from './middleware/validation.middleware.js';
import authRoutes from './routes/auth.routes.js';
import devicesRoutes from './routes/devices.routes.js';
import documentRoutes from './routes/document.routes.js';
import inquiriesRoutes, { publicRouter as inquiriesPublicRoutes } from './routes/inquiries.routes.js';
import packagesRoutes    from './routes/packages/packages.route.js';
import favouritesRoutes from './routes/packages/favourites.route.js';
import mpesaRoutes from './routes/mpesa.routes.js';
import cardRoutes  from './routes/Card.routes.js';
import paymentProvidersRoutes, { providersAdminRouter } from './routes/payments.providers.routes.js';
import paystackRoutes, { paystackAdminRouter } from './routes/paystack.routes.js';
import safaricomRoutes, { safaricomAdminRouter } from './routes/safaricom.routes.js';
import agentPayoutDetailsRoutes, { payoutDetailsAdminRouter } from './routes/agentPayoutDetails.routes.js';
import { startSafaricomPayoutJob } from './jobs/safaricomPayout.job.js';
import depositPlansRoutes, { depositPlansAdminRouter, depositPlanMpesaCallback } from './routes/depositPlans.routes.js';
import faqsRoutes, { faqsAdminRouter } from './routes/faqs.routes.js';
import customRequestsAdminRoutes from './routes/customRequestsAdmin.routes.js';
import passportReviewRoutes from './routes/passportReview.routes.js';
import waitlistRoutes, { waitlistAdminRouter } from './routes/umrahWaitlist.routes.js';
import notificationsRoutes from './routes/notifications.routes.js';
import { startDepositPlansJob } from './jobs/depositPlans.job.js';
import accountingRoutes from './routes/agent_accounting_route.js';
import bookingsRouter from './routes/bookings.routes.js';
import passportRoutes from './routes/passport.routes.js';
import onboardingRoutes from './routes/onboarding.routes.js';
import agentDocumentsRoutes from './routes/agent_documents.routes.js';
import agentsRoutes from './routes/agents.routes.js';
import agentProfileRoutes from './routes/agent_profile.routes.js';
import profilesRoutes from './routes/profiles.routes.js';
import messagesRoutes from './routes/messagesRoutes.js';
import superadminRoutes from './routes/superadmin_routes.js';
import fxRoutes from './routes/fx.routes.js';
import resourcesRoutes from './routes/resorces.routes.js';
import blogPublicRoutes from './routes/blog.public.routes.js';
import publicChatRoutes from './routes/publicchat.route.js';
import visitsRoutes from './routes/visits.routes.js';
import { startTaskReminderJob } from './jobs/taskReminder.job.js';
import { startPackageActivationJob } from './jobs/packageActivation.job.js';
import { startAgentPackageReminderJob } from './jobs/agentPackageReminder.job.js';
import { publicWhatsappRoutes } from './routes/whatsappRoutes.js';
import { startWhatsAppTemplateSync } from './services/whatsappTemplateSetup.service.js';
import { startWhatsAppCampaignJob } from './services/whatsappCampaigns.service.js';
import { startVerificationReminderJob, startWhatsAppReminderJob } from './cron/verificationReminderJob.js';
import savingsRoutes from './routes/savings.routes.js';
import savingsAdminRoutes from './routes/savings.admin.routes.js';
import { authenticateSuperadmin } from './routes/superadmin_routes.js';
import { startSavingsReconcileJob } from './jobs/savingsReconcile.job.js';
import { startMpesaReconcileJob } from './jobs/mpesaReconcile.job.js';
const router = express.Router();
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * SECURE EXPRESS SERVER
 * World-class authentication backend with comprehensive security
 */

// ===========================================
// VALIDATE CONFIGURATION
// ===========================================
try {
  validateConfig();
  logger.info('Configuration validated successfully');
} catch (error) {
  logger.error('Configuration validation failed', { error: error.message });
  process.exit(1);
}

// ===========================================
// INITIALIZE EXPRESS APP
// ===========================================
const app = express();

// ===========================================
// TRUST PROXY (CRITICAL FOR RENDER)
// ===========================================
app.set('trust proxy', 1);

// ===========================================
// CORS - MUST BE FIRST MIDDLEWARE
// ===========================================
const allowedOrigins = [
  'http://localhost:5173',
  'http://localhost:3000',
  'http://localhost:5000',
  'https://umrahmarket.vercel.app',
  'https://umrahmarket.net',
    'https://www.umrahmarket.net',
    'https://umrahmarket-ducfv6d52-primeomars-projects.vercel.app',
  ...(process.env.ALLOWED_ORIGINS?.split(',').map(o => o.trim()) || [])
].filter(Boolean);

logger.info('CORS enabled for origins', { allowedOrigins });

const corsMiddleware = cors({
  origin: function (origin, callback) {
    // Allow requests with no origin (mobile apps, Postman, curl)
    if (!origin) return callback(null, true);
    
    if (allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      logger.warn('CORS blocked origin', { origin });
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  exposedHeaders: ['X-RateLimit-Limit', 'X-RateLimit-Remaining'],
  maxAge: 86400 // 24 hours
});

// Server-to-server webhook routes are never called by a browser, so they
// carry no meaningful "origin" in the CORS sense — but the callers (Pesapal,
// Safaricom) DO sometimes send their own Origin header, which the whitelist
// above (built for our frontend origins) correctly has no reason to know
// about. Applying the browser-facing CORS check to these would incorrectly
// reject legitimate webhook calls, which is exactly what was happening on
// POST /api/payments/card/ipn ("Not allowed by CORS" in the logs). These
// routes are skipped here and simply don't get CORS headers — they don't
// need them, since no browser is involved.
const CORS_EXEMPT_PATHS = [
  '/api/payments/card/ipn',
  '/api/payments/mpesa/callback',
  '/api/savings/mpesa/callback',
  '/api/deposit-plans/mpesa/callback',
  '/api/payments/paystack/webhook',
  '/api/payments/safaricom/callback',
  '/api/payments/safaricom/payout/result',
  '/api/payments/safaricom/payout/timeout',
];

app.use((req, res, next) => {
  if (CORS_EXEMPT_PATHS.includes(req.path)) return next();
  return corsMiddleware(req, res, next);
});

// Handle preflight for all routes
app.options('*', cors());

// ===========================================
// OTHER MIDDLEWARE
// ===========================================

// Security Headers (after CORS)
app.use(securityMiddleware.securityHeaders);

// HTTPS Enforcement (but not in dev)
if (config.env === 'production') {
  app.use(securityMiddleware.httpsEnforce);
}

// Helmet (but with CORS-friendly settings)
if (config.production.enableHelmet) {
  app.use(securityMiddleware.helmet);
}

// Compression
if (config.production.enableCompression) {
  app.use(securityMiddleware.compression);
}

// Request Logger
app.use(securityMiddleware.requestLogger);

// Body Parsers
app.use(express.json({
  limit: '5mb', // files are sent as multipart uploads, which have their own limits
  // Paystack webhooks are authenticated by an HMAC of the exact raw bytes,
  // so keep them, for that one path only. Every other request parses as before.
  verify: (req, _res, buf) => {
    if (req.originalUrl?.startsWith('/api/payments/paystack/webhook')) req.rawBody = buf;
  },
}));
app.use(express.urlencoded({ extended: true, limit: '5mb' }));


// Validation Error Handler
app.use(handleValidationErrors);

// Cookie Parser
app.use(securityMiddleware.cookieParser);

// Request Size Limiter
app.use(securityMiddleware.requestSizeLimit);

// General Rate Limiter
app.use(securityMiddleware.generalRateLimit);

// Speed Limiter (skip for uploads)
app.use((req, res, next) => {
  if (req.path.startsWith('/upload') || req.path.startsWith('/api/upload') || req.path.startsWith('/api/documents')) {
    return next();
  }
  return securityMiddleware.speedLimit(req, res, next);
});

// NoSQL Injection Prevention
app.use(securityMiddleware.sanitize);

// HTTP Parameter Pollution Prevention
app.use(securityMiddleware.hpp);

// IP Filter
app.use(securityMiddleware.ipFilter);

// ===========================================
// STATIC ASSETS (backend-owned, e.g. receipt logo)
// ===========================================
app.use('/assets', express.static(path.join(__dirname, 'assets')));

// ===========================================
// HEALTH & DEBUG ENDPOINTS
// ===========================================
app.get('/health', (req, res) => {
  res.status(200).json({
    success: true,
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    environment: config.env,
  });
});

app.get('/cors-test', (req, res, next) => {
  if (config.env === 'production') return next(); // lists our origins: development only
  res.json({
    success: true,
    message: 'CORS is working!',
    origin: req.headers.origin,
    allowedOrigins: allowedOrigins,
    env: config.env
  });
});

// ===========================================
// API ROUTES
// ===========================================
app.use('/api/auth', authRoutes);
app.use('/api/devices', devicesRoutes);
app.use('/api/documents', documentRoutes);
app.use('/api/packages', packagesRoutes);
// Guest (unauthenticated) custom-request routes must be reachable without a
// bearer token — mounted first so they're matched before the authenticated
// router's own verifyToken middleware runs.
app.use('/api/inquiries', inquiriesPublicRoutes);
app.use('/api/inquiries', inquiriesRoutes);
app.use('/api/favourites', favouritesRoutes);
app.use('/api/payments/mpesa', mpesaRoutes);
app.use('/api/payments/card',  cardRoutes);
app.use('/api/payments/providers', paymentProvidersRoutes);
app.use('/api/payments/paystack', paystackRoutes);
app.use('/api/payments/safaricom', safaricomRoutes);
app.use('/api/bookings', bookingsRouter);
app.use('/api/passport', passportRoutes);
app.use('/api/waitlist', waitlistRoutes);
app.use('/api/onboarding', onboardingRoutes);
app.use('/api/agent-documents', agentDocumentsRoutes);
app.use('/api/agent-payout-details', agentPayoutDetailsRoutes);
// Public Daraja STK result for deposit plans: must come before the authed router.
app.post('/api/deposit-plans/mpesa/callback', depositPlanMpesaCallback);
app.use('/api/deposit-plans', depositPlansRoutes);
app.use('/api/agents', agentsRoutes);
app.use('/api/agents', agentProfileRoutes);
app.use('/api/profiles', profilesRoutes);
// Mounted before the main superadmin router so its catch-alls never shadow it.
app.use('/api/superadmin/savings', authenticateSuperadmin, savingsAdminRoutes);
app.use('/api/superadmin/payments/paystack', authenticateSuperadmin, paystackAdminRouter);
app.use('/api/superadmin/payments/safaricom', authenticateSuperadmin, safaricomAdminRouter);
app.use('/api/superadmin/payments/providers', authenticateSuperadmin, providersAdminRouter);
app.use('/api/superadmin/payout-details', authenticateSuperadmin, payoutDetailsAdminRouter);
app.use('/api/superadmin/deposit-plans', authenticateSuperadmin, depositPlansAdminRouter);
app.use('/api/superadmin/faqs', authenticateSuperadmin, faqsAdminRouter);
app.use('/api/superadmin/passports', authenticateSuperadmin, passportReviewRoutes);
app.use('/api/superadmin/waitlist', authenticateSuperadmin, waitlistAdminRouter);
app.use('/api/superadmin/custom-requests', authenticateSuperadmin, customRequestsAdminRoutes);
app.use('/api/notifications', notificationsRoutes);
app.use('/api/superadmin', superadminRoutes);
app.use('/api/savings', savingsRoutes);
app.use('/api/resources', resourcesRoutes);
app.use('/api/blog', blogPublicRoutes);
app.use('/api/publicchat', publicChatRoutes);
app.use('/api/faqs', faqsRoutes);
app.use('/api/visits', visitsRoutes);
app.use('/api/agent_accounting', accountingRoutes);
app.use('/api/fx', fxRoutes);
app.use('/api/whatsapp', publicWhatsappRoutes);

// ═══════════════════════════════════════════════════════════════════════
// MESSAGES ROUTES WITH RATE LIMITING
// ═══════════════════════════════════════════════════════════════════════
// Messages get a generous limit — reads are now Realtime (not polled),
// but sends and initial fetches still go through here.
const messagesRateLimit = rateLimit({
  windowMs: 60 * 1000,       // 1 minute window
  max: 120,                   // 120 requests/min per IP (2/sec burst)
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => req.method === 'GET', // GET /messages/:id is cheap — skip limiting
  message: { success: false, message: 'Too many messages, slow down.' },
});

// Apply rate limiting to messages routes (POST only, GET skipped)
app.use('/api/messages', messagesRateLimit);
app.use('/api/messages', messagesRoutes);

// ===========================================
// ROOT ENDPOINT
// ===========================================
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'Umrah Market API',
    version: '1.0.0',
    endpoints: {
      auth: '/api/auth',
      documents: '/api/documents',
      health: '/health',
    },
  });
});

// ===========================================
// 404 HANDLER
// ===========================================
app.use((req, res) => {
  logger.warn('404 Not Found', {
    method: req.method,
    path: req.path,
    ip: req.ip,
  });
  
  res.status(404).json({
    success: false,
    error: 'Endpoint not found',
    requestedPath: req.path,
  });
});

// ===========================================
// GLOBAL ERROR HANDLER
// ===========================================
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ success: false, error: 'That is too large to send.' });
  }
  logger.error('Unhandled error', {
    error: err.message,
    stack: err.stack,
    path: req.path,
    method: req.method,
    ip: req.ip,
  });
  
  const errorMessage = config.env === 'production'
    ? 'An unexpected error occurred'
    : err.message;
  
  res.status(err.status || 500).json({
    success: false,
    error: errorMessage,
    ...(config.env !== 'production' && { stack: err.stack }),
  });
});

// ===========================================
// GRACEFUL SHUTDOWN
// ===========================================
const gracefulShutdown = (signal) => {
  logger.info(`Received ${signal}, shutting down gracefully...`);
  
  server.close(() => {
    logger.info('Server closed');
    process.exit(0);
  });
  
  setTimeout(() => {
    logger.error('Forced shutdown after timeout');
    process.exit(1);
  }, 30000);
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

// ===========================================
// UNHANDLED REJECTIONS & EXCEPTIONS
// ===========================================
process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled Rejection', {
    reason: reason instanceof Error ? reason.message : reason,
    stack: reason instanceof Error ? reason.stack : undefined,
  });
});

process.on('uncaughtException', (error) => {
  logger.error('Uncaught Exception', {
    error: error.message,
    stack: error.stack,
  });
  
  if (config.env === 'production') {
    process.exit(1);
  }
});

// ===========================================
// START SERVER
// ===========================================
const PORT = process.env.PORT || config.port || 10000;
const server = app.listen(PORT, '0.0.0.0', async () => {
  logger.info('🚀 Server starting...', {
    port: PORT,
    environment: config.env,
    nodeVersion: process.version,
  });
  
  logger.info('CORS configuration', {
    allowedOrigins,
    credentials: true,
  });
  
  const supabaseConnected = await verifySupabaseConnection();
  if (!supabaseConnected) {
    logger.warn('⚠️  Supabase connection could not be verified');
  }

  startTaskReminderJob();
  startPackageActivationJob();
  startAgentPackageReminderJob();
  startSavingsReconcileJob();
  startMpesaReconcileJob();
  startSafaricomPayoutJob();   // no-op unless SAFARICOM_AUTO_PAYOUTS_ENABLED=true
  startDepositPlansJob();      // deposit-plan reconcile (5 min) + overdue/reminders (daily 09:00 EAT)
  startWhatsAppTemplateSync(); // loads dashboard-created template SIDs; re-checks ones in WhatsApp review (5 min)
  startWhatsAppCampaignJob();  // repeating WhatsApp campaigns (checks every 10 min; WHATSAPP_CAMPAIGNS_ENABLED=false to stop)
  startVerificationReminderJob(); // agent document reminders (ENABLE_VERIFICATION_REMINDERS=true)
  startWhatsAppReminderJob(); // bank-details + passport WhatsApp reminders (WHATSAPP_REMINDERS_ENABLED=false to stop)

  logger.info('✅ Server is ready', {
    port: PORT,
    environment: config.env,
    supabase: supabaseConnected ? 'connected' : 'not verified',
  });
  
  logger.info('🔒 Security features enabled:', {
    helmet: config.production.enableHelmet,
    cors: true,
    rateLimit: true,
    https: config.env === 'production' && config.production.forceHttps,
  });
});

export default app;