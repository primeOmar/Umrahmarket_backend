import express from 'express';
import crypto from 'crypto';
import validatorLib from 'validator';
import bcrypt from 'bcryptjs';
import { supabaseAdmin, createAuthClient } from '../config/supabase.js';
import { createClient } from '@supabase/supabase-js';
import config from '../config/security.config.js';
import { sendVerificationEmail, sendPasswordResetEmail } from '../services/email.service.js';
import { notifyNewAgent } from '../services/agentVerification.service.js';
import logger, { 
  logAuthAttempt, 
  logSecurityEvent,
  logSuspiciousActivity,
  logAccountLockout 
} from '../config/logger.js';
import {
  validateClientRegistration,
  validateAgentRegistration,
  validateLogin,
  validateEmail,
  validatePasswordReset,
} from '../middleware/validation.middleware.js';
import { authRateLimiter } from '../middleware/security.middleware.js';
import { deleteAccount, isDeletedProfile } from '../services/accountDeletion.service.js';
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  verifyToken,
} from '../middleware/auth.middleware.js';

const router = express.Router();

// ===========================================
// Agent Number Generator
// ===========================================
const generateAgentNumber = async () => {
  const year = new Date().getFullYear();
  const prefix = `UMRH${year}`;

  const { data, error } = await supabaseAdmin
    .from('profiles')
    .select('agent_number')
    .like('agent_number', `${prefix}%`)
    .order('agent_number', { ascending: false })
    .limit(1);

  if (error) {
    logger.error('Failed to fetch last agent number', { error: error.message });
    throw new Error('Could not generate agent number');
  }

  let nextSeq = 1;
  if (data && data.length > 0 && data[0].agent_number) {
    const lastSeq = parseInt(data[0].agent_number.replace(prefix, ''), 10);
    if (!isNaN(lastSeq)) nextSeq = lastSeq + 1;
  }

  const seq = String(nextSeq).padStart(3, '0');
  return `${prefix}${seq}`;
};

// ===========================================
// Account Lockout Tracking
// ===========================================
const loginAttempts = new Map(); // In production, use Redis

const checkAccountLockout = async (email) => {
  const attempts = loginAttempts.get(email) || { count: 0, lockedUntil: null };
  
  if (attempts.lockedUntil && Date.now() < attempts.lockedUntil) {
    const remainingTime = Math.ceil((attempts.lockedUntil - Date.now()) / 60000);
    return {
      locked: true,
      remainingMinutes: remainingTime,
    };
  }
  
  if (attempts.lockedUntil && Date.now() >= attempts.lockedUntil) {
    loginAttempts.delete(email);
    return { locked: false };
  }
  
  return { locked: false };
};

const recordFailedLogin = (email, ip) => {
  const attempts = loginAttempts.get(email) || { count: 0, lockedUntil: null };
  attempts.count += 1;
  
  if (attempts.count >= config.security.maxLoginAttempts) {
    attempts.lockedUntil = Date.now() + config.security.lockoutDuration;
    logAccountLockout(email, ip, 'Exceeded maximum login attempts');
  }
  
  loginAttempts.set(email, attempts);
};

const resetLoginAttempts = (email) => {
  loginAttempts.delete(email);
};

// ===========================================
// Email Confirmation Helpers
// ===========================================
// Independent of Supabase Auth's own "confirm email" mechanism — we
// auto-confirm the Supabase side (see registration handlers) so login is
// never blocked by an unclicked link, and track our own verification state
// on `profiles.email_verified`, gated by a hashed, expiring token.
const EMAIL_VERIFY_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const EMAIL_VERIFY_RESEND_COOLDOWN_MS = 60 * 1000; // 60 seconds between resends

const hashToken = (rawToken) => crypto.createHash('sha256').update(rawToken).digest('hex');

const getFrontendBaseUrl = () => {
  const explicit = (
    process.env.FRONTEND_URL ||
    process.env.APP_URL ||
    process.env.WEB_APP_URL ||
    ''
  ).trim();

  if (explicit) return explicit.replace(/\/$/, '');

  const origins = (config.cors.allowedOrigins || []).map((o) => String(o).trim()).filter(Boolean);
  if (!origins.length) return 'http://localhost:5173';

  if (process.env.NODE_ENV === 'production') {
    const nonLocal = origins.find((o) => !/localhost|127\.0\.0\.1/i.test(o));
    if (nonLocal) return nonLocal.replace(/\/$/, '');
  }

  return origins[0].replace(/\/$/, '');
};

const FRONTEND_BASE_URL = getFrontendBaseUrl();

// Generates a fresh verification token, stores its hash on the profile, and
// fires off the branded confirmation email. Never throws — email delivery
// failures are logged but must not block registration/login.
const issueVerificationEmail = async ({ userId, email, firstName }) => {
  try {
    const rawToken = crypto.randomBytes(32).toString('hex');

    const { error } = await supabaseAdmin
      .from('profiles')
      .update({
        email_verify_token_hash: hashToken(rawToken),
        email_verify_expires_at: new Date(Date.now() + EMAIL_VERIFY_TOKEN_TTL_MS).toISOString(),
        email_verify_last_sent_at: new Date().toISOString(),
      })
      .eq('id', userId);

    if (error) {
      logger.error('Failed to store email verification token', { error: error.message, userId });
      return;
    }

    const verifyUrl = `${FRONTEND_BASE_URL}/verify-email?token=${rawToken}`;
    await sendVerificationEmail({ to: email, firstName, verifyUrl });
  } catch (err) {
    logger.error('Failed to send verification email', { error: err.message, userId, email });
  }
};

// ===========================================
// 1. CLIENT REGISTRATION
// ===========================================
router.post(
  '/register/client',
  authRateLimiter,
  validateClientRegistration,
  async (req, res) => {
    try {
      const { email, password, firstName, lastName, phone } = req.body;
      
      // FIX Bug 2: use supabaseAdmin so RLS never silently blocks the duplicate check
      const { data: existingUser } = await supabaseAdmin
        .from('profiles')
        .select('id')
        .eq('email', email)
        .maybeSingle();
      
      if (existingUser) {
        return res.status(409).json({
          success: false,
          error: 'An account with this email already exists',
        });
      }
      
      const signUpOptions = {
        data: {
          firstName,
          lastName,
          phone,
          role: 'client',
          approved: true,
          createdAt: new Date().toISOString(),
        },
      };

      if (process.env.NODE_ENV !== 'development') {
        signUpOptions.emailRedirectTo = `${FRONTEND_BASE_URL}/verify-email`;
      }

      const { data: authData, error: authError } = await createAuthClient().auth.signUp({
        email,
        password,
        options: signUpOptions,
      });
      
      if (authError) {
        logger.error('Client registration failed', {
          error: authError.message,
          email,
          ip: req.ip,
        });
        
        return res.status(400).json({
          success: false,
          error: authError.message,
        });
      }

      // FIX Bug 3: treat profile write failure as a hard error — roll back auth user
      const { error: profileError } = await supabaseAdmin
        .from('profiles')
        .upsert({
          id: authData.user.id,
          email,
          first_name: firstName,
          last_name: lastName,
          phone,
          role: 'client',
          approved: true,
          created_at: new Date().toISOString(),
        }, { onConflict: 'id' });

      if (profileError) {
        logger.error('Failed to create client profile — rolling back auth user', {
          error: profileError.message,
          userId: authData.user.id,
        });
        await supabaseAdmin.auth.admin.deleteUser(authData.user.id);
        return res.status(500).json({
          success: false,
          error: 'Registration failed. Please try again later.',
        });
      }

      logAuthAttempt(true, authData.user.id, req.ip, req.get('user-agent'), {
        type: 'registration',
        role: 'client',
      });

      logSecurityEvent('New client registered', {
        userId: authData.user.id,
        email,
        ip: req.ip,
      });

      // ── Send confirmation email ─────────────────────────────────────
      // Fire-and-forget: registration must stay fast, and email delivery
      // failures shouldn't block a client from getting into the app.
      issueVerificationEmail({ userId: authData.user.id, email, firstName });

      // ── Establish a real app session immediately ───────────────────────
      // Registration should behave like login in this app, so we mint the
      // same backend JWT token types used by /auth/login and /auth/refresh.
      // This avoids refresh-token format mismatches (Supabase token vs app JWT)
      // that can otherwise cause an immediate "session expired" logout.
      const { error: confirmError } = await supabaseAdmin.auth.admin.updateUserById(
        authData.user.id,
        { email_confirm: true },
      );
      if (confirmError) {
        logger.error('Failed to auto-confirm new client email', {
          error: confirmError.message,
          userId: authData.user.id,
        });
      }

      const accessToken = generateAccessToken(authData.user.id, 'client', authData.user.email);
      const refreshToken = generateRefreshToken(authData.user.id, 'client', authData.user.email);

      const isProd = process.env.NODE_ENV === 'production';
      const cookieOpts = {
        httpOnly: true,
        secure: isProd,
        sameSite: isProd ? 'none' : 'lax',
      };

      res.cookie('access_token', accessToken, {
        ...cookieOpts,
        maxAge: 15 * 60 * 1000,
      });

      res.cookie('refresh_token', refreshToken, {
        ...cookieOpts,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });

      res.status(201).json({
        success: true,
        message: 'Registration successful.',
        data: {
          user: {
            id: authData.user.id,
            email: authData.user.email,
            firstName,
            lastName,
            phone: phone || null,
            role: 'client',
            emailVerified: false,
          },
          accessToken,
          refreshToken,
          emailVerified: false,
        },
      });
    } catch (error) {
      logger.error('Client registration error', {
        error: error.message,
        stack: error.stack,
        ip: req.ip,
      });
      
      res.status(500).json({
        success: false,
        error: 'Registration failed. Please try again later.',
      });
    }
  }
);

// ===========================================
// 2. AGENT REGISTRATION
// ===========================================
router.post(
  '/register/agent',
  authRateLimiter,
  validateAgentRegistration,
  async (req, res) => {
    try {
      const { 
        email,
        password, 
        firstName, 
        lastName, 
        phone, 
        companyName, 
        licenseNumber 
      } = req.body;
      
      // FIX Bug 2: use supabaseAdmin so RLS never silently blocks the duplicate check
      const { data: existingUser } = await supabaseAdmin
        .from('profiles')
        .select('id')
        .eq('email', email)
        .maybeSingle();
      
      if (existingUser) {
        return res.status(409).json({
          success: false,
          error: 'An account with this email already exists',
        });
      }
      
      const { data: authData, error: authError } = await createAuthClient().auth.signUp({
        email,
        password,
        options: {
          data: {
            firstName, lastName, phone, companyName, licenseNumber,
            role: 'agent', approved: false,
            createdAt: new Date().toISOString(),
          },
          // No emailRedirectTo — we no longer rely on Supabase's own
          // confirmation email/template. Our own branded email (below)
          // handles confirmation via profiles.email_verified instead.
        },
      });

      if (authError) {
        logger.error('Agent registration failed', {
          error: authError.message,
          email,
          ip: req.ip,
        });
        
        return res.status(400).json({
          success: false,
          error: authError.message,
        });
      }

      // Auto-confirm on the Supabase Auth side so login is never blocked by
      // an unclicked Supabase confirmation link — our own email_verified
      // flag (sent via issueVerificationEmail below) tracks confirmation.
      const { error: agentConfirmError } = await supabaseAdmin.auth.admin.updateUserById(
        authData.user.id,
        { email_confirm: true },
      );
      if (agentConfirmError) {
        logger.error('Failed to auto-confirm new agent email at Supabase level', {
          error: agentConfirmError.message,
          userId: authData.user.id,
        });
      }
      
      let agentNumber = null;
      try {
        agentNumber = await generateAgentNumber();
      } catch (err) {
        logger.error('Agent number generation failed', { error: err.message });
      }

      // FIX Bug 3: treat profile write failure as a hard error — roll back auth user
      const { error: profileError } = await supabaseAdmin
        .from('profiles')
        .upsert({
          id: authData.user.id,
          email,
          first_name: firstName,
          last_name: lastName,
          phone,
          company_name: companyName,
          license_number: licenseNumber,
          agent_number: agentNumber,
          role: 'agent',
          approved: false,
          created_at: new Date().toISOString(),
        }, { onConflict: 'id' });

      if (profileError) {
        logger.error('Failed to create agent profile — rolling back auth user', {
          error: profileError.message,
          userId: authData.user.id,
        });
        await supabaseAdmin.auth.admin.deleteUser(authData.user.id);
        return res.status(500).json({
          success: false,
          error: 'Registration failed. Please try again later.',
        });
      }
      
      logAuthAttempt(true, authData.user.id, req.ip, req.get('user-agent'), {
        type: 'registration',
        role: 'agent',
      });
      
      logSecurityEvent('New agent registered - pending approval', {
        userId: authData.user.id,
        email,
        companyName,
        agentNumber,
        ip: req.ip,
      });

      // ── Send confirmation email ─────────────────────────────────────
      // Fire-and-forget — same as client registration. Independent of the
      // separate admin-approval workflow (approved: false above).
      issueVerificationEmail({ userId: authData.user.id, email, firstName });

      // ── Send "upload your documents" WhatsApp + email ──────────────────
      // Fire-and-forget, same as above — must never block or fail
      // registration. Starts the 48hr reminder clock (see
      // cron/verificationReminderJob.js), which stops once an
      // agent_documents row exists for this agent.
      notifyNewAgent({ id: authData.user.id, firstName, email, phone }, supabaseAdmin);

      // ── Establish a real app session immediately ───────────────────────
      // BUG FIX: this route used to return without ever calling res.cookie()
      // or generating tokens, while the frontend unconditionally redirected
      // new agents to /agent/dashboard as if they were logged in. Every
      // subsequent dashboard call (getMe, getagentpackages, conversations,
      // agent-clients, agent-documents/status) then hit verifyToken with no
      // access_token cookie, got 401 "User not found", and the frontend's
      // 401 handler treated that as an expired session and bounced them back
      // to "/". Mint the same cookie-based session client registration and
      // login use, so `approved: false` only gates package-posting /
      // approval-specific features server-side — not basic dashboard access.
      const accessToken = generateAccessToken(authData.user.id, 'agent', authData.user.email);
      const refreshToken = generateRefreshToken(authData.user.id, 'agent', authData.user.email);

      const isProd = process.env.NODE_ENV === 'production';
      const cookieOpts = {
        httpOnly: true,
        secure: isProd,
        sameSite: isProd ? 'none' : 'lax',
      };

      res.cookie('access_token', accessToken, {
        ...cookieOpts,
        maxAge: 15 * 60 * 1000,
      });

      res.cookie('refresh_token', refreshToken, {
        ...cookieOpts,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });

      res.status(201).json({
        success: true,
        message: 'Registration successful. Your account is pending approval. You will receive an email once approved.',
        data: {
          user: {
            id: authData.user.id,
            email: authData.user.email,
            firstName,
            lastName,
            role: 'agent',
            approved: false,
            agentNumber,
            agentName: companyName,
          },
          accessToken,
          refreshToken,
          emailVerified: false,
        },
      });
    } catch (error) {
      logger.error('Agent registration error', {
        error: error.message,
        stack: error.stack,
        ip: req.ip,
      });
      
      res.status(500).json({
        success: false,
        error: 'Registration failed. Please try again later.',
      });
    }
  }
);

// ===========================================
// 3. LOGIN
// ===========================================
router.post(
  '/login',
  authRateLimiter,
  validateLogin,
  async (req, res) => {
    try {
      const { email, password } = req.body;

      const lockoutStatus = await checkAccountLockout(email);
      if (lockoutStatus.locked) {
        return res.status(423).json({
          success: false,
          error: `Account locked due to too many failed attempts. Try again in ${lockoutStatus.remainingMinutes} minutes.`,
          code: 'ACCOUNT_LOCKED',
        });
      }

      const { data, error } = await createAuthClient().auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        recordFailedLogin(email, req.ip);

        logAuthAttempt(false, null, req.ip, req.get('user-agent'), {
          type: 'login',
          email,
          error: error.message,
        });

        return res.status(401).json({
          success: false,
          error: 'Invalid email or password',
        });
      }

      resetLoginAttempts(email);

      // FIX Bug 1: always fetch role from DB — user_metadata.role can be undefined
      // at login time (Supabase sync lag) and causes the dummy-user bug
      let { data: profile, error: profileError } = await supabaseAdmin
        .from('profiles')
        .select('role, agent_number, company_name, first_name, last_name, approved, email_verified, logo_url, phone')
        .eq('id', data.user.id)
        .maybeSingle(); // ← never throws on 0 rows (unlike .single())

      if (profileError) {
        logger.error('Profile lookup failed at login', {
          userId: data.user.id,
          code: profileError.code,
          message: profileError.message,
        });
        return res.status(500).json({ success: false, error: 'Login failed. Please try again later.' });
      }

      // Self-heal: auth user exists but has no profiles row (can happen from
      // legacy signups or manual Supabase Auth users). Auto-create instead of
      // permanently locking the account out.
      if (!profile) {
        logger.warn('Missing profiles row at login — auto-creating', { userId: data.user.id });

        const meta = data.user.user_metadata || {};
        const { data: created, error: createError } = await supabaseAdmin
          .from('profiles')
          .upsert({
            id:         data.user.id,
            email:      data.user.email,
            first_name: meta.firstName || meta.first_name || '',
            last_name:  meta.lastName || meta.last_name || '',
            phone:      meta.phone || null,
            // user_metadata is user-editable: it may never grant approval or
            // any role beyond what public registration already offers.
            role:       meta.role === 'agent' ? 'agent' : 'client',
            approved:   meta.role !== 'agent',
            email_verified: true, // legacy/pre-existing account — don't retroactively nag
            created_at: new Date().toISOString(),
          }, { onConflict: 'id' })
          .select('role, agent_number, company_name, first_name, last_name, approved, email_verified, logo_url, phone')
          .single();

        if (createError || !created) {
          logger.error('Failed to auto-create missing profile at login', {
            userId: data.user.id,
            error: createError?.message,
          });
          return res.status(500).json({ success: false, error: 'Login failed. Please try again later.' });
        }

        profile = created;
      }

      const userRole = profile.role;
      const accessToken = generateAccessToken(data.user.id, userRole, data.user.email);
      const refreshToken = generateRefreshToken(data.user.id, userRole, data.user.email);

      const isProd = process.env.NODE_ENV === 'production';
      const cookieOpts = {
        httpOnly: true,
        secure:   isProd,
        sameSite: isProd ? 'none' : 'lax',
      };

      res.cookie('access_token', accessToken, {
        ...cookieOpts,
        maxAge: 15 * 60 * 1000,
      });

      res.cookie('refresh_token', refreshToken, {
        ...cookieOpts,
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });

      logAuthAttempt(true, data.user.id, req.ip, req.get('user-agent'), {
        type: 'login',
        role: userRole,
      });

      res.json({
        success: true,
        message: 'Login successful',
        data: {
          user: {
            id: data.user.id,
            email: data.user.email,
            role: userRole,
            firstName: profile.first_name,
            lastName: profile.last_name,
            approved: profile.approved,
            emailVerified: profile.email_verified ?? false,
            phone: profile.phone || null,
            ...(userRole === 'agent' && {
              agentNumber: profile.agent_number || null,
              agentName:   profile.company_name || null,
              logoUrl:     profile.logo_url || null,
            }),
          },
          accessToken,
          refreshToken,
        },
      });
    } catch (error) {
      logger.error('Login error', {
        error: error.message,
        code: error.code,
        stack: error.stack,
        ip: req.ip,
      });

      res.status(500).json({
        success: false,
        error: 'Login failed. Please try again later.',
      });
    }
  }
);

// ===========================================
// 4. GOOGLE AND APPLE SIGN-IN
// ===========================================
const SOCIAL = { google: 'Google', apple: 'Apple' };
const cleanName = (value) => (typeof value === 'string' ? value.trim().slice(0, 60) : '');

/** Supabase checks the provider's token; a nonce is required for Apple. */
const checkSocialToken = (provider, body) => createAuthClient().auth.signInWithIdToken({
  provider,
  token: body.idToken,
  ...(typeof body.nonce === 'string' && body.nonce && { nonce: body.nonce }),
});

const socialLogin = (provider) => async (req, res) => {
  const label = SOCIAL[provider];
  try {
    const { idToken } = req.body;

    if (!idToken || typeof idToken !== 'string') {
      return res.status(400).json({
        success: false,
        error: 'idToken is required',
      });
    }

    const { data, error } = await checkSocialToken(provider, req.body);

    if (error) {
      logger.error(`${label} login failed`, { error: error.message, code: error.code, ip: req.ip });
      return res.status(400).json({ success: false, error: error.message });
    }

    let dbProfile = null;

    if (data.user) {
      const meta      = data.user.user_metadata || {};
      // Apple shares the name once, on the first sign-in, with the app only.
      const sentName  = [cleanName(req.body.firstName), cleanName(req.body.lastName)].filter(Boolean).join(' ');
      const fullName  = meta.full_name || meta.name || (provider === 'apple' ? sentName : '');
      const nameParts = fullName.trim().split(' ');

      const profileFields = 'role, agent_number, company_name, first_name, last_name, approved, email_verified, logo_url, phone';

      const { data: existingProfile, error: lookupError } = await supabaseAdmin
        .from('profiles')
        .select('role')
        .eq('id', data.user.id)
        .maybeSingle();

      if (lookupError) {
        logger.error(`${label} login: profile lookup failed`, { error: lookupError.message, userId: data.user.id });
        return res.status(500).json({ success: false, error: 'Login failed. Please try again.' });
      }

      const identity = {
        email:      data.user.email,
        // A later sign-in without a name never blanks the one already saved.
        ...(nameParts[0] && { first_name: nameParts[0] }),
        ...(nameParts.length > 1 && { last_name: nameParts.slice(1).join(' ') }),
        email_verified: true, // the provider already verified this address
      };

      // role and approval come only from the database. user_metadata is
      // editable by the user, and signing in must never approve an agent.
      const write = existingProfile
        ? supabaseAdmin
            .from('profiles')
            .update({ ...identity, ...(existingProfile.role === 'client' && { approved: true }) })
            .eq('id', data.user.id)
        : supabaseAdmin
            .from('profiles')
            .upsert({
              id: data.user.id,
              first_name: '',
              last_name: '',
              ...identity,
              role: 'client',
              approved: true,
              created_at: new Date().toISOString(),
            }, { onConflict: 'id' });

      const { data: upsertedProfile, error: googleProfileError } = await write.select(profileFields).single();

      if (googleProfileError) {
        logger.error(`${label} login: failed to upsert profile`, {
          error: googleProfileError.message,
          userId: data.user.id,
        });
        return res.status(500).json({ success: false, error: 'Login failed. Please try again.' });
      }

      dbProfile = upsertedProfile;
    }

    const googleRole = dbProfile?.role || 'client';
    const accessToken  = generateAccessToken(data.user.id, googleRole, data.user.email);
    const refreshToken = generateRefreshToken(data.user.id, googleRole, data.user.email);

    // FIX: previously no cookies were set on Google login, so req.cookies.access_token
    // was always missing on every subsequent request — verifyToken would reject the
    // "logged in" user immediately. This mirrors the regular /login route exactly.
    const isProd = process.env.NODE_ENV === 'production';
    const cookieOpts = {
      httpOnly: true,
      secure:   isProd,
      sameSite: isProd ? 'none' : 'lax',
    };

    res.cookie('access_token', accessToken, {
      ...cookieOpts,
      maxAge: 15 * 60 * 1000,
    });

    res.cookie('refresh_token', refreshToken, {
      ...cookieOpts,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    logAuthAttempt(true, data.user.id, req.ip, req.get('user-agent'), { type: `${provider}-login` });

    return res.json({
      success: true,
      message: `${label} login successful`,
      data: {
        user: {
          id:        data.user.id,
          email:     data.user.email,
          role:      googleRole,
          firstName: dbProfile?.first_name || '',
          lastName:  dbProfile?.last_name || '',
          approved:  dbProfile?.approved ?? true,
          emailVerified: dbProfile?.email_verified ?? true,
          phone: dbProfile?.phone || null,
          ...(googleRole === 'agent' && {
            agentNumber: dbProfile?.agent_number || null,
            agentName:   dbProfile?.company_name || null,
            logoUrl:     dbProfile?.logo_url || null,
          }),
        },
        accessToken,
        refreshToken, // kept in body too, for any client code still reading it from there
      },
    });

  } catch (error) {
    logger.error(`${label} login error`, { error: error.message, stack: error.stack, ip: req.ip });
    return res.status(500).json({ success: false, error: `${label} login failed. Please try again.` });
  }
};

router.post('/google', authRateLimiter, socialLogin('google'));
// The app's Sign in with Apple (App Store rule: offered wherever Google is).
router.post('/apple', authRateLimiter, socialLogin('apple'));


// ===========================================
// 5. REFRESH TOKEN
// ===========================================
router.post('/refresh', async (req, res) => {
  try {
    const token = req.cookies.refresh_token || req.body.refreshToken;

    if (!token) {
      return res.status(401).json({
        success: false,
        error: 'Refresh token is required',
      });
    }

    const decoded = verifyRefreshToken(token);

    if (!decoded) {
      return res.status(401).json({
        success: false,
        error: 'Invalid refresh token',
      });
    }

    // ── Re-fetch role from DB so a revoked/changed role is always authoritative ──
    const { data: profile, error: profileError } = await supabaseAdmin
      .from('profiles')
      .select('role, email')
      .eq('id', decoded.userId)
      .single();

    if (profileError || !profile) {
      return res.status(401).json({ success: false, error: 'User not found' });
    }
    // Definitive, unlike "User not found": other phones signed in to a deleted
    // account sign out instead of retrying.
    if (isDeletedProfile(profile)) {
      return res.status(401).json({ success: false, code: 'ACCOUNT_DELETED', error: 'Account deleted' });
    }

    const accessToken = generateAccessToken(decoded.userId, profile.role, decoded.email);
    // Issue a fresh refresh token so the role stays current in it too
    const newRefreshToken = generateRefreshToken(decoded.userId, profile.role, decoded.email);

    const isProd = process.env.NODE_ENV === 'production';
    res.cookie('refresh_token', newRefreshToken, {
      httpOnly: true,
      secure:   isProd,
      sameSite: isProd ? 'none' : 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({
      success: true,
      data: {
        accessToken,
        refreshToken: newRefreshToken,
      },
    });
  } catch (error) {
    logger.error('Token refresh error', {
      error: error.message,
      ip: req.ip,
    });

    res.status(500).json({
      success: false,
      error: 'Token refresh failed',
    });
  }
});

// ===========================================
// 6. LOGOUT
// ===========================================
router.post('/logout', verifyToken, async (req, res) => {
  try {
    const isProd = process.env.NODE_ENV === 'production';
    const clearOpts = { httpOnly: true, secure: isProd, sameSite: isProd ? 'none' : 'lax' };
    res.clearCookie('access_token', clearOpts);
    res.clearCookie('refresh_token', clearOpts);
    
    logSecurityEvent('User logged out', {
      userId: req.userId,
      ip: req.ip,
    });
    
    res.json({
      success: true,
      message: 'Logout successful',
    });
  } catch (error) {
    logger.error('Logout error', {
      error: error.message,
      userId: req.userId,
    });
    
    res.status(500).json({
      success: false,
      error: 'Logout failed',
    });
  }
});

// ===========================================
// 7. PASSWORD RESET REQUEST
// ===========================================
router.post(
  '/password-reset/request',
  authRateLimiter,
  validateEmail,
  async (req, res) => {
    try {
      const { email } = req.body;

      const { data: account, error: lookupError } = await supabaseAdmin
        .from('profiles')
        .select('id, first_name')
        .ilike('email', email)
        .maybeSingle();

      if (lookupError) throw lookupError;

      if (!account) {
        return res.status(404).json({
          success: false,
          code: 'EMAIL_NOT_FOUND',
          error: 'No account found with that email address. Please check it and try again.',
        });
      }

      // Generate the recovery token ourselves and email it via our own SMTP
      // (Supabase's built-in mailer is rate-limited/unreliable, and the PKCE
      // client here can't produce usable email links anyway).
      const { data: linkData, error: linkError } = await supabaseAdmin.auth.admin.generateLink({
        type: 'recovery',
        email,
      });
      const tokenHash = linkData?.properties?.hashed_token;
      if (linkError || !tokenHash) {
        logger.error('Password reset link generation failed', { error: linkError?.message, email });
        return res.status(502).json({
          success: false,
          error: 'We could not create a reset link right now. Please try again shortly.',
        });
      }

      try {
        await sendPasswordResetEmail({
          to: email,
          firstName: account.first_name,
          resetUrl: `${FRONTEND_BASE_URL}/reset-password?token_hash=${encodeURIComponent(tokenHash)}`,
        });
      } catch (mailErr) {
        logger.error('Password reset email failed to send', { error: mailErr.message, email });
        return res.status(502).json({
          success: false,
          error: 'We could not send the reset email right now. Please try again shortly.',
        });
      }

      res.json({
        success: true,
        message: 'Check your email — we have sent you a link to reset your password.',
      });
    } catch (error) {
      logger.error('Password reset request error', {
        error: error.message,
        ip: req.ip,
      });
      
      res.status(500).json({
        success: false,
        error: 'Failed to process password reset request',
      });
    }
  }
);

// ===========================================
// 8. PASSWORD RESET CONFIRM
// ===========================================
router.post(
  '/password-reset/confirm',
  authRateLimiter,
  validatePasswordReset,
  async (req, res) => {
    try {
      // `token` is the one-time recovery token_hash from the emailed link
      const { token, password } = req.body;

      // Throwaway client: verifyOtp stores the resulting session on whichever client
      // calls it, which would turn the shared admin client into a user-scoped one.
      const otpClient = createClient(config.supabase.url, config.supabase.anonKey, {
        auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
      });
      const { data: otpData, error: tokenError } = await otpClient.auth.verifyOtp({
        type: 'recovery',
        token_hash: token,
      });
      const authData = { user: otpData?.user };
      if (tokenError || !authData.user) {
        return res.status(400).json({
          success: false,
          error: 'This reset link is invalid or has expired. Please request a new one.',
        });
      }

      const authUser = authData.user;
      const { error: updateError } = await supabaseAdmin.auth.admin.updateUserById(authUser.id, { password });
      if (updateError) {
        return res.status(400).json({ success: false, error: updateError.message });
      }

      resetLoginAttempts(authUser.email);

      const { data: profile } = await supabaseAdmin
        .from('profiles')
        .select('role, agent_number, company_name, first_name, last_name, approved, email_verified, logo_url, phone')
        .eq('id', authUser.id)
        .maybeSingle();

      const userRole = profile?.role || 'client';
      const accessToken = generateAccessToken(authUser.id, userRole, authUser.email);
      const refreshToken = generateRefreshToken(authUser.id, userRole, authUser.email);

      const isProd = process.env.NODE_ENV === 'production';
      const cookieOpts = { httpOnly: true, secure: isProd, sameSite: isProd ? 'none' : 'lax' };
      res.cookie('access_token', accessToken, { ...cookieOpts, maxAge: 15 * 60 * 1000 });
      res.cookie('refresh_token', refreshToken, { ...cookieOpts, maxAge: 7 * 24 * 60 * 60 * 1000 });

      logSecurityEvent('Password reset completed', { userId: authUser.id, ip: req.ip });

      res.json({
        success: true,
        message: 'Password has been reset successfully',
        data: {
          user: {
            id: authUser.id,
            email: authUser.email,
            role: userRole,
            firstName: profile?.first_name,
            lastName: profile?.last_name,
            approved: profile?.approved,
            emailVerified: profile?.email_verified ?? true,
            phone: profile?.phone || null,
            ...(userRole === 'agent' && {
              agentNumber: profile?.agent_number || null,
              agentName:   profile?.company_name || null,
              logoUrl:     profile?.logo_url || null,
            }),
          },
          accessToken,
          refreshToken,
        },
      });
    } catch (error) {
      logger.error('Password reset error', {
        error: error.message,
        ip: req.ip,
      });
      
      res.status(500).json({
        success: false,
        error: 'Password reset failed',
      });
    }
  }
);

// ===========================================
// 9. VERIFY EMAIL
// ===========================================
router.post('/verify-email', authRateLimiter, async (req, res) => {
  try {
    const { token } = req.body;

    if (!token || typeof token !== 'string') {
      return res.status(400).json({ success: false, error: 'A verification token is required' });
    }

    const tokenHash = hashToken(token);

    const { data: profile, error: lookupError } = await supabaseAdmin
      .from('profiles')
      .select('id, email, first_name, last_name, role, approved, agent_number, company_name, email_verified, email_verify_expires_at, phone')
      .eq('email_verify_token_hash', tokenHash)
      .maybeSingle();

    if (lookupError) {
      logger.error('Email verification lookup failed', { error: lookupError.message });
      return res.status(500).json({ success: false, error: 'Email verification failed. Please try again.' });
    }

    if (!profile) {
      return res.status(400).json({
        success: false,
        error: 'This verification link is invalid. Please request a new one.',
        code: 'INVALID_TOKEN',
      });
    }

    // ── Mint a real session for the browser confirming the email ───────────
    // Verifying doesn't imply this browser is already logged in — the link
    // is very often opened on a different device/browser than the one that
    // registered. Without cookies + a stored user here, the post-verify
    // redirect to /agent/dashboard or /client/dashboard gets bounced back to
    // "/" by ProtectedAgentRoute/ProtectedClientRoute, which require a
    // matching user in localStorage. Same cookie shape as /login and
    // /register/* so the dashboard route guards succeed either way.
    const mintSession = () => {
      const accessToken = generateAccessToken(profile.id, profile.role, profile.email);
      const refreshToken = generateRefreshToken(profile.id, profile.role, profile.email);

      const isProd = process.env.NODE_ENV === 'production';
      const cookieOpts = {
        httpOnly: true,
        secure: isProd,
        sameSite: isProd ? 'none' : 'lax',
      };

      res.cookie('access_token', accessToken, { ...cookieOpts, maxAge: 15 * 60 * 1000 });
      res.cookie('refresh_token', refreshToken, { ...cookieOpts, maxAge: 7 * 24 * 60 * 60 * 1000 });

      return {
        accessToken,
        refreshToken,
        user: {
          id: profile.id,
          email: profile.email,
          role: profile.role,
          firstName: profile.first_name,
          lastName: profile.last_name,
          approved: profile.approved,
          emailVerified: true,
          phone: profile.phone || null,
          ...(profile.role === 'agent' && {
            agentNumber: profile.agent_number || null,
            agentName: profile.company_name || null,
          }),
        },
      };
    };

    if (profile.email_verified) {
      const session = mintSession();
      return res.json({
        success: true,
        message: 'Email already verified',
        role: profile.role,
        ...session,
      });
    }

    if (!profile.email_verify_expires_at || new Date(profile.email_verify_expires_at) < new Date()) {
      return res.status(400).json({
        success: false,
        error: 'This verification link has expired. Please request a new one.',
        code: 'EXPIRED_TOKEN',
      });
    }

    const { error: updateError } = await supabaseAdmin
      .from('profiles')
      .update({
        email_verified: true,
        email_verify_token_hash: null,
        email_verify_expires_at: null,
      })
      .eq('id', profile.id);

    if (updateError) {
      logger.error('Failed to mark email as verified', { error: updateError.message, userId: profile.id });
      return res.status(500).json({ success: false, error: 'Email verification failed. Please try again.' });
    }

    logSecurityEvent('Email verified', { userId: profile.id, ip: req.ip });

    const session = mintSession();

    res.json({
      success: true,
      message: 'Email verified successfully',
      role: profile.role,
      ...session,
    });
  } catch (error) {
    logger.error('Email verification error', {
      error: error.message,
      ip: req.ip,
    });
    
    res.status(500).json({
      success: false,
      error: 'Email verification failed',
    });
  }
});

// ===========================================
// 9b. RESEND VERIFICATION EMAIL
// ===========================================
// NOTE: deliberately NOT using the shared validateEmail chain here. Its
// default normalizeEmail() strips dots from Gmail addresses
// ("john.doe@gmail.com" → "johndoe@gmail.com"), so any profile stored WITH
// dots (e.g. every Google sign-up) never matched and the resend silently did
// nothing while still telling the user "a new link has been sent".
const RESEND_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

router.post('/verify-email/resend', authRateLimiter, async (req, res) => {
  // Always return the same generic message whether or not the account
  // exists / is already verified — avoids leaking which emails are
  // registered (same pattern as password-reset/request below).
  const genericResponse = () =>
    res.json({
      success: true,
      message: 'If an account with this email exists and needs verification, a new link has been sent.',
    });

  try {
    const rawEmail = String(req.body?.email ?? '').trim().toLowerCase();
    if (!rawEmail || rawEmail.length > 254 || !RESEND_EMAIL_RE.test(rawEmail)) {
      return res.status(400).json({ success: false, error: 'Please provide a valid email address' });
    }

    // Match the address as typed (case-insensitive), then the normalised form
    // the registration validator stores, so both kinds of account are found.
    const fields = 'id, email, first_name, email_verified, email_verify_last_sent_at';
    const candidates = [...new Set([rawEmail, validatorLib.normalizeEmail(rawEmail) || rawEmail])];
    let profile = null;
    let lookupError = null;
    for (const candidate of candidates) {
      const { data, error } = await supabaseAdmin
        .from('profiles')
        .select(fields)
        .ilike('email', candidate.replace(/[%_\\]/g, '\\$&'))
        .limit(1);
      if (error) { lookupError = error; break; }
      if (data?.[0]) { profile = data[0]; break; }
    }
    const email = profile?.email || rawEmail;

    if (lookupError) {
      logger.error('Resend verification lookup failed', { error: lookupError.message });
      return genericResponse();
    }

    if (!profile || profile.email_verified) {
      return genericResponse();
    }

    const lastSent = profile.email_verify_last_sent_at ? new Date(profile.email_verify_last_sent_at).getTime() : 0;
    if (Date.now() - lastSent < EMAIL_VERIFY_RESEND_COOLDOWN_MS) {
      return genericResponse(); // silently swallow rapid re-clicks rather than erroring
    }

    await issueVerificationEmail({ userId: profile.id, email, firstName: profile.first_name });

    logSecurityEvent('Verification email resent', { userId: profile.id, ip: req.ip });

    return genericResponse();
  } catch (error) {
    logger.error('Resend verification error', { error: error.message, ip: req.ip });
    return genericResponse();
  }
});

// ===========================================
// 10. GET CURRENT USER
// ===========================================
router.get('/me', verifyToken, async (req, res) => {
  try {
    // Fetch fresh so emailVerified, logoUrl, and other fields that change
    // after login (agent uploads a logo, edits their profile, etc.) reflect
    // current DB state rather than whatever was baked into the access
    // token at login time. The JWT only ever encodes id/role/email (see
    // generateAccessToken), so logo_url in particular can never come from
    // req.user — it has to be fetched here on every /me call.
    const { data: profile } = await supabaseAdmin
      .from('profiles')
      .select('email_verified, company_name, first_name, last_name, agent_number, logo_url')
      .eq('id', req.user?.id || req.userId)
      .maybeSingle();

    res.json({
      success: true,
      data: {
        user: {
          ...req.user,
          emailVerified: profile?.email_verified ?? req.user?.emailVerified ?? false,
          // DB values win over stale JWT-derived fields once we have them.
          firstName:  profile?.first_name  ?? req.user?.firstName,
          lastName:   profile?.last_name   ?? req.user?.lastName,
          agentNumber: profile?.agent_number ?? req.user?.agentNumber,
          agentName:  profile?.company_name ?? req.user?.agentName,
          logoUrl:    profile?.logo_url ?? null,
        },
      },
    });
  } catch (error) {
    logger.error('Get user error', {
      error: error.message,
      userId: req.userId,
    });
    
    res.status(500).json({
      success: false,
      error: 'Failed to fetch user data',
    });
  }
});

// ===========================================
// 11. DELETE MY ACCOUNT
// ===========================================
// The account holder deletes their own account (app stores require this).
// The password is asked again so a phone left signed in cannot do it.
// See services/accountDeletion.service.js for what is removed and kept.
router.post('/delete-account', authRateLimiter, verifyToken, async (req, res) => {
  try {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const provider = SOCIAL[req.body?.provider] && typeof req.body?.idToken === 'string' ? req.body.provider : null;
    if (!password && !provider) {
      return res.status(400).json({ success: false, error: 'Enter your password to delete your account.' });
    }

    const { data: profile } = await supabaseAdmin
      .from('profiles')
      .select('email, role')
      .eq('id', req.userId)
      .maybeSingle();
    const email = profile?.email || req.user?.email;

    if (provider) {
      // Accounts made with Google or Apple have no password: a fresh sign-in
      // with the same provider proves it is the owner. (A different, unknown
      // account would be created by Supabase here; it has no profile and
      // nothing is deleted for it.)
      const { data: social, error: socialError } = await checkSocialToken(provider, req.body);
      if (socialError || social?.user?.id !== req.userId) {
        logSecurityEvent('Account deletion: wrong social account', { userId: req.userId, provider, ip: req.ip });
        return res.status(401).json({
          success: false,
          code: 'WRONG_ACCOUNT',
          error: `That ${SOCIAL[provider]} account is not the one signed in here.`,
        });
      }
    }

    const { error: passwordError } = provider
      ? { error: null }
      : await createAuthClient().auth.signInWithPassword({ email, password });
    if (passwordError) {
      logSecurityEvent('Account deletion: wrong password', { userId: req.userId, ip: req.ip });
      return res.status(401).json({ success: false, code: 'WRONG_PASSWORD', error: 'That password is not right.' });
    }

    await deleteAccount({ userId: req.userId, role: profile?.role || req.user?.role });

    const isProd = process.env.NODE_ENV === 'production';
    const clearOpts = { httpOnly: true, secure: isProd, sameSite: isProd ? 'none' : 'lax' };
    res.clearCookie('access_token', clearOpts);
    res.clearCookie('refresh_token', clearOpts);
    resetLoginAttempts(email);
    logSecurityEvent('Account deleted', { userId: req.userId, ip: req.ip });

    return res.json({ success: true, message: 'Your account has been deleted.' });
  } catch (error) {
    if (error.status) {
      return res.status(error.status).json({ success: false, code: error.code, error: error.message });
    }
    logger.error('Account deletion error', { error: error.message, userId: req.userId });
    return res.status(500).json({ success: false, error: 'Your account could not be deleted. Please try again later.' });
  }
});

export default router;