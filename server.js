const path = require('path');
const crypto = require('crypto');
require('dotenv').config();

const compression = require('compression');
const cookieParser = require('cookie-parser');
const express = require('express');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const { OAuth2Client } = require('google-auth-library');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';
const ROOT = __dirname;
const PUBLIC_ORIGIN = process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`;

const CONFIG = {
  googleClientId: process.env.GOOGLE_CLIENT_ID || '',
  googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
  googleRedirectUri: process.env.GOOGLE_REDIRECT_URI || new URL('/auth/google/callback', PUBLIC_ORIGIN).toString(),
  sessionSecret: process.env.SESSION_SECRET || 'dev-only-change-me',
  allowedOrigins: (process.env.ALLOWED_ORIGINS || [PUBLIC_ORIGIN, 'https://rishtech-lang.github.io'].join(',')).split(',').map(v => v.trim()).filter(Boolean)
};

const COOKIE = {
  session: 'bodyxp_server_session',
  oauthState: 'bodyxp_oauth_state',
  oauthNonce: 'bodyxp_oauth_nonce'
};

const oauth2Client = new OAuth2Client(
  CONFIG.googleClientId,
  CONFIG.googleClientSecret,
  CONFIG.googleRedirectUri
);

function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

function sign(value) {
  return crypto.createHmac('sha256', CONFIG.sessionSecret).update(value).digest('base64url');
}

function createSignedSession(payload) {
  const body = base64url(JSON.stringify(payload));
  return `${body}.${sign(body)}`;
}

function readSignedSession(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, signature] = token.split('.');
  const expected = sign(body);
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length) return null;
  if (!crypto.timingSafeEqual(actualBuffer, expectedBuffer)) return null;
  const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (!parsed.expiresAt || Date.now() > parsed.expiresAt) return null;
  return parsed;
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function initialsFor(name) {
  const clean = String(name || '').trim();
  if (!clean) return 'GU';
  const parts = clean.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  return clean.slice(0, 2).toUpperCase();
}

function publicSessionFromGoogle(payload, displayName = payload.name) {
  const name = String(displayName || payload.name || 'User').trim() || 'User';
  return {
    mode: 'google',
    googleSub: payload.sub,
    name,
    email: payload.email || '',
    picture: payload.picture || '',
    initials: initialsFor(name),
    createdAt: new Date().toISOString(),
    expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 7
  };
}

function setSessionCookie(res, session) {
  res.cookie(COOKIE.session, createSignedSession(session), {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 24 * 7,
    path: '/'
  });
}

function clearAuthCookies(res) {
  const options = { httpOnly: true, secure: IS_PROD, sameSite: 'lax', path: '/' };
  res.clearCookie(COOKIE.session, options);
  res.clearCookie(COOKIE.oauthState, options);
  res.clearCookie(COOKIE.oauthNonce, options);
}

function requireAuth(req, res, next) {
  const session = readSignedSession(req.cookies[COOKIE.session]);
  if (!session) return res.status(401).json({ authenticated: false });
  req.session = session;
  next();
}

function verifySameOrigin(req, res, next) {
  const origin = req.get('origin');
  if (origin && !CONFIG.allowedOrigins.includes(origin)) {
    return res.status(403).json({ error: 'Origin is not allowed.' });
  }
  next();
}

app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://accounts.google.com'],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'https://lh3.googleusercontent.com'],
      connectSrc: ["'self'", 'https://accounts.google.com', 'https://oauth2.googleapis.com'],
      frameSrc: ['https://accounts.google.com'],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"]
    }
  }
}));
app.use(compression());
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));
app.use((req, res, next) => {
  const origin = req.get('origin');
  if (origin && CONFIG.allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      return res.sendStatus(204);
    }
  }
  next();
});

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'bodyxp', time: new Date().toISOString() });
});

app.get('/api/session', (req, res) => {
  const session = readSignedSession(req.cookies[COOKIE.session]);
  res.json({ authenticated: Boolean(session), session: session || null });
});

app.post('/api/profile', verifySameOrigin, requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim();
  if (name.length < 1 || name.length > 80) return res.status(400).json({ error: 'Name must be 1-80 characters.' });
  const updated = { ...req.session, name, initials: initialsFor(name) };
  setSessionCookie(res, updated);
  res.json({ ok: true, session: updated });
});

function getAiMealPrompt({ diet, cuisine, ageGroup, goal }) {
  return `Suggest practical, balanced breakfast, lunch, and dinner ideas. Diet: ${diet}. Cuisine: ${cuisine}. Age group: ${ageGroup}. Goal: ${goal}. Add short serving ideas, use ordinary ingredients, avoid calorie promises and medical advice, and remind the user to check allergies. Keep concise.`;
}
async function requestMealProvider(url, headers, body, extractText) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 45000);
  try {
    const response = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body), signal: controller.signal });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error('Provider returned ' + response.status);
    const text = extractText(data);
    if (!text) throw new Error('Provider returned no text');
    return text;
  } finally { clearTimeout(timer); }
}
app.post('/api/ai-meal-ideas', verifySameOrigin, async (req, res) => {
  const allowed = {
    diet: ['veg', 'non-veg'], cuisine: ['indian', 'english', 'indian-english'],
    ageGroup: ['Child', 'Teen', 'Adult', 'Senior'], goal: ['Fat Loss', 'Muscle Gain', 'Maintenance']
  };
  const input = {};
  for (const [key, values] of Object.entries(allowed)) {
    if (!values.includes(req.body?.[key])) return res.status(400).json({ error: 'Invalid ' + key + '.' });
    input[key] = req.body[key];
  }
  const prompt = getAiMealPrompt(input);
  const providers = [
    ['ChatGPT', process.env.OPENAI_API_KEY, () => requestMealProvider(
      'https://api.openai.com/v1/responses',
      { Authorization: 'Bearer ' + process.env.OPENAI_API_KEY, 'Content-Type': 'application/json' },
      { model: process.env.OPENAI_MODEL || 'gpt-5.4-mini', input: prompt, store: false, max_output_tokens: 450 },
      data => data.output_text || (data.output || []).flatMap(item => item.content || []).map(item => item.text || '').join('\n')
    )],
    ['Claude', process.env.ANTHROPIC_API_KEY, () => requestMealProvider(
      'https://api.anthropic.com/v1/messages',
      { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      { model: process.env.ANTHROPIC_MODEL || 'claude-haiku-4-5-20251001', max_tokens: 450, messages: [{ role: 'user', content: prompt }] },
      data => (data.content || []).filter(item => item.type === 'text').map(item => item.text).join('\n')
    )],
    ['Gemini', process.env.GEMINI_API_KEY, () => requestMealProvider(
      'https://generativelanguage.googleapis.com/v1beta/interactions',
      { 'x-goog-api-key': process.env.GEMINI_API_KEY, 'Content-Type': 'application/json' },
      { model: process.env.GEMINI_MODEL || 'gemini-3.8-flash', input: prompt, store: false },
      data => data.output_text || (data.steps || []).flatMap(step => step.content || []).map(item => item.text || '').join('\n')
    )]
  ];
  const results = await Promise.all(providers.map(async ([provider, apiKey, request]) => {
    if (!apiKey) return { provider, ok: false, text: 'Not configured yet.' };
    try { return { provider, ok: true, text: await request() }; }
    catch (error) {
      console.error('[meal-ai:' + provider + ']', error.name || 'ProviderError');
      return { provider, ok: false, text: 'Could not get suggestions right now.' };
    }
  }));
  res.json({ results });
});

app.post('/auth/guest', verifySameOrigin, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 80);
  if (!name) return res.status(400).json({ error: 'Please enter your name to continue as a guest.' });
  const session = {
    mode: 'guest',
    name,
    initials: initialsFor(name),
    createdAt: new Date().toISOString(),
    expiresAt: Date.now() + 1000 * 60 * 60 * 24 * 7
  };
  setSessionCookie(res, session);
  res.json({ ok: true, session });
});

app.get('/auth/google', (req, res) => {
  if (!CONFIG.googleClientId || !CONFIG.googleClientSecret) {
    return res.status(500).send('Google OAuth is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.');
  }

  const state = randomToken();
  const nonce = randomToken();
  const cookieOptions = { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 10 * 60 * 1000, path: '/' };
  res.cookie(COOKIE.oauthState, state, cookieOptions);
  res.cookie(COOKIE.oauthNonce, nonce, cookieOptions);

  const url = oauth2Client.generateAuthUrl({
    access_type: 'online',
    include_granted_scopes: false,
    prompt: 'select_account',
    scope: ['openid', 'email', 'profile'],
    state,
    nonce
  });

  res.redirect(url);
});

app.get('/auth/google/callback', async (req, res, next) => {
  try {
    if (req.query.error) return res.redirect(`/signin.html?error=${encodeURIComponent(req.query.error)}`);
    if (!req.query.code || !req.query.state) return res.redirect('/signin.html?error=missing_oauth_response');
    if (req.query.state !== req.cookies[COOKIE.oauthState]) return res.redirect('/signin.html?error=invalid_state');

    const { tokens } = await oauth2Client.getToken(String(req.query.code));
    if (!tokens.id_token) return res.redirect('/signin.html?error=missing_id_token');

    const ticket = await oauth2Client.verifyIdToken({ idToken: tokens.id_token, audience: CONFIG.googleClientId });
    const payload = ticket.getPayload();
    if (!payload || payload.nonce !== req.cookies[COOKIE.oauthNonce]) return res.redirect('/signin.html?error=invalid_nonce');

    const session = publicSessionFromGoogle(payload);
    setSessionCookie(res, session);
    res.clearCookie(COOKIE.oauthState, { path: '/' });
    res.clearCookie(COOKIE.oauthNonce, { path: '/' });
    res.redirect('/signin.html?completeProfile=1');
  } catch (err) {
    next(err);
  }
});

app.post('/auth/logout', verifySameOrigin, (req, res) => {
  clearAuthCookies(res);
  res.json({ ok: true });
});

app.use(express.static(ROOT, { extensions: ['html'], maxAge: IS_PROD ? '1h' : 0 }));
app.get('/', (_req, res) => res.sendFile(path.join(ROOT, 'index.html')));

app.use((err, _req, res, _next) => {
  console.error('[bodyxp:error]', err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`BodyXP listening on http://localhost:${PORT}`);
});
