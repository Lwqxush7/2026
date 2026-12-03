import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const DATA_DIR = path.resolve(__dirname, '.data');
const STORE_PATH = path.resolve(DATA_DIR, 'store.json');
if (!STORE_PATH.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid store path');
}

const SESSION_SECRET = process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
  ? process.env.SESSION_SECRET
  : crypto.randomBytes(32).toString('hex');

const DEFAULT_ONESIGNAL_APP_ID = 'a823248a-8bfe-48c3-b6ed-96419313a1b4';
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const TRIAL_DAYS = 14;
const ALLOWED_FEEDBACK_CATEGORIES = new Set([
  'Özellik Önerisi',
  'Hata Bildirimi',
  'Tasarım & Deneyim',
  'Feature Request',
  'Bug Report',
  'Design & UX'
]);

const revokedTokenJtis = new Set();
const authAttempts = new Map();

function loadStore() {
  try {
    if (fs.existsSync(STORE_PATH)) {
      const raw = fs.readFileSync(STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        return {
          admin: parsed.admin && typeof parsed.admin === 'object' ? parsed.admin : null,
          issuedLicenses: Array.isArray(parsed.issuedLicenses) ? parsed.issuedLicenses : [],
          feedback: Array.isArray(parsed.feedback) ? parsed.feedback : [],
          trials: parsed.trials && typeof parsed.trials === 'object' && !Array.isArray(parsed.trials) ? parsed.trials : {},
          pushSubscribers: parsed.pushSubscribers && typeof parsed.pushSubscribers === 'object' && !Array.isArray(parsed.pushSubscribers) ? parsed.pushSubscribers : {}
        };
      }
    }
  } catch (e) {
    console.warn('Store read fallback triggered:', e.message);
  }
  return { admin: null, issuedLicenses: [], feedback: [], trials: {}, pushSubscribers: {} };
}

let store = loadStore();

function saveStore() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
  } catch (e) {
    console.warn('Store write warning:', e.message);
  }
}

function sha256Buf(val) {
  return crypto.createHash('sha256').update(String(val || ''), 'utf8').digest();
}

function constantTimeStringMatch(a, b) {
  const bufA = sha256Buf(a);
  const bufB = sha256Buf(b);
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashPasscode(passcode, saltHex) {
  return crypto.scryptSync(String(passcode), saltHex, 64).toString('hex');
}

function verifyScryptPasscode(passcode, adminRecord) {
  if (!adminRecord || typeof adminRecord.salt !== 'string' || typeof adminRecord.hash !== 'string') {
    return false;
  }
  try {
    const derived = crypto.scryptSync(String(passcode), adminRecord.salt, 64);
    const stored = Buffer.from(adminRecord.hash, 'hex');
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
  } catch (_e) {
    return false;
  }
}

function getAdminMode() {
  if (process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length >= 4) {
    return 'env';
  }
  if (store.admin && store.admin.hash && store.admin.salt) {
    return 'claimed';
  }
  return 'unconfigured';
}

function issueAdminToken() {
  const payload = {
    role: 'admin',
    jti: crypto.randomBytes(12).toString('hex'),
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return { token: `${encoded}.${sig}`, expiresAt: payload.exp };
}

function verifyAdminToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  if (!constantTimeStringMatch(sig, expectedSig)) return null;
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin') return null;
    if (!Number.isFinite(payload.exp) || Date.now() > payload.exp) return null;
    if (payload.jti && revokedTokenJtis.has(payload.jti)) return null;
    return payload;
  } catch (_e) {
    return null;
  }
}

function getBearerToken(req) {
  const auth = req.get('authorization') || '';
  if (!auth.toLowerCase().startsWith('bearer ')) return '';
  return auth.slice(7).trim();
}

function requireAdmin(req, res, next) {
  const token = getBearerToken(req);
  const payload = verifyAdminToken(token);
  if (!payload) {
    return res.status(401).json({ ok: false, error: 'Yönetici oturumu gerekli veya süresi dolmuş.' });
  }
  req.adminSession = payload;
  next();
}

function checkRateLimit(key, maxAttempts = 10, windowMs = 5 * 60 * 1000) {
  const now = Date.now();
  const entry = authAttempts.get(key);
  if (!entry || now > entry.resetAt) {
    authAttempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxAttempts) {
    return false;
  }
  entry.count += 1;
  return true;
}

function sanitizeClientId(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim();
  if (!/^[a-zA-Z0-9_-]{6,64}$/.test(cleaned)) return '';
  return cleaned;
}

function getConfiguredLicenseKeys() {
  const fromEnv = (process.env.PRO_LICENSE_KEYS || '')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter((s) => s.length >= 6);
  const fromStore = (Array.isArray(store.issuedLicenses) ? store.issuedLicenses : [])
    .map((s) => String(s || '').trim().toUpperCase())
    .filter((s) => s.length >= 6);
  return Array.from(new Set([...fromEnv, ...fromStore]));
}

function calcRemainingTrialDays(startedAtIso) {
  const startMs = Date.parse(startedAtIso || '');
  if (!Number.isFinite(startMs)) return TRIAL_DAYS;
  const elapsed = Math.floor((Date.now() - startMs) / 86400000);
  return Math.max(0, TRIAL_DAYS - elapsed);
}

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});
app.use(express.json({ limit: '128kb' }));

// Firebase client SDK config (public client parameters only)
app.get('/firebase-config.js', (_req, res) => {
  const apiKey = process.env.FIREBASE_API_KEY || '';
  const config = apiKey
    ? {
        apiKey,
        authDomain: process.env.FIREBASE_AUTH_DOMAIN || '',
        databaseURL: process.env.FIREBASE_DATABASE_URL || '',
        projectId: process.env.FIREBASE_PROJECT_ID || '',
        storageBucket: process.env.FIREBASE_STORAGE_BUCKET || '',
        messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID || '',
        appId: process.env.FIREBASE_APP_ID || '',
        measurementId: process.env.FIREBASE_MEASUREMENT_ID || ''
      }
    : null;

  res.type('application/javascript');
  res.setHeader('Cache-Control', 'no-store');
  res.send(`window.__FIREBASE_CONFIG__ = ${JSON.stringify(config)};`);
});

// Admin & Plan API routes
app.get('/api/admin/status', (req, res) => {
  const mode = getAdminMode();
  const payload = verifyAdminToken(getBearerToken(req));
  res.json({
    ok: true,
    configured: mode !== 'unconfigured',
    mode,
    authenticated: Boolean(payload)
  });
});

app.post('/api/admin/claim', (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`claim:${ip}`, 8, 10 * 60 * 1000)) {
    return res.status(429).json({ ok: false, error: 'Çok fazla deneme. Lütfen biraz sonra tekrar dene.' });
  }
  const mode = getAdminMode();
  if (mode !== 'unconfigured') {
    return res.status(409).json({ ok: false, error: 'Yönetici şifresi zaten tanımlı. Giriş ekranını kullanın.' });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (passcode.length < 4 || passcode.length > 64) {
    return res.status(400).json({ ok: false, error: 'Yönetici şifresi 4 ile 64 karakter arasında olmalı.' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPasscode(passcode, salt);
  store.admin = { salt, hash, claimedAt: new Date().toISOString() };
  saveStore();
  const session = issueAdminToken();
  res.status(201).json({ ok: true, token: session.token, expiresAt: session.expiresAt, mode: 'claimed' });
});

app.post('/api/admin/login', (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`login:${ip}`, 10, 5 * 60 * 1000)) {
    return res.status(429).json({ ok: false, error: 'Çok fazla hatalı deneme. 5 dakika sonra tekrar dene.' });
  }
  const mode = getAdminMode();
  if (mode === 'unconfigured') {
    return res.status(409).json({ ok: false, error: 'Henüz yönetici şifresi oluşturulmadı. Önce kurulum yapın.', mode });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (!passcode) {
    return res.status(400).json({ ok: false, error: 'Yönetici şifresi boş olamaz.' });
  }
  let valid = false;
  if (mode === 'env') {
    valid = constantTimeStringMatch(passcode, process.env.ADMIN_PASSCODE.trim());
  } else {
    valid = verifyScryptPasscode(passcode, store.admin);
  }
  if (!valid) {
    return res.status(401).json({ ok: false, error: 'Hatalı yönetici şifresi.' });
  }
  const session = issueAdminToken();
  res.json({ ok: true, token: session.token, expiresAt: session.expiresAt, mode });
});

app.post('/api/admin/logout', (req, res) => {
  const payload = verifyAdminToken(getBearerToken(req));
  if (payload && payload.jti) {
    revokedTokenJtis.add(payload.jti);
  }
  res.json({ ok: true });
});

app.post('/api/admin/issue-license', requireAdmin, (_req, res) => {
  const key = `ZKPRO-${crypto.randomBytes(3).toString('hex').toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  if (!Array.isArray(store.issuedLicenses)) store.issuedLicenses = [];
  store.issuedLicenses.unshift(key);
  store.issuedLicenses = store.issuedLicenses.slice(0, 100);
  saveStore();
  res.status(201).json({ ok: true, licenseKey: key });
});

app.get('/api/plan/status', (req, res) => {
  const clientId = sanitizeClientId(req.query.clientId || '');
  const startedAt = clientId && store.trials[clientId] ? store.trials[clientId] : null;
  res.json({
    ok: true,
    trialDays: TRIAL_DAYS,
    trialStartedAt: startedAt,
    trialRemainingDays: startedAt ? calcRemainingTrialDays(startedAt) : TRIAL_DAYS,
    licenseVerifyReady: getConfiguredLicenseKeys().length > 0,
    cloudPushConfigured: Boolean(process.env.ONESIGNAL_REST_API_KEY)
  });
});

app.post('/api/plan/trial-status', (req, res) => {
  const clientId = sanitizeClientId(req.body?.clientId || '');
  if (!clientId) {
    return res.status(400).json({ ok: false, error: 'Geçersiz istemci kimliği.' });
  }
  const forceReset = Boolean(req.body?.refresh) && Boolean(verifyAdminToken(getBearerToken(req)));
  if (!store.trials[clientId] || forceReset) {
    store.trials[clientId] = new Date().toISOString();
    saveStore();
  }
  const startedAt = store.trials[clientId];
  res.json({
    ok: true,
    trialStartedAt: startedAt,
    remainingDays: calcRemainingTrialDays(startedAt)
  });
});

app.post('/api/plan/license', (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`license:${ip}`, 15, 5 * 60 * 1000)) {
    return res.status(429).json({ ok: false, error: 'Çok fazla lisans doğrulama denemesi.' });
  }
  const code = typeof req.body?.licenseKey === 'string' ? req.body.licenseKey.trim().toUpperCase() : '';
  if (!code || code.length < 6 || code.length > 64) {
    return res.status(400).json({ ok: false, error: 'Geçerli bir lisans anahtarı gir.' });
  }
  const configuredKeys = getConfiguredLicenseKeys();
  const matched = configuredKeys.some((k) => constantTimeStringMatch(code, k));
  if (!matched) {
    const hint = configuredKeys.length === 0
      ? 'Sunucuda tanımlı lisans anahtarı yok. Yönetici kilidini açıp anahtar üretebilirsiniz.'
      : 'Geçersiz lisans anahtarı.';
    return res.status(401).json({ ok: false, error: hint });
  }
  res.json({ ok: true, tier: 'pro', licenseKey: code });
});

app.post('/api/feedback', (req, res) => {
  const ip = req.ip || 'local';
  if (!checkRateLimit(`feedback:${ip}`, 20, 10 * 60 * 1000)) {
    return res.status(429).json({ ok: false, error: 'Kısa sürede çok fazla geri bildirim gönderildi.' });
  }
  const category = typeof req.body?.category === 'string' ? req.body.category.trim() : '';
  const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
  const clientId = sanitizeClientId(req.body?.clientId || '') || 'anon';
  if (!ALLOWED_FEEDBACK_CATEGORIES.has(category)) {
    return res.status(400).json({ ok: false, error: 'Geçersiz geri bildirim kategorisi.' });
  }
  if (text.length < 3 || text.length > 1500) {
    return res.status(400).json({ ok: false, error: 'Geri bildirim mesajı 3 ile 1500 karakter arasında olmalı.' });
  }
  const item = {
    id: `fb_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    category,
    text,
    date: new Date().toISOString().slice(0, 10),
    createdAt: new Date().toISOString(),
    clientId
  };
  store.feedback.unshift(item);
  if (store.feedback.length > 250) {
    store.feedback = store.feedback.slice(0, 250);
  }
  saveStore();
  res.status(201).json({ ok: true, item: { id: item.id, category: item.category, text: item.text, date: item.date } });
});

app.get('/api/feedback', requireAdmin, (_req, res) => {
  res.json({ ok: true, items: store.feedback.slice(0, 100) });
});

app.post('/api/push/sync', async (req, res) => {
  const clientId = sanitizeClientId(req.body?.clientId || '');
  if (!clientId) {
    return res.status(400).json({ ok: false, error: 'Geçersiz istemci kimliği.' });
  }
  const subscriptionId = typeof req.body?.subscriptionId === 'string'
    ? req.body.subscriptionId.trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 80)
    : '';
  const reminderEnabled = Boolean(req.body?.reminderEnabled);
  const rawTime = typeof req.body?.reminderTime === 'string' ? req.body.reminderTime.trim() : '20:00';
  const reminderTime = /^\d{2}:\d{2}$/.test(rawTime) ? rawTime : '20:00';
  const tzOffsetMin = Number.isFinite(Number(req.body?.tzOffsetMin)) ? Math.max(-840, Math.min(840, Math.round(Number(req.body.tzOffsetMin)))) : 180;
  const rawGoals = Array.isArray(req.body?.goalReminders) ? req.body.goalReminders.slice(0, 30) : [];
  const goalReminders = rawGoals
    .filter((g) => g && typeof g === 'object' && typeof g.name === 'string' && /^\d{2}:\d{2}$/.test(String(g.time || '')))
    .map((g) => ({ id: String(g.id || '').slice(0, 40), name: g.name.trim().slice(0, 80), time: String(g.time).trim() }));

  store.pushSubscribers[clientId] = {
    subscriptionId,
    reminderEnabled,
    reminderTime,
    tzOffsetMin,
    goalReminders,
    updatedAt: new Date().toISOString()
  };
  saveStore();

  let syncedToOneSignal = false;
  const restKey = (process.env.ONESIGNAL_REST_API_KEY || '').trim();
  const appId = (process.env.ONESIGNAL_APP_ID || DEFAULT_ONESIGNAL_APP_ID).trim();
  if (restKey && subscriptionId) {
    try {
      const resp = await fetch(
        `https://api.onesignal.com/apps/${encodeURIComponent(appId)}/users/by/onesignal_id/${encodeURIComponent(subscriptionId)}`,
        {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Key ${restKey}`
          },
          body: JSON.stringify({
            properties: {
              tags: {
                reminder_enabled: reminderEnabled ? '1' : '0',
                reminder_time: reminderTime,
                goal_reminders_count: String(goalReminders.length),
                tz_offset_min: String(tzOffsetMin)
              }
            }
          }),
          signal: AbortSignal.timeout(4000)
        }
      );
      syncedToOneSignal = resp.ok;
    } catch (_e) {
      syncedToOneSignal = false;
    }
  }

  res.json({
    ok: true,
    cloudPushConfigured: Boolean(restKey),
    syncedToOneSignal
  });
});

// Explicit static allowlist — never expose server.js, package.json, dotfiles, or .data/
const ALLOWED_PUBLIC_FILES = new Map([
  ['/', { file: 'index.html', cache: 'no-cache' }],
  ['/index.html', { file: 'index.html', cache: 'no-cache' }],
  ['/styles.css', { file: 'styles.css', cache: 'no-cache' }],
  ['/app-data.js', { file: 'app-data.js', cache: 'no-cache' }],
  ['/manifest.json', { file: 'manifest.json', cache: 'no-cache' }],
  ['/OneSignalSDKWorker.js', { file: 'OneSignalSDKWorker.js', cache: 'no-cache', sw: true }],
  ['/OneSignalSDKUpdaterWorker.js', { file: 'OneSignalSDKUpdaterWorker.js', cache: 'no-cache', sw: true }],
  ['/favicon.ico', { file: 'favicon.ico', cache: 'public, max-age=86400' }],
  ['/icon-192.png', { file: 'icon-192.png', cache: 'public, max-age=86400' }],
  ['/icon-512.png', { file: 'icon-512.png', cache: 'public, max-age=86400' }],
  ['/icon-maskable-512.png', { file: 'icon-maskable-512.png', cache: 'public, max-age=86400' }]
]);

app.use('/assets', express.static(path.join(__dirname, 'public', 'assets'), { dotfiles: 'deny', fallthrough: false }));

app.get('*', (req, res) => {
  const entry = ALLOWED_PUBLIC_FILES.get(req.path);
  if (!entry) {
    return res.status(404).send('Not found');
  }
  const fullPath = path.resolve(__dirname, entry.file);
  if (!fullPath.startsWith(__dirname + path.sep) || !fs.existsSync(fullPath)) {
    return res.status(404).send('Not found');
  }
  res.setHeader('Cache-Control', entry.cache);
  if (entry.sw) {
    res.setHeader('Service-Worker-Allowed', '/');
  }
  return res.sendFile(fullPath);
});

let server = null;
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  server = app.listen(PORT, HOST, () => {
    console.log(`Server running at http://${HOST}:${PORT}`);
  });
}

export { app, server };
