import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import { createHash, randomBytes, createHmac, timingSafeEqual, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { pool, initDb } from './db.js';
import { askEngine } from './providers.js';

const app = express();
const PORT = Number(process.env.PORT || 3000);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, '../public');
const COOKIE_NAME = 'galaxy_session';
const SESSION_SECRET = process.env.SESSION_SECRET;
const DAILY_LIMIT = Number(process.env.USER_DAILY_LIMIT || 100);
const MINUTE_LIMIT = Number(process.env.USER_MINUTE_LIMIT || 20);

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error('SESSION_SECRET must be set to a random secret of at least 32 characters.');
}

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(cors({ origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',').map(s => s.trim()) : true, credentials: true }));
app.use(helmet({ contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"],
  imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], upgradeInsecureRequests: []
} }}));
app.use(express.json({ limit: '1mb' }));
app.use(express.static(publicDir, { extensions: ['html'] }));

const sha = value => createHash('sha256').update(value).digest('hex');
const sign = value => createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
function makeSession(userId) {
  const payload = Buffer.from(JSON.stringify({ sub: String(userId), exp: Date.now() + 7 * 86400000 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function readSession(token) {
  if (!token || typeof token !== 'string') return null;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return null;
  const expected = Buffer.from(sign(payload));
  const actual = Buffer.from(signature);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!data.sub || data.exp < Date.now()) return null;
    return data.sub;
  } catch { return null; }
}
function setSession(res, userId) {
  res.cookie(COOKIE_NAME, makeSession(userId), { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/', maxAge: 7 * 86400000 });
}
function clearSession(res) {
  res.clearCookie(COOKIE_NAME, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' });
}
async function requireUser(req, res, next) {
  const userId = readSession(req.cookies?.[COOKIE_NAME] || parseCookies(req.headers.cookie)[COOKIE_NAME]);
  if (!userId) return res.status(401).json({ error: 'unauthorized' });
  try {
    const { rows } = await pool.query('SELECT id,email FROM users WHERE id=$1 AND disabled=FALSE', [userId]);
    if (!rows[0]) return res.status(401).json({ error: 'unauthorized' });
    req.user = rows[0]; next();
  } catch (e) { next(e); }
}
function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf('='); return [decodeURIComponent(v.slice(0, i)), decodeURIComponent(v.slice(i + 1))];
  }));
}
function makeApiKey() {
  const digits = Array.from(randomBytes(32), b => String(b % 10)).join('');
  return `Galaxy_${digits}AI`;
}
async function issueKey(userId) {
  const key = makeApiKey();
  const { rows } = await pool.query('INSERT INTO api_keys(user_id,key_hash,key_prefix) VALUES($1,$2,$3) RETURNING id', [userId, sha(key), key.slice(0, 15)]);
  return { key, id: rows[0].id };
}

// Small in-memory signup/login protection; persistent API quotas are enforced in PostgreSQL.
const authBuckets = new Map();
function authRateLimit(req, res, next) {
  const key = `${req.ip}:${req.path}`; const now = Date.now(); const max = 8; const windowMs = 15 * 60 * 1000;
  let item = authBuckets.get(key);
  if (!item || now - item.start >= windowMs) item = { start: now, count: 0 };
  if (item.count >= max) return res.status(429).json({ error: 'too_many_attempts', message: 'Too many attempts. Try again in 15 minutes.' });
  item.count++; authBuckets.set(key, item); next();
}

app.get('/health', (_req, res) => res.json({ service: 'Galaxy AI API', status: 'ok', database: 'connected' }));
app.get('/api/config', (_req, res) => res.json({ service: 'Galaxy Keys', registration: true, emailVerification: false }));

app.post('/api/auth/register', authRateLimit, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: 'invalid_email', message: 'Enter a valid email address.' });
    if (password.length < 10 || password.length > 72) return res.status(400).json({ error: 'invalid_password', message: 'Password must be 10–72 characters.' });
    const passwordHash = await bcrypt.hash(password, 12);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const inserted = await client.query('INSERT INTO users(email,password_hash) VALUES($1,$2) ON CONFLICT(email) DO NOTHING RETURNING id,email', [email, passwordHash]);
      if (!inserted.rows[0]) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'email_exists', message: 'An account with this email already exists.' }); }
      const userId = inserted.rows[0].id;
      const key = makeApiKey();
      await client.query('INSERT INTO api_keys(user_id,key_hash,key_prefix) VALUES($1,$2,$3)', [userId, sha(key), key.slice(0, 15)]);
      await client.query('COMMIT');
      setSession(res, userId);
      res.status(201).json({ user: { id: String(userId), email }, apiKey: key, message: 'Save this key now. It cannot be shown again.' });
    } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
  } catch (e) { next(e); }
});

app.post('/api/auth/login', authRateLimit, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const { rows } = await pool.query('SELECT id,email,password_hash FROM users WHERE email=$1 AND disabled=FALSE', [email]);
    if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash))) return res.status(401).json({ error: 'invalid_credentials', message: 'Email or password is incorrect.' });
    setSession(res, rows[0].id);
    res.json({ user: { id: String(rows[0].id), email: rows[0].email } });
  } catch (e) { next(e); }
});
app.post('/api/auth/logout', (_req, res) => { clearSession(res); res.json({ ok: true }); });
app.get('/api/account', requireUser, async (req, res, next) => {
  try {
    const [keys, usage] = await Promise.all([
      pool.query('SELECT id,key_prefix,created_at FROM api_keys WHERE user_id=$1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1', [req.user.id]),
      pool.query(`SELECT COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '24 hours')::int AS day,
                         COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '30 days')::int AS month
                  FROM api_requests WHERE user_id=$1`, [req.user.id])
    ]);
    res.json({ user: req.user, key: keys.rows[0] || null, usage: usage.rows[0], limits: { daily: DAILY_LIMIT, perMinute: MINUTE_LIMIT }, note: 'The full API key is shown only once when created. Regenerate it if lost.' });
  } catch (e) { next(e); }
});
app.post('/api/keys/rotate', requireUser, async (req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE api_keys SET revoked_at=NOW() WHERE user_id=$1 AND revoked_at IS NULL', [req.user.id]);
    const key = makeApiKey();
    await client.query('INSERT INTO api_keys(user_id,key_hash,key_prefix) VALUES($1,$2,$3)', [req.user.id, sha(key), key.slice(0, 15)]);
    await client.query('COMMIT');
    res.json({ apiKey: key, message: 'Save this key now. Your previous key has been revoked.' });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});
app.get('/api/usage', requireUser, async (req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '24 hours')::int AS today,
      COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '30 days')::int AS last30days,
      COUNT(*) FILTER (WHERE success=TRUE AND created_at >= NOW()-INTERVAL '30 days')::int AS successful
      FROM api_requests WHERE user_id=$1`, [req.user.id]);
    res.json({ ...rows[0], dailyLimit: DAILY_LIMIT, perMinuteLimit: MINUTE_LIMIT });
  } catch (e) { next(e); }
});

async function authenticateApiKey(req, res, next) {
  try {
    const supplied = req.get('x-api-key') || (req.get('authorization') || '').replace(/^Bearer\s+/i, '');
    if (!supplied) return res.status(401).json({ error: 'unauthorized', message: 'Galaxy API key required.' });
    // Keep the previous private app key working during migration. New public users use individual keys.
    const legacy = process.env.GALAXY_API_KEY;
    if (legacy) {
      const a = Buffer.from(legacy); const b = Buffer.from(supplied);
      if (a.length === b.length && timingSafeEqual(a, b)) { req.apiAuth = { legacy: true, user_id: null, key_id: null }; return next(); }
    }
    const { rows } = await pool.query('SELECT k.id AS key_id,k.user_id FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=$1 AND k.revoked_at IS NULL AND u.disabled=FALSE', [sha(supplied)]);
    if (!rows[0]) return res.status(401).json({ error: 'unauthorized', message: 'Invalid Galaxy API key.' });
    req.apiAuth = rows[0]; next();
  } catch (e) { next(e); }
}
const legacyBuckets = new Map();
async function apiQuota(req, res, next) {
  if (req.apiAuth.legacy) {
    const now = Date.now(); let b = legacyBuckets.get(req.ip);
    if (!b || now - b.start >= 60000) b = { start: now, count: 0 };
    if (b.count >= Number(process.env.RATE_LIMIT_MAX || 30)) return res.status(429).json({ error: 'galaxy_rate_limit', message: 'Legacy API request limit reached.' });
    b.count++; legacyBuckets.set(req.ip, b); return next();
  }
  try {
    const { rows } = await pool.query(`SELECT COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '1 minute')::int AS minute,
      COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '24 hours')::int AS day
      FROM api_requests WHERE user_id=$1`, [req.apiAuth.user_id]);
    if (rows[0].minute >= MINUTE_LIMIT) return res.status(429).json({ error: 'galaxy_rate_limit', message: 'Per-minute request limit reached.' });
    if (rows[0].day >= DAILY_LIMIT) return res.status(429).json({ error: 'galaxy_daily_limit', message: 'Daily request limit reached. Try again tomorrow.' });
    next();
  } catch (e) { next(e); }
}
function normalize(body) {
  if (Array.isArray(body.messages)) return body.messages.filter(m => m && ['system','user','assistant'].includes(m.role)).map(m => ({ role: m.role, content: String(m.content ?? '') })).filter(m => m.content.trim()).slice(-30);
  const history = Array.isArray(body.history) ? body.history : [];
  const messages = history.filter(m => m && ['system','user','assistant'].includes(m.role)).map(m => ({ role: m.role, content: String(m.content ?? '') })).filter(m => m.content.trim()).slice(-29);
  if (String(body.message ?? '').trim()) messages.push({ role: 'user', content: String(body.message).trim() });
  return messages;
}
const retryable = e => e.status === 429 || e.status >= 500 || !e.status;
app.post('/api/chat', authenticateApiKey, apiQuota, async (req, res, next) => {
  const messages = normalize(req.body || {});
  if (!messages.length || !messages.some(m => m.role === 'user')) return res.status(400).json({ error: 'invalid_request', message: 'Provide message or messages with a user message.' });
  const selected = String(req.body?.provider || process.env.DEFAULT_PROVIDER || 'gemini').toLowerCase();
  if (!['gemini', 'openrouter'].includes(selected)) return res.status(400).json({ error: 'invalid_provider' });
  const requestId = randomUUID();
  let result; let failure;
  const backup = selected === 'gemini' ? 'openrouter' : 'gemini';
  try {
    try { result = await askEngine(selected, messages); }
    catch (primary) {
      const backupKey = backup === 'gemini' ? process.env.GEMINI_API_KEY : process.env.OPENROUTER_API_KEY;
      if (!retryable(primary) || !backupKey || process.env.AUTO_FALLBACK === 'false') throw primary;
      result = await askEngine(backup, messages); result.fallbackUsed = true;
    }
    if (!req.apiAuth.legacy) await pool.query('INSERT INTO api_requests(user_id,api_key_id,engine,success) VALUES($1,$2,$3,TRUE)', [req.apiAuth.user_id, req.apiAuth.key_id, result.engine]);
    res.json({ reply: result.reply, provider: 'galaxy-ai', engine: result.engine, model: result.model, fallbackUsed: Boolean(result.fallbackUsed), requestId });
  } catch (e) { failure = e; }
  if (!req.apiAuth.legacy) { try { await pool.query('INSERT INTO api_requests(user_id,api_key_id,engine,success) VALUES($1,$2,$3,FALSE)', [req.apiAuth.user_id, req.apiAuth.key_id, selected]); } catch (dbError) { console.error('[Galaxy usage]', dbError); } }
  const status = Number(failure?.status);
  res.status(status >= 400 && status <= 599 ? status : 502).json({ error: status === 429 ? 'provider_rate_limit' : 'provider_error', message: failure?.message || 'Galaxy AI could not complete the request.', requestId });
});

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError && 'body' in err) return res.status(400).json({ error: 'invalid_json' });
  console.error('[Galaxy AI]', err);
  res.status(500).json({ error: 'internal_error', message: 'Unexpected server error.' });
});

await initDb();
app.listen(PORT, () => console.log(`Galaxy Keys API listening on ${PORT}`));
