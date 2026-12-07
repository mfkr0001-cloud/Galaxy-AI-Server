import fs from 'node:fs';
import path from 'node:path';

const read = p => fs.readFileSync(p, 'utf8');
const write = (p, s) => fs.writeFileSync(p, s);
const replaceOnce = (source, needle, replacement, label) => {
  const count = source.split(needle).length - 1;
  if (count !== 1) throw new Error(`${label}: expected exactly one matching anchor, found ${count}. No files were changed yet.`);
  return source.replace(needle, replacement);
};

const files = ['src/server.js', 'src/db.js', 'public/index.html', 'public/app.js', 'package.json'];
for (const file of files) if (!fs.existsSync(file)) throw new Error(`Run this script from the Galaxy-AI-Server repository root. Missing: ${file}`);

let server = read('src/server.js');
let db = read('src/db.js');
let html = read('public/index.html');
let js = read('public/app.js');
let pkg = JSON.parse(read('package.json'));

if (server.includes('/auth/google/callback') || server.includes('GOOGLE_CLIENT_SECRET')) {
  throw new Error('Google OAuth code appears to be already installed. No files changed.');
}

server = replaceOnce(server,
"const MINUTE_LIMIT = Number(process.env.USER_MINUTE_LIMIT || 20);",
"const MINUTE_LIMIT = Number(process.env.USER_MINUTE_LIMIT || 20);\nconst GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;\nconst GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET;\nconst GOOGLE_REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI || 'https://galaxy-ai-server.onrender.com/auth/google/callback';",
"OAuth environment configuration");

server = replaceOnce(server,
"function clearSession(res) {",
"function clearSession(res) {",
"session helper anchor");

server = replaceOnce(server,
"function makeApiKey() {",
"""function setOAuthState(res, state) {
  res.cookie('galaxy_oauth_state', state, {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', path: '/auth/google', maxAge: 10 * 60 * 1000
  });
}
function clearOAuthState(res) {
  res.clearCookie('galaxy_oauth_state', {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', path: '/auth/google'
  });
}
function setNewApiKeyCookie(res, key) {
  res.cookie('galaxy_new_api_key', key, {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict', path: '/api/auth/google/key', maxAge: 5 * 60 * 1000
  });
}
function makeApiKey() {""",
"OAuth cookie helpers");

server = replaceOnce(server,
"app.post('/api/auth/register', authRateLimit, async (req, res, next) => {",
"""app.get('/auth/google', (req, res) => {
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
    return res.status(503).send('Google sign-in is not configured on the server.');
  }
  const state = randomBytes(32).toString('base64url');
  setOAuthState(res, state);
  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  url.searchParams.set('client_id', GOOGLE_CLIENT_ID);
  url.searchParams.set('redirect_uri', GOOGLE_REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('state', state);
  url.searchParams.set('prompt', 'select_account');
  res.redirect(url.toString());
});

app.get('/auth/google/callback', async (req, res, next) => {
  const stateCookie = parseCookies(req.headers.cookie).galaxy_oauth_state;
  const stateQuery = String(req.query.state || '');
  clearOAuthState(res);
  if (!stateCookie || !stateQuery || stateCookie.length !== stateQuery.length ||
      !timingSafeEqual(Buffer.from(stateCookie), Buffer.from(stateQuery))) {
    return res.redirect('/?google_error=invalid_state');
  }
  if (req.query.error) return res.redirect('/?google_error=cancelled');
  const code = String(req.query.code || '');
  if (!code || !GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
    return res.redirect('/?google_error=not_configured');
  }

  try {
    const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: GOOGLE_REDIRECT_URI, grant_type: 'authorization_code'
      })
    });
    const tokens = await tokenResponse.json();
    if (!tokenResponse.ok || !tokens.id_token) {
      console.error('[Google OAuth] Token exchange failed:', tokens.error || tokenResponse.status);
      return res.redirect('/?google_error=token_exchange');
    }

    // Validate signature, issuer, audience and expiry using Google's tokeninfo endpoint.
    const verifyResponse = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(tokens.id_token));
    const identity = await verifyResponse.json();
    const issuerOk = ['accounts.google.com', 'https://accounts.google.com'].includes(identity.iss);
    const audienceOk = identity.aud === GOOGLE_CLIENT_ID;
    const notExpired = Number(identity.exp) * 1000 > Date.now();
    if (!verifyResponse.ok || !issuerOk || !audienceOk || !notExpired ||
        identity.email_verified !== 'true' || !identity.sub || !identity.email) {
      console.error('[Google OAuth] ID token validation failed.');
      return res.redirect('/?google_error=invalid_identity');
    }

    const email = String(identity.email).trim().toLowerCase();
    const googleSub = String(identity.sub);
    const client = await pool.connect();
    let userId;
    let newKey = null;
    try {
      await client.query('BEGIN');
      const byGoogle = await client.query(
        'SELECT id,email FROM users WHERE google_sub=$1 AND disabled=FALSE', [googleSub]
      );
      if (byGoogle.rows[0]) {
        userId = byGoogle.rows[0].id;
      } else {
        const byEmail = await client.query(
          'SELECT id,email,google_sub FROM users WHERE email=$1 AND disabled=FALSE FOR UPDATE', [email]
        );
        if (byEmail.rows[0]) {
          if (byEmail.rows[0].google_sub && byEmail.rows[0].google_sub !== googleSub) {
            throw new Error('This email is already linked to another Google account.');
          }
          // Google has verified ownership of this email; link it to the existing account.
          await client.query('UPDATE users SET google_sub=$1 WHERE id=$2', [googleSub, byEmail.rows[0].id]);
          userId = byEmail.rows[0].id;
        } else {
          const inserted = await client.query(
            'INSERT INTO users(email,password_hash,google_sub) VALUES($1,NULL,$2) RETURNING id',
            [email, googleSub]
          );
          userId = inserted.rows[0].id;
          newKey = makeApiKey();
          await client.query(
            'INSERT INTO api_keys(user_id,key_hash,key_prefix) VALUES($1,$2,$3)',
            [userId, sha(newKey), newKey.slice(0, 15)]
          );
        }
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
    setSession(res, userId);
    if (newKey) setNewApiKeyCookie(res, newKey);
    res.redirect(newKey ? '/?google_new_key=1' : '/?google_success=1');
  } catch (error) {
    console.error('[Google OAuth callback]', error.message);
    res.redirect('/?google_error=login_failed');
  }
});

app.get('/api/auth/google/key', (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const key = cookies.galaxy_new_api_key;
  res.clearCookie('galaxy_new_api_key', {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict', path: '/api/auth/google/key'
  });
  if (!key) return res.status(404).json({ error: 'no_new_key' });
  res.set('Cache-Control', 'no-store');
  res.json({ apiKey: key });
});

app.post('/api/auth/register', authRateLimit, async (req, res, next) => {""",
"Google OAuth routes");

db = replaceOnce(db,
"      password_hash TEXT NOT NULL,",
"      password_hash TEXT,",
"Nullable password hash for Google-only accounts");
db = replaceOnce(db,
"    CREATE TABLE IF NOT EXISTS api_keys (",
"    ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub TEXT;\n    CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub_unique_idx ON users(google_sub) WHERE google_sub IS NOT NULL;\n    CREATE TABLE IF NOT EXISTS api_keys (",
"Google account database migration");

html = replaceOnce(html,
"""        <form id="auth-form"><h2 id="form-title">С возвращением</h2>""",
"""        <a class="primary google-login" href="/auth/google"><span class="google-mark">G</span> Войти через Google <span>→</span></a>
        <div class="auth-divider"><span>или через email</span></div>
        <form id="auth-form"><h2 id="form-title">С возвращением</h2>""",
"Google sign-in button");

js = replaceOnce(js,
"checkSession();",
"""async function handleGoogleReturn() {
  const params = new URLSearchParams(location.search);
  const error = params.get('google_error');
  if (error) {
    const messages = {
      invalid_state: 'Проверка входа не прошла. Попробуй ещё раз.',
      cancelled: 'Вход через Google отменён.',
      not_configured: 'Google-вход ещё не настроен на сервере.',
      token_exchange: 'Google не подтвердил вход. Попробуй ещё раз.',
      invalid_identity: 'Не удалось проверить Google-аккаунт.',
      login_failed: 'Не удалось войти через Google. Попробуй ещё раз.'
    };
    $('#auth-error').textContent = messages[error] || 'Ошибка входа через Google.';
    history.replaceState({}, '', '/');
    return;
  }
  if (params.get('google_new_key') === '1') {
    try {
      const data = await api('/api/auth/google/key', { cache: 'no-store' });
      if (data.apiKey) showKey(data.apiKey);
    } catch { toast('Аккаунт создан. Если ключ не появился, перевыпусти его в кабинете.'); }
  } else if (params.has('google_success')) {
    toast('Вход через Google выполнен.');
  }
  if ([...params.keys()].some(k => k.startsWith('google_'))) history.replaceState({}, '', '/');
}
handleGoogleReturn();
checkSession();""",
"Google return handling");

pkg.scripts = pkg.scripts || {};
pkg.scripts.check = "node --check src/server.js && node --check src/providers.js && node --check src/db.js && node --check public/app.js";
write('src/server.js', server);
write('src/db.js', db);
write('public/index.html', html);
write('public/app.js', js);
write('package.json', JSON.stringify(pkg, null, 2) + '\n');

console.log('Google OAuth patch applied to Galaxy-AI-Server.');
console.log('Files changed: src/server.js, src/db.js, public/index.html, public/app.js, package.json');
console.log('Run: npm run check');
