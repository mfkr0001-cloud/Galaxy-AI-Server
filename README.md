# Galaxy Keys / Galaxy AI API 0.2.0

This update adds a public account portal to the existing Galaxy AI API.

## Features
- Email/password registration and login (no email verification in this version).
- Individual API keys in the format `Galaxy_<digits>AI`.
- API keys are generated with Node's cryptographic random source; only SHA-256 hashes are stored in PostgreSQL.
- Passwords are hashed with bcrypt.
- Session cookies are HttpOnly and SameSite=Strict.
- Persistent request statistics and per-user daily/minute quotas.
- Users can rotate their API key; the old key is revoked immediately.
- Existing Gemini/OpenRouter provider keys remain server-side.

## Render environment
Required: `DATABASE_URL`, `SESSION_SECRET` (at least 32 random characters), and the provider key(s) you intend to use. Set `NODE_ENV=production`.

Do not paste secrets into GitHub or chat. Keep `RESEND_API_KEY` unused for now; email verification is disabled until a sending domain is configured.

Defaults: 100 requests per user per 24 hours and 20 per minute. Adjust `USER_DAILY_LIMIT` and `USER_MINUTE_LIMIT` in Render only after considering upstream provider quotas and costs.

## Deploy
1. Replace/add the files from this patch in the root of `Galaxy-AI-Server`.
2. Ensure Render has `DATABASE_URL` and `SESSION_SECRET`. Render can generate `SESSION_SECRET` from the `render.yaml` entry if Blueprint sync is used; otherwise create a long random value in Render Environment.
3. Deploy the service. On startup, the server creates the required PostgreSQL tables automatically.
4. Open the service URL. The Galaxy Keys registration/login page is served from `/`.

## API
- `POST /api/auth/register` `{ "email": "...", "password": "..." }`
- `POST /api/auth/login` `{ "email": "...", "password": "..." }`
- `POST /api/auth/logout`
- `GET /api/account` (session cookie)
- `POST /api/keys/rotate` (session cookie)
- `GET /api/usage` (session cookie)
- `POST /api/chat` with `Authorization: Bearer Galaxy_...AI` or `X-API-Key: Galaxy_...AI`
- `GET /health`

The full API key is shown only once after registration or rotation. If it is lost, rotate it.

## Important
This is an initial public MVP. Since email verification is disabled, signup is protected by a basic per-IP rate limit but can still be abused through multiple IPs. Monitor Render and provider usage. The free Render plan and free provider tiers do not provide unlimited availability or inference.
