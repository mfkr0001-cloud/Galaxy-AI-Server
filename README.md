# Galaxy AI API 0.1.0

Standalone Node.js API gateway. The app sees one provider identity, `galaxy-ai`; the server routes internally to Gemini or OpenRouter.

## Deploy to Render

1. Upload the contents of this ZIP to the root of your new `Galaxy-AI-Server` GitHub repository.
2. In Render choose **New + → Web Service** and connect that repository. Render can use `render.yaml`.
3. If configuring manually: Runtime **Node**, Build `npm install`, Start `npm start`, Health Check `/health`.
4. Add these secrets in Render Environment:
   - `GALAXY_API_KEY`: a long random secret used by the Galaxy app to authenticate with this API.
   - `GEMINI_API_KEY`: your Google AI Studio key.
   - `OPENROUTER_API_KEY`: optional backup provider key.
5. Keep provider keys only in Render, never in frontend code or GitHub.

## Endpoints

- `GET /health` — public health check.
- `POST /api/chat` — requires `Authorization: Bearer YOUR_GALAXY_API_KEY` or `X-API-Key`.
- `GET /api/usage` — authenticated in-memory counters.

Example request:

```json
{
  "provider": "gemini",
  "message": "Привет, Galaxy!"
}
```

Or pass `messages` as an array of `{ "role": "system|user|assistant", "content": "..." }`.

Successful response includes `reply`, `provider: "galaxy-ai"`, `engine`, `model`, and `fallbackUsed`.

## Important first-version limits

- `GALAXY_API_KEY` is one shared service key for the app, not individual customer keys yet.
- Request counters and basic rate limits are in memory and reset on restart; persistent quotas need a database.
- Automatic fallback is attempted on 429, 5xx, or network errors only if the other provider is configured. This does not create unlimited usage.
- This is a standalone API starter. It has not yet been integrated or compatibility-tested with the existing Galaxy app's full chat/history/streaming/attachments contract. Do not replace the existing production backend until that integration is done.
- Render free services have resource and availability limits.

## Local check

Requires Node.js 20+.

```bash
cp .env.example .env
npm install
npm run check
npm start
```
