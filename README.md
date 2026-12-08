# Galaxy AI API — Galaxy Flash 1.2

This version replaces Gemini and OpenRouter routing with a local Qwen3 0.6B model served by Ollama inside the same Render container. The Galaxy app still calls the same API routes:

- `GET /health` — public health check.
- `POST /api/chat` — requires `Authorization: Bearer YOUR_GALAXY_API_KEY` or `X-API-Key`.
- `GET /api/usage` — authenticated in-memory counters.

## Model

- Product/model identity returned by the API: `Galaxy Flash 1.2` / `galaxy-flash-1.2`.
- Runtime model: `qwen3:0.6b` (downloaded automatically on first container start).
- The Qwen3 model is an existing open model adapted as Galaxy's inference engine; it is not a model trained from scratch.
- No Gemini, OpenRouter, Groq, or external inference API key is needed.

## Deploy to Render

1. Replace the contents of the existing `Galaxy-AI-Server` repository with the files in this patch. Keep the original folder structure; merge/overwrite files at the repository root.
2. In Render, open the existing `galaxy-ai-api` Web Service and make sure it is configured to deploy from the repository using the included `Dockerfile` / `render.yaml`.
3. In Environment, set `GALAXY_API_KEY` to the same secret already used by the Galaxy app. Do not change it unless you also update the app's server key.
4. Deploy. The first startup downloads the model and can take several minutes. Later starts may download it again because the model is stored on the container's temporary filesystem.
5. Test `https://YOUR-SERVICE.onrender.com/health`. It should return `model: "Galaxy Flash 1.2"`.

## Render resources

This configuration uses the Standard instance plan because a local model needs substantially more memory than the free instance provides. The model download also uses temporary disk space. Do not switch it to Free expecting local inference to work reliably. The Standard plan is paid; check the current Render price before deploying.

## Request example

```json
{
  "messages": [
    { "role": "system", "content": "Ты Galaxy, персональный ИИ-помощник. Отвечай по-русски, если пользователь пишет по-русски." },
    { "role": "user", "content": "Привет!" }
  ]
}
```

The `provider` field from older clients is ignored. Every request uses Galaxy Flash 1.2. The response retains the existing API shape (`reply`, `provider`, `engine`, `model`, `fallbackUsed`, `requestId`).

## Local syntax check

Requires Node.js 20+.

```bash
npm install
npm run check
```
