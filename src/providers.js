const geminiBase = (process.env.GEMINI_BASE_URL || "https://generativelanguage.googleapis.com/v1beta").replace(/\/+$/, "");
const routerBase = (process.env.OPENROUTER_BASE_URL || "https://openrouter.ai/api/v1").replace(/\/+$/, "");
const groqBase = (process.env.GROQ_BASE_URL || "https://api.groq.com/openai/v1").replace(/\/+$/, "");

function providerError(data, response, provider) {
  const message = data?.error?.message || data?.message || `${provider} HTTP ${response.status}`;
  const error = new Error(message);
  error.status = response.status;
  error.provider = provider;
  error.retryAfter = response.headers.get("retry-after");
  return error;
}

export async function askGemini(messages) {
  if (!process.env.GEMINI_API_KEY) {
    const error = new Error("GEMINI_API_KEY is not configured.");
    error.status = 503;
    error.provider = "gemini";
    throw error;
  }
  const model = process.env.GEMINI_MODEL || "gemini-2.5-flash";
  const contents = messages.filter(m => ["user", "assistant"].includes(m.role)).map(m => ({
    role: m.role === "assistant" ? "model" : "user",
    parts: [{ text: String(m.content) }]
  }));
  const response = await fetch(`${geminiBase}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ contents })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw providerError(data, response, "gemini");
  const reply = (data?.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("").trim();
  if (!reply) {
    const error = new Error("Gemini returned an empty response.");
    error.status = 502;
    error.provider = "gemini";
    throw error;
  }
  return { reply, engine: "gemini", model };
}

async function askOpenAICompatible({ provider, apiKey, baseUrl, model, messages }) {
  if (!apiKey) {
    const error = new Error(`${provider.toUpperCase()}_API_KEY is not configured.`);
    error.status = 503;
    error.provider = provider;
    throw error;
  }
  const response = await fetch(`${baseUrl}/chat/completions`, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      ...(provider === "openrouter" ? {
        "HTTP-Referer": process.env.APP_URL || "https://galaxy-ai-server.onrender.com",
        "X-Title": "Galaxy AI"
      } : {})
    },
    body: JSON.stringify({ model, messages, temperature: Number(process.env.AI_TEMPERATURE ?? 0.7) })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw providerError(data, response, provider);
  const reply = data?.choices?.[0]?.message?.content;
  if (typeof reply !== "string" || !reply.trim()) {
    const error = new Error(`${provider} returned an empty response.`);
    error.status = 502;
    error.provider = provider;
    throw error;
  }
  return { reply: reply.trim(), engine: provider, model };
}

export function askOpenRouter(messages) {
  return askOpenAICompatible({
    provider: "openrouter",
    apiKey: process.env.OPENROUTER_API_KEY,
    baseUrl: routerBase,
    model: process.env.OPENROUTER_MODEL || "openai/gpt-oss-120b",
    messages
  });
}

export function askGroq(messages) {
  return askOpenAICompatible({
    provider: "groq",
    apiKey: process.env.GROQ_API_KEY,
    baseUrl: groqBase,
    model: process.env.GROQ_MODEL || "llama-3.3-70b-versatile",
    messages
  });
}

export function askEngine(engine, messages) {
  if (engine === "gemini") return askGemini(messages);
  if (engine === "openrouter") return askOpenRouter(messages);
  if (engine === "groq") return askGroq(messages);
  throw new Error("Unsupported engine. Use gemini, openrouter or groq.");
}
