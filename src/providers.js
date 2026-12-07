const geminiBase = (process.env.GEMINI_BASE_URL || "https://generativelanguage.googleapis.com/v1beta").replace(/\/+$/, "");
const routerBase = (process.env.OPENROUTER_BASE_URL || "https://openrouter.ai/api/v1").replace(/\/+$/, "");

export async function askGemini(messages) {
  if (!process.env.GEMINI_API_KEY) throw new Error("GEMINI_API_KEY is not configured.");
  const model = process.env.GEMINI_MODEL || "gemini-2.5-flash";
  const contents = messages.filter(m => ["user","assistant"].includes(m.role)).map(m => ({
    role: m.role === "assistant" ? "model" : "user",
    parts: [{ text: String(m.content) }]
  }));
  const response = await fetch(`${geminiBase}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`, {
    method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({contents})
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) { const e = new Error(data?.error?.message || `Gemini HTTP ${response.status}`); e.status=response.status; e.retryAfter=response.headers.get("retry-after"); throw e; }
  const reply = (data?.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("").trim();
  if (!reply) throw new Error("Gemini returned an empty response.");
  return {reply, engine:"gemini", model};
}

export async function askOpenRouter(messages) {
  if (!process.env.OPENROUTER_API_KEY) throw new Error("OPENROUTER_API_KEY is not configured.");
  const model = process.env.OPENROUTER_MODEL || "openai/gpt-oss-120b";
  const response = await fetch(`${routerBase}/chat/completions`, {
    method:"POST",
    headers:{
      "Authorization":`Bearer ${process.env.OPENROUTER_API_KEY}`,
      "Content-Type":"application/json",
      "HTTP-Referer":process.env.APP_URL || "https://galaxy-ai-api.onrender.com",
      "X-Title":"Galaxy AI"
    },
    body:JSON.stringify({model,messages,temperature:Number(process.env.AI_TEMPERATURE ?? 0.7)})
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) { const e = new Error(data?.error?.message || `OpenRouter HTTP ${response.status}`); e.status=response.status; e.retryAfter=response.headers.get("retry-after"); throw e; }
  const reply = data?.choices?.[0]?.message?.content;
  if (typeof reply !== "string" || !reply.trim()) throw new Error("OpenRouter returned an empty response.");
  return {reply:reply.trim(),engine:"openrouter",model};
}

export function askEngine(engine,messages) {
  if (engine === "gemini") return askGemini(messages);
  if (engine === "openrouter") return askOpenRouter(messages);
  throw new Error("Unsupported engine. Use gemini or openrouter.");
}
