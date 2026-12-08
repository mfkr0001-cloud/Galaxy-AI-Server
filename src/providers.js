const ollamaBase = (process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434").replace(/\/+$/, "");

/**
 * Galaxy Flash 1.2 runs locally beside this API through Ollama.
 * No Gemini, OpenRouter, Groq, or third-party inference API key is used.
 */
export async function askGalaxyFlash(messages) {
  const model = process.env.OLLAMA_MODEL || "qwen3:0.6b";
  let response;
  try {
    response = await fetch(`${ollamaBase}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(Number(process.env.AI_TIMEOUT_MS || 180000)),
      body: JSON.stringify({
        model,
        messages,
        stream: false,
        think: false,
        options: {
          temperature: Number(process.env.AI_TEMPERATURE ?? 0.7),
          num_ctx: Number(process.env.AI_CONTEXT_SIZE || 4096),
          num_predict: Number(process.env.AI_MAX_TOKENS || 512)
        }
      })
    });
  } catch (cause) {
    const error = new Error(cause?.name === "TimeoutError"
      ? "Galaxy Flash 1.2 не успела ответить за отведённое время. Попробуй ещё раз."
      : "Локальный движок Galaxy Flash 1.2 пока недоступен.");
    error.status = 503;
    error.cause = cause;
    throw error;
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data?.error || `Galaxy Flash engine HTTP ${response.status}`);
    error.status = response.status >= 400 && response.status <= 599 ? response.status : 502;
    throw error;
  }

  const reply = data?.message?.content;
  if (typeof reply !== "string" || !reply.trim()) {
    const error = new Error("Galaxy Flash 1.2 вернула пустой ответ.");
    error.status = 502;
    throw error;
  }

  return {
    reply: reply.trim(),
    engine: "galaxy-flash-1.2",
    model
  };
}

export function askEngine(_engine, messages) {
  return askGalaxyFlash(messages);
}
