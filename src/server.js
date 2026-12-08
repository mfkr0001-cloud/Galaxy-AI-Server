import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { timingSafeEqual, randomUUID } from "node:crypto";
import { askEngine } from "./providers.js";

import {
  getSessionUser,
  findAccountBySession,
  registerAccount,
  loginAccount,
  createApiKey,
  listApiKeys,
  revokeApiKey,
  authenticateApiKey,
  recordApiRequest,
  getAccountUsage
} from "./accounts.js";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.disable("x-powered-by");

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", "data:"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));

app.use(cors({
  origin: process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(",").map(value => value.trim())
    : true
}));

app.use(express.json({ limit: "1mb" }));

const usage = {
  total: 0,
  success: 0,
  failed: 0,
  byEngine: {
    "galaxy-flash-1.2": 0
  }
};

const buckets = new Map();

function safeEqual(a, b) {
  if (!a || !b) return false;

  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  return first.length === second.length &&
    timingSafeEqual(first, second);
}

function getProvidedApiKey(req) {
  const authorization = req.get("authorization") || "";

  return (
    req.get("x-api-key") ||
    authorization.replace(/^Bearer\s+/i, "").trim()
  );
}

async function authenticateRequest(req) {
  const key = getProvidedApiKey(req);

  if (!key) return null;

  if (
    process.env.GALAXY_API_KEY &&
    safeEqual(key, process.env.GALAXY_API_KEY)
  ) {
    return {
      type: "master",
      userId: null,
      keyId: null
    };
  }

  const accountKey = await authenticateApiKey(key);

  if (!accountKey) return null;

  return {
    type: "account",
    userId: accountKey.user_id,
    keyId: accountKey.key_id,
    email: accountKey.email
  };
}

async function requireAccount(req, res, next) {
  try {
    const session = getSessionUser(req);

    if (!session) {
      return res.status(401).json({
        error: "unauthorized",
        message: "Войди в аккаунт Galaxy."
      });
    }

    const user = await findAccountBySession(session);

    if (!user) {
      return res.status(401).json({
        error: "session_expired",
        message: "Сессия закончилась. Войди снова."
      });
    }

    req.account = user;
    next();
  } catch (error) {
    next(error);
  }
}

function limit(req, res, next) {
  const key = getProvidedApiKey(req) || req.ip;
  const now = Date.now();

  const windowMs = Number(
    process.env.RATE_LIMIT_WINDOW_MS || 60000
  );

  const max = Number(
    process.env.RATE_LIMIT_MAX || 30
  );

  let bucket = buckets.get(key);

  if (!bucket || now - bucket.start >= windowMs) {
    bucket = {
      start: now,
      count: 0
    };

    buckets.set(key, bucket);
  }

  if (bucket.count >= max) {
    const seconds = Math.max(
      1,
      Math.ceil((windowMs - (now - bucket.start)) / 1000)
    );

    res.set("Retry-After", String(seconds));

    return res.status(429).json({
      error: "galaxy_rate_limit",
      message: "Galaxy AI request limit reached.",
      retryAfterSeconds: seconds
    });
  }

  bucket.count++;
  next();
}

function normalize(body) {
  if (Array.isArray(body.messages)) {
    return body.messages
      .filter(message =>
        message &&
        ["system", "user", "assistant"].includes(message.role)
      )
      .map(message => ({
        role: message.role,
        content: String(message.content ?? "")
      }))
      .filter(message => message.content.trim())
      .slice(-30);
  }

  const history = Array.isArray(body.history)
    ? body.history
    : [];

  const messages = history
    .filter(message =>
      message &&
      ["system", "user", "assistant"].includes(message.role)
    )
    .map(message => ({
      role: message.role,
      content: String(message.content ?? "")
    }))
    .filter(message => message.content.trim())
    .slice(-29);

  if (String(body.message ?? "").trim()) {
    messages.push({
      role: "user",
      content: String(body.message).trim()
    });
  }

  return messages;
}

/* -------------------- WEBSITE -------------------- */

app.use(express.static(path.resolve(__dirname, "../public")));

app.get("/", (_req, res) => {
  res.sendFile(path.resolve(__dirname, "../public/index.html"));
});

app.get("/health", (_req, res) => {
  res.json({
    service: "Galaxy AI Server",
    version: "1.2.0",
    model: "Galaxy Flash 1.2",
    status: "running"
  });
});

/* -------------------- ACCOUNT API -------------------- */

app.post("/api/account/register", async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    const result = await registerAccount(email, password);

    res.status(201).json({
      success: true,
      token: result.token,
      user: result.user
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/account/login", async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    const result = await loginAccount(email, password);

    res.json({
      success: true,
      token: result.token,
      user: result.user
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/account/me", requireAccount, (req, res) => {
  res.json({
    success: true,
    user: req.account
  });
});

app.get("/api/account/keys", requireAccount, async (req, res, next) => {
  try {
    const keys = await listApiKeys(req.account.id);

    res.json({
      success: true,
      keys
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/account/keys", requireAccount, async (req, res, next) => {
  try {
    const key = await createApiKey(
      req.account.id,
      req.body?.name || "Galaxy API key"
    );

    res.status(201).json({
      success: true,
      key
    });
  } catch (error) {
    next(error);
  }
});

app.delete(
  "/api/account/keys/:id",
  requireAccount,
  async (req, res, next) => {
    try {
      const keyId = Number(req.params.id);

      if (!Number.isSafeInteger(keyId) || keyId <= 0) {
        return res.status(400).json({
          error: "invalid_key_id"
        });
      }

      const revoked = await revokeApiKey(
        req.account.id,
        keyId
      );

      if (!revoked) {
        return res.status(404).json({
          error: "key_not_found"
        });
      }

      res.json({
        success: true
      });
    } catch (error) {
      next(error);
    }
  }
);

app.get("/api/account/usage", requireAccount, async (req, res, next) => {
  try {
    const accountUsage = await getAccountUsage(req.account.id);

    res.json({
      success: true,
      usage: accountUsage
    });
  } catch (error) {
    next(error);
  }
});

/* -------------------- GALAXY AI API -------------------- */

app.get("/api/usage", async (req, res, next) => {
  try {
    const auth = await authenticateRequest(req);

    if (!auth || auth.type !== "master") {
      return res.status(401).json({
        error: "unauthorized",
        message: "Master API key required."
      });
    }

    res.json({
      service: "Galaxy AI",
      ...usage,
      note: "Counters are in-memory and reset on restart."
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/chat", limit, async (req, res, next) => {
  let auth = null;

  try {
    auth = await authenticateRequest(req);

    if (!auth) {
      return res.status(401).json({
        error: "unauthorized",
        message: "Valid Galaxy API key required."
      });
    }

    const messages = normalize(req.body || {});

    if (
      !messages.length ||
      !messages.some(message => message.role === "user")
    ) {
      return res.status(400).json({
        error: "invalid_request",
        message: "Provide message or messages with a user message."
      });
    }

    usage.total++;

    try {
      const result = await askEngine(
        "galaxy-flash-1.2",
        messages
      );

      usage.success++;

      usage.byEngine[result.engine] =
        (usage.byEngine[result.engine] || 0) + 1;

      if (auth.type === "account") {
        await recordApiRequest(
          auth.userId,
          auth.keyId,
          result.engine,
          true
        );
      }

      res.json({
        reply: result.reply,
        provider: "galaxy-ai",
        engine: result.engine,
        model: result.model,
        fallbackUsed: false,
        requestId: randomUUID()
      });
    } catch (error) {
      usage.failed++;

      if (auth.type === "account") {
        await recordApiRequest(
          auth.userId,
          auth.keyId,
          "galaxy-flash-1.2",
          false
        ).catch(() => {});
      }

      throw error;
    }
  } catch (error) {
    if (error.retryAfter) {
      res.set("Retry-After", String(error.retryAfter));
    }

    const status = Number(error.status);

    res.status(
      status >= 400 && status <= 599
        ? status
        : 502
    ).json({
      error: status === 429
        ? "provider_rate_limit"
        : "provider_error",
      message: error.message ||
        "Galaxy AI could not complete the request.",
      retryAfterSeconds: error.retryAfter
        ? Number(error.retryAfter) || undefined
        : undefined,
      requestId: randomUUID()
    });
  }
});

/* -------------------- ERROR HANDLER -------------------- */

app.use((error, _req, res, _next) => {
  if (error instanceof SyntaxError && "body" in error) {
    return res.status(400).json({
      error: "invalid_json"
    });
  }

  const status = Number(error.status);

  if (status >= 400 && status <= 599) {
    return res.status(status).json({
      error: "request_error",
      message: error.message
    });
  }

  console.error("[Galaxy Server]", error);

  res.status(500).json({
    error: "internal_error",
    message: "Unexpected server error."
  });
});

app.listen(PORT, () => {
  console.log(`Galaxy AI Server listening on ${PORT}`);
});
