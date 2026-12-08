import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import bcrypt from "bcryptjs";
import { pool, initDb } from "./db.js";

const SESSION_SECRET = process.env.SESSION_SECRET || "";

let dbReady = false;
let dbInitPromise = null;

function requireSessionSecret() {
  if (SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET must contain at least 32 characters.");
  }
}

async function ensureDb() {
  if (dbReady) return;

  if (!dbInitPromise) {
    dbInitPromise = initDb()
      .then(() => {
        dbReady = true;
      })
      .catch(error => {
        dbInitPromise = null;
        throw error;
      });
  }

  await dbInitPromise;
}

function hashApiKey(key) {
  return createHash("sha256").update(key).digest("hex");
}

function createSession(user) {
  requireSessionSecret();

  const payload = Buffer.from(JSON.stringify({
    userId: String(user.id),
    email: user.email,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

function verifySession(token) {
  try {
    requireSessionSecret();

    if (typeof token !== "string") return null;

    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const expected = createHmac("sha256", SESSION_SECRET)
      .update(payload)
      .digest();

    const actual = Buffer.from(signature, "base64url");

    if (
      actual.length !== expected.length ||
      !timingSafeEqual(actual, expected)
    ) {
      return null;
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!data.userId || !data.exp || data.exp < Date.now()) {
      return null;
    }

    return data;
  } catch {
    return null;
  }
}

export function getSessionUser(req) {
  const authorization = req.get("authorization") || "";
  const token = authorization.replace(/^Bearer\s+/i, "").trim();

  if (!token) return null;

  return verifySession(token);
}

export async function registerAccount(email, password) {
  await ensureDb();

  const normalizedEmail = String(email || "").trim().toLowerCase();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    const error = new Error("Укажи корректный email.");
    error.status = 400;
    throw error;
  }

  if (typeof password !== "string" || password.length < 8) {
    const error = new Error("Пароль должен содержать минимум 8 символов.");
    error.status = 400;
    throw error;
  }

  if (password.length > 128) {
    const error = new Error("Пароль слишком длинный.");
    error.status = 400;
    throw error;
  }

  const existing = await pool.query(
    "SELECT id FROM users WHERE email = $1 LIMIT 1",
    [normalizedEmail]
  );

  if (existing.rowCount > 0) {
    const error = new Error("Аккаунт с таким email уже существует.");
    error.status = 409;
    throw error;
  }

  const passwordHash = await bcrypt.hash(password, 12);

  const result = await pool.query(
    `INSERT INTO users (email, password_hash)
     VALUES ($1, $2)
     RETURNING id, email, created_at`,
    [normalizedEmail, passwordHash]
  );

  const user = result.rows[0];

  return {
    user,
    token: createSession(user)
  };
}

export async function loginAccount(email, password) {
  await ensureDb();

  const normalizedEmail = String(email || "").trim().toLowerCase();

  const result = await pool.query(
    `SELECT id, email, password_hash, created_at, disabled
     FROM users
     WHERE email = $1
     LIMIT 1`,
    [normalizedEmail]
  );

  const user = result.rows[0];

  if (
    !user ||
    user.disabled ||
    !user.password_hash ||
    typeof password !== "string" ||
    !(await bcrypt.compare(password, user.password_hash))
  ) {
    const error = new Error("Неверный email или пароль.");
    error.status = 401;
    throw error;
  }

  return {
    user: {
      id: user.id,
      email: user.email,
      created_at: user.created_at
    },
    token: createSession(user)
  };
}

export async function findAccountBySession(session) {
  await ensureDb();

  if (!session?.userId) return null;

  const result = await pool.query(
    `SELECT id, email, created_at
     FROM users
     WHERE id = $1 AND disabled = FALSE
     LIMIT 1`,
    [session.userId]
  );

  return result.rows[0] || null;
}

export async function createApiKey(userId, name = "Galaxy API key") {
  await ensureDb();

  const safeName = String(name || "Galaxy API key")
    .trim()
    .slice(0, 60);

  const secret = `galaxy_${randomBytes(32).toString("hex")}`;
  const keyHash = hashApiKey(secret);
  const keyPrefix = secret.slice(0, 15);

  const result = await pool.query(
    `INSERT INTO api_keys (user_id, key_hash, key_prefix)
     VALUES ($1, $2, $3)
     RETURNING id, key_prefix, created_at`,
    [userId, keyHash, keyPrefix]
  );

  return {
    id: result.rows[0].id,
    name: safeName,
    key: secret,
    prefix: result.rows[0].key_prefix,
    createdAt: result.rows[0].created_at
  };
}

export async function listApiKeys(userId) {
  await ensureDb();

  const result = await pool.query(
    `SELECT id, key_prefix, created_at, revoked_at
     FROM api_keys
     WHERE user_id = $1
     ORDER BY created_at DESC`,
    [userId]
  );

  return result.rows.map(row => ({
    id: row.id,
    prefix: row.key_prefix,
    createdAt: row.created_at,
    revoked: Boolean(row.revoked_at)
  }));
}

export async function revokeApiKey(userId, keyId) {
  await ensureDb();

  const result = await pool.query(
    `UPDATE api_keys
     SET revoked_at = NOW()
     WHERE id = $1
       AND user_id = $2
       AND revoked_at IS NULL
     RETURNING id`,
    [keyId, userId]
  );

  return result.rowCount > 0;
}

export async function authenticateApiKey(key) {
  await ensureDb();

  if (typeof key !== "string" || !key.startsWith("galaxy_")) {
    return null;
  }

  const keyHash = hashApiKey(key);

  const result = await pool.query(
    `SELECT
       api_keys.id AS key_id,
       api_keys.user_id,
       users.email
     FROM api_keys
     JOIN users ON users.id = api_keys.user_id
     WHERE api_keys.key_hash = $1
       AND api_keys.revoked_at IS NULL
       AND users.disabled = FALSE
     LIMIT 1`,
    [keyHash]
  );

  return result.rows[0] || null;
}

export async function recordApiRequest(userId, keyId, engine, success) {
  await ensureDb();

  await pool.query(
    `INSERT INTO api_requests (user_id, api_key_id, engine, success)
     VALUES ($1, $2, $3, $4)`,
    [userId, keyId || null, engine || "galaxy-flash-1.2", Boolean(success)]
  );
}

export async function getAccountUsage(userId) {
  await ensureDb();

  const result = await pool.query(
    `SELECT
       COUNT(*)::int AS total,
       COUNT(*) FILTER (WHERE success = TRUE)::int AS successful,
       COUNT(*) FILTER (WHERE success = FALSE)::int AS failedimport { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import bcrypt from "bcryptjs";
import { pool, initDb } from "./db.js";

const SESSION_SECRET = process.env.SESSION_SECRET || "";

let dbReady = false;
let dbInitPromise = null;

function requireSessionSecret() {
  if (SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET must contain at least 32 characters.");
  }
}

async function ensureDb() {
  if (dbReady) return;

  if (!dbInitPromise) {
    dbInitPromise = initDb()
      .then(() => {
        dbReady = true;
      })
      .catch(error => {
        dbInitPromise = null;
        throw error;
      });
  }

  await dbInitPromise;
}

function hashApiKey(key) {
  return createHash("sha256").update(key).digest("hex");
}

function createSession(user) {
  requireSessionSecret();

  const payload = Buffer.from(JSON.stringify({
    userId: String(user.id),
    email: user.email,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

function verifySession(token) {
  try {
    requireSessionSecret();

    if (typeof token !== "string") return null;

    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [payload, signature] = parts;

    const expected = createHmac("sha256", SESSION_SECRET)
      .update(payload)
      .digest();

    const actual = Buffer.from(signature, "base64url");

    if (
      actual.length !== expected.length ||
      !timingSafeEqual(actual, expected)
    ) {
      return null;
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!data.userId || !data.exp || data.exp < Date.now()) {
      return null;
    }

    return data;
  } catch {
    return null;
  }
}

export function getSessionUser(req) {
  const authorization = req.get("authorization") || "";
  const token = authorization.replace(/^Bearer\s+/i, "").trim();

  if (!token) return null;

  return verifySession(token);
}

export async function registerAccount(email, password) {
  await ensureDb();

  const normalizedEmail = String(email || "").trim().toLowerCase();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    const error = new Error("Укажи корректный email.");
    error.status = 400;
    throw error;
  }

  if (typeof password !== "string" || password.length < 8) {
    const error = new Error("Пароль должен содержать минимум 8 символов.");
    error.status = 400;
    throw error;
  }

  if (password.length > 128) {
    const error = new Error("Пароль слишком длинный.");
    error.status = 400;
    throw error;
  }

  const existing = await pool.query(
    "SELECT id FROM users WHERE email = $1 LIMIT 1",
    [normalizedEmail]
  );

  if (existing.rowCount > 0) {
    const error = new Error("Аккаунт с таким email уже существует.");
    error.status = 409;
    throw error;
  }

  const passwordHash = await bcrypt.hash(password, 12);

  const result = await pool.query(
    `INSERT INTO users (email, password_hash)
     VALUES ($1, $2)
     RETURNING id, email, created_at`,
    [normalizedEmail, passwordHash]
  );

  const user = result.rows[0];

  return {
    user,
    token: createSession(user)
  };
}

export async function loginAccount(email, password) {
  await ensureDb();

  const normalizedEmail = String(email || "").trim().toLowerCase();

  const result = await pool.query(
    `SELECT id, email, password_hash, created_at, disabled
     FROM users
     WHERE email = $1
     LIMIT 1`,
    [normalizedEmail]
  );

  const user = result.rows[0];

  if (
    !user ||
    user.disabled ||
    !user.password_hash ||
    typeof password !== "string" ||
    !(await bcrypt.compare(password, user.password_hash))
  ) {
    const error = new Error("Неверный email или пароль.");
    error.status = 401;
    throw error;
  }

  return {
    user: {
      id: user.id,
      email: user.email,
      created_at: user.created_at
    },
    token: createSession(user)
  };
}

export async function findAccountBySession(session) {
  await ensureDb();

  if (!session?.userId) return null;

  const result = await pool.query(
    `SELECT id, email, created_at
     FROM users
     WHERE id = $1 AND disabled = FALSE
     LIMIT 1`,
    [session.userId]
  );

  return result.rows[0] || null;
}

export async function createApiKey(userId, name = "Galaxy API key") {
  await ensureDb();

  const safeName = String(name || "Galaxy API key")
    .trim()
    .slice(0, 60);

  const secret = `galaxy_${randomBytes(32).toString("hex")}`;
  const keyHash = hashApiKey(secret);
  const keyPrefix = secret.slice(0, 15);

  const result = await pool.query(
    `INSERT INTO api_keys (user_id, key_hash, key_prefix)
     VALUES ($1, $2, $3)
     RETURNING id, key_prefix, created_at`,
    [userId, keyHash, keyPrefix]
  );

  return {
    id: result.rows[0].id,
    name: safeName,
    key: secret,
    prefix: result.rows[0].key_prefix,
    createdAt: result.rows[0].created_at
  };
}

export async function listApiKeys(userId) {
  await ensureDb();

  const result = await pool.query(
    `SELECT id, key_prefix, created_at, revoked_at
     FROM api_keys
     WHERE user_id = $1
     ORDER BY created_at DESC`,
    [userId]
  );

  return result.rows.map(row => ({
    id: row.id,
    prefix: row.key_prefix,
    createdAt: row.created_at,
    revoked: Boolean(row.revoked_at)
  }));
}

export async function revokeApiKey(userId, keyId) {
  await ensureDb();

  const result = await pool.query(
    `UPDATE api_keys
     SET revoked_at = NOW()
     WHERE id = $1
       AND user_id = $2
       AND revoked_at IS NULL
     RETURNING id`,
    [keyId, userId]
  );

  return result.rowCount > 0;
}

export async function authenticateApiKey(key) {
  await ensureDb();

  if (typeof key !== "string" || !key.startsWith("galaxy_")) {
    return null;
  }

  const keyHash = hashApiKey(key);

  const result = await pool.query(
    `SELECT
       api_keys.id AS key_id,
       api_keys.user_id,
       users.email
     FROM api_keys
     JOIN users ON users.id = api_keys.user_id
     WHERE api_keys.key_hash = $1
       AND api_keys.revoked_at IS NULL
       AND users.disabled = FALSE
     LIMIT 1`,
    [keyHash]
  );

  return result.rows[0] || null;
}

export async function recordApiRequest(userId, keyId, engine, success) {
  await ensureDb();

  await pool.query(
    `INSERT INTO api_requests (user_id, api_key_id, engine, success)
     VALUES ($1, $2, $3, $4)`,
    [userId, keyId || null, engine || "galaxy-flash-1.2", Boolean(success)]
  );
}

export async function getAccountUsage(userId) {
  await ensureDb();

  const result = await pool.query(
    `SELECT
       COUNT(*)::int AS total,
       COUNT(*) FILTER (WHERE success = TRUE)::int AS successful,
       COUNT(*) FILTER (WHERE success = FALSE)::int AS failed
     FROM api_requests
     WHERE user_id = $1`,
    [userId]
  );

  return result.rows[0] || {
    total: 0,
    successful: 0,
    failed: 0
  };
}
     FROM api_requests
     WHERE user_id = $1`,
    [userId]
  );

  return result.rows[0] || {
    total: 0,
    successful: 0,
    failed: 0
  };
}
