/**
 * server.js
 * Full standalone Express server for:
 *  - CORS + OPTIONS preflight support for Cloudflare Workers -> Render calls
 *  - Auth routes (/api/auth/register, /api/auth/login, /api/auth/logout, /api/auth/me)
 *  - Accurate online/offline presence (UTC + TTL + optional TiDB Cloud/MySQL)
 *  - Messages endpoints (/api/messages/:roomId)
 *  - Range-request (206) voice-note streaming & Base64 upload
 */

"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");

// Optional: npm install mysql2 dotenv
require("dotenv").config();
let mysql = null;
try {
  mysql = require("mysql2/promise");
} catch (_) {
  // mysql2 not installed; in-memory stores will be used
}

const PORT = Number(process.env.PORT || 3000);
const OFFLINE_GRACE_MS = Number(process.env.OFFLINE_GRACE_MS || 60_000);
const VOICE_NOTES_DIR = path.resolve(
  process.env.VOICE_NOTES_DIR || path.join(__dirname, "storage", "voice-notes")
);
const PUBLIC_DIR = path.resolve(process.env.PUBLIC_DIR || path.join(__dirname, "public"));
const MAX_AUDIO_BYTES = Number(process.env.MAX_AUDIO_BYTES || 15 * 1024 * 1024);
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString("hex");

fs.mkdirSync(VOICE_NOTES_DIR, { recursive: true });
fs.mkdirSync(PUBLIC_DIR, { recursive: true });

const ALLOWED_ORIGINS = new Set([
  "https://twikky.tebogoanthony455.workers.dev",
  "http://localhost:3000",
  "http://127.0.0.1:3000",
]);

const app = express();
app.disable("x-powered-by");

// ---------------------------------------------------------------------------
// 1. CORS & Preflight (MUST come before body parsers, auth, and routes)
// ---------------------------------------------------------------------------
app.use((req, res, next) => {
  const origin = req.headers.origin;
  const isAllowed =
    origin &&
    (ALLOWED_ORIGINS.has(origin) ||
      /^https:\/\/[a-z0-9-]+\.tebogoanthony455\.workers\.dev$/i.test(origin));

  if (isAllowed) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, Cache-Control, Pragma, X-User-Id"
    );
  }

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  return next();
});

// ---------------------------------------------------------------------------
// 2. Middleware
// ---------------------------------------------------------------------------
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: false }));

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  if (req.path.startsWith("/api/")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.setHeader("Pragma", "no-cache");
  }
  next();
});

// ---------------------------------------------------------------------------
// 3. Auth Helpers (PBKDF2 password hashing + signed bearer tokens)
// ---------------------------------------------------------------------------
const usersByEmail = new Map(); // email -> { id, email, name, passwordHash, salt }
const usersById = new Map(); // id -> user
const sessionsByToken = new Map(); // token -> { userId, expiresAtMs }

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const actualBuf = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function signToken(userId) {
  const raw = crypto.randomBytes(24).toString("hex");
  const sig = crypto
    .createHmac("sha256", AUTH_SECRET)
    .update(`${userId}:${raw}`)
    .digest("hex");
  const token = `${userId}.${raw}.${sig}`;
  sessionsByToken.set(token, {
    userId,
    expiresAtMs: Date.now() + 7 * 24 * 60 * 60 * 1000,
  });
  return token;
}

function parseBearerToken(req) {
  const auth = req.header("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return match ? match[1].trim() : null;
}

function attachUser(req, _res, next) {
  const token = parseBearerToken(req);
  if (token) {
    const session = sessionsByToken.get(token);
    if (session && session.expiresAtMs > Date.now()) {
      const user = usersById.get(session.userId);
      if (user) {
        req.user = { id: user.id, email: user.email, name: user.name };
        return next();
      }
    }
  }

  const headerUserId = req.header("x-user-id");
  const bodyUserId = req.body && req.body.userId;
  const queryUserId = req.query && req.query.userId;
  const rawId = headerUserId || bodyUserId || queryUserId;
  req.user = rawId ? { id: String(rawId).trim() } : null;
  return next();
}
app.use(attachUser);

// ---------------------------------------------------------------------------
// 4. Auth Routes
// ---------------------------------------------------------------------------
app.post("/api/auth/register", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const name = String(req.body?.name || email.split("@")[0] || "User").trim();

  if (!email || password.length < 6) {
    return res.status(400).json({
      ok: false,
      error: "Valid email and password (min 6 chars) are required",
    });
  }

  if (usersByEmail.has(email)) {
    return res.status(409).json({ ok: false, error: "Account already exists" });
  }

  const id = String(req.body?.userId || crypto.randomBytes(6).toString("hex"));
  const user = {
    id,
    email,
    name,
    passwordHash: hashPassword(password),
  };

  usersByEmail.set(email, user);
  usersById.set(id, user);

  const token = signToken(id);
  return res.status(201).json({
    ok: true,
    token,
    user: { id: user.id, email: user.email, name: user.name },
  });
});

app.post("/api/auth/login", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!email || !password) {
    return res.status(400).json({ ok: false, error: "Email and password are required" });
  }

  const user = usersByEmail.get(email);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ ok: false, error: "Invalid email or password" });
  }

  const token = signToken(user.id);
  return res.json({
    ok: true,
    token,
    user: { id: user.id, email: user.email, name: user.name },
  });
});

app.post("/api/auth/logout", (req, res) => {
  const token = parseBearerToken(req);
  if (token) sessionsByToken.delete(token);
  return res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  if (!req.user) {
    return res.status(401).json({ ok: false, error: "Not authenticated" });
  }
  return res.json({ ok: true, user: req.user });
});

// ---------------------------------------------------------------------------
// 5. Presence Store (TiDB Cloud / MySQL with automatic in-memory fallback)
// ---------------------------------------------------------------------------
const memoryPresence = new Map(); // userId -> { userId, lastSeenEpochMs, explicitOffline }
const messagesByRoom = new Map(); // roomId -> Array<Message>
let dbPool = null;

async function initPresenceDb() {
  if (!mysql) return;
  const host = process.env.TIDB_HOST || process.env.DB_HOST;
  const user = process.env.TIDB_USER || process.env.DB_USER;
  const password = process.env.TIDB_PASSWORD || process.env.DB_PASSWORD;
  const database = process.env.TIDB_DATABASE || process.env.DB_NAME;
  const port = Number(process.env.TIDB_PORT || process.env.DB_PORT || 4000);

  if (!host || !user || !database) return;

  dbPool = mysql.createPool({
    host,
    port,
    user,
    password,
    database,
    waitForConnections: true,
    connectionLimit: 10,
    ssl:
      process.env.TIDB_SSL === "false"
        ? undefined
        : { minVersion: "TLSv1.2", rejectUnauthorized: true },
  });

  await dbPool.query(`
    CREATE TABLE IF NOT EXISTS user_presence (
      user_id VARCHAR(128) PRIMARY KEY,
      last_seen_epoch_ms BIGINT NOT NULL,
      explicit_offline TINYINT(1) NOT NULL DEFAULT 0,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
  `);
}

async function upsertHeartbeat(userId, nowMs) {
  const record = { userId, lastSeenEpochMs: nowMs, explicitOffline: false };
  memoryPresence.set(userId, record);

  if (dbPool) {
    await dbPool.query(
      `INSERT INTO user_presence (user_id, last_seen_epoch_ms, explicit_offline)
       VALUES (?, ?, 0)
       ON DUPLICATE KEY UPDATE last_seen_epoch_ms = VALUES(last_seen_epoch_ms), explicit_offline = 0`,
      [userId, nowMs]
    );
  }
}

async function setExplicitOffline(userId, nowMs) {
  const existing = memoryPresence.get(userId) || { userId, lastSeenEpochMs: nowMs };
  memoryPresence.set(userId, { ...existing, explicitOffline: true });

  if (dbPool) {
    await dbPool.query(
      `INSERT INTO user_presence (user_id, last_seen_epoch_ms, explicit_offline)
       VALUES (?, ?, 1)
       ON DUPLICATE KEY UPDATE explicit_offline = 1`,
      [userId, nowMs]
    );
  }
}

async function listPresenceRecords(requestedIds = null) {
  if (dbPool) {
    let rows;
    if (requestedIds && requestedIds.length > 0) {
      const placeholders = requestedIds.map(() => "?").join(",");
      const [result] = await dbPool.query(
        `SELECT user_id, last_seen_epoch_ms, explicit_offline
         FROM user_presence
         WHERE user_id IN (${placeholders})`,
        requestedIds
      );
      rows = result;
    } else {
      const [result] = await dbPool.query(
        `SELECT user_id, last_seen_epoch_ms, explicit_offline FROM user_presence`
      );
      rows = result;
    }
    return rows.map((r) => ({
      userId: String(r.user_id),
      lastSeenEpochMs: Number(r.last_seen_epoch_ms),
      explicitOffline: Boolean(r.explicit_offline),
    }));
  }

  const all = Array.from(memoryPresence.values());
  if (!requestedIds || requestedIds.length === 0) return all;
  const set = new Set(requestedIds);
  return all.filter((u) => set.has(u.userId));
}

// ---------------------------------------------------------------------------
// 6. Presence Routes
// ---------------------------------------------------------------------------
app.post("/api/presence/heartbeat", async (req, res, next) => {
  try {
    const userId = req.user && req.user.id;
    if (!userId) {
      return res.status(401).json({ ok: false, error: "Missing userId" });
    }
    const nowMs = Date.now();
    await upsertHeartbeat(userId, nowMs);
    return res.json({
      ok: true,
      userId,
      serverTimeUtc: new Date(nowMs).toISOString(),
      graceMs: OFFLINE_GRACE_MS,
    });
  } catch (err) {
    return next(err);
  }
});

app.post("/api/presence/offline", async (req, res, next) => {
  try {
    const userId = req.user && req.user.id;
    if (!userId) {
      return res.status(401).json({ ok: false, error: "Missing userId" });
    }
    const nowMs = Date.now();
    await setExplicitOffline(userId, nowMs);
    return res.json({ ok: true, userId, online: false });
  } catch (err) {
    return next(err);
  }
});

app.get("/api/presence", async (req, res, next) => {
  try {
    const nowMs = Date.now();
    const idsParam = typeof req.query.ids === "string" ? req.query.ids.trim() : "";
    const requestedIds = idsParam
      ? idsParam
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : null;

    const records = await listPresenceRecords(requestedIds);
    const users = records.map((u) => {
      const withinGrace = nowMs - u.lastSeenEpochMs <= OFFLINE_GRACE_MS;
      const online = !u.explicitOffline && withinGrace;
      return {
        userId: u.userId,
        online,
        lastSeenEpochMs: u.lastSeenEpochMs,
        lastSeenUtc: new Date(u.lastSeenEpochMs).toISOString(),
      };
    });

    return res.json({
      ok: true,
      serverTimeUtc: new Date(nowMs).toISOString(),
      graceMs: OFFLINE_GRACE_MS,
      users,
    });
  } catch (err) {
    return next(err);
  }
});

// ---------------------------------------------------------------------------
// 7. Messages Routes
// ---------------------------------------------------------------------------
app.get("/api/messages/:roomId", (req, res) => {
  const roomId = String(req.params.roomId || "").trim();
  if (!roomId) {
    return res.status(400).json({ ok: false, error: "Invalid roomId" });
  }
  const messages = messagesByRoom.get(roomId) || [];
  return res.json({ ok: true, roomId, messages });
});

app.post("/api/messages/:roomId", (req, res) => {
  const roomId = String(req.params.roomId || "").trim();
  if (!roomId) {
    return res.status(400).json({ ok: false, error: "Invalid roomId" });
  }

  const body = req.body || {};
  const msg = {
    id: crypto.randomBytes(10).toString("hex"),
    roomId,
    senderId: (req.user && req.user.id) || String(body.senderId || "anonymous"),
    text: typeof body.text === "string" ? body.text : "",
    voiceNoteUrl: typeof body.voiceNoteUrl === "string" ? body.voiceNoteUrl : null,
    mimeType: typeof body.mimeType === "string" ? body.mimeType : null,
    createdAtUtc: new Date().toISOString(),
  };

  const list = messagesByRoom.get(roomId) || [];
  list.push(msg);
  messagesByRoom.set(roomId, list);

  return res.status(201).json({ ok: true, message: msg });
});

// ---------------------------------------------------------------------------
// 8. Voice Note Upload (Base64 / Data URL) & Byte-Range Streaming
// ---------------------------------------------------------------------------
const MIME_TO_EXT = {
  "audio/webm": ".webm",
  "audio/ogg": ".ogg",
  "audio/mpeg": ".mp3",
  "audio/mp4": ".m4a",
  "audio/wav": ".wav",
  "audio/aac": ".aac",
};

const EXT_TO_MIME = Object.fromEntries(
  Object.entries(MIME_TO_EXT).map(([mime, ext]) => [ext, mime])
);

app.post("/api/voice-notes", (req, res) => {
  const { base64, mimeType = "audio/webm" } = req.body || {};
  if (typeof base64 !== "string" || !base64.trim()) {
    return res.status(400).json({ ok: false, error: "base64 audio is required" });
  }

  let detectedMime = mimeType;
  let rawBase64 = base64.trim();
  const dataUrlMatch = rawBase64.match(/^data:(audio\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
  if (dataUrlMatch) {
    detectedMime = dataUrlMatch[1];
    rawBase64 = dataUrlMatch[2];
  }

  const ext = MIME_TO_EXT[detectedMime] || ".webm";
  const buffer = Buffer.from(rawBase64, "base64");

  if (!buffer.length || buffer.length > MAX_AUDIO_BYTES) {
    return res.status(400).json({ ok: false, error: "Invalid or oversized audio payload" });
  }

  const id = crypto.randomBytes(12).toString("hex");
  const filename = `${id}${ext}`;
  const filePath = path.join(VOICE_NOTES_DIR, filename);

  fs.writeFileSync(filePath, buffer);
  return res.status(201).json({
    ok: true,
    id,
    filename,
    mimeType: EXT_TO_MIME[ext] || detectedMime,
    sizeBytes: buffer.length,
    url: `/voice-notes/${filename}`,
  });
});

app.get("/voice-notes/:filename", (req, res) => {
  const safeName = path.basename(req.params.filename);
  if (safeName !== req.params.filename || !/^[a-zA-Z0-9._-]+$/.test(safeName)) {
    return res.status(400).json({ ok: false, error: "Invalid filename" });
  }

  const filePath = path.join(VOICE_NOTES_DIR, safeName);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ ok: false, error: "Voice note not found" });
  }

  const stat = fs.statSync(filePath);
  const totalSize = stat.size;
  const ext = path.extname(safeName).toLowerCase();
  const contentType = EXT_TO_MIME[ext] || "application/octet-stream";

  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Content-Type", contentType);
  res.setHeader("Cache-Control", "public, max-age=31536000, immutable");

  const rangeHeader = req.headers.range;
  if (!rangeHeader) {
    res.setHeader("Content-Length", String(totalSize));
    return fs.createReadStream(filePath).pipe(res);
  }

  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
  if (!match) {
    res.setHeader("Content-Range", `bytes */${totalSize}`);
    return res.status(416).end();
  }

  const start = match[1] ? Number(match[1]) : 0;
  const end = match[2] ? Number(match[2]) : totalSize - 1;

  if (Number.isNaN(start) || Number.isNaN(end) || start > end || end >= totalSize) {
    res.setHeader("Content-Range", `bytes */${totalSize}`);
    return res.status(416).end();
  }

  const chunkSize = end - start + 1;
  res.status(206);
  res.setHeader("Content-Range", `bytes ${start}-${end}/${totalSize}`);
  res.setHeader("Content-Length", String(chunkSize));

  return fs.createReadStream(filePath, { start, end }).pipe(res);
});

// ---------------------------------------------------------------------------
// 9. Static Frontend & Error Handlers
// ---------------------------------------------------------------------------
app.use(
  express.static(PUBLIC_DIR, {
    etag: true,
    maxAge: "5m",
  })
);

app.get("/health", (_req, res) => {
  res.json({ ok: true, uptimeSec: Math.floor(process.uptime()), dbConnected: Boolean(dbPool) });
});

app.use((err, _req, res, _next) => {
  console.error("[server error]", err);
  const status = Number(err.statusCode || err.status || 500);
  res.status(status).json({
    ok: false,
    error: status >= 500 ? "Internal server error" : err.message || "Request failed",
  });
});

process.on("unhandledRejection", (reason) => {
  console.error("[unhandledRejection]", reason);
});

process.on("uncaughtException", (err) => {
  console.error("[uncaughtException]", err);
});

// ---------------------------------------------------------------------------
// 10. Start
// ---------------------------------------------------------------------------
(async () => {
  try {
    await initPresenceDb();
  } catch (err) {
    console.warn("[presence db] falling back to memory store:", err.message);
  }

  app.listen(PORT, () => {
    console.log(`Server listening on http://localhost:${PORT}`);
    console.log(`Voice notes dir: ${VOICE_NOTES_DIR}`);
  });
})();