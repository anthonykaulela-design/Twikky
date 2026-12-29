/**
 * server.js
 * Full standalone Express server for:
 *  - Accurate online/offline presence (UTC + TTL + optional TiDB Cloud/MySQL)
 *  - Range-request (206) voice-note streaming & upload
 *  - Cache-safe API responses & structured error handling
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
  // mysql2 not installed; in-memory presence store will be used
}

const PORT = Number(process.env.PORT || 3000);
const OFFLINE_GRACE_MS = Number(process.env.OFFLINE_GRACE_MS || 60_000);
const VOICE_NOTES_DIR = path.resolve(
  process.env.VOICE_NOTES_DIR || path.join(__dirname, "storage", "voice-notes")
);
const PUBLIC_DIR = path.resolve(process.env.PUBLIC_DIR || path.join(__dirname, "public"));
const MAX_AUDIO_BYTES = Number(process.env.MAX_AUDIO_BYTES || 15 * 1024 * 1024);

fs.mkdirSync(VOICE_NOTES_DIR, { recursive: true });
fs.mkdirSync(PUBLIC_DIR, { recursive: true });

const app = express();
app.disable("x-powered-by");

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: false }));

// Basic CORS / security headers for multi-page & API calls
app.use((req, res, next) => {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("Referrer-Policy", "strict-origin-when-cross-origin");
  if (req.path.startsWith("/api/")) {
    res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.set("Pragma", "no-cache");
  }
  next();
});

// Lightweight session/user resolver (replace with your JWT/cookie/session auth)
function attachUser(req, _res, next) {
  const headerUserId = req.header("x-user-id");
  const bodyUserId = req.body && req.body.userId;
  const queryUserId = req.query && req.query.userId;
  const rawId = req.sessionUserId || headerUserId || bodyUserId || queryUserId;
  req.user = rawId ? { id: String(rawId).trim() } : null;
  next();
}
app.use(attachUser);

// ---------------------------------------------------------------------------
// Presence Store (TiDB Cloud / MySQL with automatic in-memory fallback)
// ---------------------------------------------------------------------------
const memoryPresence = new Map(); // userId -> { userId, lastSeenEpochMs, explicitOffline }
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
// Presence Routes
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
// Voice Note Upload (Base64 / Data URL) & Byte-Range Streaming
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

// Range-capable streaming route (prevents browsers from aborting mid-note)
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

  res.set("Accept-Ranges", "bytes");
  res.set("Content-Type", contentType);
  res.set("Cache-Control", "public, max-age=31536000, immutable");

  const rangeHeader = req.headers.range;
  if (!rangeHeader) {
    res.set("Content-Length", String(totalSize));
    return fs.createReadStream(filePath).pipe(res);
  }

  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
  if (!match) {
    res.set("Content-Range", `bytes */${totalSize}`);
    return res.status(416).end();
  }

  const start = match[1] ? Number(match[1]) : 0;
  const end = match[2] ? Number(match[2]) : totalSize - 1;

  if (Number.isNaN(start) || Number.isNaN(end) || start > end || end >= totalSize) {
    res.set("Content-Range", `bytes */${totalSize}`);
    return res.status(416).end();
  }

  const chunkSize = end - start + 1;
  res.status(206);
  res.set("Content-Range", `bytes ${start}-${end}/${totalSize}`);
  res.set("Content-Length", String(chunkSize));

  return fs.createReadStream(filePath, { start, end }).pipe(res);
});

// ---------------------------------------------------------------------------
// Static Frontend & Error Handlers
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
// Start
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