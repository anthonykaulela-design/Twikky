/**
 * server.js
 * Updated for Twikky / Facebook-like backend:
 *  - Mounts all existing routes/ (auth, messages, presence, upload, posts, stories, etc.)
 *  - CORS + OPTIONS preflight allowing Range / Accept-Ranges for cross-origin media
 *  - Native Express sendFile() byte-range (206) streaming for voice & video notes in /uploads
 *  - Reads sidecar .meta.json so .webm audio vs .webm video never get the wrong Content-Type
 */

"use strict";

const fs = require("fs");
const path = require("path");
const express = require("express");
const helmet = require("helmet");
const morgan = require("morgan");

require("dotenv").config();

const PORT = Number(process.env.PORT || 3000);
const UPLOADS_DIR = path.resolve(__dirname, "uploads");
const FRONTEND_DIR = path.resolve(__dirname, "frontend");

fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const ALLOWED_ORIGINS = new Set([
  "https://twikky.tebogoanthony455.workers.dev",
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:5173",
]);

const EXT_TO_MIME = {
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".ogv": "video/ogg",
  ".mov": "video/quicktime",
  ".3gp": "video/3gpp",
  ".mkv": "video/x-matroska",
  ".m4a": "audio/mp4",
  ".mp3": "audio/mpeg",
  ".ogg": "audio/ogg",
  ".opus": "audio/opus",
  ".wav": "audio/wav",
  ".aac": "audio/aac",
};

function safeMount(routePath, modulePath) {
  try {
    const mod = require(modulePath);
    const router = mod && mod.router ? mod.router : mod;
    if (typeof router === "function" || (router && typeof router.use === "function")) {
      app.use(routePath, router);
    }
  } catch (err) {
    console.warn(`[route skip] ${routePath} (${modulePath}): ${err.message}`);
  }
}

function readSidecarMeta(filePath) {
  const metaPath = `${filePath}.meta.json`;
  try {
    if (fs.existsSync(metaPath)) {
      return JSON.parse(fs.readFileSync(metaPath, "utf8"));
    }
  } catch (_) {
    // Ignore malformed metadata
  }
  return null;
}

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use((req, res, next) => {
  req.setTimeout(0);
  res.setTimeout(0);
  next();
});

// ---------------------------------------------------------------------------
// 1. CORS & Preflight
// ---------------------------------------------------------------------------
app.use((req, res, next) => {
  const origin = req.headers.origin;
  const isAllowed =
    !origin ||
    ALLOWED_ORIGINS.has(origin) ||
    /^https:\/\/[a-z0-9-]+\.tebogoanthony455\.workers\.dev$/i.test(origin);

  if (origin && isAllowed) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, Cache-Control, Pragma, Range, If-Range, X-User-Id"
    );
    res.setHeader(
      "Access-Control-Expose-Headers",
      "Accept-Ranges, Content-Length, Content-Range, Content-Type"
    );
  }

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  return next();
});

// ---------------------------------------------------------------------------
// 2. Core Middleware
// ---------------------------------------------------------------------------
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
    contentSecurityPolicy: false,
  })
);
app.use(morgan("dev"));
app.use(express.json({ limit: "260mb" }));
app.use(express.urlencoded({ extended: true, limit: "260mb" }));

app.use((req, res, next) => {
  if (req.path.startsWith("/api/")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.setHeader("Pragma", "no-cache");
  }
  next();
});

// ---------------------------------------------------------------------------
// 3. Uninterrupted Byte-Range Media Streaming (/uploads)
// ---------------------------------------------------------------------------
app.get("/uploads/:filename", (req, res, next) => {
  const rawName = String(req.params.filename || "");
  if (rawName.endsWith(".meta.json")) {
    return res.status(404).json({ error: "Not found" });
  }

  const safeName = path.basename(rawName);
  if (safeName !== rawName || !/^[a-zA-Z0-9._-]+$/.test(safeName)) {
    return res.status(400).json({ error: "Invalid filename" });
  }

  const filePath = path.join(UPLOADS_DIR, safeName);
  if (!filePath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(filePath)) {
    return res.status(404).json({ error: "Media file not found" });
  }

  const ext = path.extname(safeName).toLowerCase();
  const meta = readSidecarMeta(filePath);
  const contentType =
    (meta && (meta.contentType || meta.mimeType)) ||
    EXT_TO_MIME[ext] ||
    "application/octet-stream";

  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Content-Type", contentType);
  res.setHeader("Cache-Control", "public, max-age=86400");

  return res.sendFile(filePath, { dotfiles: "deny" }, (err) => {
    if (!err) return;
    if (err.code === "ECONNABORTED" || req.aborted || res.headersSent) return;
    return next(err);
  });
});

// ---------------------------------------------------------------------------
// 4. Existing Routes (from routes/)
// ---------------------------------------------------------------------------
safeMount("/api/auth", "./routes/auth");
safeMount("/api/blocks", "./routes/blocks");
safeMount("/api/follows", "./routes/follows");
safeMount("/api/friends", "./routes/friends");
safeMount("/api/groups", "./routes/groups");
safeMount("/api/messages", "./routes/messages");
safeMount("/api/posts", "./routes/posts");
safeMount("/api/presence", "./routes/presence");
safeMount("/api/reactions", "./routes/reactions");
safeMount("/api/recommendations", "./routes/recommendations");
safeMount("/api/search", "./routes/search");
safeMount("/api/stories", "./routes/stories");
safeMount("/api/upload", "./routes/upload");
safeMount("/api/users", "./routes/users");

// ---------------------------------------------------------------------------
// 5. Health & Static Fallback
// ---------------------------------------------------------------------------
app.get("/health", (_req, res) => {
  res.json({ ok: true, uptimeSec: Math.floor(process.uptime()) });
});

if (fs.existsSync(FRONTEND_DIR)) {
  app.use(express.static(FRONTEND_DIR));
}

app.use((err, _req, res, _next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "Voice/video note exceeds upload size limit." });
  }
  console.error("[server error]", err);
  const status = Number(err?.statusCode || err?.status || 500);
  return res.status(status).json({
    error: status >= 500 ? "Internal server error" : err.message || "Request failed",
  });
});

process.on("unhandledRejection", (reason) => {
  console.error("[unhandledRejection]", reason);
});

process.on("uncaughtException", (err) => {
  console.error("[uncaughtException]", err);
});

const server = app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
  console.log(`Streaming media from: ${UPLOADS_DIR}`);
});

server.requestTimeout = 0;
server.headersTimeout = 0;
server.keepAliveTimeout = 65_000;