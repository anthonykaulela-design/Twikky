/**
 * server.js
 * Updated for Twikky / Facebook-like backend:
 *  - Mounts all existing routes/ (auth, messages, presence, upload, posts, stories, etc.)
 *  - CORS + OPTIONS preflight allowing Range / Accept-Ranges for cross-origin media
 *  - Uninterrupted 206 Partial Content byte-range streaming for voice & video notes in /uploads
 *  - No request/response socket timeouts cutting off long audio/video playback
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
  ".m4a": "audio/mp4",
  ".mp3": "audio/mpeg",
  ".ogg": "audio/ogg",
  ".wav": "audio/wav",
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

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

// Prevent Render/Node sockets from killing long voice/video streams
app.use((req, res, next) => {
  req.setTimeout(0);
  res.setTimeout(0);
  next();
});

// ---------------------------------------------------------------------------
// 1. CORS & Preflight (supports Range requests for audio/video playback)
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
      "Content-Type, Authorization, Cache-Control, Pragma, Range, X-User-Id"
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
app.use(express.json({ limit: "160mb" }));
app.use(express.urlencoded({ extended: true, limit: "160mb" }));

app.use((req, res, next) => {
  if (req.path.startsWith("/api/")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.setHeader("Pragma", "no-cache");
  }
  next();
});

// ---------------------------------------------------------------------------
// 3. Uninterrupted Byte-Range Streaming for Voice & Video Notes (/uploads)
// ---------------------------------------------------------------------------
app.all("/uploads/:filename", (req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const rawName = String(req.params.filename || "");
  const safeName = path.basename(rawName);
  if (safeName !== rawName || !/^[a-zA-Z0-9._-]+$/.test(safeName)) {
    return res.status(400).json({ error: "Invalid filename" });
  }

  const filePath = path.join(UPLOADS_DIR, safeName);
  if (!filePath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(filePath)) {
    return res.status(404).json({ error: "Media file not found" });
  }

  const stat = fs.statSync(filePath);
  const totalSize = stat.size;
  const ext = path.extname(safeName).toLowerCase();
  const contentType = EXT_TO_MIME[ext] || "application/octet-stream";

  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Content-Type", contentType);
  res.setHeader("Cache-Control", "public, max-age=86400");

  const rangeHeader = req.headers.range;
  let start = 0;
  let end = totalSize - 1;
  let statusCode = 200;

  if (rangeHeader) {
    const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
    if (!match) {
      res.setHeader("Content-Range", `bytes */${totalSize}`);
      return res.status(416).end();
    }

    if (match[1] === "" && match[2] !== "") {
      // Suffix range: bytes=-500
      const suffixLen = Number(match[2]);
      start = Math.max(totalSize - suffixLen, 0);
      end = totalSize - 1;
    } else {
      start = match[1] ? Number(match[1]) : 0;
      end = match[2] ? Number(match[2]) : totalSize - 1;
    }

    if (
      Number.isNaN(start) ||
      Number.isNaN(end) ||
      start < 0 ||
      start > end ||
      end >= totalSize
    ) {
      res.setHeader("Content-Range", `bytes */${totalSize}`);
      return res.status(416).end();
    }

    statusCode = 206;
    res.setHeader("Content-Range", `bytes ${start}-${end}/${totalSize}`);
  }

  const chunkSize = end - start + 1;
  res.status(statusCode);
  res.setHeader("Content-Length", String(chunkSize));

  if (req.method === "HEAD") {
    return res.end();
  }

  const stream = fs.createReadStream(filePath, { start, end });
  stream.on("error", (err) => {
    console.error("[media stream error]", err);
    if (!res.headersSent) {
      res.status(500).end();
    } else {
      res.destroy(err);
    }
  });
  req.on("aborted", () => stream.destroy());
  res.on("close", () => {
    if (!res.writableFinished) stream.destroy();
  });

  return stream.pipe(res);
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

// Error handler (including multer upload limits)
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