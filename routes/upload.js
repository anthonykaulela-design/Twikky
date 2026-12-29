const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const multer = require("multer");
const authMiddleware = require("../middleware/auth");

const router = express.Router();

const uploadsDir = path.join(__dirname, "..", "uploads");
fs.mkdirSync(uploadsDir, { recursive: true });

const MIME_TO_EXT = {
  "image/jpeg": ".jpg",
  "image/jpg": ".jpg",
  "image/png": ".png",
  "image/webp": ".webp",
  "image/gif": ".gif",
  "video/mp4": ".mp4",
  "video/webm": ".webm",
  "video/ogg": ".ogv",
  "video/quicktime": ".mov",
  "video/3gpp": ".3gp",
  "video/x-matroska": ".mkv",
  "audio/webm": ".webm",
  "audio/ogg": ".ogg",
  "audio/opus": ".opus",
  "audio/mp4": ".m4a",
  "audio/mpeg": ".mp3",
  "audio/wav": ".wav",
  "audio/x-wav": ".wav",
  "audio/aac": ".aac",
  "audio/3gpp": ".3gp",
};

function parseMimeAndCodec(mimetype = "") {
  const parts = String(mimetype)
    .split(";")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const baseMime = parts[0] || "application/octet-stream";
  const codecPart = parts.find((p) => p.startsWith("codecs="));
  const codecs = codecPart ? codecPart.slice("codecs=".length).replace(/^["']|["']$/g, "") : "";
  return { baseMime, codecs, fullMime: codecs ? `${baseMime}; codecs=${codecs}` : baseMime };
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadsDir),
  filename: (_req, file, cb) => {
    const { baseMime } = parseMimeAndCodec(file.mimetype);
    const origExt = path.extname(file.originalname || "").toLowerCase();
    const ext = MIME_TO_EXT[baseMime] || (/^\.[a-z0-9]{2,5}$/.test(origExt) ? origExt : ".bin");
    const token = crypto.randomBytes(12).toString("hex");
    cb(null, `${Date.now()}-${token}${ext}`);
  },
});

const multerUpload = multer({
  storage,
  limits: {
    fileSize: 250 * 1024 * 1024,
  },
  fileFilter: (_req, file, cb) => {
    const { baseMime } = parseMimeAndCodec(file.mimetype);
    if (
      MIME_TO_EXT[baseMime] ||
      baseMime.startsWith("video/") ||
      baseMime.startsWith("audio/") ||
      baseMime.startsWith("image/")
    ) {
      return cb(null, true);
    }
    const err = new Error("Unsupported media file type.");
    err.statusCode = 400;
    return cb(err);
  },
});

function runSingleUpload(req, res, next) {
  multerUpload.single("file")(req, res, (err) => {
    if (!err) return next();
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ error: "Recorded file is too large (max 250 MB)." });
    }
    return res.status(err.statusCode || 400).json({ error: err.message || "Upload rejected." });
  });
}

// POST /api/upload
router.post("/", authMiddleware, runSingleUpload, (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: "No media file received." });
    }

    const { baseMime, codecs } = parseMimeAndCodec(req.file.mimetype);
    const requestedKind = String(req.body?.mediaType || req.body?.messageType || "").toLowerCase();
    const ext = path.extname(req.file.filename).toLowerCase();

    let mediaType = "image";
    let responseMime = baseMime;

    if (requestedKind === "voice" || requestedKind === "audio" || baseMime.startsWith("audio/")) {
      mediaType = "voice";
      if (baseMime === "video/webm" || ext === ".webm") {
        responseMime = codecs ? `audio/webm; codecs=${codecs}` : "audio/webm";
      }
    } else if (requestedKind === "video" || baseMime.startsWith("video/")) {
      mediaType = "video";
      if (baseMime === "audio/webm") {
        responseMime = codecs ? `video/webm; codecs=${codecs}` : "video/webm";
      }
    } else if ([".m4a", ".mp3", ".ogg", ".opus", ".wav", ".aac"].includes(ext)) {
      mediaType = "voice";
    } else if ([".mp4", ".mov", ".ogv", ".3gp", ".mkv"].includes(ext)) {
      mediaType = "video";
    }

    // Store exact MIME metadata so /uploads/:filename serves the right Content-Type
    // even when voice notes and video notes share .webm or .mp4
    const metaPath = path.join(uploadsDir, `${req.file.filename}.meta.json`);
    fs.writeFileSync(
      metaPath,
      JSON.stringify({
        mediaType,
        mimeType: baseMime,
        contentType: codecs ? `${baseMime}; codecs=${codecs}` : baseMime,
        originalName: req.file.originalname || req.file.filename,
      })
    );

    const relativeUrl = `/uploads/${req.file.filename}`;
    const proto = req.get("x-forwarded-proto") || req.protocol || "https";
    const host = req.get("host");
    const fullUrl = host ? `${proto}://${host}${relativeUrl}` : relativeUrl;

    return res.status(201).json({
      filename: req.file.filename,
      url: relativeUrl,
      fullUrl,
      mediaType,
      mimeType: responseMime,
      size: req.file.size,
    });
  } catch (err) {
    console.error("Upload handler error:", err);
    return res.status(500).json({ error: err.message || "Failed to save uploaded media." });
  }
});

module.exports = router;