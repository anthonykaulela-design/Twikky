const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

const uploadsDir = path.join(__dirname, '..', 'uploads');
fs.mkdirSync(uploadsDir, { recursive: true });

const MIME_TO_EXT = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
  'image/gif': '.gif',
  'video/mp4': '.mp4',
  'video/webm': '.webm',
  'video/ogg': '.ogv',
  'video/quicktime': '.mov',
  'audio/webm': '.webm',
  'audio/ogg': '.ogg',
  'audio/mp4': '.m4a',
  'audio/mpeg': '.mp3',
  'audio/wav': '.wav',
};

function normalizeMime(mimetype = '') {
  return String(mimetype).split(';')[0].trim().toLowerCase();
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadsDir),
  filename: (_req, file, cb) => {
    const cleanMime = normalizeMime(file.mimetype);
    const ext = MIME_TO_EXT[cleanMime] || path.extname(file.originalname || '').toLowerCase() || '.bin';
    const token = crypto.randomBytes(12).toString('hex');
    cb(null, `${Date.now()}-${token}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: {
    fileSize: 100 * 1024 * 1024, // 100 MB for recorded video/voice notes & media
  },
  fileFilter: (_req, file, cb) => {
    const cleanMime = normalizeMime(file.mimetype);
    if (MIME_TO_EXT[cleanMime]) {
      return cb(null, true);
    }
    return cb(new Error('Unsupported media file type.'));
  },
});

// POST /api/upload — Upload raw image, video, voice note, or video note
router.post('/', authMiddleware, upload.single('file'), (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded.' });
    }

    const cleanMime = normalizeMime(req.file.mimetype);
    let mediaType = 'image';
    if (cleanMime.startsWith('video/')) {
      mediaType = 'video';
    } else if (cleanMime.startsWith('audio/')) {
      mediaType = 'voice';
    }

    const relativeUrl = `/uploads/${req.file.filename}`;
    const proto = req.get('x-forwarded-proto') || req.protocol || 'https';
    const host = req.get('host');
    const fullUrl = host ? `${proto}://${host}${relativeUrl}` : relativeUrl;

    return res.status(201).json({
      filename: req.file.filename,
      url: relativeUrl,
      fullUrl,
      mediaType,
      mimeType: cleanMime,
      size: req.file.size,
    });
  } catch (err) {
    console.error('Upload error:', err);
    return res.status(500).json({ error: 'Failed to upload file.' });
  }
});

module.exports = router;