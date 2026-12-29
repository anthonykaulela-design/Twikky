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
  'image/jpg': '.jpg',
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
  'audio/x-wav': '.wav',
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

const multerUpload = multer({
  storage,
  limits: {
    fileSize: 150 * 1024 * 1024,
  },
  fileFilter: (_req, file, cb) => {
    const cleanMime = normalizeMime(file.mimetype);
    if (MIME_TO_EXT[cleanMime] || cleanMime.startsWith('video/') || cleanMime.startsWith('audio/') || cleanMime.startsWith('image/')) {
      return cb(null, true);
    }
    const err = new Error('Unsupported media file type.');
    err.statusCode = 400;
    return cb(err);
  },
});

function runSingleUpload(req, res, next) {
  multerUpload.single('file')(req, res, (err) => {
    if (!err) return next();
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'Recorded file is too large (max 150 MB).' });
    }
    return res.status(err.statusCode || 400).json({ error: err.message || 'Upload rejected.' });
  });
}

// POST /api/upload
router.post('/', authMiddleware, runSingleUpload, (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No media file received.' });
    }

    const cleanMime = normalizeMime(req.file.mimetype);
    const ext = path.extname(req.file.filename).toLowerCase();
    let mediaType = 'image';
    if (cleanMime.startsWith('video/') || ['.mp4', '.webm', '.ogv', '.mov'].includes(ext)) {
      mediaType = 'video';
    } else if (cleanMime.startsWith('audio/') || ['.m4a', '.mp3', '.ogg', '.wav'].includes(ext)) {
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
    console.error('Upload handler error:', err);
    return res.status(500).json({ error: err.message || 'Failed to save uploaded media.' });
  }
});

module.exports = router;