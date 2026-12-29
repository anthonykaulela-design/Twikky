const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const authModule = require('../middleware/auth');

const authMiddleware = typeof authModule === 'function' ? authModule : authModule.auth;
if (typeof authMiddleware !== 'function') {
  throw new Error('routes/upload.js: auth middleware is not a function');
}

const router = express.Router();
const uploadDir = path.join(__dirname, '..', 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadDir),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    cb(null, `${Date.now()}-${Math.round(Math.random() * 1e9)}${ext}`);
  },
});

const upload = multer({ storage, limits: { fileSize: 25 * 1024 * 1024 } });

function handleUpload(req, res) {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const mediaType = req.file.mimetype.startsWith('video/') ? 'video' : 'image';
  return res.json({ url: `/uploads/${req.file.filename}`, mediaType });
}

router.post('/', authMiddleware, upload.single('file'), handleUpload);

module.exports = router;