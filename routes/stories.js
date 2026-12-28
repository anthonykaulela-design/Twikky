const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

router.get('/', authMiddleware, async (_req, res) => {
  const [rows] = await db.query(
    `SELECT s.*, u.first_name, u.last_name, u.avatar_url
     FROM stories s
     JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW()
     ORDER BY s.created_at DESC`
  );
  res.json(rows);
});

router.post('/', authMiddleware, async (req, res) => {
  const { mediaUrl, mediaType = 'image', caption = '' } = req.body;
  if (!mediaUrl) return res.status(400).json({ error: 'mediaUrl is required.' });

  const [result] = await db.query(
    `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
     VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
    [req.user.id, mediaUrl, mediaType === 'video' ? 'video' : 'image', caption]
  );
  res.status(201).json({ id: result.insertId, mediaUrl, mediaType, caption });
});

module.exports = router;