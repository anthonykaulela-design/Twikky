const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// GET /api/stories — Own stories + accepted friends + accounts you follow (non-expired)
router.get('/', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s
       JOIN users u ON u.id = s.user_id
       WHERE s.expires_at > NOW()
         AND (
           s.user_id = ?
           OR EXISTS (
             SELECT 1 FROM friend_requests fr
             WHERE fr.status = 'accepted'
               AND ((fr.sender_id = ? AND fr.receiver_id = s.user_id)
                 OR (fr.receiver_id = ? AND fr.sender_id = s.user_id))
           )
           OR EXISTS (
             SELECT 1 FROM follows f
             WHERE f.follower_id = ? AND f.following_id = s.user_id
           )
         )
       ORDER BY s.created_at DESC
       LIMIT 100`,
      [userId, userId, userId, userId]
    );
    return res.json(rows);
  } catch (err) {
    console.error('Get stories error:', err);
    return res.status(500).json({ error: 'Failed to load stories.' });
  }
});

// POST /api/stories — Create a story
router.post('/', authMiddleware, async (req, res) => {
  try {
    const mediaUrl = String(req.body.mediaUrl || '').trim();
    const mediaType = req.body.mediaType === 'video' ? 'video' : 'image';
    const caption = req.body.caption ? String(req.body.caption).trim() : null;

    if (!mediaUrl) {
      return res.status(400).json({ error: 'mediaUrl is required.' });
    }

    const [result] = await db.query(
      `INSERT INTO stories (user_id, media_url, media_type, caption, expires_at)
       VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))`,
      [req.user.id, mediaUrl, mediaType, caption]
    );

    const [rows] = await db.query(
      `SELECT s.*, u.first_name, u.last_name, u.avatar_url
       FROM stories s JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`,
      [result.insertId]
    );
    return res.status(201).json(rows[0]);
  } catch (err) {
    console.error('Create story error:', err);
    return res.status(500).json({ error: 'Failed to create story.' });
  }
});

module.exports = router;