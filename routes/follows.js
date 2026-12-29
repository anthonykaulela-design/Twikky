const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// POST /api/follows/:userId — Follow a user
router.post('/:userId', authMiddleware, async (req, res) => {
  try {
    const followerId = Number(req.user.id);
    const followingId = Number(req.params.userId);
    if (!followingId || followingId === followerId) {
      return res.status(400).json({ error: 'Invalid user ID.' });
    }

    await db.query(
      `INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?)`,
      [followerId, followingId]
    );
    return res.status(201).json({ following: true, userId: followingId });
  } catch (err) {
    console.error('Follow error:', err);
    return res.status(500).json({ error: 'Failed to follow user.' });
  }
});

// DELETE /api/follows/:userId — Unfollow a user
router.delete('/:userId', authMiddleware, async (req, res) => {
  try {
    const followerId = Number(req.user.id);
    const followingId = Number(req.params.userId);
    await db.query(
      `DELETE FROM follows WHERE follower_id = ? AND following_id = ?`,
      [followerId, followingId]
    );
    return res.json({ following: false, userId: followingId });
  } catch (err) {
    console.error('Unfollow error:', err);
    return res.status(500).json({ error: 'Failed to unfollow user.' });
  }
});

module.exports = router;