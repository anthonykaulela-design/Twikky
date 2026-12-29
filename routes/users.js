const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// GET /api/users/:id — Profile details, relationship flags, and visible posts
router.get('/:id', authMiddleware, async (req, res) => {
  try {
    const viewerId = Number(req.user.id);
    const targetId = Number(req.params.id);
    if (!targetId) {
      return res.status(400).json({ error: 'Invalid user ID.' });
    }

    const [users] = await db.query(
      `SELECT id, first_name, last_name, email, avatar_url, cover_url, created_at
       FROM users WHERE id = ?`,
      [targetId]
    );
    if (users.length === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }

    const [friends] = await db.query(
      `SELECT id, sender_id, status FROM friend_requests
       WHERE (sender_id = ? AND receiver_id = ?)
          OR (sender_id = ? AND receiver_id = ?)
       LIMIT 1`,
      [viewerId, targetId, targetId, viewerId]
    );

    const [followRows] = await db.query(
      `SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ? LIMIT 1`,
      [viewerId, targetId]
    );

    const isFriend = friends.length > 0 && friends[0].status === 'accepted';
    const isSelf = viewerId === targetId;

    const [posts] = await db.query(
      `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id = p.author_id
       WHERE p.author_id = ?
         AND (
           ? = 1
           OR p.privacy = 'public'
           OR (p.privacy = 'friends' AND ? = 1)
         )
       ORDER BY p.created_at DESC
       LIMIT 50`,
      [viewerId, targetId, isSelf ? 1 : 0, isFriend ? 1 : 0]
    );

    return res.json({
      user: users[0],
      relationship: {
        is_self: isSelf,
        is_friend: isFriend,
        friend_request: friends[0] || null,
        is_following: followRows.length > 0,
      },
      posts,
    });
  } catch (err) {
    console.error('Get user profile error:', err);
    return res.status(500).json({ error: 'Failed to load user profile.' });
  }
});

module.exports = router;