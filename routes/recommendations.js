const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');
const { getPostAuthorColumn } = require('../utils/schemaHelper');

const router = express.Router();

// GET /api/recommendations/pymk — Unique People You May Know using contacts + mutual network
router.get('/pymk', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const [rows] = await db.query(
      `SELECT u.id, u.first_name, u.last_name, u.email, u.avatar_url, u.is_online, u.last_seen_at,
              CASE WHEN uc.matched_user_id IS NOT NULL THEN 1 ELSE 0 END AS from_contacts,
              (
                SELECT COUNT(*) FROM friend_requests fr1
                JOIN friend_requests fr2
                  ON ((fr1.sender_id = ? AND fr1.receiver_id = fr1_mid) OR (fr1.receiver_id = ? AND fr1.sender_id = fr1_mid))
                FROM (SELECT 1) _
              ) AS _placeholder
       FROM users u
       LEFT JOIN user_contacts uc
         ON uc.owner_id = ? AND uc.matched_user_id = u.id
       WHERE u.id != ?
         AND NOT EXISTS (
           SELECT 1 FROM friend_requests fr
           WHERE (fr.sender_id = ? AND fr.receiver_id = u.id)
              OR (fr.receiver_id = ? AND fr.sender_id = u.id)
         )
         AND NOT EXISTS (
           SELECT 1 FROM blocks b
           WHERE (b.blocker_id = ? AND b.blocked_id = u.id AND b.block_type = 'profile')
              OR (b.blocker_id = u.id AND b.blocked_id = ? AND b.block_type = 'profile')
         )
       ORDER BY from_contacts DESC, u.created_at DESC
       LIMIT 20`,
      [userId, userId, userId, userId, userId, userId, userId, userId]
    );

    // Clean rows without placeholder column
    const cleaned = rows.map(({ _placeholder, ...rest }) => ({
      ...rest,
      from_contacts: Boolean(rest.from_contacts),
    }));
    return res.json(cleaned);
  } catch (err) {
    console.error('PYMK error:', err);
    return res.status(500).json({ error: 'Failed to load suggestions.' });
  }
});

// GET /api/recommendations/feed — Suggested posts & short vids liked/reacted by friends or followers
router.get('/feed', authMiddleware, async (req, res) => {
  try {
    const userId = Number(req.user.id);
    const authorCol = await getPostAuthorColumn();

    const [rows] = await db.query(
      `SELECT p.*,
              p.${authorCol} AS author_id,
              u.first_name,
              u.last_name,
              u.avatar_url,
              reactor.id AS endorsed_by_id,
              reactor.first_name AS endorsed_by_first_name,
              reactor.last_name AS endorsed_by_last_name,
              r.type AS endorsed_reaction,
              (SELECT COUNT(*) FROM reactions r2 WHERE r2.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
       FROM reactions r
       JOIN posts p ON p.id = r.post_id
       JOIN users u ON u.id = p.${authorCol}
       JOIN users reactor ON reactor.id = r.user_id
       WHERE r.user_id != ?
         AND p.${authorCol} != ?
         AND (
           EXISTS (
             SELECT 1 FROM friend_requests fr
             WHERE fr.status = 'accepted'
               AND ((fr.sender_id = ? AND fr.receiver_id = r.user_id)
                 OR (fr.receiver_id = ? AND fr.sender_id = r.user_id))
           )
           OR EXISTS (
             SELECT 1 FROM follows f
             WHERE f.follower_id = ? AND f.following_id = r.user_id
           )
         )
         AND NOT EXISTS (
           SELECT 1 FROM blocks b
           WHERE (b.blocker_id = ? AND b.blocked_id = p.${authorCol} AND b.block_type = 'profile')
              OR (b.blocker_id = p.${authorCol} AND b.blocked_id = ? AND b.block_type = 'profile')
         )
       ORDER BY r.created_at DESC
       LIMIT 40`,
      [userId, userId, userId, userId, userId, userId, userId]
    );

    const posts = rows.filter((p) => p.media_type !== 'video');
    const shortVids = rows.filter((p) => p.media_type === 'video');

    return res.json({ posts, short_vids: shortVids });
  } catch (err) {
    console.error('Recommendations feed error:', err);
    return res.status(500).json({ error: 'Failed to load recommendations.' });
  }
});

module.exports = router;