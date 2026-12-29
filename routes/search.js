const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

let cachedPostAuthorCol = null;

async function getPostAuthorColumn() {
  if (cachedPostAuthorCol) return cachedPostAuthorCol;
  const [cols] = await db.query('SHOW COLUMNS FROM posts');
  const names = new Set(cols.map((c) => c.Field));
  if (names.has('author_id')) {
    cachedPostAuthorCol = 'author_id';
  } else if (names.has('user_id')) {
    cachedPostAuthorCol = 'user_id';
  } else {
    throw new Error('posts table is missing both author_id and user_id columns.');
  }
  return cachedPostAuthorCol;
}

// GET /api/search?q=...
router.get('/', authMiddleware, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (!q) {
      return res.json({ users: [], groups: [], posts: [] });
    }

    const userId = Number(req.user.id);
    const like = `%${q}%`;
    const authorCol = await getPostAuthorColumn();

    const [users] = await db.query(
      `SELECT u.id, u.first_name, u.last_name, u.email, u.avatar_url,
              fr.id AS request_id,
              fr.sender_id AS request_sender_id,
              fr.status AS friendship_status
       FROM users u
       LEFT JOIN friend_requests fr
         ON (fr.sender_id = ? AND fr.receiver_id = u.id)
         OR (fr.receiver_id = ? AND fr.sender_id = u.id)
       WHERE u.id != ?
         AND (
           u.first_name LIKE ?
           OR u.last_name LIKE ?
           OR CONCAT(u.first_name, ' ', u.last_name) LIKE ?
           OR u.email LIKE ?
         )
       ORDER BY u.first_name ASC, u.last_name ASC
       LIMIT 20`,
      [userId, userId, userId, like, like, like, like]
    );

    const [groups] = await db.query(
      `SELECT g.*,
              (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS member_count,
              EXISTS(
                SELECT 1 FROM group_members gm2
                WHERE gm2.group_id = g.id AND gm2.user_id = ?
              ) AS is_member
       FROM \`groups\` g
       WHERE g.name LIKE ? OR g.description LIKE ?
       ORDER BY g.created_at DESC
       LIMIT 20`,
      [userId, like, like]
    );

    const [posts] = await db.query(
      `SELECT p.*,
              p.${authorCol} AS author_id,
              u.first_name,
              u.last_name,
              u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
       FROM posts p
       JOIN users u ON u.id = p.${authorCol}
       WHERE (p.privacy = 'public' OR p.${authorCol} = ?)
         AND (
           p.content LIKE ?
           OR CONCAT(u.first_name, ' ', u.last_name) LIKE ?
         )
       ORDER BY p.created_at DESC
       LIMIT 30`,
      [userId, userId, like, like]
    );

    return res.json({ users, groups, posts });
  } catch (err) {
    console.error('Search error:', err);
    return res.status(500).json({ error: 'Search failed.' });
  }
});

module.exports = router;