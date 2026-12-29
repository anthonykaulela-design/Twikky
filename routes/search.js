const express = require('express');
const db = require('../db');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// GET /api/search?q=term&type=all|users|posts|groups
router.get('/', authMiddleware, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    const type = String(req.query.type || 'all').toLowerCase();
    const userId = req.user.id;

    if (!q) {
      return res.json({ users: [], posts: [], groups: [] });
    }

    const like = `%${q}%`;
    const result = { users: [], posts: [], groups: [] };

    if (type === 'all' || type === 'users') {
      const [users] = await db.query(
        `SELECT u.id, u.first_name, u.last_name, u.email, u.avatar_url,
                fr.status AS friendship_status,
                fr.sender_id AS request_sender_id,
                fr.id AS request_id
         FROM users u
         LEFT JOIN friend_requests fr
           ON (fr.sender_id = ? AND fr.receiver_id = u.id)
           OR (fr.sender_id = u.id AND fr.receiver_id = ?)
         WHERE u.id != ?
           AND (
             CONCAT(u.first_name, ' ', u.last_name) LIKE ?
             OR u.first_name LIKE ?
             OR u.last_name LIKE ?
             OR u.email LIKE ?
           )
         ORDER BY u.first_name ASC
         LIMIT 25`,
        [userId, userId, userId, like, like, like, like]
      );
      result.users = users;
    }

    if (type === 'all' || type === 'posts') {
      const [posts] = await db.query(
        `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
                (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
                (SELECT r.type FROM reactions r WHERE r.post_id = p.id AND r.user_id = ? LIMIT 1) AS my_reaction
         FROM posts p
         JOIN users u ON u.id = p.author_id
         WHERE (p.privacy = 'public' OR p.author_id = ?)
           AND (p.content LIKE ? OR CONCAT(u.first_name, ' ', u.last_name) LIKE ?)
         ORDER BY p.created_at DESC
         LIMIT 30`,
        [userId, userId, like, like]
      );
      result.posts = posts;
    }

    if (type === 'all' || type === 'groups') {
      const [groups] = await db.query(
        `SELECT g.*,
                (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS member_count,
                EXISTS(
                  SELECT 1 FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ?
                ) AS is_member
         FROM \`groups\` g
         WHERE g.name LIKE ? OR g.description LIKE ?
         ORDER BY g.created_at DESC
         LIMIT 25`,
        [userId, like, like]
      );
      result.groups = groups;
    }

    return res.json(result);
  } catch (err) {
    console.error('Search error:', err);
    return res.status(500).json({ error: 'Search failed.' });
  }
});

module.exports = router;