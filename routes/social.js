const express = require('express');
const { pool } = require('../db');
const { auth } = require('../middleware/auth');

const router = express.Router();

router.get('/friends', auth, async (req, res) => {
  const me = req.user.id;
  const [rows] = await pool.query(
    `SELECT u.id, u.first_name, u.last_name, u.avatar_url, u.is_online, u.last_seen_at
     FROM friendships f
     JOIN users u ON u.id = IF(f.requester_id = ?, f.receiver_id, f.requester_id)
     WHERE f.status = 'accepted' AND (f.requester_id = ? OR f.receiver_id = ?)`,
    [me, me, me]
  );
  res.json(rows);
});

router.get('/friends/requests', auth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT f.id AS request_id, u.id, u.first_name, u.last_name, u.avatar_url
     FROM friendships f JOIN users u ON u.id = f.requester_id
     WHERE f.receiver_id = ? AND f.status = 'pending'`,
    [req.user.id]
  );
  res.json(rows);
});

router.post('/friends/request', auth, async (req, res) => {
  const receiverId = Number(req.body.receiverId);
  await pool.query(
    `INSERT IGNORE INTO friendships (requester_id, receiver_id, status) VALUES (?, ?, 'pending')`,
    [req.user.id, receiverId]
  );
  res.json({ ok: true });
});

router.patch('/friends/requests/:requestId', auth, async (req, res) => {
  const status = req.body.action === 'accept' ? 'accepted' : 'declined';
  await pool.query(
    'UPDATE friendships SET status = ? WHERE id = ? AND receiver_id = ?',
    [status, Number(req.params.requestId), req.user.id]
  );
  res.json({ ok: true });
});

router.get('/groups', auth, async (req, res) => {
  const me = req.user.id;
  const [rows] = await pool.query(
    `SELECT g.*,
      (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id) AS member_count,
      (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ?) AS is_member
     FROM groups_tbl g ORDER BY g.created_at DESC`,
    [me]
  );
  res.json(rows);
});

router.post('/groups', auth, async (req, res) => {
  const { name, privacy, description } = req.body;
  const [result] = await pool.query(
    'INSERT INTO groups_tbl (name, privacy, description, created_by) VALUES (?, ?, ?, ?)',
    [name, privacy || 'public', description || '', req.user.id]
  );
  await pool.query('INSERT IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)', [result.insertId, req.user.id]);
  res.json({ id: result.insertId });
});

router.post('/groups/:id/join', auth, async (req, res) => {
  await pool.query('INSERT IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)', [Number(req.params.id), req.user.id]);
  res.json({ ok: true });
});

router.get('/search', auth, async (req, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const me = req.user.id;
  const [users] = await pool.query(
    `SELECT id, first_name, last_name, email, avatar_url FROM users
     WHERE (first_name LIKE ? OR last_name LIKE ? OR email LIKE ?) AND id != ? LIMIT 20`,
    [q, q, q, me]
  );
  const [groups] = await pool.query(
    `SELECT g.*, (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = ?) AS is_member
     FROM groups_tbl g WHERE g.name LIKE ? LIMIT 20`,
    [me, q]
  );
  const [posts] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
      (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
      (SELECT r2.type FROM reactions r2 WHERE r2.post_id = p.id AND r2.user_id = ? LIMIT 1) AS my_reaction
     FROM posts p JOIN users u ON u.id = p.author_id
     WHERE p.content LIKE ? ORDER BY p.created_at DESC LIMIT 20`,
    [me, q]
  );
  res.json({ users, groups, posts });
});

module.exports = router;