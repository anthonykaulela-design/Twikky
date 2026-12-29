const express = require('express');
const { pool } = require('../db');
const { auth } = require('../middleware/auth');

const router = express.Router();

router.get('/posts/feed', auth, async (req, res) => {
  const me = req.user.id;
  const [rows] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
      (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
      (SELECT r2.type FROM reactions r2 WHERE r2.post_id = p.id AND r2.user_id = ? LIMIT 1) AS my_reaction
     FROM posts p
     JOIN users u ON u.id = p.author_id
     WHERE p.author_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id = ? AND block_type='profile')
     ORDER BY p.created_at DESC LIMIT 60`,
    [me, me]
  );
  res.json(rows);
});

router.post('/posts', auth, async (req, res) => {
  const { content, mediaUrl, mediaType, privacy } = req.body;
  const [result] = await pool.query(
    'INSERT INTO posts (author_id, content, media_url, media_type, privacy) VALUES (?, ?, ?, ?, ?)',
    [req.user.id, content || '', mediaUrl || null, mediaType || null, privacy || 'public']
  );
  res.json({ id: result.insertId });
});

router.patch('/posts/:id', auth, async (req, res) => {
  await pool.query('UPDATE posts SET content=? WHERE id=? AND author_id=?', [req.body.content || '', Number(req.params.id), req.user.id]);
  res.json({ ok: true });
});

router.delete('/posts/:id', auth, async (req, res) => {
  await pool.query('DELETE FROM posts WHERE id=? AND author_id=?', [Number(req.params.id), req.user.id]);
  res.json({ ok: true });
});

router.get('/posts/:id/comments', auth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT c.*, u.first_name, u.last_name, u.avatar_url
     FROM comments c JOIN users u ON u.id = c.user_id
     WHERE c.post_id = ? ORDER BY c.created_at ASC`,
    [Number(req.params.id)]
  );
  res.json(rows);
});

router.post('/posts/:id/comments', auth, async (req, res) => {
  const { content, parentId } = req.body;
  const [result] = await pool.query(
    'INSERT INTO comments (post_id, user_id, parent_id, content) VALUES (?, ?, ?, ?)',
    [Number(req.params.id), req.user.id, parentId || null, content]
  );
  res.json({ id: result.insertId });
});

router.post('/reactions/:postId', auth, async (req, res) => {
  const { type } = req.body;
  await pool.query(
    `INSERT INTO reactions (post_id, user_id, type) VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE type = VALUES(type)`,
    [Number(req.params.postId), req.user.id, type || 'like']
  );
  res.json({ ok: true });
});

router.delete('/reactions/:postId', auth, async (req, res) => {
  await pool.query('DELETE FROM reactions WHERE post_id=? AND user_id=?', [Number(req.params.postId), req.user.id]);
  res.json({ ok: true });
});

router.get('/stories', auth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT s.*, u.first_name, u.last_name, u.avatar_url
     FROM stories s JOIN users u ON u.id = s.user_id
     WHERE s.created_at >= NOW() - INTERVAL 24 HOUR
     ORDER BY s.created_at DESC`
  );
  res.json(rows);
});

router.post('/stories', auth, async (req, res) => {
  const { mediaUrl, mediaType, caption } = req.body;
  const [result] = await pool.query(
    'INSERT INTO stories (user_id, media_url, media_type, caption) VALUES (?, ?, ?, ?)',
    [req.user.id, mediaUrl, mediaType || 'image', caption || '']
  );
  res.json({ id: result.insertId });
});

module.exports = router;