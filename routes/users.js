const express = require('express');
const { pool } = require('../db');
const { auth } = require('../middleware/auth');

const router = express.Router();

router.patch('/users/me', auth, async (req, res) => {
  const allowed = ['first_name', 'last_name', 'phone', 'relationship_status', 'school', 'university', 'bio', 'about', 'stats_visibility'];
  const updates = [];
  const params = [];
  for (const key of allowed) {
    if (req.body[key] !== undefined) {
      updates.push(`${key} = ?`);
      params.push(req.body[key]);
    }
  }
  if (!updates.length) return res.json({});
  params.push(req.user.id);
  await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [req.user.id]);
  delete rows[0].password_hash;
  res.json(rows[0]);
});

router.get('/users/:id', auth, async (req, res) => {
  const targetId = Number(req.params.id);
  const me = req.user.id;

  const [users] = await pool.query(
    `SELECT id, first_name, last_name, email, phone, bio, about, school, university,
     relationship_status, avatar_url, cover_url, stats_visibility, is_online, last_seen_at
     FROM users WHERE id = ?`, [targetId]
  );
  if (!users[0]) return res.status(404).json({ error: 'User not found' });
  const user = users[0];

  const [[fr]] = await pool.query(
    `SELECT COUNT(*) AS cnt FROM friendships
     WHERE status='accepted' AND ((requester_id=? AND receiver_id=?) OR (requester_id=? AND receiver_id=?))`,
    [me, targetId, targetId, me]
  );
  const isFriend = fr.cnt > 0;

  const [[flw]] = await pool.query(
    'SELECT COUNT(*) AS cnt FROM follows WHERE follower_id=? AND following_id=?', [me, targetId]
  );
  const [[frCount]] = await pool.query(
    `SELECT COUNT(*) AS cnt FROM friendships WHERE status='accepted' AND (requester_id=? OR receiver_id=?)`, [targetId, targetId]
  );
  const [[flwCount]] = await pool.query(
    'SELECT COUNT(*) AS cnt FROM follows WHERE following_id=?', [targetId]
  );
  const [[blkMsg]] = await pool.query(
    `SELECT COUNT(*) AS cnt FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type='messages'`, [me, targetId]
  );

  const canSeeStats = targetId === me || user.stats_visibility === 'everyone' || (user.stats_visibility === 'friends' && isFriend);

  const [posts] = await pool.query(
    `SELECT p.*, u.first_name, u.last_name, u.avatar_url,
      (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
      (SELECT r2.type FROM reactions r2 WHERE r2.post_id = p.id AND r2.user_id = ? LIMIT 1) AS my_reaction
     FROM posts p JOIN users u ON u.id = p.author_id
     WHERE p.author_id = ? ORDER BY p.created_at DESC LIMIT 50`,
    [me, targetId]
  );

  res.json({
    user,
    relationship: { is_friend: isFriend, is_following: flw.cnt > 0 },
    stats: { can_see_stats: canSeeStats, friends_count: frCount.cnt, followers_count: flwCount.cnt },
    block_state: { aBlockedBMessages: blkMsg.cnt > 0 },
    posts
  });
});

router.post('/follows/:userId', auth, async (req, res) => {
  await pool.query('INSERT IGNORE INTO follows (follower_id, following_id) VALUES (?, ?)', [req.user.id, Number(req.params.userId)]);
  res.json({ ok: true });
});

router.delete('/follows/:userId', auth, async (req, res) => {
  await pool.query('DELETE FROM follows WHERE follower_id=? AND following_id=?', [req.user.id, Number(req.params.userId)]);
  res.json({ ok: true });
});

router.get('/blocks', auth, async (req, res) => {
  const [rows] = await pool.query(
    `SELECT b.blocked_id, b.block_type, u.first_name, u.last_name
     FROM blocks b JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = ?`, [req.user.id]
  );
  res.json(rows);
});

router.post('/blocks', auth, async (req, res) => {
  const { userId, blockType } = req.body;
  await pool.query(
    'INSERT IGNORE INTO blocks (blocker_id, blocked_id, block_type) VALUES (?, ?, ?)',
    [req.user.id, Number(userId), blockType]
  );
  if (blockType === 'profile') {
    await pool.query(
      'DELETE FROM friendships WHERE (requester_id=? AND receiver_id=?) OR (requester_id=? AND receiver_id=?)',
      [req.user.id, Number(userId), Number(userId), req.user.id]
    );
  }
  res.json({ ok: true });
});

router.delete('/blocks/:userId', auth, async (req, res) => {
  const type = req.query.type || 'profile';
  await pool.query(
    'DELETE FROM blocks WHERE blocker_id=? AND blocked_id=? AND block_type=?',
    [req.user.id, Number(req.params.userId), type]
  );
  res.json({ ok: true });
});

router.post('/notifications', auth, async (req, res) => {
  const { recipientId, postId, type, emoji } = req.body;
  await pool.query(
    'INSERT INTO notifications (recipient_id, actor_id, post_id, type, emoji) VALUES (?, ?, ?, ?, ?)',
    [recipientId || null, req.user.id, postId || null, type || 'activity', emoji || '']
  );
  res.json({ ok: true });
});

module.exports = router;