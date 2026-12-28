const express = require('express');
const pool = require('../config/db');
const requireAuth = require('../middleware/auth');
const { sendPushNotification } = require('../config/firebase');

const router = express.Router();
router.use(requireAuth); // Users must log in to view, post, or comment

// GET /api/posts/feed
router.get('/feed', async (req, res) => {
  try {
    const [posts] = await pool.execute(
      `SELECT p.id, p.content, p.media_url, p.privacy, p.created_at,
              u.id AS author_id, u.first_name, u.last_name, u.avatar_url,
              (SELECT COUNT(*) FROM reactions r WHERE r.post_id = p.id) AS reaction_count,
              (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
              (SELECT r2.type FROM reactions r2 WHERE r2.post_id = p.id AND r2.user_id = ?) AS my_reaction
       FROM posts p
       JOIN users u ON p.user_id = u.id
       WHERE p.user_id = ?
          OR p.privacy = 'public'
          OR (p.privacy = 'friends' AND EXISTS (
                SELECT 1 FROM friendships f
                WHERE f.status = 'accepted'
                  AND ((f.requester_id = ? AND f.addressee_id = p.user_id)
                    OR (f.addressee_id = ? AND f.requester_id = p.user_id))
             ))
       ORDER BY p.created_at DESC
       LIMIT 50`,
      [req.user.id, req.user.id, req.user.id, req.user.id]
    );
    res.json(posts);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/posts
router.post('/', async (req, res) => {
  try {
    const { content, mediaUrl = null, privacy = 'friends' } = req.body;
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Post content cannot be empty.' });
    }

    const [result] = await pool.execute(
      'INSERT INTO posts (user_id, content, media_url, privacy) VALUES (?, ?, ?, ?)',
      [req.user.id, content.trim(), mediaUrl, privacy]
    );
    res.status(201).json({ id: result.insertId, content: content.trim(), mediaUrl, privacy });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/posts/:id/comments
router.get('/:id/comments', async (req, res) => {
  try {
    const [comments] = await pool.execute(
      `SELECT c.id, c.content, c.created_at,
              u.id AS user_id, u.first_name, u.last_name, u.avatar_url
       FROM comments c
       JOIN users u ON c.user_id = u.id
       WHERE c.post_id = ?
       ORDER BY c.created_at ASC`,
      [req.params.id]
    );
    res.json(comments);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/posts/:id/comments
router.post('/:id/comments', async (req, res) => {
  try {
    const { content } = req.body;
    const postId = req.params.id;
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Comment cannot be empty.' });
    }

    const [result] = await pool.execute(
      'INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)',
      [postId, req.user.id, content.trim()]
    );

    // Notify post author via DB + Firebase
    const [postRows] = await pool.execute('SELECT user_id FROM posts WHERE id = ?', [postId]);
    if (postRows.length > 0 && postRows[0].user_id !== req.user.id) {
      const authorId = postRows[0].user_id;
      await pool.execute(
        'INSERT INTO notifications (user_id, actor_id, type, reference_id) VALUES (?, ?, "comment", ?)',
        [authorId, req.user.id, postId]
      );
      const [tokenRows] = await pool.execute('SELECT fcm_token FROM user_tokens WHERE user_id = ?', [authorId]);
      const tokens = tokenRows.map((r) => r.fcm_token);
      await sendPushNotification(
        tokens,
        'Twikky',
        `${req.user.firstName} ${req.user.lastName} commented on your post.`,
        { type: 'comment', postId }
      );
    }

    res.status(201).json({ id: result.insertId, content: content.trim() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;